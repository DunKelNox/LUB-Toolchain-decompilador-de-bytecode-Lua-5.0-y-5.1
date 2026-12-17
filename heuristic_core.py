"""Nucleo del arnes: carga corpus, alinea nombres sinteticos con reales y evalua reglas.
Contrato de una regla:   rule(ctx: Ctx) -> dict[str, Suggestion]     (clave = nombre sintetico, p.ej. 'L4_2')
El nombre sintetico es unico dentro de un archivo (contador compartido del decompilador), por lo que NO hace
falta (ruta, slot): dos locales que reutilizan un registro tienen nombres sinteticos distintos."""
from __future__ import annotations
import collections, json, re, signal, sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from lub_format import Lub, LubError
import lub_decompile as D
from heuristic_normalize import match_level, group_key, is_synthetic, exact_key

SYN = re.compile(r"^[LA]\d+_\d+$")
_TOK = re.compile(r"""--\[\[.*?\]\]|--[^\n]*|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|\[\[.*?\]\]|[A-Za-z_]\w*|\d+\.?\d*|\S""", re.S)


@dataclass
class Suggestion:
    name: str
    role: str = ""
    confidence: str = "medium"
    evidence: str = ""


@dataclass
class Ctx:
    file: str
    lua: str                      # Lua decompilado SIN nombres de debug
    kind: Dict[str, str]          # sintetico -> 'param' | 'local'  (L* / A*)


@dataclass
class FileData:
    file: str
    group: str
    lua: str
    names: Dict[str, str]         # sintetico -> nombre real (verdad de referencia)


def _tokens(src: str) -> List[str]:
    return [t for t in _TOK.findall(src) if not t.startswith("--")]


def _dec(lub: Lub, ignore: bool) -> str:
    return D.decompile_lub(lub, D.Options(ignore_debug=ignore))


def _has_debug(lub: Lub) -> bool:
    def walk(f):
        yield f
        for c in f.protos:
            yield from walk(c)
    return any(f.locals for f in walk(lub.main_function))


_KW = {"and", "break", "do", "else", "elseif", "end", "false", "for", "function", "if", "in", "local", "nil",
       "not", "or", "repeat", "return", "then", "true", "until", "while"}
_IDENT = re.compile(r"^[A-Za-z_]\w*$")
MAX_DIFF_TOKENS = 150_000      # difflib es cuadratico en el peor caso: no se usa en archivos enormes


def _shape(t: str) -> str:
    """Identificadores -> 'N' (palabras reservadas y literales se conservan) para comparar la FORMA del codigo."""
    return "N" if _IDENT.match(t) and t not in _KW else t


def _pair_strict(a: List[str], b: List[str]):
    m: Dict[str, str] = {}
    for x, y in zip(a, b):
        if SYN.match(y) and not SYN.match(x):
            if m.setdefault(y, x) != x:
                return None
    return m


MIN_BLOCK, EDGE = 8, 2          # bloque 'equal' minimo y tokens de cada borde que no se consideran fiables


def _pair_tolerant(a: List[str], b: List[str]):
    """Alineamiento por bloques coincidentes (difflib) cuando ambos Lua difieren en la FORMA de unas pocas sentencias
    (p.ej. `local a, b = 0` con debug vs `local L0 = 0` / `local L1` sin debug).
    Cautela: en los bordes de un bloque difflib puede emparejar el identificador equivocado, asi que solo se usan los
    tokens interiores de bloques largos, y un sintetico se acepta unicamente si TODAS sus apariciones quedaron
    emparejadas con el mismo nombre. Lo dudoso se descarta; nunca se adivina."""
    import difflib
    sm = difflib.SequenceMatcher(None, [_shape(t) for t in a], [_shape(t) for t in b], autojunk=False)
    cand: Dict[str, collections.Counter] = {}
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        n = i2 - i1
        if tag != "equal" or n < MIN_BLOCK:
            continue
        for k in range(EDGE, n - EDGE):
            x, y = a[i1 + k], b[j1 + k]
            if SYN.match(y) and not SYN.match(x):
                cand.setdefault(y, collections.Counter())[x] += 1
    total = collections.Counter(t for t in b if SYN.match(t))
    out = {}
    for y, c in cand.items():
        if len(c) == 1 and sum(c.values()) == total[y]:
            out[y] = next(iter(c))
    return out


def align(raw: bytes):
    """-> ((lua_sin_debug, {sintetico: real}), estado). Dos decompilaciones del mismo bytecode recompilan igual, asi que
    sus flujos de tokens son paralelos: cada token sintetico de una corresponde al nombre real de la otra.
    Estados: 'ok' (paralelos y verificados), 'ok_tolerante' (alineados por bloques; los ambiguos se descartan),
             'sin_debug', 'tokens_distintos', 'conflicto' (no se pudo rescatar)."""
    lub = Lub.from_bytes(raw)
    if not _has_debug(lub):
        return None, "sin_debug"
    anon, named = _dec(lub, True), _dec(lub, False)
    a, b = _tokens(named), _tokens(anon)
    if len(a) == len(b):
        # verificacion estricta: todo token NO sintetico debe coincidir; si no, el desfase fue casualidad de longitudes
        if all(SYN.match(y) or x == y for x, y in zip(a, b)):
            m = _pair_strict(a, b)
            if m is not None:
                return (anon, m), "ok"
    if max(len(a), len(b)) > MAX_DIFF_TOKENS:
        return None, "tokens_distintos" if len(a) != len(b) else "conflicto"
    m = _pair_tolerant(a, b)
    return ((anon, m), "ok_tolerante") if m else (None, "tokens_distintos")


def load_corpus(roots: List[Path], limit: Optional[int] = None, progress=None):
    """Alinea todos los .lub con debug. Devuelve (lista[FileData], Counter de estados)."""
    files, stats = [], collections.Counter()
    paths = [p for r in roots for p in sorted(Path(r).rglob("*")) if p.is_file() and p.suffix.lower() == ".lub"]
    if limit:
        paths = paths[:limit]
    for i, p in enumerate(paths):
        try:
            res, why = align(p.read_bytes())
        except LubError:
            stats["no_parsea"] += 1; continue
        except Exception:
            stats["error"] += 1; continue
        stats[why] += 1
        if res:
            files.append(FileData(str(p), group_key(str(p)), res[0], res[1]))
        if progress and i % 50 == 0:
            progress(i, len(paths))
    return files, stats


# ─────────────────────── corpus de codigo FUENTE (--source) ───────────────────────
_lua_dump = None


def compile_source(src: bytes) -> bytes:
    """Compila Lua 5.1 CON debug info (lupa). Lanza RuntimeError si la sintaxis no es valida para 5.1."""
    global _lua_dump
    if _lua_dump is None:
        try:
            from lupa import lua51
        except ImportError:
            raise SystemExit("--source necesita lupa (pip install lupa)")
        rt = lua51.LuaRuntime(unpack_returned_tuples=True, encoding=None)
        _lua_dump = rt.eval("function(src) local f, e = loadstring(src) if not f then return nil, e end "
                            "return string.dump(f, false) end")
    res = _lua_dump(src)
    code, err = (res if isinstance(res, tuple) else (res, None))
    if code is None:
        raise RuntimeError((err or b"?").decode("latin-1", "replace"))
    return bytes(code)


def load_source_corpus(roots: List[Path], limit: Optional[int] = None):
    """Carpetas con .lua/.lub en TEXTO (no bytecode): se compilan con debug y se alinean igual que un .lub con debug.
    Los nombres reales salen del propio codigo fuente, de un origen distinto al corpus compilado.
    Duplicados exactos (mismo contenido) se cuentan una sola vez."""
    import hashlib
    files, stats, seen = [], collections.Counter(), set()
    paths = [p for r in roots for p in sorted(Path(r).rglob("*")) if p.is_file() and p.suffix.lower() in (".lua", ".lub")]
    if limit:
        paths = paths[:limit]
    for p in paths:
        raw = p.read_bytes()
        if raw[:1] == b"\x1b":
            stats["es_bytecode"] += 1; continue          # esos van por el modo normal
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        h = hashlib.sha1(raw).hexdigest()
        if h in seen:
            stats["duplicado"] += 1; continue
        seen.add(h)
        try:
            res, why = align(compile_source(raw))
        except RuntimeError:
            stats["no_compila_5.1"] += 1; continue
        except Exception:
            stats["error"] += 1; continue
        stats[why] += 1
        if res:
            files.append(FileData(str(p), group_key(str(p)), res[0], res[1]))
    return files, stats


def save_cache(files: List[FileData], path: Path):
    json.dump([f.__dict__ for f in files], open(path, "w", encoding="utf-8"), ensure_ascii=False)


def load_cache(path: Path) -> List[FileData]:
    return [FileData(**d) for d in json.load(open(path, encoding="utf-8"))]


# ─────────────────────────── evaluacion ───────────────────────────
@dataclass
class RuleResult:
    rule: str
    total_truth: int = 0                 # locales con nombre real en el corpus
    suggested: int = 0                   # la regla propuso algo (cobertura)
    exacto: int = 0
    familia: int = 0
    distinto: int = 0
    baseline_exacto: int = 0             # predecir siempre el nombre mas frecuente (excluyendo el grupo del archivo)
    skipped_timeout: int = 0
    confusions: collections.Counter = field(default_factory=collections.Counter)   # (sugerido, real)
    rows: list = field(default_factory=list)                                         # para CSV


def _run_with_timeout(rule, ctx, seconds):
    def _h(*_): raise TimeoutError()
    old = signal.signal(signal.SIGALRM, _h) if hasattr(signal, "SIGALRM") else None
    if old is not None: signal.alarm(seconds)
    try:
        return rule(ctx)
    finally:
        if old is not None:
            signal.alarm(0); signal.signal(signal.SIGALRM, old)


def evaluate_rule(name: str, rule: Callable[[Ctx], Dict[str, Suggestion]], files: List[FileData],
                  timeout: int = 5, verbose: bool = False) -> RuleResult:
    res = RuleResult(rule=name)
    hits = []                                         # (grupo, sugerido, real, nivel)
    for fd in files:
        res.total_truth += len(fd.names)
        ctx = Ctx(fd.file, fd.lua, {s: ("param" if s.startswith("A") else "local") for s in fd.names})
        try:
            out = _run_with_timeout(rule, ctx, timeout) if hasattr(signal, "SIGALRM") else rule(ctx)
        except TimeoutError:
            res.skipped_timeout += 1; continue
        except Exception as e:
            print(f"ERROR {name} en {fd.file}: {type(e).__name__}: {e}", file=sys.stderr)
            res.skipped_timeout += 1; continue
        for syn, sug in out.items():
            real = fd.names.get(syn)
            if real is None or not sug or not sug.name:
                continue
            lvl = match_level(sug.name, real)
            res.suggested += 1
            setattr(res, lvl, getattr(res, lvl) + 1)
            if lvl != "exacto":
                res.confusions[(sug.name, real)] += 1
            res.rows.append((fd.file, syn, real, sug.name, lvl, sug.role, sug.confidence))
            hits.append((fd.group, real))
            if verbose and lvl == "distinto":
                print(f"  FALLO {fd.file} {syn}: esperado '{real}', obtenido '{sug.name}'")
    # linea base: predecir el nombre real mas frecuente de los casos cubiertos, sin mirar el grupo evaluado
    by_group = collections.defaultdict(collections.Counter)
    total = collections.Counter()
    for g, real in hits:
        k = exact_key(real); by_group[g][k] += 1; total[k] += 1
    for g, real in hits:
        c = total - by_group[g]
        if c and c.most_common(1)[0][0] == exact_key(real):
            res.baseline_exacto += 1
    return res
