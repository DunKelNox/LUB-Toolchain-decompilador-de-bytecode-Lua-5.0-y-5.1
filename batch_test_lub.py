#!/usr/bin/env python3
"""
batch_test_lub.py — Prueba masiva de lub_format / lub_disasm / lub_decompile
sobre todos los .lub (y .lua) de una carpeta, recursivamente.

Por cada archivo:
  1. Parsea el bytecode (lub_format).
  2. Desensambla todo (lub_disasm) y busca opcodes desconocidos.
  3. Decompila (lub_decompile) con los nombres de locales del debug info (si los hay)
     y, si los hay, también SIN ellos (que es lo habitual en los .lub de RO).
  4. Opcional (requiere `pip install lupa`): recompila el Lua obtenido con un Lua 5.1 real
     y compara el bytecode resultante con el original. Los .lub de Lua 5.0 (los de RO) no se
     pueden recompilar con Lua 5.1, así que en ese caso solo se valida la SINTAXIS; si tienes
     un luac de Lua 5.0 pásalo con --luac50 y se compara también el bytecode.

Cada archivo se procesa en un proceso aparte con límite de tiempo, así un archivo
problemático no tumba la prueba entera.

Uso:
    python batch_test_lub.py "C:\\ruta\\a\\lua files"
    python batch_test_lub.py "lua files" -o reporte.txt --jobs 4 --timeout 180
    python batch_test_lub.py "lua files" --luac50 "C:\\herramientas\\luac50.exe"   # comparación completa (5.0)
    python batch_test_lub.py "lua files" --save-lua salida_lua      # guarda el Lua de los casos con problemas
    python batch_test_lub.py "lua files" --save-lua salida_lua --save-all

Salida:
    reporte_lub_AAAAMMDD_HHMMSS.txt   (resumen, desglose por carpeta, causas de fallo, detalle por archivo)
    reporte_lub_AAAAMMDD_HHMMSS.csv   (una fila por archivo y modo, para abrir en Excel)
"""

from __future__ import annotations

import argparse
import csv
import datetime
import multiprocessing as mp
import os
import platform
import queue as queue_mod
import re
import sys
import time
import traceback
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from lub_format import Lub, LubError, LubFunction          # noqa: E402
from lub_disasm import Op, decode_instruction, disassemble_lub  # noqa: E402
import lub_decompile as D                                  # noqa: E402


# ══════════════════════════════════════════════
# Utilidades
# ══════════════════════════════════════════════

def walk_functions(fn: LubFunction, path: str = "main"):
    yield path, fn
    for i, p in enumerate(fn.protos):
        yield from walk_functions(p, f"{path}.p{i}")


def get_lua():
    """Lua 5.1 real vía lupa (para recompilar). Devuelve None si no está disponible."""
    try:
        import lupa.lua51 as lupa51
    except Exception:
        return None
    rt = lupa51.LuaRuntime(encoding=None)
    load = rt.eval("function(s) local f, e = loadstring(s, '=dec'); return f, e end")
    dump = rt.eval("string.dump")
    return load, dump


_BXK = (Op.LOADK, Op.GETGLOBAL, Op.SETGLOBAL)
_RK = (Op.GETTABLE, Op.SETTABLE, Op.SELF, Op.ADD, Op.SUB, Op.MUL, Op.DIV, Op.MOD,
       Op.POW, Op.EQ, Op.LT, Op.LE)
# campos que NO son registros (cuentas, flags, índices) y por tanto se comparan en modo "estructura"
_IMM = {
    Op.TFORPREP: (),
    Op.CALL: ("B", "C"), Op.TAILCALL: ("B",), Op.RETURN: ("B",), Op.VARARG: ("B",),
    Op.LOADBOOL: ("B", "C"), Op.TEST: ("C",), Op.TESTSET: ("C",),
    Op.EQ: ("A",), Op.LT: ("A",), Op.LE: ("A",), Op.TFORLOOP: ("C",),
    Op.SETLIST: ("B", "C"), Op.NEWTABLE: ("B", "C"), Op.GETUPVAL: ("B",),
    Op.SETUPVAL: ("B",), Op.CLOSURE: ("Bx",),
}


def _k(fn: LubFunction, i: int):
    c = fn.constants[i]
    return ("K", c.type.name, c.raw if c.raw is not None else c.value)


try:                                   # verificación de equivalencia por flujo de datos (opcional)
    import lub_equiv as _equiv
except ImportError:                    # sin el módulo, ESTRUCTURA queda sin verificar (comportamiento anterior)
    _equiv = None


def struct_status(lub_orig, lub_new):
    """
    Decide qué ESTRUCTURA es: solo cambian números de registro, pero ¿es un renombrado inofensivo o se lee
    otra variable? Devuelve (estado, detalle):  ESTRUCTURA (flujo de datos verificado)  |
    ESTRUCTURA_SOSPECHOSA (alguna lectura recibe valores de otras instrucciones)  |
    ESTRUCTURA_SIN_VERIFICAR (no se pudo analizar).
    """
    if _equiv is None:
        return "ESTRUCTURA", ""
    try:
        kind, detail = _equiv.classify(lub_orig, lub_new)
    except Exception as e:  # noqa: BLE001
        return "ESTRUCTURA_SIN_VERIFICAR", f"{type(e).__name__}: {e}"[:200]
    return {"VERIFICADA": "ESTRUCTURA", "SOSPECHOSA": "ESTRUCTURA_SOSPECHOSA",
            "SIN_VERIFICAR": "ESTRUCTURA_SIN_VERIFICAR"}[kind], detail


def sig(fn: LubFunction, exact: bool):
    """Firma de una función. exact=True: instrucciones con constantes por valor.
    exact=False: ignora los números de registro (solo estructura)."""
    code = []
    for pc, w in enumerate(fn.code):
        i = decode_instruction(pc, w, fn.lua_version)
        op = i.op
        if op in (Op.JMP, Op.FORLOOP, Op.FORPREP, Op.TFORPREP):
            code.append((int(op), i.A if exact else 0, i.sBx))
            continue
        a, b, c, bx = i.A, i.B, i.C, i.Bx
        if op in _BXK:
            bx = _k(fn, bx)
        if op in _RK:
            b = _k(fn, b - 256) if b >= 256 else (b if exact else "R")
            c = _k(fn, c - 256) if c >= 256 else (c if exact else "R")
        if not exact:
            imm = _IMM.get(op, ())
            a = a if "A" in imm else 0
            if op not in _RK:
                b = b if "B" in imm else 0
                c = c if "C" in imm else 0
            bx = bx if (op in _BXK or "Bx" in imm) else 0
        code.append((int(op), a, b, c, bx))
    return (tuple(code), fn.num_params, fn.is_vararg & 2, tuple(sig(p, exact) for p in fn.protos))


def first_diff(a, b, path="main") -> Optional[str]:
    if a[0] != b[0]:
        for k, (x, y) in enumerate(zip(a[0], b[0])):
            if x != y:
                return f"{path}: instrucción {k}: {x} != {y}"
        return f"{path}: nº de instrucciones {len(a[0])} != {len(b[0])}"
    if a[1:3] != b[1:3]:
        return f"{path}: parámetros/vararg {a[1:3]} != {b[1:3]}"
    if len(a[3]) != len(b[3]):
        return f"{path}: nº de funciones anidadas {len(a[3])} != {len(b[3])}"
    for k, (x, y) in enumerate(zip(a[3], b[3])):
        d = first_diff(x, y, f"{path}.p{k}")
        if d:
            return d
    return None


def norm_reason(msg: str) -> str:
    return re.sub(r"\d+", "N", msg)[:110]


# ══════════════════════════════════════════════
# Análisis de un archivo (se ejecuta en un proceso aparte)
# ══════════════════════════════════════════════

def decompile_mode(lub: Lub, ignore_debug: bool, paths: Dict[int, str], names: bool = False):
    failures: List[Tuple[str, str]] = []
    orig = D.make_func

    def wrapped(func, upnames, opts):
        fe = orig(func, upnames, opts)
        if fe.failed:
            reason = fe.failed[0].split(":", 1)[-1].strip() if fe.failed else "?"
            failures.append((paths.get(id(func), "?"), reason))
        return fe

    D.make_func = wrapped
    t0 = time.perf_counter()
    try:
        text = D.decompile_lub(lub, D.Options(ignore_debug=ignore_debug, names=names))
    finally:
        D.make_func = orig
    return text, failures, time.perf_counter() - t0


def external_luac(luac: str, raw: bytes):
    """Compila `raw` con un luac externo (sintaxis estándar:  luac -o salida entrada).
    Devuelve el Lub resultante, o un str con el error."""
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        src, out = os.path.join(d, "in.lua"), os.path.join(d, "out.lub")
        Path(src).write_bytes(raw)
        try:
            r = subprocess.run([luac, "-o", out, src], capture_output=True, timeout=60)
        except Exception as e:  # noqa: BLE001
            return f"no se pudo ejecutar luac: {e}"
        if r.returncode != 0 or not os.path.exists(out):
            return (r.stderr or r.stdout).decode("latin-1", "replace").strip()
        try:
            return Lub.from_bytes(Path(out).read_bytes())
        except Exception as e:  # noqa: BLE001
            return f"salida de luac ilegible: {e}"


def fit_path(rel: str, width: int) -> str:
    """Acorta una ruta por la IZQUIERDA para que quepa en `width` (conserva el nombre del archivo)."""
    return rel if len(rel) <= width else "…" + rel[-(width - 1):]


def classify_non_bytecode(data: bytes) -> Tuple[str, str]:
    """Archivo que no empieza por la firma de bytecode de Lua. Devuelve (TEXTO|BINARIO, motivo).
    BINARIO = vacío, otra firma conocida (LuaJIT) o con bytes NUL: NO es un script de texto y no tiene
    sentido intentar compilarlo (antes se contaba como TEXTO y salía como "texto que no compila")."""
    if not data:
        return "BINARIO", "vacío"
    if data.startswith(b"\x1bLJ"):
        return "BINARIO", "bytecode LuaJIT"
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "BINARIO", "texto UTF-16"
    if b"\x00" in data[:4096]:
        return "BINARIO", "contiene bytes NUL"
    if data[0] == 0x1B:
        return "BINARIO", "empieza por ESC pero no es 'Lua'"
    return "TEXTO", ""


def parse_error_cause(msg: str) -> str:
    """Causa de un PARSE_ERROR (agrupa por motivo, no por el detalle del mensaje)."""
    if "CORRUPTO" in msg:
        return "corrupto (0x00 → 0x20, conversión de texto)"
    if "no soportado" in msg:
        return "formato no soportado"
    if "trunc" in msg.lower() or "fin de archivo" in msg.lower():
        return "archivo truncado"
    return "otro"


def analyze_file(path: str, rel: str, opts: Dict[str, Any]) -> Dict[str, Any]:
    res: Dict[str, Any] = {"rel": rel, "path": path, "kind": "?", "modes": {}}
    data = Path(path).read_bytes()
    res["size"] = len(data)

    res["ext"] = Path(path).suffix.lower()
    if not data.startswith(b"\x1bLua"):
        kind, why = classify_non_bytecode(data)
        res["kind"] = kind
        if kind == "BINARIO":
            res["binary_why"] = why
            return res
        res["grf_editor"] = b"GRF Editor" in data[:600]     # texto generado por el decompilador de GRF Editor (pierde strings)
        if res["grf_editor"]:
            # líneas con una '?' dentro de una cadena (o tras una comilla abierta): el decompilador de GRF Editor
            # sustituye por '?' los caracteres que no sabe convertir. Es una cuenta aproximada.
            lines_all = data.split(b"\n")
            dam = [ln for ln in lines_all if re.search(rb'"[^"]*\?', ln)]
            res["grf_lines"] = len(lines_all)
            res["grf_damaged"] = len(dam)
            if dam:
                res["grf_example"] = dam[0].decode("latin-1").strip()[:60]
        lua = get_lua() if opts["roundtrip"] else None
        if lua:
            f, err = lua[0](data)
            res["text_compiles"] = f is not None
            if f is None:
                err = (err.decode("latin-1") if isinstance(err, bytes) else str(err))[:200]
                res["text_error"] = err
                m = re.match(r"dec:(\d+):", err)
                if m:
                    ln = int(m.group(1))
                    res["text_line"] = ln
                    lines = data.split(b"\n")
                    if 0 < ln <= len(lines):
                        res["text_excerpt"] = lines[ln - 1].decode("latin-1").strip()[:70]
        return res

    res["kind"] = "BYTECODE"
    t0 = time.perf_counter()
    try:
        lub = Lub.from_bytes(data)
    except LubError as e:
        res["kind"] = "PARSE_ERROR"
        res["error"] = str(e)[:300]
        res["cause"] = parse_error_cause(str(e))
        return res
    res["parse_s"] = time.perf_counter() - t0

    h = lub.header
    funcs = list(walk_functions(lub.main_function))
    paths = {id(f): p for p, f in funcs}
    res["header"] = (f"Lua {h.version >> 4}.{h.version & 15} "
                     f"int={h.size_of_int} size_t={h.size_of_size_t} "
                     f"instr={h.size_of_instruction} num={h.size_of_number}")
    res["lua50"] = bool(h.is_lua_50)
    res["nfuncs"] = len(funcs)
    res["ninstr"] = sum(len(f.code) for _, f in funcs)
    res["nconsts"] = sum(len(f.constants) for _, f in funcs)
    res["has_debug"] = any(f.locals for _, f in funcs)
    res["has_lines"] = any(f.line_info for _, f in funcs)
    res["trailing"] = len(getattr(lub, "trailing_bytes", b"") or b"")
    res["warnings"] = list(getattr(lub, "warnings", []) or [])      # anomalías no fatales del parser

    # 2) disassembly completo
    t0 = time.perf_counter()
    try:
        dis = disassemble_lub(lub)
        res["disasm"] = {"ok": True, "unknown": len(re.findall(r"(?m)^\s*\[\s*\d+\]\s+UNKNOWN_\d+", dis)), "s": time.perf_counter() - t0}
    except Exception as e:  # noqa: BLE001
        res["disasm"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}

    # 3) decompilación (+ 4) recompilado)
    lua = get_lua() if opts["roundtrip"] else None
    orig_exact = sig(lub.main_function, True)
    orig_struct = sig(lub.main_function, False)
    modes = [("normal", False)]
    if res["has_debug"]:
        modes.append(("sin_debug", True))
    for name, ign in modes:
        m: Dict[str, Any] = {}
        try:
            text, failures, dt = decompile_mode(lub, ign, paths, opts.get("names", False))
        except Exception as e:  # noqa: BLE001
            m["crash"] = f"{type(e).__name__}: {e}"[:300]
            m["trace"] = traceback.format_exc()[-600:]
            res["modes"][name] = m
            continue
        m["s"] = dt
        m["lines"] = text.count("\n")
        m["failed_funcs"] = len(failures)
        m["failures"] = failures
        m["status"] = ("COMPLETO" if not failures else
                       ("FALLO_TOTAL" if any(p == "main" for p, _ in failures) else "PARCIAL"))
        raw = text.encode("cp949", errors="replace")
        if lua:
            f, err = lua[0](raw)
            if f is None:
                m["roundtrip"] = "NO_COMPILA"
                m["rt_detail"] = (err.decode("latin-1") if isinstance(err, bytes) else str(err))[:250]
            elif res["lua50"]:
                # Lua 5.1 no genera bytecode 5.0: solo se valida que el Lua sea sintácticamente correcto
                m["roundtrip"] = "PARCIAL" if failures else "SINTAXIS_OK"
                if failures:
                    m["rt_detail"] = "sintaxis correcta; hay funciones sin reconstruir"
            else:
                try:
                    lub2 = Lub.from_bytes(bytes(lua[1](f)))
                    if failures:
                        m["roundtrip"] = "PARCIAL"
                        m["rt_detail"] = "compila; hay funciones sin reconstruir"
                    else:
                        d = first_diff(orig_exact, sig(lub2.main_function, True))
                        if d is None:
                            m["roundtrip"] = "IDENTICO"
                        else:
                            d2 = first_diff(orig_struct, sig(lub2.main_function, False))
                            if d2 is None:
                                m["roundtrip"], det = struct_status(lub, lub2)
                                m["rt_detail"] = f"{det}  (1ª diferencia de registro: {d})" if det else d
                            else:
                                m["roundtrip"], m["rt_detail"] = "DIFIERE", d2
                except Exception as e:  # noqa: BLE001
                    m["roundtrip"] = "ERROR_RT"
                    m["rt_detail"] = f"{type(e).__name__}: {e}"[:250]
        if res["lua50"] and opts.get("luac50") and not failures:
            rt = external_luac(opts["luac50"], raw)
            if rt is None or isinstance(rt, str):
                msg = rt or "luac50 no generó salida"
                if msg.startswith("no se pudo ejecutar luac"):
                    m["roundtrip"] = "ERROR_LUAC"          # problema del entorno, no del decompilador
                else:
                    m["roundtrip"] = "NO_COMPILA"
                m["rt_detail"] = msg[:250]
            else:
                d = first_diff(orig_exact, sig(rt.main_function, True))
                if d is None:
                    m["roundtrip"] = "IDENTICO"
                    m.pop("rt_detail", None)
                else:
                    d2 = first_diff(orig_struct, sig(rt.main_function, False))
                    if d2 is None:
                        m["roundtrip"], det = struct_status(lub, rt)
                        m["rt_detail"] = f"{det}  (1ª diferencia de registro: {d})" if det else d
                    else:
                        m["roundtrip"], m["rt_detail"] = "DIFIERE", d2
        # guardar Lua
        sd = opts.get("save_lua")
        problematic = bool(failures) or m.get("roundtrip") in ("NO_COMPILA", "DIFIERE", "ERROR_RT", "ERROR_LUAC", "ESTRUCTURA", "ESTRUCTURA_SOSPECHOSA", "ESTRUCTURA_SIN_VERIFICAR")
        if sd and (opts.get("save_all") or problematic):
            out = Path(sd) / name / (rel + ".lua")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="cp949", errors="replace", newline="\n")
            m["saved"] = str(out)
        res["modes"][name] = m
    return res


def worker(path: str, rel: str, opts: Dict[str, Any], q) -> None:
    try:
        r = analyze_file(path, rel, opts)
    except BaseException as e:  # noqa: BLE001
        r = {"rel": rel, "path": path, "kind": "CRASH", "modes": {},
             "error": f"{type(e).__name__}: {e}"[:300], "trace": traceback.format_exc()[-800:]}
    try:
        q.put(r)
    except Exception:  # noqa: BLE001
        q.put({"rel": rel, "path": path, "kind": "CRASH", "modes": {}, "error": "resultado no serializable"})


# ══════════════════════════════════════════════
# Orquestación
# ══════════════════════════════════════════════

def collect_files(root: Path, exts: List[str]) -> List[Path]:
    exts = [e.lower() for e in exts]
    return sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in exts)


def run_all(files: List[Path], root: Path, opts: Dict[str, Any], jobs: int, timeout: float):
    ctx = mp.get_context()
    pending = list(files)
    running: Dict[Any, Tuple[Path, float, Any]] = {}
    results: List[Dict[str, Any]] = []
    total = len(files)
    done = 0
    t_start = time.time()
    while pending or running:
        while pending and len(running) < jobs:
            p = pending.pop(0)
            q = ctx.Queue()
            proc = ctx.Process(target=worker, args=(str(p), os.path.relpath(p, root), opts, q))
            proc.start()
            running[proc] = (p, time.time(), q)
        time.sleep(0.02)
        for proc in list(running):
            p, t0, q = running[proc]
            r = None
            try:
                r = q.get_nowait()
            except queue_mod.Empty:
                pass
            if r is None and not proc.is_alive():
                try:
                    r = q.get(timeout=0.5)
                except queue_mod.Empty:
                    r = {"rel": os.path.relpath(p, root), "path": str(p), "kind": "CRASH", "modes": {},
                         "error": f"el proceso terminó sin resultado (código {proc.exitcode})"}
            if r is None and time.time() - t0 > timeout:
                proc.terminate()
                r = {"rel": os.path.relpath(p, root), "path": str(p), "kind": "TIMEOUT", "modes": {},
                     "error": f"superó {timeout:g}s"}
            if r is not None:
                proc.join(timeout=2)
                if proc.is_alive():
                    proc.terminate()
                del running[proc]
                r["wall_s"] = time.time() - t0
                r.setdefault("size", p.stat().st_size if p.exists() else 0)
                results.append(r)
                done += 1
                print(f"[{done:4}/{total}] {status_short(r):20} {r['rel']}  ({r['wall_s']:.1f}s)", flush=True)
    return results, time.time() - t_start


def status_short(r: Dict[str, Any]) -> str:
    k = r["kind"]
    if k != "BYTECODE":
        return k
    parts = []
    for name, m in r["modes"].items():
        if "crash" in m:
            parts.append("CRASH")
        else:
            rt = m.get("roundtrip")
            short = {"IDENTICO": "ID", "ESTRUCTURA": "EST", "ESTRUCTURA_SOSPECHOSA": "EST?", "ESTRUCTURA_SIN_VERIFICAR": "EST~", "DIFIERE": "DIF", "NO_COMPILA": "NOCOMP",
                     "SINTAXIS_OK": "SINT", "PARCIAL": "PARC", "ERROR_RT": "ERR", "ERROR_LUAC": "LUAC?"}.get(rt, rt)
            parts.append(m["status"] + ("/" + short if rt else ""))
    return "|".join(dict.fromkeys(parts))


# ══════════════════════════════════════════════
# Reporte
# ══════════════════════════════════════════════

def pct(a: int, b: int) -> str:
    return f"{100.0 * a / b:5.1f}%" if b else "  n/a"


def write_report(results: List[Dict[str, Any]], root: Path, elapsed: float, opts: Dict[str, Any],
                 jobs: int, timeout: float, out_path: Path) -> None:
    L: List[str] = []
    P = L.append
    results = sorted(results, key=lambda r: r["rel"].lower())
    by_kind = Counter(r["kind"] for r in results)
    bc = [r for r in results if r["kind"] == "BYTECODE"]

    P("=" * 78)
    P("REPORTE DE PRUEBA MASIVA — LUB parser / disassembler / decompilador")
    P("=" * 78)
    P(f"Fecha          : {datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
    P(f"Carpeta        : {root}")
    P(f"Python         : {platform.python_version()} ({platform.system()})")
    rc = ("sí (lupa / Lua 5.1; los .lub 5.0 solo se validan por sintaxis)" if opts["roundtrip"]
          else "NO (instala lupa: pip install lupa)")
    if opts.get("luac50"):
        rc += f" + luac 5.0 externo: {opts['luac50']}"
    P(f"Recompilado    : {rc}")
    if opts.get("names"):
        P("Nombres        : --names ACTIVO (nombres sugeridos en bucles for..in pairs/ipairs; heuristica, no los originales)")
    P(f"Procesos/Límite: {jobs} / {timeout:g}s por archivo")
    P(f"Duración total : {elapsed:.1f}s")
    P("")

    P("Cómo leer este reporte:")
    P("  COMPLETO    = todas las funciones se reconstruyeron;  PARCIAL = alguna quedó como comentario")
    P("  IDENTICO    = el Lua decompilado, recompilado, da el mismo bytecode (constantes comparadas por valor)")
    P("  SINTAXIS_OK = (archivos Lua 5.0) el Lua generado es sintácticamente válido; sin luac 5.0 no se compara el bytecode")
    P("  ESTRUCTURA  = mismo código salvo números de registro, y el flujo de datos se VERIFICÓ idéntico (equivalente)")
    P("  ESTRUCTURA_SOSPECHOSA   = solo cambian registros, pero alguna lectura recibe valores de OTRAS instrucciones: revisar")
    P("  ESTRUCTURA_SIN_VERIFICAR = solo cambian registros; no se pudo analizar el flujo de datos (función muy grande, etc.)")
    P("  DIFIERE     = el bytecode recompilado es distinto: revisar (puede ser equivalente, p.ej. un temporal)")
    P("  NO_COMPILA  = el Lua generado tiene un error de sintaxis -> es un BUG del decompilador")
    P("  Modo 'sin_debug' = se ignoran los nombres de locales (así vienen la mayoría de los .lub de RO)")
    P("")
    P("── 1. ARCHIVOS " + "─" * 62)
    P(f"Total analizados : {len(results)}")
    P(f"  BYTECODE          : {by_kind.get('BYTECODE', 0)}")
    if bc:
        vers = Counter(r["header"].split(" int=")[0] for r in bc)
        for v, n in sorted(vers.items()):
            P(f"    {v:16}: {n}")
        n_ext = sum(1 for r in bc if r.get("ext") == ".lua")
        if n_ext:
            P(f"    con extensión .lua (bytecode con nombre de fuente): {n_ext}")
    tx = [r for r in results if r["kind"] == "TEXTO"]
    P(f"  TEXTO             : {len(tx)}")
    if tx:
        P(f"    .lua fuente     : {sum(1 for r in tx if r.get('ext') == '.lua')}")
        P(f"    .lub que es texto: {sum(1 for r in tx if r.get('ext') != '.lua')}")
        P(f"    de GRF Editor   : {sum(1 for r in tx if r.get('grf_editor'))}   (texto generado por el decompilador de GRF Editor)")
        if opts["roundtrip"]:
            P(f"    no compila      : {sum(1 for r in tx if r.get('text_compiles') is False)}")
        else:
            P("    no compila      : sin verificar (falta lupa)")
    pe = [r for r in results if r["kind"] == "PARSE_ERROR"]
    P(f"  PARSE_ERROR       : {len(pe)}")
    for c, n in Counter(r.get("cause", "otro") for r in pe).most_common():
        P(f"    {c:46}: {n}")
    bn = [r for r in results if r["kind"] == "BINARIO"]
    P(f"  BINARIO/OTRO      : {len(bn)}")
    for c, n in Counter(r.get("binary_why", "?") for r in bn).most_common():
        P(f"    {c:16}: {n}")
    for k in ("TIMEOUT", "CRASH"):
        if by_kind.get(k):
            P(f"  {k:18}: {by_kind[k]}")
    P("")

    # ---- parser / disassembler
    P("── 2. PARSER Y DISASSEMBLER (solo bytecode) " + "─" * 33)
    dis_fail = [r for r in bc if not r.get("disasm", {}).get("ok", True)]
    unk = [r for r in bc if r.get("disasm", {}).get("unknown", 0)]
    hdrs = Counter(r["header"] for r in bc)
    P(f"Parseados OK           : {len(bc)}")
    P(f"Disassembly con error  : {len(dis_fail)}")
    P(f"Con opcodes desconocidos: {len(unk)}")
    trail = [r for r in bc if r.get("trailing")]
    P(f"Con bytes sobrantes    : {len(trail)}")
    for r in trail[:10]:
        P(f"      {r['trailing']:6} bytes  {r['rel']}")
    if len(trail) > 10:
        P(f"      ... y {len(trail) - 10} más")
    P(f"Con debug info (locales): {sum(1 for r in bc if r.get('has_debug'))} / {len(bc)}")
    P(f"Con line info           : {sum(1 for r in bc if r.get('has_lines'))} / {len(bc)}")
    P("Cabeceras encontradas:")
    for h, n in hdrs.most_common():
        P(f"   {n:5}  {h}")
    P(f"Funciones totales: {sum(r['nfuncs'] for r in bc):,}   instrucciones: {sum(r['ninstr'] for r in bc):,}"
      f"   constantes: {sum(r['nconsts'] for r in bc):,}")
    P("")

    # ---- decompilación por modo
    P("── 3. DECOMPILACIÓN " + "─" * 57)
    for mode in ("normal", "sin_debug"):
        rs = [(r, r["modes"][mode]) for r in bc if mode in r["modes"]]
        if not rs:
            continue
        title = "con debug info si existe" if mode == "normal" else "IGNORANDO debug info (como en archivos stripped)"
        P(f"Modo '{mode}' — {title}  [{len(rs)} archivos]")
        crash = [x for x in rs if "crash" in x[1]]
        ok = [x for x in rs if x[1].get("status") == "COMPLETO"]
        part = [x for x in rs if x[1].get("status") == "PARCIAL"]
        tot = [x for x in rs if x[1].get("status") == "FALLO_TOTAL"]
        P(f"   Archivos completos (0 funciones fallidas): {len(ok):5}  {pct(len(ok), len(rs))}")
        P(f"   Archivos parciales                       : {len(part):5}  {pct(len(part), len(rs))}")
        P(f"   Archivos con fallo total (main)          : {len(tot):5}  {pct(len(tot), len(rs))}")
        P(f"   Excepciones inesperadas (BUG)            : {len(crash):5}")
        nf = sum(r["nfuncs"] for r, _ in rs)
        failed = sum(m.get("failed_funcs", 0) for _, m in rs)
        P(f"   Funciones reconstruidas                  : {nf - failed:,} / {nf:,}  {pct(nf - failed, nf)}")
        if opts["roundtrip"]:
            c = Counter(m.get("roundtrip", "-") for _, m in rs)
            P("   Recompilado y comparado con el original:")
            for k in ("IDENTICO", "ESTRUCTURA", "ESTRUCTURA_SOSPECHOSA", "ESTRUCTURA_SIN_VERIFICAR", "SINTAXIS_OK", "PARCIAL", "DIFIERE", "NO_COMPILA", "ERROR_RT", "ERROR_LUAC"):
                if c.get(k):
                    desc = {"IDENTICO": "bytecode idéntico",
                            "SINTAXIS_OK": "Lua sintácticamente válido (5.0: bytecode no comparable)",
                            "ESTRUCTURA": "solo cambian nº de registros; flujo de datos verificado (equivalente)",
                            "ESTRUCTURA_SOSPECHOSA": "** ESTRUCTURA SOSPECHOSA ** (otra variable leída; revisar)",
                            "ESTRUCTURA_SIN_VERIFICAR": "solo cambian nº de registros; sin verificar el flujo de datos",
                            "PARCIAL": "compila, pero con funciones sin reconstruir",
                            "DIFIERE": "** DIFIERE ** (revisar)",
                            "NO_COMPILA": "** NO COMPILA ** (BUG)",
                            "ERROR_RT": "error al comparar",
                            "ERROR_LUAC": "no se pudo ejecutar luac50 (revisar la ruta; no es un bug)"}[k]
                    P(f"      {k:24}: {c[k]:5}  {desc}")
        P("")

    # ---- causas de fallo
    P("── 4. CAUSAS DE FUNCIONES NO RECONSTRUIDAS (todas, modo 'normal') " + "─" * 12)
    reasons: Counter = Counter()
    examples: Dict[str, str] = {}
    for r in bc:
        m = r["modes"].get("normal")
        if not m:
            continue
        for fpath, reason in m.get("failures", []):
            k = norm_reason(reason)
            reasons[k] += 1
            examples.setdefault(k, f"{r['rel']} :: {fpath}")
    if not reasons:
        P("Ninguna: todas las funciones se reconstruyeron.")
    for k, n in reasons.most_common(25):
        P(f"{n:6}  {k}")
        P(f"        ej: {examples[k]}")
    P("")

    # ---- por carpeta
    P("── 5. DESGLOSE POR CARPETA (modo 'normal') " + "─" * 35)
    grp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in results:
        top = r["rel"].split(os.sep)[0] if os.sep in r["rel"] else "(raíz)"
        grp[top].append(r)
    P(f"{'carpeta':28}{'archivos':>9}{'completos':>10}{'parcial':>9}{'otros':>7}")
    for top in sorted(grp, key=str.lower):
        rs = grp[top]
        comp = sum(1 for r in rs if r["modes"].get("normal", {}).get("status") == "COMPLETO")
        par = sum(1 for r in rs if r["modes"].get("normal", {}).get("status") in ("PARCIAL", "FALLO_TOTAL"))
        P(f"{top[:27]:28}{len(rs):>9}{comp:>10}{par:>9}{len(rs) - comp - par:>7}")
    P("")

    # ---- rendimiento
    P("── 6. RENDIMIENTO " + "─" * 59)
    slow = sorted(bc, key=lambda r: -r["modes"].get("normal", {}).get("s", 0))[:8]
    P("Más lentos en decompilar:")
    for r in slow:
        P(f"   {r['modes'].get('normal', {}).get('s', 0):7.2f}s  {r['size'] / 1024:9.1f} KB  {r['rel']}")
    big = sorted(bc, key=lambda r: -r["size"])[:5]
    P("Más grandes:")
    for r in big:
        P(f"   {r['size'] / 1024:9.1f} KB  {r['nfuncs']:5} funciones  {r['rel']}")
    P("")

    # ---- problemas
    P("── 7. ARCHIVOS CON PROBLEMAS (detalle) " + "─" * 39)
    n_prob = 0
    for r in results:
        lines: List[str] = []
        saved_lines: List[str] = []
        if r["kind"] in ("PARSE_ERROR", "TIMEOUT", "CRASH"):
            lines.append(f"  {r['kind']}: {r.get('error', '')}")
            if r.get("trace"):
                lines.append("  " + r["trace"].replace("\n", "\n  "))
        if r["kind"] == "BYTECODE":
            for w in r.get("warnings", [])[:6]:
                lines.append(f"  advertencia del parser: {w}")
            if len(r.get("warnings", [])) > 6:
                lines.append(f"  ... y {len(r['warnings']) - 6} advertencias más")
            d = r.get("disasm", {})
            if not d.get("ok", True):
                lines.append(f"  disasm: {d.get('error')}")
            if d.get("unknown"):
                lines.append(f"  disasm: {d['unknown']} opcodes desconocidos")
            for name, m in r["modes"].items():
                if "crash" in m:
                    lines.append(f"  [{name}] EXCEPCIÓN: {m['crash']}")
                    lines.append("    " + m.get("trace", "").replace("\n", "\n    "))
                    continue
                if m.get("failures"):
                    lines.append(f"  [{name}] {m['failed_funcs']} función(es) sin reconstruir:")
                    for fpath, reason in m["failures"][:12]:
                        lines.append(f"       {fpath}: {reason[:150]}")
                    if len(m["failures"]) > 12:
                        lines.append(f"       ... y {len(m['failures']) - 12} más")
                if m.get("roundtrip") in ("NO_COMPILA", "DIFIERE", "ERROR_RT", "ERROR_LUAC", "ESTRUCTURA", "ESTRUCTURA_SOSPECHOSA", "ESTRUCTURA_SIN_VERIFICAR"):
                    lines.append(f"  [{name}] recompilado: {m['roundtrip']} — {m.get('rt_detail', '')}")
                if m.get("saved"):
                    saved_lines.append(f"  [{name}] Lua guardado en: {m['saved']}")
        if lines:
            lines.extend(saved_lines)      # la ruta del Lua guardado solo interesa si hay un problema
            n_prob += 1
            P(f"* {r['rel']}  ({r['size'] / 1024:.1f} KB)")
            L.extend(lines)
    if not n_prob:
        P("Ninguno.")
    n_bad_text = sum(1 for r in results if r["kind"] == "TEXTO" and r.get("text_compiles") is False)
    if n_bad_text:
        P(f"(Además, {n_bad_text} archivo(s) de texto no compilan: ver la sección 9.)")
    P("")

    # ---- detalle por archivo
    PW = max(30, min(max((len(r["rel"]) for r in results), default=30), 72))     # ancho de la columna "archivo"
    P("── 8. LISTADO COMPLETO " + "─" * 55)
    P(f"{'archivo':{PW + 1}}{'KB':>8}{'func':>6}{'estado (normal)':>18}{'recomp.':>26}")
    for r in results:
        if r["kind"] != "BYTECODE":
            P(f"{fit_path(r['rel'], PW):{PW + 1}}{r['size'] / 1024:>8.1f}{'-':>6}{r['kind']:>18}{'-':>26}")
            continue
        m = r["modes"].get("normal", {})
        st = m.get("status", "CRASH" if "crash" in m else "?")
        P(f"{fit_path(r['rel'], PW):{PW + 1}}{r['size'] / 1024:>8.1f}{r['nfuncs']:>6}{st:>18}{m.get('roundtrip', '-'):>26}")
    P("")

    # ---- texto que no compila
    ind = " " * (PW + 9)
    P("── 9. TEXTO QUE NO COMPILA " + "─" * 51)
    bad = [r for r in results if r["kind"] == "TEXTO" and r.get("text_compiles") is False]
    if not opts["roundtrip"]:
        P("Sin verificar (falta lupa).")
    elif not bad:
        P("Ninguno: todo el texto compila.")
    else:
        P(f"{'archivo':{PW + 1}}{'KB':>7}  error / línea")
        for r in bad:
            P(f"{fit_path(r['rel'], PW):{PW + 1}}{r['size'] / 1024:>7.1f}  {r.get('text_error', '')}")
            if r.get("text_excerpt") is not None:
                P(f"{ind}línea {r['text_line']}: {r['text_excerpt']}")
            if r.get("grf_editor"):
                P(f"{ind}(generado por GRF Editor: strings dañadas, el original no se puede recuperar de este texto)")
    P("")

    # ---- texto de GRF Editor que sí compila
    P("── 10. TEXTO DE GRF EDITOR QUE COMPILA " + "─" * 39)
    grf_ok = [r for r in results if r["kind"] == "TEXTO" and r.get("grf_editor") and r.get("text_compiles") is not False]
    if not grf_ok:
        P("Ninguno.")
    else:
        P("Compilan, pero los generó el decompilador de GRF Editor, no son el original de Gravity: puede haber cadenas con '?'")
        P("donde no supo convertir un carácter. 'líneas con ?' es una cuenta aproximada (líneas con una '?' dentro de una cadena).")
        P(f"{'archivo':{PW + 1}}{'KB':>7}{'líneas con ?':>14}{'de':>8}  primera línea afectada")
        for r in grf_ok:
            P(f"{fit_path(r['rel'], PW):{PW + 1}}{r['size'] / 1024:>7.1f}{r.get('grf_damaged', 0):>14}{r.get('grf_lines', 0):>8}  {r.get('grf_example', '-')}")
    P("")
    P("Fin del reporte.")
    out_path.write_text("\n".join(L) + "\n", encoding="utf-8")


def write_csv(results: List[Dict[str, Any]], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(["archivo", "tipo", "KB", "cabecera", "funciones", "instrucciones", "debug_info",
                    "modo", "estado", "funciones_fallidas", "recompilado", "seg_decompilar", "detalle"])
        for r in sorted(results, key=lambda x: x["rel"].lower()):
            if r["kind"] != "BYTECODE" or not r["modes"]:
                w.writerow([r["rel"], r["kind"], f"{r['size'] / 1024:.1f}" if "size" in r else "",
                            r.get("header", ""), "", "", "", "", "", "", "", "", r.get("error", "")])
                continue
            for name, m in r["modes"].items():
                detail = m.get("crash") or "; ".join(f"{p}: {x[:80]}" for p, x in m.get("failures", [])[:3])
                w.writerow([r["rel"], r["kind"], f"{r['size'] / 1024:.1f}", r["header"], r["nfuncs"], r["ninstr"],
                            "sí" if r["has_debug"] else "no", name, m.get("status", "CRASH"),
                            m.get("failed_funcs", ""), m.get("roundtrip", ""), f"{m.get('s', 0):.2f}", detail])


def main() -> int:
    ap = argparse.ArgumentParser(description="Prueba masiva sobre una carpeta de archivos LUB.")
    ap.add_argument("carpeta", nargs="?", default="lua files", help="carpeta raíz (se recorre recursivamente)")
    ap.add_argument("-o", "--output", help="archivo de reporte .txt (por defecto reporte_lub_FECHA.txt)")
    ap.add_argument("--ext", default=".lub,.lua", help="extensiones a analizar (por defecto .lub,.lua)")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2),
                    help="procesos en paralelo")
    ap.add_argument("--timeout", type=float, default=120.0, help="segundos máximos por archivo")
    ap.add_argument("--names", action="store_true", help="decompilar con --names (nombres sugeridos en bucles) y verificar que el roundtrip sigue IDENTICO")
    ap.add_argument("--no-roundtrip", action="store_true", help="no recompilar con lupa")
    ap.add_argument("--luac50", metavar="RUTA", help="luac de Lua 5.0 (luac -o salida entrada) para comparar bytecode 5.0")
    ap.add_argument("--save-lua", metavar="DIR", help="guarda el Lua decompilado de los casos con problemas")
    ap.add_argument("--save-all", action="store_true", help="con --save-lua: guarda TODOS los archivos")
    ap.add_argument("--limit", type=int, help="procesar solo los primeros N archivos (para pruebas rápidas)")
    a = ap.parse_args()

    for st in (sys.stdout, sys.stderr):
        try:
            st.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    root = Path(a.carpeta)
    if not root.is_dir():
        print(f"ERROR: no existe la carpeta: {root}")
        return 2
    files = collect_files(root, a.ext.split(","))
    if a.limit:
        files = files[: a.limit]
    if not files:
        print("No se encontraron archivos.")
        return 1

    roundtrip = not a.no_roundtrip and get_lua() is not None
    if not a.no_roundtrip and not roundtrip:
        print("AVISO: lupa (Lua 5.1) no está disponible: no se recompilará.  pip install lupa")
    if a.luac50:
        import shutil
        if not (os.path.isfile(a.luac50) or shutil.which(a.luac50)):
            print(f"ERROR: --luac50 apunta a un luac que no existe: {a.luac50}")
            print("       Pasa la ruta real de un luac de Lua 5.0, o quita la opción (solo se validará la sintaxis).")
            return 2
    opts = {"roundtrip": roundtrip, "save_lua": a.save_lua, "save_all": a.save_all, "luac50": a.luac50, "names": a.names}
    print(f"{len(files)} archivos en {root}  |  procesos: {a.jobs}  |  recompilado: {'sí' if roundtrip else 'no'}")

    results, elapsed = run_all(files, root, opts, max(1, a.jobs), a.timeout)

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = Path(a.output) if a.output else Path(f"reporte_lub_{stamp}.txt")
    write_report(results, root, elapsed, opts, a.jobs, a.timeout, out)
    csv_path = out.with_suffix(".csv")
    write_csv(results, csv_path)
    print(f"\nReporte: {out.resolve()}\nCSV    : {csv_path.resolve()}")
    return 0


if __name__ == "__main__":
    mp.freeze_support()
    sys.exit(main())
