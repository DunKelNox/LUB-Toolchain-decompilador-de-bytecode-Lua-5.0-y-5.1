#!/usr/bin/env python3
"""
diff_recompile.py — Muestra POR QUÉ un .lub sale DIFIERE/ESTRUCTURA al recompilar el Lua decompilado.

Hace lo mismo que batch_test_lub.py (decompila -> recompila con lupa/Lua 5.1 -> compara firmas) pero
para UN archivo, y en vez de una sola línea de resumen imprime, para la función que difiere:
  - el Lua decompilado de esa función,
  - el disassembly ORIGINAL y el RECOMPILADO en dos columnas, marcando la primera instrucción distinta.

Uso (desde la carpeta de los scripts; requiere `pip install lupa` y un .lub de Lua 5.1):
    python diff_recompile.py "luafiles514\\lua files\\skillinfoz\\skillinfo_f.lub" --ignore-debug
    python diff_recompile.py archivo.lub --ignore-debug --func main.p10      # forzar una función concreta
    python diff_recompile.py archivo.lub --ignore-debug --all                # listar TODAS las funciones que difieren
    python diff_recompile.py archivo.lub --ignore-debug -o informe_diff.txt  # además guarda el informe
    python diff_recompile.py archivo.lub --ignore-debug --context 8          # filas de contexto (por defecto 6)

Para Lua 5.0 pasa un luac 5.0:   --luac50 "C:\\ruta\\luac50.exe"
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from lub_format import Lub, LubFunction                 # noqa: E402
from lub_disasm import disassemble_function              # noqa: E402
import lub_decompile as D                                # noqa: E402
import batch_test_lub as B                               # noqa: E402  (reutiliza get_lua, sig, first_diff)

_INSTR = re.compile(r"^\s*\[\s*(\d+)\]\s+(.*\S)\s*$")


# ───────────────────────── utilidades ─────────────────────────

def get_function(root: LubFunction, path: str) -> Optional[LubFunction]:
    """'main.p3.p1' -> root.protos[3].protos[1]"""
    parts = path.split(".")
    if not parts or parts[0] != "main":
        return None
    fn = root
    for p in parts[1:]:
        m = re.fullmatch(r"p(\d+)", p)
        if not m or int(m.group(1)) >= len(fn.protos):
            return None
        fn = fn.protos[int(m.group(1))]
    return fn


def code_lines(fn: LubFunction) -> List[str]:
    """Líneas de instrucciones del disassembly de la función (sin cabecera ni constantes)."""
    out: List[str] = []
    in_code = False
    for ln in disassemble_function(fn).splitlines():
        if ln.strip() == ".code":
            in_code = True
            continue
        if in_code:
            m = _INSTR.match(ln)
            if m:
                out.append(m.group(2))
            elif out and (not ln.strip() or ln.lstrip().startswith((";", "."))):
                break          # fin del .code de ESTA función (después vienen las anidadas)
    return out


def instr_sigs(fn: LubFunction, exact: bool) -> List[Any]:
    return list(B.sig(fn, exact)[0])


def all_diffs(a: Tuple, b: Tuple, path: str = "main") -> List[str]:
    """Rutas de TODAS las funciones cuyo código (o forma) difiere."""
    res: List[str] = []
    same_here = (a[0] == b[0] and a[1:3] == b[1:3])
    if not same_here:
        res.append(path)
    if len(a[3]) != len(b[3]):
        if path not in res:
            res.append(path)
        return res
    for k, (x, y) in enumerate(zip(a[3], b[3])):
        res += all_diffs(x, y, f"{path}.p{k}")
    return res


def side_by_side(orig: LubFunction, new: LubFunction, context: int, exact: bool = True) -> List[str]:
    lo, ln = code_lines(orig), code_lines(new)
    so, sn = instr_sigs(orig, exact), instr_sigs(new, exact)
    first = next((k for k, (x, y) in enumerate(zip(so, sn)) if x != y), None)
    if first is None and len(so) != len(sn):
        first = min(len(so), len(sn))
    n = max(len(lo), len(ln))
    lines: List[str] = []
    w = max([len(x) for x in lo] + [10])
    w = min(w, 46)
    lines.append(f"{'ORIGINAL (' + str(len(lo)) + ' instr.)':<{w + 8}}  {'RECOMPILADO (' + str(len(ln)) + ' instr.)'}")
    lines.append("-" * (w + 8) + "  " + "-" * 50)
    if first is None:
        lo_i, hi_i = 0, n
    else:
        lo_i, hi_i = max(0, first - context), min(n, first + context + 1)
    if lo_i > 0:
        lines.append(f"  ... ({lo_i} instrucciones iguales omitidas) ...")
    for k in range(lo_i, hi_i):
        a = lo[k] if k < len(lo) else ""
        b = ln[k] if k < len(ln) else ""
        mark = ">>" if (first is not None and k == first) else "  "
        lines.append(f"{mark}[{k:>3}] {a:<{w}}  [{k:>3}] {b}")
    if hi_i < n:
        lines.append(f"  ... ({n - hi_i} instrucciones más) ...")
    return lines


def recompile(lub_text: str, lua_rt, luac50: Optional[str], is50: bool) -> Tuple[Optional[Lub], str]:
    raw = lub_text.encode("cp949", errors="replace")
    if is50:
        if not luac50:
            return None, "El archivo es Lua 5.0: hace falta --luac50 (Lua 5.1 no genera bytecode 5.0)."
        rt = B.external_luac(luac50, raw)
        if rt is None or isinstance(rt, str):
            return None, f"luac 5.0 no pudo compilar: {rt}"
        return rt, ""
    f, err = lua_rt[0](raw)
    if f is None:
        e = err.decode("latin-1") if isinstance(err, bytes) else str(err)
        return None, f"El Lua decompilado NO compila: {e}"
    return Lub.from_bytes(bytes(lua_rt[1](f))), ""


def decompile_one(func: LubFunction, ignore_debug: bool) -> str:
    try:
        return D.decompile_function(func, D.Options(ignore_debug=ignore_debug))
    except Exception as e:  # noqa: BLE001
        return f"-- no se pudo decompilar la función por separado: {type(e).__name__}: {e}"


# ───────────────────────── núcleo ─────────────────────────

def build_report(lub: Lub, new: Lub, paths: List[str], ignore_debug: bool, context: int,
                 header: str = "") -> List[str]:
    out: List[str] = []
    if header:
        out.append(header)
    for p in paths:
        fo, fn = get_function(lub.main_function, p), get_function(new.main_function, p)
        out.append("=" * 78)
        out.append(f"FUNCIÓN {p}")
        out.append("=" * 78)
        if fo is None or fn is None:
            out.append("  (no existe en uno de los dos lados: cambió el nº de funciones anidadas)")
            continue
        exact_same = B.sig(fo, True)[0] == B.sig(fn, True)[0]
        struct_same = B.sig(fo, False)[0] == B.sig(fn, False)[0]
        out.append("Veredicto: " + ("IDENTICO" if exact_same else
                                    "ESTRUCTURA (solo cambian números de registro)" if struct_same else "DIFIERE"))
        out.append("")
        out.append("── Lua decompilado de esta función ──")
        src = decompile_one(fo, ignore_debug).splitlines()
        out.extend("  " + l for l in src[:120])
        if len(src) > 120:
            out.append(f"  ... ({len(src) - 120} líneas más; es una función larga: usa --func para una función anidada)")
        out.append("")
        out.append("── Disassembly (la marca >> es la primera instrucción distinta) ──")
        out.extend(side_by_side(fo, fn, context, exact=not struct_same or not exact_same))
        out.append("")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Muestra por qué un .lub difiere al recompilar su Lua decompilado.")
    ap.add_argument("archivo")
    ap.add_argument("--ignore-debug", action="store_true", help="decompilar ignorando los nombres de locales")
    ap.add_argument("--func", help="ruta de la función a mostrar, p. ej. main.p10 (por defecto: la primera que difiere)")
    ap.add_argument("--all", action="store_true", help="mostrar todas las funciones que difieren")
    ap.add_argument("--context", type=int, default=6, help="instrucciones de contexto alrededor de la 1ª diferencia")
    ap.add_argument("--luac50", help="luac de Lua 5.0 (para archivos 5.0)")
    ap.add_argument("-o", "--output", help="guardar también el informe en este archivo")
    a = ap.parse_args()

    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:  # noqa: BLE001
        pass

    data = Path(a.archivo).read_bytes()
    lub = Lub.from_bytes(data)
    is50 = lub.main_function.lua_version == 0x50
    lua_rt = B.get_lua()
    if not is50 and lua_rt is None:
        print("Falta lupa (pip install lupa) para recompilar con Lua 5.1.")
        return 2

    text = D.decompile_lub(lub, D.Options(ignore_debug=a.ignore_debug))
    if "no se pudo reconstruir" in text:
        n = text.count("no se pudo reconstruir")
        print(f"AVISO: {n} función(es) no se reconstruyeron (quedan como comentario); "
              "la comparación de bytecode no es fiable hasta arreglarlas.\n")
    new, err = recompile(text, lua_rt, a.luac50, is50)
    if new is None:
        print(err)
        return 1

    so, sn = B.sig(lub.main_function, True), B.sig(new.main_function, True)
    diffs = all_diffs(so, sn)
    if not diffs:
        print("IDENTICO: el bytecode recompilado coincide con el original.")
        return 0
    d = B.first_diff(so, sn)
    print(f"Primera diferencia (como en batch_test_lub): {d}")
    print(f"Funciones que difieren ({len(diffs)}): {', '.join(diffs)}\n")

    if a.func:
        chosen = [a.func]
    elif a.all:
        chosen = diffs
    else:
        chosen = diffs[:1]
    rep = build_report(lub, new, chosen, a.ignore_debug, a.context)
    print("\n".join(rep))
    if a.output:
        Path(a.output).write_text("\n".join(rep) + "\n", encoding="utf-8")
        print(f"\nInforme guardado en {a.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
