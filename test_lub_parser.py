#!/usr/bin/env python3
"""
test_lub_parser.py — Script de prueba e inspección de archivos LUB.

Uso básico:
    python test_lub_parser.py archivo.lub
    python test_lub_parser.py archivo.lub --summary
    python test_lub_parser.py itemInfo.lub --stats
    python test_lub_parser.py itemInfo.lub --dump-limit 20 --code-limit 30
    python test_lub_parser.py itemInfo.lub --function-tree
    python test_lub_parser.py itemInfo.lub --stats --output reporte.txt

Opciones:
  --summary          Resumen estructural sin volcar contenido
  --dump             Árbol completo de funciones + constantes
  --dump-limit N     Muestra solo las primeras N constantes por función
  --code             Muestra las instrucciones
  --code-limit N     Muestra solo las primeras N instrucciones por función
  --function-tree    Solo el árbol de funciones (sin constantes ni código)
  --stats            Estadísticas: tipos de constantes, instrucciones, protos
  --consts           Lista constantes (respeta --dump-limit)
  --all-funcs        Aplica a todas las funciones anidadas
  --lua              Decompila a Lua legible (usa lub_decompile.py)
  --lua-out ARCHIVO  Guarda el Lua decompilado en ARCHIVO (cp949 por defecto, para recompilar)
  --lua-encoding ENC Codificación de --lua-out (por defecto: cp949)
  --output ARCHIVO   Guarda la salida completa en un archivo de texto
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path
from typing import Optional, TextIO

# Import del parser
try:
    from lub_format import (
        Lub,
        LubError,
        LubFunction,
        ConstType,
        is_compiled_lub,
        summarize_lub,
        dump_function,
    )
except ImportError:
    try:
        from backend.lub_format import (
            Lub,
            LubError,
            LubFunction,
            ConstType,
            is_compiled_lub,
            summarize_lub,
            dump_function,
        )
    except ImportError:
        print("ERROR: No se pudo importar lub_format.py")
        print("Asegúrate de que lub_format.py esté en el mismo directorio")
        print("o en backend/lub_format.py")
        sys.exit(1)


# ──────────────────────────────────────────────
# Helpers de impresión
# ──────────────────────────────────────────────

class Output:
    """Permite escribir a consola y/o a archivo al mismo tiempo."""

    def __init__(self, file: Optional[TextIO] = None):
        self.file = file

    def print(self, *args, **kwargs):
        kwargs.setdefault("flush", True)
        print(*args, **kwargs)
        if self.file is not None:
            kwargs.pop("file", None)
            print(*args, file=self.file, **kwargs)

    def close(self):
        if self.file is not None:
            self.file.close()


def _func_name(func: LubFunction) -> str:
    return func.source_name or "<anonymous>"


def print_function_tree(func: LubFunction, out: Output, indent: int = 0) -> None:
    """Árbol de funciones sin constantes ni código."""
    pad = "  " * indent
    name = _func_name(func)
    out.print(
        f"{pad}├─ {name}"
        f"  (params={func.num_params}, upvals={func.num_upvalues}, "
        f"stack={func.max_stack}, code={len(func.code)}, "
        f"consts={len(func.constants)}, protos={len(func.protos)})"
    )
    for p in func.protos:
        print_function_tree(p, out, indent + 1)


def print_constants(
    func: LubFunction,
    out: Output,
    limit: Optional[int] = None,
    indent: int = 0,
    recursive: bool = False,
) -> None:
    pad = "  " * indent
    name = _func_name(func)
    total = len(func.constants)
    shown = total if limit is None else min(limit, total)

    out.print(f"{pad}Función: {name}  ({total} constantes)")
    for i, c in enumerate(func.constants[:shown]):
        out.print(f"{pad}  [{i:4}] {c}")
    if shown < total:
        out.print(f"{pad}  ... y {total - shown} más (usa --dump-limit para ver más)")

    if recursive:
        for p in func.protos:
            out.print()
            print_constants(p, out, limit=limit, indent=indent + 1, recursive=True)


def print_code(
    func: LubFunction,
    out: Output,
    limit: Optional[int] = None,
    indent: int = 0,
    recursive: bool = False,
) -> None:
    pad = "  " * indent
    name = _func_name(func)
    total = len(func.code)
    shown = total if limit is None else min(limit, total)

    out.print(f"{pad}Función: {name}  ({total} instrucciones)")
    for i, raw in enumerate(func.code[:shown]):
        # decodifica con el layout de la versión de Lua de la función (5.0 y 5.1 difieren)
        try:
            from lub_disasm import decode_instruction
            ins = decode_instruction(i, raw, func.lua_version)
            op, a, b, c, bx = int(ins.op) if not isinstance(ins.op, int) else ins.op, ins.A, ins.B, ins.C, ins.Bx
            opname = ins.name
        except Exception:  # noqa: BLE001
            op, a, b, c, bx, opname = raw & 0x3F, 0, 0, 0, 0, "?"
        out.print(
            f"{pad}  [{i:5}] 0x{raw:08X}   {opname:9} "
            f"op={op:2}  A={a:3}  B={b:3}  C={c:3}  Bx={bx}"
        )
    if shown < total:
        out.print(f"{pad}  ... y {total - shown} más (usa --code-limit para ver más)")

    if recursive:
        for p in func.protos:
            out.print()
            print_code(p, out, limit=limit, indent=indent + 1, recursive=True)


def collect_stats(func: LubFunction) -> dict:
    """Recorre el árbol y acumula estadísticas."""
    stats = {
        "functions": 0,
        "instructions": 0,
        "constants": 0,
        "const_types": Counter(),
        "max_stack": 0,
        "total_params": 0,
        "total_upvalues": 0,
        "has_debug_lines": 0,
        "has_debug_locals": 0,
        "has_debug_upvals": 0,
        "string_bytes": 0,
    }

    def walk(f: LubFunction):
        stats["functions"] += 1
        stats["instructions"] += len(f.code)
        stats["constants"] += len(f.constants)
        stats["max_stack"] = max(stats["max_stack"], f.max_stack)
        stats["total_params"] += f.num_params
        stats["total_upvalues"] += f.num_upvalues

        if f.line_info:
            stats["has_debug_lines"] += 1
        if f.locals:
            stats["has_debug_locals"] += 1
        if f.upvalue_names:
            stats["has_debug_upvals"] += 1

        for c in f.constants:
            stats["const_types"][c.type.name] += 1
            if c.type == ConstType.STRING and isinstance(c.value, str):
                stats["string_bytes"] += len(c.value.encode("utf-8", errors="replace"))

        for p in f.protos:
            walk(p)

    walk(func)
    return stats


def print_stats(lub: Lub, out: Output) -> None:
    s = collect_stats(lub.main_function)

    out.print("=" * 55)
    out.print("ESTADÍSTICAS")
    out.print("=" * 55)
    out.print(f"Archivo:              {lub.raw_size:,} bytes")
    out.print(f"Header:               {lub.header}")
    out.print()
    out.print(f"Funciones totales:    {s['functions']:,}")
    out.print(f"Instrucciones:        {s['instructions']:,}")
    out.print(f"Constantes:           {s['constants']:,}")
    out.print(f"Max stack (máximo):   {s['max_stack']}")
    out.print(f"Params totales:       {s['total_params']}")
    out.print(f"Upvalues totales:     {s['total_upvalues']}")
    out.print()
    out.print("Constantes por tipo:")
    for tname, count in sorted(s["const_types"].items()):
        pct = 100.0 * count / s["constants"] if s["constants"] else 0
        out.print(f"  {tname:<12} {count:8,}  ({pct:5.1f}%)")
    out.print()
    out.print(f"Bytes de strings (UTF-8 estimado): {s['string_bytes']:,}")
    out.print()
    out.print("Debug info presente en:")
    out.print(f"  lineinfo:   {s['has_debug_lines']} función(es)")
    out.print(f"  locals:     {s['has_debug_locals']} función(es)")
    out.print(f"  upvalues:   {s['has_debug_upvals']} función(es)")


def print_summary(lub: Lub, out: Output) -> None:
    """Resumen estructural corto."""
    s = collect_stats(lub.main_function)

    out.print("=" * 55)
    out.print("RESUMEN ESTRUCTURAL")
    out.print("=" * 55)
    out.print(f"Header:          {lub.header}")
    out.print(f"Tamaño archivo:  {lub.raw_size:,} bytes")
    out.print(f"Funciones:       {s['functions']:,}")
    out.print(f"Instrucciones:   {s['instructions']:,}")
    out.print(f"Constantes:      {s['constants']:,}")
    out.print()
    out.print("Función principal:")
    f = lub.main_function
    out.print(f"  source:     {f.source_name!r}")
    out.print(f"  lines:      {f.line_defined} – {f.last_line_defined}")
    out.print(f"  params:     {f.num_params}")
    out.print(f"  upvalues:   {f.num_upvalues}")
    out.print(f"  vararg:     {f.is_vararg}")
    out.print(f"  max stack:  {f.max_stack}")
    out.print(f"  code:       {len(f.code):,} instrucciones")
    out.print(f"  constants:  {len(f.constants):,}")
    out.print(f"  protos:     {len(f.protos)}")
    if f.protos:
        out.print("  prototipos anidados:")
        for i, p in enumerate(f.protos):
            out.print(
                f"    [{i}] {_func_name(p)}  "
                f"(code={len(p.code)}, consts={len(p.constants)}, protos={len(p.protos)})"
            )


# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Prueba e inspección de archivos LUB (Lua 5.1 bytecode)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Ejemplos:\n"
               "  python test_lub_parser.py itemInfo.lub --summary\n"
               "  python test_lub_parser.py itemInfo.lub --stats -o reporte.txt\n"
               "  python test_lub_parser.py itemInfo.lub --dump-limit 30 --code-limit 50\n"
               "  python test_lub_parser.py SpriteRobeId.lub --function-tree\n",
    )
    parser.add_argument("file", type=Path, help="Ruta al archivo .lub")

    parser.add_argument("--summary", action="store_true",
                        help="Resumen estructural sin volcar contenido")
    parser.add_argument("--dump", action="store_true",
                        help="Árbol completo de funciones + constantes")
    parser.add_argument("--dump-limit", type=int, metavar="N",
                        help="Mostrar solo las primeras N constantes por función")
    parser.add_argument("--code", action="store_true",
                        help="Mostrar instrucciones")
    parser.add_argument("--code-limit", type=int, metavar="N",
                        help="Mostrar solo las primeras N instrucciones por función")
    parser.add_argument("--function-tree", action="store_true",
                        help="Mostrar solo el árbol de funciones")
    parser.add_argument("--stats", action="store_true",
                        help="Estadísticas de constantes, instrucciones y protos")
    parser.add_argument("--consts", action="store_true",
                        help="Listar constantes (respeta --dump-limit)")
    parser.add_argument("--all-funcs", action="store_true",
                        help="Aplicar a todas las funciones anidadas")
    parser.add_argument("--lua", action="store_true",
                        help="Decompilar a Lua legible")
    parser.add_argument("--lua-out", type=Path, metavar="ARCHIVO",
                        help="Guardar el Lua decompilado en un archivo")
    parser.add_argument("--lua-encoding", default="cp949", metavar="ENC",
                        help="Codificación de --lua-out (por defecto: cp949, la de los clientes kRO)")
    parser.add_argument("--line-info", action="store_true",
                        help="con --lua: añade a cada función '-- lineas A-B' (posición en el fuente original)")
    parser.add_argument("--ignore-debug", action="store_true",
                        help="Con --lua: ignorar los nombres de locales del debug info")
    parser.add_argument("--output", "-o", type=Path, metavar="ARCHIVO",
                        help="Guardar la salida completa en un archivo de texto")

    args = parser.parse_args()

    # Evita UnicodeEncodeError en Windows cuando stdout está redirigido (cp1252)
    # o la consola no soporta coreano / caracteres de caja.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    # Preparar salida
    out_file = None
    if args.output:
        out_file = open(args.output, "w", encoding="utf-8")
    out = Output(out_file)

    path: Path = args.file
    if not path.exists():
        out.print(f"ERROR: No existe el archivo: {path}")
        out.close()
        return 1

    data = path.read_bytes()
    out.print(f"Archivo: {path}")
    out.print(f"Tamaño:  {len(data):,} bytes")
    out.print("-" * 55)

    if not is_compiled_lub(data):
        out.print("RESULTADO: No es un LUB compilado.")
        out.print("Los primeros 16 bytes son:")
        out.print(" ", data[:16].hex(" "))
        try:
            text = data[:200].decode("utf-8", errors="ignore")
            if any(k in text for k in ("function", "local", "return", "tbl")):
                out.print("Parece ser un archivo .lua en texto plano.")
        except Exception:
            pass
        out.close()
        return 0

    try:
        lub = Lub.from_bytes(data)
    except LubError as e:
        out.print(f"ERROR al parsear: {e}")
        out.close()
        return 1

    # Si no se pidió ninguna opción concreta, mostramos resumen corto + preview
    any_option = any([
        args.summary, args.dump, args.dump_limit is not None,
        args.code, args.code_limit is not None,
        args.function_tree, args.stats, args.consts, args.lua, args.lua_out is not None,
    ])

    if not any_option:
        out.print(summarize_lub(lub))
        out.print()
        out.print("Primeras constantes de la función principal:")
        for i, c in enumerate(lub.main_function.constants[:12]):
            out.print(f"  [{i:3}] {c}")
        if len(lub.main_function.constants) > 12:
            out.print(f"  ... y {len(lub.main_function.constants) - 12} más")
        out.print()
        out.print("Sugerencias:")
        out.print(f"  python {Path(__file__).name} \"{path}\" --summary")
        out.print(f"  python {Path(__file__).name} \"{path}\" --stats")
        out.print(f"  python {Path(__file__).name} \"{path}\" --dump-limit 30")
        out.print(f"  python {Path(__file__).name} \"{path}\" --code-limit 50")
        out.print(f"  python {Path(__file__).name} \"{path}\" --function-tree")
        out.print(f"  python {Path(__file__).name} \"{path}\" --stats -o reporte.txt")
        out.close()
        return 0

    # Opciones pedidas
    if args.summary:
        print_summary(lub, out)
        out.print()

    if args.stats:
        print_stats(lub, out)
        out.print()

    if args.function_tree:
        out.print("=" * 55)
        out.print("ÁRBOL DE FUNCIONES")
        out.print("=" * 55)
        print_function_tree(lub.main_function, out)
        out.print()

    if args.dump:
        out.print("=" * 55)
        out.print("ÁRBOL COMPLETO")
        out.print("=" * 55)
        text = dump_function(lub.main_function)
        for line in text.splitlines():
            out.print(line)
        out.print()

    if args.consts or args.dump_limit is not None:
        limit = args.dump_limit  # puede ser None → todas
        out.print("=" * 55)
        out.print("CONSTANTES")
        out.print("=" * 55)
        print_constants(
            lub.main_function,
            out,
            limit=limit,
            recursive=args.all_funcs,
        )
        out.print()

    if args.code or args.code_limit is not None:
        limit = args.code_limit
        out.print("=" * 55)
        out.print("CÓDIGO (instrucciones)")
        out.print("=" * 55)
        print_code(
            lub.main_function,
            out,
            limit=limit,
            recursive=args.all_funcs,
        )
        out.print()

    if args.lua or args.lua_out is not None:
        try:
            from lub_decompile import Options, decompile_lub
        except ImportError as e:
            out.print(f"ERROR: no se pudo importar lub_decompile.py ({e})")
            out.close()
            return 1
        text = decompile_lub(lub, Options(ignore_debug=args.ignore_debug, emit_line_info=args.line_info))
        if args.lua_out is not None:
            with open(args.lua_out, "w", encoding=args.lua_encoding, errors="replace",
                      newline="\n") as fh:
                fh.write(text)
            out.print(f"Lua decompilado guardado en: {args.lua_out} "
                      f"({text.count(chr(10))} líneas, {args.lua_encoding})")
        if args.lua:
            out.print("=" * 55)
            out.print("LUA DECOMPILADO")
            out.print("=" * 55)
            out.print(text)

    if args.output:
        out.print(f"[Salida también guardada en: {args.output}]")

    out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
