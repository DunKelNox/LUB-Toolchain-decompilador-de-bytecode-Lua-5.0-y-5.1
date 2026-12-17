#!/usr/bin/env python3
"""
lub_extract.py — Extrae funciones de un .lub grande a archivos .lub mínimos (para reproducir y compartir fallos).

Un cliente nuevo puede traer archivos de varios MB donde falla una sola función. En vez de enviar el archivo
completo, esta herramienta guarda solo esa función (con sus funciones anidadas) como un .lub válido y
autocontenido, que se puede decompilar, desensamblar y adjuntar a un reporte.

Uso:
    python lub_extract.py archivo.lub --func main.p576 --func main.p1315      # funciones concretas
    python lub_extract.py archivo.lub --fallidas                              # una por cada causa de fallo distinta
    python lub_extract.py archivo.lub --fallidas 10 -o repro                  # hasta 10, en la carpeta 'repro'
    python lub_extract.py archivo.lub --listar                                # lista todas las funciones y su tamaño

Las rutas son las que muestran los reportes (main.p3, main.p1.p1, ...). Sale un archivo por función:
    <carpeta>/<nombre del archivo>__main.p576.lub

La función extraída pasa a ser la función principal del nuevo archivo: se conserva el código, las constantes,
la información de líneas, las funciones anidadas y los nombres de locales. Los nombres de locales y upvalues se
reescriben en cp949; no afecta al bytecode.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from lub_format import (ConstType, Lub, LubFormatError, LubFunction, LubHeader, LUA_TEST_NUMBER_50,  # noqa: E402
                        LUA_SIGNATURE)


# ───────────────────────── serialización ─────────────────────────

class _W:
    def __init__(self, h: LubHeader):
        self.h = h
        e = "<" if h.little_endian else ">"
        self.e = e
        self.int_f = e + {4: "i", 8: "q"}[h.size_of_int]
        self.size_f = e + {4: "I", 8: "Q"}[h.size_of_size_t]
        self.ins_f = e + {4: "I", 8: "Q"}[h.size_of_instruction]
        self.num_f = e + {4: "f", 8: "d"}[h.size_of_number]

    def int(self, v: int) -> bytes:
        return struct.pack(self.int_f, v)

    def size(self, v: int) -> bytes:
        return struct.pack(self.size_f, v)

    def string(self, raw: Optional[bytes]) -> bytes:
        if raw is None:
            return self.size(0)
        return self.size(len(raw) + 1) + raw + b"\x00"


def _name_bytes(name: Optional[str]) -> Optional[bytes]:
    return None if name is None else name.encode("cp949", errors="replace")


def _const(w: _W, c) -> bytes:
    if c.type == ConstType.NIL:
        return bytes([int(ConstType.NIL)])
    if c.type == ConstType.BOOLEAN:
        return bytes([int(ConstType.BOOLEAN), 1 if c.value else 0])
    if c.type == ConstType.NUMBER:
        return bytes([int(ConstType.NUMBER)]) + struct.pack(w.num_f, c.value)
    return bytes([int(ConstType.STRING)]) + w.string(c.raw if c.raw is not None else _name_bytes(c.value))


def _function(w: _W, f: LubFunction) -> bytes:
    h = w.h
    b = bytearray()
    src = f.source_name_raw if f.source_name_raw is not None else _name_bytes(f.source_name)
    b += w.string(src)
    if h.is_lua_50:
        b += w.int(f.line_defined)
        b += bytes([f.num_upvalues, f.num_params, f.is_vararg, f.max_stack])
        b += w.int(len(f.line_info)) + b"".join(w.int(x) for x in f.line_info)
        b += w.int(len(f.locals))
        for lv in f.locals:
            b += w.string(_name_bytes(lv.name)) + w.int(lv.start_pc) + w.int(lv.end_pc)
        b += w.int(len(f.upvalue_names)) + b"".join(w.string(_name_bytes(n)) for n in f.upvalue_names)
        b += w.int(len(f.constants)) + b"".join(_const(w, c) for c in f.constants)
        b += w.int(len(f.protos)) + b"".join(_function(w, p) for p in f.protos)
        b += w.int(len(f.code)) + b"".join(struct.pack(w.ins_f, x) for x in f.code)
    else:
        b += w.int(f.line_defined) + w.int(f.last_line_defined)
        b += bytes([f.num_upvalues, f.num_params, f.is_vararg, f.max_stack])
        b += w.int(len(f.code)) + b"".join(struct.pack(w.ins_f, x) for x in f.code)
        b += w.int(len(f.constants)) + b"".join(_const(w, c) for c in f.constants)
        b += w.int(len(f.protos)) + b"".join(_function(w, p) for p in f.protos)
        b += w.int(len(f.line_info)) + b"".join(w.int(x) for x in f.line_info)
        b += w.int(len(f.locals))
        for lv in f.locals:
            b += w.string(_name_bytes(lv.name)) + w.int(lv.start_pc) + w.int(lv.end_pc)
        b += w.int(len(f.upvalue_names)) + b"".join(w.string(_name_bytes(n)) for n in f.upvalue_names)
    return bytes(b)


def dump_header(h: LubHeader) -> bytes:
    w = _W(h)
    out = bytearray(LUA_SIGNATURE)
    if h.is_lua_50:
        out += bytes([h.version, 1 if h.little_endian else 0, h.size_of_int, h.size_of_size_t,
                      h.size_of_instruction, *h.bit_sizes, h.size_of_number])
        out += struct.pack(w.num_f, LUA_TEST_NUMBER_50)
    else:
        out += bytes([h.version, h.format, 1 if h.little_endian else 0, h.size_of_int, h.size_of_size_t,
                      h.size_of_instruction, h.size_of_number, h.integral_flag])
    return bytes(out)


def dump_lub(lub: Lub, main: Optional[LubFunction] = None) -> bytes:
    """Serializa un Lub (o, con `main`, otra función como función principal con la misma cabecera)."""
    h = lub.header
    return dump_header(h) + _function(_W(h), main if main is not None else lub.main_function)


# ───────────────────────── selección de funciones ─────────────────────────

def walk(fn: LubFunction, path: str = "main"):
    yield path, fn
    for i, p in enumerate(fn.protos):
        yield from walk(p, f"{path}.p{i}")


def get_function(root: LubFunction, path: str) -> LubFunction:
    parts = path.split(".")
    if parts[0] != "main":
        raise ValueError(f"ruta inválida: {path!r} (debe empezar por 'main')")
    fn = root
    for p in parts[1:]:
        m = re.fullmatch(r"p(\d+)", p)
        if not m or int(m.group(1)) >= len(fn.protos):
            raise ValueError(f"la función {path!r} no existe en este archivo")
        fn = fn.protos[int(m.group(1))]
    return fn


def failed_functions(lub: Lub, ignore_debug: bool = False) -> List[Tuple[str, str]]:
    """[(ruta, motivo)] de las funciones que el decompilador no pudo reconstruir."""
    import lub_decompile as D
    paths = {id(f): p for p, f in walk(lub.main_function)}
    fallos: List[Tuple[str, str]] = []
    orig = D.make_func

    def wrapped(func, upnames, opts):
        fe = orig(func, upnames, opts)
        if fe.failed:
            fallos.append((paths.get(id(func), "?"), fe.failed[0].split(":", 1)[-1].strip()))
        return fe

    D.make_func = wrapped
    try:
        D.decompile_lub(lub, D.Options(ignore_debug=ignore_debug))
    finally:
        D.make_func = orig
    return fallos


def _causa(msg: str) -> str:
    return re.sub(r"\d+", "N", msg)[:110]


def representativas(fallos: List[Tuple[str, str]], lub: Lub, limite: int) -> List[Tuple[str, str]]:
    """Una función por cada causa distinta, la más pequeña de cada una (reproduce igual y pesa menos)."""
    por_causa: Dict[str, List[Tuple[str, str]]] = {}
    for p, m in fallos:
        por_causa.setdefault(_causa(m), []).append((p, m))
    out = []
    for causa, lst in sorted(por_causa.items(), key=lambda kv: -len(kv[1])):
        lst.sort(key=lambda pm: len(get_function(lub.main_function, pm[0]).code))
        out.append(lst[0])
    return out[:limite]


# ───────────────────────── línea de comandos ─────────────────────────

def main() -> int:
    ap = argparse.ArgumentParser(description="Extrae funciones de un .lub a archivos .lub mínimos.")
    ap.add_argument("archivo")
    ap.add_argument("--func", action="append", default=[], metavar="RUTA", help="función a extraer (p. ej. main.p576); repetible")
    ap.add_argument("--fallidas", nargs="?", const=6, type=int, metavar="N",
                    help="extrae una función por cada causa de fallo distinta (hasta N, por defecto 6)")
    ap.add_argument("--listar", action="store_true", help="lista las funciones con su número de instrucciones y salir")
    ap.add_argument("-o", "--salida", default=".", help="carpeta de salida (por defecto, la actual)")
    a = ap.parse_args()
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:  # noqa: BLE001
        pass

    path = Path(a.archivo)
    lub = Lub.from_bytes(path.read_bytes())

    if a.listar:
        for p, f in walk(lub.main_function):
            print(f"{p:<28} {len(f.code):>8} instr.   líneas {f.line_defined}-{f.last_line_defined}")
        return 0

    pedidas: List[Tuple[str, str]] = [(p, "pedida con --func") for p in a.func]
    if a.fallidas is not None:
        fallos = failed_functions(lub)
        print(f"{len(fallos)} función(es) sin reconstruir en {path.name}")
        pedidas += representativas(fallos, lub, a.fallidas)
    if not pedidas:
        print("Nada que extraer: usa --func RUTA, --fallidas o --listar.")
        return 1

    out_dir = Path(a.salida)
    out_dir.mkdir(parents=True, exist_ok=True)
    for ruta, motivo in pedidas:
        try:
            fn = get_function(lub.main_function, ruta)
        except ValueError as e:
            print(f"  {ruta}: {e}")
            continue
        data = dump_lub(lub, fn)
        dest = out_dir / f"{path.stem}__{ruta}.lub"
        dest.write_bytes(data)
        print(f"  {dest}  ({len(data):,} bytes, {len(fn.code)} instrucciones)  — {motivo}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
