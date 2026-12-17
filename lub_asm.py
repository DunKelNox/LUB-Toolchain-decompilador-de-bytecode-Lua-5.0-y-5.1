"""
lub_asm.py — ensamblador mínimo de chunks Lua 5.1 (little-endian, int=4, size_t=4, num=8) para tests.

Permite construir bytecode SINTÉTICO (p. ej. patrones que el corpus real no contiene) sin necesitar luac:

    from lub_asm import Fn, I, IBx, IsBx, assemble
    f = Fn(code=[IBx(1, 0, 0), I(30, 0, 2), I(30, 0, 1)], consts=[1.0], maxstack=2)
    data = assemble(f)                       # bytes de un .lub 5.1 válido

Constantes: None, bool, int/float (número), str/bytes (cadena).
Debug opcional: Fn(locals=[("nombre", startpc, endpc), ...]), Fn(line_info=False) para un archivo sin line info
y Fn(lines=(448, 461)) para las líneas del fuente original donde estaba la función.
"""
import struct
from typing import Any, List, Optional, Tuple

OP = dict(MOVE=0, LOADK=1, LOADBOOL=2, LOADNIL=3, GETUPVAL=4, GETGLOBAL=5, GETTABLE=6, SETGLOBAL=7,
          SETUPVAL=8, SETTABLE=9, NEWTABLE=10, SELF=11, ADD=12, SUB=13, MUL=14, DIV=15, MOD=16, POW=17,
          UNM=18, NOT=19, LEN=20, CONCAT=21, JMP=22, EQ=23, LT=24, LE=25, TEST=26, TESTSET=27, CALL=28,
          TAILCALL=29, RETURN=30, FORLOOP=31, FORPREP=32, TFORLOOP=33, SETLIST=34, CLOSE=35,
          CLOSURE=36, VARARG=37)


def _op(o):
    return OP[o] if isinstance(o, str) else o


def I(op, A=0, B=0, C=0) -> int:
    """Instrucción formato ABC."""
    return _op(op) | (A << 6) | (C << 14) | (B << 23)


def IBx(op, A=0, Bx=0) -> int:
    """Instrucción formato ABx."""
    return _op(op) | (A << 6) | (Bx << 14)


def IsBx(op, A=0, sBx=0) -> int:
    """Instrucción formato AsBx (JMP, FORLOOP, FORPREP...)."""
    return IBx(op, A, sBx + 131071)


class Fn:
    def __init__(self, code: List[int], consts: Optional[List[Any]] = None, protos: Optional[List["Fn"]] = None,
                 nparams: int = 0, vararg: int = 0, maxstack: int = 8, nups: int = 0,
                 locals: Optional[List[Tuple[str, int, int]]] = None, line_info: bool = True,
                 lines: Tuple[int, int] = (0, 0)):
        self.code, self.consts, self.protos = code, consts or [], protos or []
        self.nparams, self.vararg, self.maxstack, self.nups = nparams, vararg, maxstack, nups
        # locales de debug: (nombre, startpc, endpc) en el orden en que luac los declara
        self.locals = locals or []
        # False -> line info vacía (archivo "stripped")
        self.line_info = line_info
        self.lines = lines                 # (linedefined, lastlinedefined) de la función en el fuente original


def _int(n: int) -> bytes:
    return struct.pack("<i", n)


def _fn(f: Fn) -> bytes:
    b = bytearray()
    b += struct.pack("<I", 0)                       # source name vacío (size_t 0)
    b += _int(f.lines[0]) + _int(f.lines[1])         # linedefined, lastlinedefined
    b += bytes([f.nups, f.nparams, f.vararg, f.maxstack])
    b += _int(len(f.code))
    for w in f.code:
        b += struct.pack("<I", w & 0xFFFFFFFF)
    b += _int(len(f.consts))
    for c in f.consts:
        if c is None:
            b += b"\x00"
        elif isinstance(c, bool):
            b += b"\x01" + bytes([1 if c else 0])
        elif isinstance(c, (int, float)):
            b += b"\x03" + struct.pack("<d", float(c))
        else:
            raw = c.encode("cp949") if isinstance(c, str) else bytes(c)
            b += b"\x04" + struct.pack("<I", len(raw) + 1) + raw + b"\x00"
    b += _int(len(f.protos))
    for p in f.protos:
        b += _fn(p)
    if f.line_info:
        b += _int(len(f.code)) + b"".join(_int(1) for _ in f.code)   # line info
    else:
        b += _int(0)
    b += _int(len(f.locals))                                     # locvars (debug)
    for name, start, end in f.locals:
        raw = name.encode("cp949")
        b += struct.pack("<I", len(raw) + 1) + raw + b"\x00" + _int(start) + _int(end)
    b += _int(0)                                                 # upvalue names
    return bytes(b)


def assemble(main: Fn) -> bytes:
    header = b"\x1bLua" + bytes([0x51, 0, 1, 4, 4, 4, 8, 0])
    return header + _fn(main)
