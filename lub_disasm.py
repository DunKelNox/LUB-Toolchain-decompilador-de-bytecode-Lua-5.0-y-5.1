"""
lub_disasm.py — Disassembler de bytecode Lua 5.1 para archivos LUB de Ragnarok Online.

Trabaja sobre el resultado de lub_format.Lub / LubFunction.

Uso típico:
    from lub_format import Lub
    from lub_disasm import disassemble_function, disassemble_lub

    lub = Lub.from_bytes(data)
    print(disassemble_function(lub.main_function))
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import List, Optional, Tuple

from lub_format import ConstType, Lub, LubConstant, LubFunction, format_number


# ──────────────────────────────────────────────
# Opcodes Lua 5.1
# ──────────────────────────────────────────────

class Op(IntEnum):
    MOVE        = 0
    LOADK       = 1
    LOADBOOL    = 2
    LOADNIL     = 3
    GETUPVAL    = 4
    GETGLOBAL   = 5
    GETTABLE    = 6
    SETGLOBAL   = 7
    SETUPVAL    = 8
    SETTABLE    = 9
    NEWTABLE    = 10
    SELF        = 11
    ADD         = 12
    SUB         = 13
    MUL         = 14
    DIV         = 15
    MOD         = 16
    POW         = 17
    UNM         = 18
    NOT         = 19
    LEN         = 20
    CONCAT      = 21
    JMP         = 22
    EQ          = 23
    LT          = 24
    LE          = 25
    TEST        = 26
    TESTSET     = 27
    CALL        = 28
    TAILCALL    = 29
    RETURN      = 30
    FORLOOP     = 31
    FORPREP     = 32
    TFORLOOP    = 33
    SETLIST     = 34
    CLOSE       = 35
    CLOSURE     = 36
    VARARG      = 37
    TFORPREP    = 38    # solo Lua 5.0


# Modo de codificación de cada opcode
class Mode(IntEnum):
    ABC  = 0
    ABx  = 1
    AsBx = 2   # Bx con signo (sBx)


# Descripción corta + modo de cada opcode
OP_INFO: dict[int, Tuple[str, Mode]] = {
    Op.MOVE:      ("MOVE",      Mode.ABC),
    Op.LOADK:     ("LOADK",     Mode.ABx),
    Op.LOADBOOL:  ("LOADBOOL",  Mode.ABC),
    Op.LOADNIL:   ("LOADNIL",   Mode.ABC),
    Op.GETUPVAL:  ("GETUPVAL",  Mode.ABC),
    Op.GETGLOBAL: ("GETGLOBAL", Mode.ABx),
    Op.GETTABLE:  ("GETTABLE",  Mode.ABC),
    Op.SETGLOBAL: ("SETGLOBAL", Mode.ABx),
    Op.SETUPVAL:  ("SETUPVAL",  Mode.ABC),
    Op.SETTABLE:  ("SETTABLE",  Mode.ABC),
    Op.NEWTABLE:  ("NEWTABLE",  Mode.ABC),
    Op.SELF:      ("SELF",      Mode.ABC),
    Op.ADD:       ("ADD",       Mode.ABC),
    Op.SUB:       ("SUB",       Mode.ABC),
    Op.MUL:       ("MUL",       Mode.ABC),
    Op.DIV:       ("DIV",       Mode.ABC),
    Op.MOD:       ("MOD",       Mode.ABC),
    Op.POW:       ("POW",       Mode.ABC),
    Op.UNM:       ("UNM",       Mode.ABC),
    Op.NOT:       ("NOT",       Mode.ABC),
    Op.LEN:       ("LEN",       Mode.ABC),
    Op.CONCAT:    ("CONCAT",    Mode.ABC),
    Op.JMP:       ("JMP",       Mode.AsBx),
    Op.EQ:        ("EQ",        Mode.ABC),
    Op.LT:        ("LT",        Mode.ABC),
    Op.LE:        ("LE",        Mode.ABC),
    Op.TEST:      ("TEST",      Mode.ABC),
    Op.TESTSET:   ("TESTSET",   Mode.ABC),
    Op.CALL:      ("CALL",      Mode.ABC),
    Op.TAILCALL:  ("TAILCALL",  Mode.ABC),
    Op.RETURN:    ("RETURN",    Mode.ABC),
    Op.FORLOOP:   ("FORLOOP",   Mode.AsBx),
    Op.FORPREP:   ("FORPREP",   Mode.AsBx),
    Op.TFORLOOP:  ("TFORLOOP",  Mode.ABC),
    Op.SETLIST:   ("SETLIST",   Mode.ABC),
    Op.TFORPREP:  ("TFORPREP",  Mode.AsBx),
    Op.CLOSE:     ("CLOSE",     Mode.ABC),
    Op.CLOSURE:   ("CLOSURE",   Mode.ABx),
    Op.VARARG:    ("VARARG",    Mode.ABC),
}


# ──────────────────────────────────────────────
# Instrucción decodificada
# ──────────────────────────────────────────────

@dataclass
class Instruction:
    pc: int                 # índice (0-based)
    raw: int                # valor uint32 original
    op: int                 # opcode (0-37)
    name: str               # nombre legible
    mode: Mode
    A: int
    B: int                  # o Bx / sBx según modo
    C: int
    Bx: int = 0
    sBx: int = 0
    ver: int = 0x51         # versión de Lua del bytecode (0x50 o 0x51)
    valid: bool = True      # False si el opcode no existe en esa versión (A/B/C no son fiables)

    def is_constant_index(self, reg: int) -> bool:
        """En Lua 5.1, si el bit alto de B o C está puesto, es índice de constante (RK)."""
        return reg >= 256

    def rk_value(self, reg: int) -> Tuple[str, int]:
        """Devuelve ('R', n) o ('K', n) para un operando RK."""
        if reg >= 256:
            return ("K", reg - 256)
        return ("R", reg)


# ──────────────────────────────────────────────
# Lua 5.0: otro layout de bits y otro juego de opcodes
# ──────────────────────────────────────────────
#
# Layout 5.0 (lopcodes.h): OP 6 bits | C 9 bits (6-14) | B 9 bits (15-23) | A 8 bits (24-31)
# Las constantes en operandos RK se codifican como  MAXSTACK + índice  (MAXSTACK = 250).
#
# Para que el resto del código (decompilador incluido) funcione igual con 5.0 y 5.1,
# las instrucciones 5.0 se NORMALIZAN a la representación canónica 5.1:
#   - RK: constante = 256 + índice
#   - TEST A B C  ->  TEST (A == B)  o  TESTSET (A != B)
#   - SETLIST/SETLISTO A Bx  ->  SETLIST A B=nº de elementos (0 = hasta el top) C=lote+1
# FORLOOP, TFORLOOP y TFORPREP conservan los operandos crudos (su semántica difiere de 5.1).

_NAMES_50 = [
    "MOVE", "LOADK", "LOADBOOL", "LOADNIL", "GETUPVAL", "GETGLOBAL", "GETTABLE",
    "SETGLOBAL", "SETUPVAL", "SETTABLE", "NEWTABLE", "SELF", "ADD", "SUB", "MUL",
    "DIV", "POW", "UNM", "NOT", "CONCAT", "JMP", "EQ", "LT", "LE", "TEST", "CALL",
    "TAILCALL", "RETURN", "FORLOOP", "TFORLOOP", "TFORPREP", "SETLIST", "SETLISTO",
    "CLOSE", "CLOSURE",
]
MAXSTACK_50 = 250
LFIELDS_PER_FLUSH_50 = 32
_RK_B_50 = {"SETTABLE", "ADD", "SUB", "MUL", "DIV", "POW", "EQ", "LT", "LE"}
_RK_C_50 = {"GETTABLE", "SETTABLE", "SELF", "ADD", "SUB", "MUL", "DIV", "POW", "EQ", "LT", "LE"}


def _decode_50(pc: int, raw: int) -> Instruction:
    opn = raw & 0x3F
    name = _NAMES_50[opn] if opn < len(_NAMES_50) else f"UNKNOWN_{opn}"
    C = (raw >> 6) & 0x1FF
    B = (raw >> 15) & 0x1FF
    A = (raw >> 24) & 0xFF
    Bx = (raw >> 6) & 0x3FFFF
    ver = 0x50

    if name.startswith("UNKNOWN"):
        return Instruction(pc=pc, raw=raw, op=opn, name=name, mode=Mode.ABC, A=A, B=B, C=C, ver=ver,
                           valid=False)

    if name in ("JMP", "FORLOOP", "TFORPREP"):
        return Instruction(pc=pc, raw=raw, op=Op[name], name=name, mode=Mode.AsBx, A=A, B=0, C=0,
                           Bx=Bx, sBx=Bx - 131071, ver=ver)
    if name in ("LOADK", "GETGLOBAL", "SETGLOBAL", "CLOSURE"):
        return Instruction(pc=pc, raw=raw, op=Op[name], name=name, mode=Mode.ABx, A=A, B=0, C=0,
                           Bx=Bx, ver=ver)
    if name in ("SETLIST", "SETLISTO"):
        n_items = 0 if name == "SETLISTO" else (Bx % LFIELDS_PER_FLUSH_50) + 1
        batch = Bx // LFIELDS_PER_FLUSH_50
        return Instruction(pc=pc, raw=raw, op=Op.SETLIST, name=name, mode=Mode.ABC, A=A,
                           B=n_items, C=batch + 1, Bx=Bx, ver=ver)
    if name == "TEST":
        if A == B:
            return Instruction(pc=pc, raw=raw, op=Op.TEST, name="TEST", mode=Mode.ABC, A=A, B=0,
                               C=C, ver=ver)
        return Instruction(pc=pc, raw=raw, op=Op.TESTSET, name="TESTSET", mode=Mode.ABC, A=A,
                           B=B, C=C, ver=ver)
    if name in _RK_B_50 and B >= MAXSTACK_50:
        B = 256 + (B - MAXSTACK_50)
    if name in _RK_C_50 and C >= MAXSTACK_50:
        C = 256 + (C - MAXSTACK_50)
    return Instruction(pc=pc, raw=raw, op=Op[name], name=name, mode=Mode.ABC, A=A, B=B, C=C, ver=ver)


def decode_instruction(pc: int, raw: int, version: int = 0x51) -> Instruction:
    """Decodifica una instrucción de Lua 5.1 (por defecto) o 5.0 (version=0x50)."""
    if version == 0x50:
        return _decode_50(pc, raw)
    op = raw & 0x3F
    A = (raw >> 6) & 0xFF

    info = OP_INFO.get(op)
    valid = True
    if info is None or op == Op.TFORPREP:      # TFORPREP (38) solo existe en Lua 5.0
        name = f"UNKNOWN_{op}"
        mode = Mode.ABC
        valid = False
    else:
        name, mode = info

    if mode == Mode.ABC:
        C = (raw >> 14) & 0x1FF
        B = (raw >> 23) & 0x1FF
        return Instruction(pc=pc, raw=raw, op=op, name=name, mode=mode, A=A, B=B, C=C, valid=valid)

    if mode == Mode.ABx:
        Bx = (raw >> 14) & 0x3FFFF
        return Instruction(pc=pc, raw=raw, op=op, name=name, mode=mode, A=A, B=0, C=0, Bx=Bx)

    # AsBx
    Bx = (raw >> 14) & 0x3FFFF
    sBx = Bx - 131071          # MAXARG_sBx = (2^18 - 1) // 2
    return Instruction(pc=pc, raw=raw, op=op, name=name, mode=mode, A=A, B=0, C=0, Bx=Bx, sBx=sBx)


# ──────────────────────────────────────────────
# Formateo legible
# ──────────────────────────────────────────────

def _fmt_const(c: LubConstant) -> str:
    if c.type == ConstType.NIL:
        return "nil"
    if c.type == ConstType.BOOLEAN:
        return "true" if c.value else "false"
    if c.type == ConstType.NUMBER:
        return format_number(c.value)
    if c.type == ConstType.STRING:
        # Escapar de forma legible
        s = c.value
        if s is None:
            return '""'
        return repr(s)
    return f"<{c.type.name}>"


def _fmt_rk(reg: int, constants: List[LubConstant]) -> str:
    if reg >= 256:
        idx = reg - 256
        if 0 <= idx < len(constants):
            return f"K[{idx}]({_fmt_const(constants[idx])})"
        return f"K[{idx}]"
    return f"R[{reg}]"


def format_instruction(
    instr: Instruction,
    constants: List[LubConstant],
    upvalue_names: Optional[List[str]] = None,
) -> str:
    """Genera la representación legible de una instrucción."""
    op = instr.op
    A, B, C = instr.A, instr.B, instr.C
    name = instr.name

    if not instr.valid:
        # Opcode inexistente: A/B/C serían inventados; se muestra solo el valor crudo
        return f"UNKNOWN_{op} raw=0x{instr.raw:08X}"

    def K(idx: int) -> str:
        if 0 <= idx < len(constants):
            return f"K[{idx}]({_fmt_const(constants[idx])})"
        return f"K[{idx}]"

    def U(idx: int) -> str:
        if upvalue_names and 0 <= idx < len(upvalue_names) and upvalue_names[idx]:
            return f"U[{idx}]({upvalue_names[idx]})"
        return f"U[{idx}]"

    # Formatos específicos por opcode (estilo unluac / luac -l)
    if op == Op.MOVE:
        return f"{name:9} R[{A}]  R[{B}]"
    if op == Op.LOADK:
        return f"{name:9} R[{A}]  {K(instr.Bx)}"
    if op == Op.LOADBOOL:
        return f"{name:9} R[{A}]  {B}  {C}"
    if op == Op.LOADNIL:
        return f"{name:9} R[{A}] .. R[{B}]"
    if op == Op.GETUPVAL:
        return f"{name:9} R[{A}]  {U(B)}"
    if op == Op.GETGLOBAL:
        return f"{name:9} R[{A}]  {K(instr.Bx)}"
    if op == Op.GETTABLE:
        return f"{name:9} R[{A}]  R[{B}]  {_fmt_rk(C, constants)}"
    if op == Op.SETGLOBAL:
        return f"{name:9} R[{A}]  {K(instr.Bx)}"
    if op == Op.SETUPVAL:
        return f"{name:9} R[{A}]  {U(B)}"
    if op == Op.SETTABLE:
        return f"{name:9} R[{A}]  {_fmt_rk(B, constants)}  {_fmt_rk(C, constants)}"
    if op == Op.NEWTABLE:
        return f"{name:9} R[{A}]  {B}  {C}"
    if op == Op.SELF:
        return f"{name:9} R[{A}]  R[{B}]  {_fmt_rk(C, constants)}"
    if op in (Op.ADD, Op.SUB, Op.MUL, Op.DIV, Op.MOD, Op.POW):
        return f"{name:9} R[{A}]  {_fmt_rk(B, constants)}  {_fmt_rk(C, constants)}"
    if op in (Op.UNM, Op.NOT, Op.LEN):
        return f"{name:9} R[{A}]  R[{B}]"
    if op == Op.CONCAT:
        return f"{name:9} R[{A}]  R[{B}] .. R[{C}]"
    if op == Op.JMP:
        target = instr.pc + 1 + instr.sBx
        return f"{name:9} {instr.sBx:+d}  → to [{target}]"
    if op in (Op.EQ, Op.LT, Op.LE):
        return f"{name:9} {A}  {_fmt_rk(B, constants)}  {_fmt_rk(C, constants)}"
    if op == Op.TEST:
        return f"{name:9} R[{A}]  {C}"
    if op == Op.TESTSET:
        return f"{name:9} R[{A}]  R[{B}]  {C}"
    if op == Op.CALL:
        return f"{name:9} R[{A}]  {B}  {C}"
    if op == Op.TAILCALL:
        return f"{name:9} R[{A}]  {B}  {C}"
    if op == Op.RETURN:
        return f"{name:9} R[{A}]  {B}"
    if op == Op.FORLOOP:
        target = instr.pc + 1 + instr.sBx
        return f"{name:9} R[{A}]  {instr.sBx:+d}  → to [{target}]"
    if op == Op.TFORPREP:
        target = instr.pc + 1 + instr.sBx
        return f"{name:9} R[{A}]  → to [{target}]"
    if op == Op.FORPREP:
        target = instr.pc + 1 + instr.sBx
        return f"{name:9} R[{A}]  {instr.sBx:+d}  → to [{target}]"
    if op == Op.TFORLOOP:
        return f"{name:9} R[{A}]  {C}"
    if op == Op.SETLIST:
        return f"{name:9} R[{A}]  {B}  {C}"
    if op == Op.CLOSE:
        return f"{name:9} R[{A}]"
    if op == Op.CLOSURE:
        return f"{name:9} R[{A}]  proto[{instr.Bx}]"
    if op == Op.VARARG:
        return f"{name:9} R[{A}]  {B}"

    # Fallback genérico
    if instr.mode == Mode.ABC:
        return f"{name:9} A={A} B={B} C={C}"
    if instr.mode == Mode.ABx:
        return f"{name:9} A={A} Bx={instr.Bx}"
    return f"{name:9} A={A} sBx={instr.sBx}"


# ──────────────────────────────────────────────
# API pública
# ──────────────────────────────────────────────

def _fmt_capture(
    p: Instruction, i: int, child: Optional[LubFunction], parent: LubFunction
) -> str:
    """Pseudo-instrucción que sigue a un CLOSURE: describe qué upvalue captura."""
    nm = ""
    if child and i < len(child.upvalue_names) and child.upvalue_names[i]:
        nm = f"({child.upvalue_names[i]})"
    label = f"upval[{i}]{nm}"
    if p.op == Op.MOVE:
        return f".capture  {label} <- R[{p.B}]"
    if p.op == Op.GETUPVAL:
        pn = ""
        if p.B < len(parent.upvalue_names) and parent.upvalue_names[p.B]:
            pn = f"({parent.upvalue_names[p.B]})"
        return f".capture  {label} <- U[{p.B}]{pn}"
    # Tras un CLOSURE solo pueden venir MOVE o GETUPVAL: cualquier otra cosa es un archivo corrupto
    return f".capture  {label} <- INVALID (op={p.op}, raw=0x{p.raw:08X})"


def disassemble_function(
    func: LubFunction,
    *,
    max_instructions: Optional[int] = None,
    show_raw: bool = False,
    indent: int = 0,
) -> str:
    """
    Devuelve el disassembly legible de una función.

    max_instructions: limita cuántas instrucciones mostrar (None = todas)
    show_raw: si True, incluye el hex de la instrucción
    """
    pad = "  " * indent
    lines: List[str] = []

    name = func.source_name or "<anonymous>"
    lines.append(f"{pad}; function {name}")
    lines.append(
        f"{pad}; params={func.num_params}  upvals={func.num_upvalues}  "
        f"vararg={func.is_vararg}  maxstack={func.max_stack}"
    )
    lines.append(f"{pad}; constants={len(func.constants)}  code={len(func.code)}  protos={len(func.protos)}")
    lines.append("")

    # Constantes (resumen)
    if func.constants:
        lines.append(f"{pad}.constants")
        limit_c = 40 if max_instructions is not None else len(func.constants)
        for i, c in enumerate(func.constants[:limit_c]):
            lines.append(f"{pad}  [{i:4}] {_fmt_const(c)}")
        if len(func.constants) > limit_c:
            lines.append(f"{pad}  ... ({len(func.constants) - limit_c} más)")
        lines.append("")

    # Código
    lines.append(f"{pad}.code")
    total = len(func.code)
    shown = total if max_instructions is None else min(max_instructions, total)

    def emit(pc: int, raw: int, text: str) -> None:
        if show_raw:
            lines.append(f"{pad}  [{pc:5}] 0x{raw:08X}  {text}")
        else:
            lines.append(f"{pad}  [{pc:5}]  {text}")

    pc = 0
    while pc < shown:
        raw = func.code[pc]
        instr = decode_instruction(pc, raw, func.lua_version)
        emit(pc, raw, format_instruction(instr, func.constants, func.upvalue_names))
        pc += 1

        if instr.op == Op.CLOSURE:
            # Le siguen num_upvalues pseudo-instrucciones (MOVE/GETUPVAL) de captura
            child = func.protos[instr.Bx] if 0 <= instr.Bx < len(func.protos) else None
            if child is None:
                # No se sabe cuántas pseudo-instrucciones siguen: se avisa y se sigue como código
                lines.append(f"{pad}  ; ERROR: CLOSURE apunta a proto[{instr.Bx}] pero solo hay "
                             f"{len(func.protos)}: no se pueden delimitar sus capturas")
            for i in range(child.num_upvalues if child else 0):
                if pc >= total:
                    break
                praw = func.code[pc]
                emit(pc, praw, _fmt_capture(decode_instruction(pc, praw, func.lua_version), i, child, func))
                pc += 1
        elif instr.op == Op.SETLIST and instr.C == 0:
            # Con C == 0 la siguiente palabra es el número de lote (no una instrucción)
            if pc < total:
                emit(pc, func.code[pc], f".data     {func.code[pc]}  ; número de lote de SETLIST")
                pc += 1
            else:
                lines.append(f"{pad}  ; ERROR: SETLIST con C=0 al final del código: falta la palabra del nº de lote")

    if pc < total:
        lines.append(f"{pad}  ... ({total - pc} instrucciones más)")

    # Prototipos anidados
    if func.protos:
        lines.append("")
        lines.append(f"{pad}.protos ({len(func.protos)})")
        for i, proto in enumerate(func.protos):
            lines.append(f"{pad}  ; --- proto[{i}] ---")
            lines.append(
                disassemble_function(
                    proto,
                    max_instructions=max_instructions,
                    show_raw=show_raw,
                    indent=indent + 1,
                )
            )

    return "\n".join(lines)


def disassemble_lub(
    lub: Lub,
    *,
    max_instructions: Optional[int] = None,
    show_raw: bool = False,
) -> str:
    """Disassembly completo del LUB (función principal + anidadas)."""
    header = f"; {lub.header}\n; size={lub.raw_size} bytes\n"
    body = disassemble_function(
        lub.main_function,
        max_instructions=max_instructions,
        show_raw=show_raw,
    )
    return header + "\n" + body


# ──────────────────────────────────────────────
# CLI rápida
# ──────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    from pathlib import Path

    if len(sys.argv) < 2:
        print("Uso: python lub_disasm.py <archivo.lub> [--limit N] [--raw]")
        sys.exit(1)

    path = Path(sys.argv[1])
    limit = None
    show_raw = "--raw" in sys.argv

    if "--limit" in sys.argv:
        idx = sys.argv.index("--limit")
        if idx + 1 < len(sys.argv):
            limit = int(sys.argv[idx + 1])

    data = path.read_bytes()
    lub = Lub.from_bytes(data)
    print(disassemble_lub(lub, max_instructions=limit, show_raw=show_raw))
