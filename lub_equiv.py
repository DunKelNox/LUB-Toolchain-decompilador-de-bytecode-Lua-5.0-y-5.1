#!/usr/bin/env python3
"""
lub_equiv.py — ¿Dos bytecodes que solo difieren en números de registro son EQUIVALENTES?

Contexto: batch_test_lub.py llama ESTRUCTURA a "mismo código salvo números de registro". Pero eso no
distingue un renombrado inofensivo (p. ej. un local oculto que desplaza todos los registros un lugar) de un
bug que lee OTRA variable (MOVE R2 R1 donde el original hacía MOVE R2 R0): ambos solo cambian registros.

Este módulo lo decide con un análisis de flujo de datos (definiciones alcanzantes):

  1. Para cada bytecode se calcula, en cada instrucción, qué instrucciones pudieron definir el valor
     de cada registro (propagando por el grafo de saltos hasta un punto fijo).
  2. Se compara, operando por operando, de dónde viene cada lectura en el original y en el recompilado.

Si las dos funciones tienen las mismas instrucciones, el mismo grafo de saltos y cada lectura recibe sus
valores de las MISMAS instrucciones definidoras, hacen exactamente el mismo cómputo y los registros solo
son nombres distintos para los mismos valores.

Antes del flujo de datos se comprueba la FORMA de cada instrucción: mismo opcode y mismos operandos que no son
registros (constantes por valor, nombres de globales, índices de upvalue y de prototipo, flags, cuentas, saltos).
Sin eso, ADD y SUB (o LOADK 1 y LOADK 999) tendrían el mismo flujo de datos y parecerían equivalentes: este módulo
no depende de que quien lo llame haya filtrado antes.

Resultado por función:  equivalente  |  DIFF (distinto: sospechoso)  |  NOVERIF (no se pudo analizar).

Limitaciones conocidas (documentadas a propósito):
  * No modela el aliasing por captura de upvalues (un cierre ve las escrituras posteriores a la variable
    capturada). En código de RO, que casi no usa cierres, es irrelevante; un caso raro podría pasar inadvertido.
  * Las escrituras condicionales (TESTSET, FORLOOP, TFORLOOP) se tratan como "puede escribir".
  * Un resultado NOVERIF significa "no se pudo comprobar", no "es sospechoso".
"""

from __future__ import annotations

from typing import Dict, FrozenSet, List, Optional, Set, Tuple, Union

from lub_format import Lub, LubFunction
from lub_disasm import Op, decode_instruction

NIL = -1000          # definición "nil implícito" (registro que nunca se escribió)
TAIL = "TAIL"        # marcador de la cola multi-valor (resultados de un CALL/VARARG con C/B = 0)
MAX_INSTR = 200000   # por encima, no se analiza (coste); el reporte lo marca como SIN_VERIFICAR

State = Dict[int, FrozenSet[int]]
Item = Union[int, str]


class Unverifiable(Exception):
    pass


# ───────────────────────── forma de las instrucciones (todo salvo los números de registro) ─────────────────────────

_BXK = (Op.LOADK, Op.GETGLOBAL, Op.SETGLOBAL)                       # Bx es un índice de constante
_RK = (Op.GETTABLE, Op.SETTABLE, Op.SELF, Op.ADD, Op.SUB, Op.MUL, Op.DIV, Op.MOD, Op.POW,
       Op.EQ, Op.LT, Op.LE)                                         # B y C son registro o constante
_JUMPS = (Op.JMP, Op.FORLOOP, Op.FORPREP, Op.TFORPREP)
# campos que NO son registros (cuentas, flags, índices): deben ser idénticos
_IMM = {
    Op.TFORPREP: (),
    Op.CALL: ("B", "C"), Op.TAILCALL: ("B",), Op.RETURN: ("B",), Op.VARARG: ("B",),
    Op.LOADBOOL: ("B", "C"), Op.TEST: ("C",), Op.TESTSET: ("C",),
    Op.EQ: ("A",), Op.LT: ("A",), Op.LE: ("A",), Op.TFORLOOP: ("C",),
    Op.SETLIST: ("B", "C"), Op.NEWTABLE: ("B", "C"), Op.GETUPVAL: ("B",),
    Op.SETUPVAL: ("B",), Op.CLOSURE: ("Bx",),
}


def _konst(fn: LubFunction, i: int):
    c = fn.constants[i]
    return ("K", c.type.name, c.raw if c.raw is not None else c.value)


def shape(fn: LubFunction) -> list:
    """Por instrucción: opcode + operandos que no son registros (constantes resueltas por valor)."""
    out = []
    for pc, w in enumerate(fn.code):
        i = decode_instruction(pc, w, fn.lua_version)
        op = i.op
        if op in _JUMPS:
            out.append((int(op), i.sBx))
            continue
        a, b, c, bx = i.A, i.B, i.C, i.Bx
        try:
            if op in _BXK:
                bx = _konst(fn, bx)
            if op in _RK:
                b = _konst(fn, b - 256) if b >= 256 else "R"
                c = _konst(fn, c - 256) if c >= 256 else "R"
        except IndexError:
            return out + [("constante inexistente", pc)]
        imm = _IMM.get(op, ())
        a = a if "A" in imm else 0
        if op not in _RK:
            b = b if "B" in imm else 0
            c = c if "C" in imm else 0
        bx = bx if (op in _BXK or "Bx" in imm) else 0
        out.append((int(op), a, b, c, bx))
    return out


def _shape_diff(orig: LubFunction, new: LubFunction) -> Optional[str]:
    if orig.num_params != new.num_params or (orig.is_vararg & 2) != (new.is_vararg & 2):
        return "distinto número de parámetros o distinta marca de vararg"
    so, sn = shape(orig), shape(new)
    for pc, (x, y) in enumerate(zip(so, sn)):
        if x != y:
            name = decode_instruction(pc, orig.code[pc], orig.lua_version).name
            return f"[{pc}] {name}: operandos que no son registros distintos (original {x[1:]} != recompilado {y[1:]})" \
                if x[0] == y[0] else f"[{pc}] el opcode cambia ({name} -> " \
                f"{decode_instruction(pc, new.code[pc], new.lua_version).name})"
    return None


# ───────────────────────── efectos de cada instrucción ─────────────────────────

def _rk(x: int, out: List[Item]) -> None:
    if x < 256:
        out.append(x)


_BINOPS = {int(Op.ADD), int(Op.SUB), int(Op.MUL), int(Op.DIV), int(Op.MOD), int(Op.POW)}
_CMPS = {int(Op.EQ), int(Op.LT), int(Op.LE)}


def _tail_producer(ins_list, pc: int, ver: int):
    """El valor multi-resultado lo produce siempre la instrucción inmediatamente anterior."""
    if pc == 0:
        raise Unverifiable("cola multi-valor sin productor")
    p = ins_list[pc - 1]
    if int(p.op) == int(Op.CALL) and p.C == 0:
        return p
    if int(p.op) == int(Op.VARARG) and p.B == 0:
        return p
    raise Unverifiable(f"[{pc}] cola multi-valor cuyo productor no es el anterior ({p.name})")


def effects(fn: LubFunction, ins_list, pc: int):
    """
    Devuelve (reads, writes, may_writes, multi_kill_from, next_pcs):
      reads            lista ORDENADA por rol de operando (ints = registros, 'TAIL' = cola multi-valor)
      writes           registros que escribe siempre
      may_writes       registros que puede escribir (según la rama)
      multi_kill_from  si no es None, todos los registros >= este quedan redefinidos (resultado multi-valor)
      next_pcs         sucesores en el grafo de control
    """
    ins = ins_list[pc]
    op, A, B, C = int(ins.op), ins.A, ins.B, ins.C
    ver = ins.ver
    n = len(ins_list)
    reads: List[Item] = []
    writes: List[int] = []
    may: List[int] = []
    kill: Optional[int] = None
    nxt: List[int] = [pc + 1]

    if not getattr(ins, "valid", True):
        raise Unverifiable(f"[{pc}] opcode inexistente")

    if op == int(Op.MOVE):
        reads, writes = [B], [A]
    elif op in (int(Op.LOADK), int(Op.LOADBOOL), int(Op.GETUPVAL), int(Op.GETGLOBAL), int(Op.NEWTABLE)):
        writes = [A]
        if op == int(Op.LOADBOOL) and C:
            nxt = [pc + 2]
    elif op == int(Op.LOADNIL):
        writes = list(range(A, B + 1))
    elif op == int(Op.GETTABLE):
        reads = [B]
        _rk(C, reads)
        writes = [A]
    elif op in (int(Op.SETGLOBAL), int(Op.SETUPVAL)):
        reads = [A]
    elif op == int(Op.SETTABLE):
        reads = [A]
        _rk(B, reads)
        _rk(C, reads)
    elif op == int(Op.SELF):
        reads = [B]
        _rk(C, reads)
        writes = [A, A + 1]
    elif op in _BINOPS:
        _rk(B, reads)
        _rk(C, reads)
        writes = [A]
    elif op in (int(Op.UNM), int(Op.NOT), int(Op.LEN)):
        reads, writes = [B], [A]
    elif op == int(Op.CONCAT):
        reads, writes = list(range(B, C + 1)), [A]
    elif op == int(Op.JMP):
        nxt = [pc + 1 + ins.sBx]
    elif op in _CMPS:
        _rk(B, reads)
        _rk(C, reads)
        nxt = [pc + 1, pc + 2]
    elif op == int(Op.TEST):
        reads = [A]
        nxt = [pc + 1, pc + 2]
    elif op == int(Op.TESTSET):
        reads, may = [B], [A]
        nxt = [pc + 1, pc + 2]
    elif op in (int(Op.CALL), int(Op.TAILCALL)):
        if B > 0:
            reads = list(range(A, A + B))
        else:
            prod = _tail_producer(ins_list, pc, ver)
            reads = list(range(A, prod.A)) + [TAIL]
        if op == int(Op.CALL):
            if C >= 2:
                writes = list(range(A, A + C - 1))
            elif C == 0:
                writes, kill = [A], A
        else:
            nxt = []
    elif op == int(Op.RETURN):
        if B >= 2:
            reads = list(range(A, A + B - 1))
        elif B == 0:
            prod = _tail_producer(ins_list, pc, ver)
            reads = list(range(A, prod.A)) + [TAIL]
        nxt = []
    elif op == int(Op.VARARG):
        if B >= 2:
            writes = list(range(A, A + B - 1))
        elif B == 0:
            writes, kill = [A], A
    elif op == int(Op.SETLIST):
        if B > 0:
            reads = [A] + list(range(A + 1, A + B + 1))
        else:
            prod = _tail_producer(ins_list, pc, ver)
            reads = [A] + list(range(A + 1, prod.A)) + [TAIL]
        if ver != 0x50 and C == 0:
            nxt = [pc + 2]                       # la palabra siguiente es el nº de lote, no una instrucción
    elif op == int(Op.CLOSURE):
        if ins.Bx >= len(fn.protos):
            raise Unverifiable(f"[{pc}] CLOSURE a proto inexistente")
        nups = fn.protos[ins.Bx].num_upvalues
        for q in range(pc + 1, pc + 1 + nups):
            if q >= n:
                raise Unverifiable(f"[{pc}] CLOSURE sin sus pseudo-instrucciones")
            if int(ins_list[q].op) == int(Op.MOVE):
                reads.append(ins_list[q].B)      # captura un registro (lo lee); GETUPVAL no lee registros
        writes = [A]
        nxt = [pc + 1 + nups]
    elif op == int(Op.CLOSE):
        pass
    elif op == int(Op.FORPREP) and ver != 0x50:
        reads, writes = [A, A + 2], [A]
        nxt = [pc + 1 + ins.sBx]
    elif op == int(Op.FORLOOP) and ver != 0x50:
        reads, writes, may = [A, A + 1, A + 2], [A], [A + 3]
        nxt = [pc + 1, pc + 1 + ins.sBx]
    elif op == int(Op.FORLOOP):                    # Lua 5.0
        reads, writes = [A, A + 1, A + 2], [A]
        nxt = [pc + 1, pc + 1 + ins.sBx]
    elif op == int(Op.TFORLOOP) and ver != 0x50:
        reads, writes, may = [A, A + 1, A + 2], list(range(A + 3, A + 3 + C)), [A + 2]
        nxt = [pc + 1, pc + 2]
    elif op == int(Op.TFORLOOP):                   # Lua 5.0
        reads, writes = [A, A + 1, A + 2], list(range(A + 2, A + 3 + C))
        nxt = [pc + 1, pc + 2]
    elif op == int(Op.TFORPREP):                   # solo Lua 5.0
        reads, writes = [A], [A, A + 1]
        nxt = [pc + 1 + ins.sBx]
    else:
        raise Unverifiable(f"[{pc}] opcode {ins.name} sin modelar")

    nxt = [q for q in nxt if 0 <= q < n]
    return reads, writes, may, kill, nxt


# ───────────────────────── definiciones alcanzantes ─────────────────────────

def _pseudo_pcs(fn: LubFunction, ins_list) -> Set[int]:
    ps: Set[int] = set()
    for pc, i in enumerate(ins_list):
        if int(i.op) == int(Op.CLOSURE) and i.Bx < len(fn.protos):
            ps.update(range(pc + 1, pc + 1 + fn.protos[i.Bx].num_upvalues))
        elif int(i.op) == int(Op.SETLIST) and i.C == 0 and i.ver != 0x50:
            ps.add(pc + 1)
    return ps


def _merge(a: State, b: State) -> State:
    out: State = {}
    nil = frozenset((NIL,))
    for k in set(a) | set(b):
        out[k] = a.get(k, nil) | b.get(k, nil)
    return out


def _apply(state: State, pc: int, writes, may, kill) -> State:
    s = dict(state)
    nil = frozenset((NIL,))
    d = frozenset((pc,))
    if kill is not None:
        for r in [r for r in s if r >= kill]:
            s[r] = d
    for r in writes:
        s[r] = d
    for r in may:
        s[r] = s.get(r, nil) | d
    return s


def analyze(fn: LubFunction):
    """Devuelve (ins_list, entry_states por pc alcanzable, efectos por pc)."""
    n = len(fn.code)
    if n > MAX_INSTR:
        raise Unverifiable(f"función muy grande ({n} instrucciones)")
    ins_list = [decode_instruction(pc, w, fn.lua_version) for pc, w in enumerate(fn.code)]
    pseudo = _pseudo_pcs(fn, ins_list)
    entry: State = {i: frozenset((-(1 + i),)) for i in range(fn.num_params)}
    if fn.is_vararg:
        entry[fn.num_params] = frozenset((-(1 + fn.num_params),))      # tabla 'arg' (5.0/5.1)
    states: Dict[int, State] = {}
    fx: Dict[int, tuple] = {}
    if n == 0:
        return ins_list, states, fx
    work = [0]
    states[0] = entry
    while work:
        pc = work.pop()
        if pc in pseudo:
            continue
        if pc not in fx:
            fx[pc] = effects(fn, ins_list, pc)
        reads, writes, may, kill, nxt = fx[pc]
        out = _apply(states[pc], pc, writes, may, kill)
        for q in nxt:
            if q not in states:
                states[q] = out
                work.append(q)
            else:
                m = _merge(states[q], out)
                if m != states[q]:
                    states[q] = m
                    work.append(q)
    return ins_list, states, fx


def _defs_of(state: State, items: List[Item], pc: int, ins_list) -> List[FrozenSet]:
    nil = frozenset((NIL,))
    out = []
    for it in items:
        if it == TAIL:
            out.append(frozenset((("tail", pc - 1),)))
        else:
            out.append(state.get(it, nil))
    return out


def compare_function(orig: LubFunction, new: LubFunction) -> Optional[Tuple[str, str]]:
    """None si son equivalentes; ('DIFF'|'NOVERIF', detalle) en otro caso."""
    if len(orig.code) != len(new.code):
        return ("DIFF", f"distinto nº de instrucciones ({len(orig.code)} != {len(new.code)})")
    d = _shape_diff(orig, new)
    if d is not None:
        return ("DIFF", d)
    try:
        io, so, fo = analyze(orig)
        inn, sn, fn_ = analyze(new)
    except Unverifiable as e:
        return ("NOVERIF", str(e))
    if set(fo) != set(fn_):
        return ("DIFF", "el grafo de control es distinto (instrucciones alcanzables distintas)")
    for pc in sorted(fo):
        ro, _, _, _, nxo = fo[pc]
        rn, _, _, _, nxn = fn_[pc]
        if nxo != nxn:
            return ("DIFF", f"[{pc}] los sucesores en el grafo de control difieren")
        if len(ro) != len(rn):
            return ("DIFF", f"[{pc}] distinto número de operandos leídos ({len(ro)} != {len(rn)})")
        do = _defs_of(so[pc], ro, pc, io)
        dn = _defs_of(sn[pc], rn, pc, inn)
        for k, (a, b) in enumerate(zip(do, dn)):
            if a != b:
                name = io[pc].name
                return ("DIFF", f"[{pc}] {name}: el operando {k + 1} lee valores de distintas instrucciones "
                                f"(original {sorted(map(str, a))} != recompilado {sorted(map(str, b))})")
    return None


def compare_tree(orig: LubFunction, new: LubFunction, path: str = "main") -> List[Tuple[str, str, str]]:
    """Compara una función y, recursivamente, sus anidadas. Devuelve [(ruta, tipo, detalle)] (vacío = equivalentes)."""
    res: List[Tuple[str, str, str]] = []
    r = compare_function(orig, new)
    if r is not None:
        res.append((path, r[0], r[1]))
    if len(orig.protos) != len(new.protos):
        res.append((path, "DIFF", f"distinto nº de funciones anidadas ({len(orig.protos)} != {len(new.protos)})"))
        return res
    for k, (a, b) in enumerate(zip(orig.protos, new.protos)):
        res += compare_tree(a, b, f"{path}.p{k}")
    return res


def verify_lub(orig: Lub, new: Lub) -> List[Tuple[str, str, str]]:
    return compare_tree(orig.main_function, new.main_function)


def classify(orig: Lub, new: Lub) -> Tuple[str, str]:
    """
    ('VERIFICADA', '')           flujo de datos idéntico en todas las funciones
    ('SOSPECHOSA', detalle)      alguna función lee valores de otras instrucciones
    ('SIN_VERIFICAR', detalle)   no se pudo analizar alguna función (y ninguna resultó sospechosa)
    """
    res = verify_lub(orig, new)
    diffs = [x for x in res if x[1] == "DIFF"]
    if diffs:
        p, _, d = diffs[0]
        return "SOSPECHOSA", f"{p}: {d}"
    if res:
        p, _, d = res[0]
        return "SIN_VERIFICAR", f"{p}: {d}"
    return "VERIFICADA", ""
