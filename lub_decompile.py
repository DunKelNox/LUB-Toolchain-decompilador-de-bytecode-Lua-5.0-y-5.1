"""
lub_decompile.py
================
Decompilador de bytecode Lua 5.0 y 5.1 (archivos .lub de Ragnarok Online) a Lua legible.

Se apoya en lub_format.py (parser) y lub_disasm.py (decodificación de instrucciones).

Qué reconstruye:
  - Expresiones: constantes, globales, upvalues, índices, llamadas (incluida la
    sintaxis de método a:b()), operadores, concatenaciones, and/or/not.
  - Constructores de tabla: { clave = valor, [10001] = {...}, 1, 2, 3 }
  - Funciones anidadas (function nombre(...) / local function / closures).
  - Control de flujo: if / elseif / else, while, repeat-until, for numérico,
    for genérico (pairs/ipairs), break.
  - Con o sin información de depuración: sin ella los locales se nombran
    L<registro>_<n> y los parámetros A<n>.

Lo que no sabe resolver (por ahora) no se inventa: la función afectada se
emite como comentario con su disassembly, para no devolver Lua incorrecto.

Uso rápido:
    from lub_format import Lub
    from lub_decompile import decompile_lub
    print(decompile_lub(Lub.from_bytes(data)))

CLI:
    python lub_decompile.py archivo.lub [-o salida.lua] [--encoding cp949]
"""

from __future__ import annotations

import math
import re
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple

from lub_format import ConstType, Lub, LubConstant, LubFunction, format_number
from lub_disasm import Instruction, Op, decode_instruction, disassemble_function


# ══════════════════════════════════════════════
# Errores y opciones
# ══════════════════════════════════════════════

class Unsupported(Exception):
    """Patrón de bytecode que el decompilador todavía no sabe reconstruir."""


class NotExpr(Exception):
    """Uso interno: el tramo probado no es una expresión pura (aborta el intento)."""


@dataclass
class Options:
    indent: str = "\t"          # sangría (RO usa tabuladores)
    inline_max: int = 100       # ancho máximo para tablas en una sola línea
    fallback: bool = True       # función no soportada -> comentario con disassembly
    ignore_debug: bool = False  # ignorar nombres de locales aunque existan
    name_counter: int = 0       # contador compartido (nombres únicos entre funciones anidadas)
    emit_line_info: bool = False  # añade "-- lineas A-B" (las del archivo fuente original) a cada función
    names: bool = False         # --names: nombres SUGERIDOS (heurística) para las variables de `for ... in pairs/ipairs`
    names_applied: int = 0      # (salida) cuántas variables se renombraron en esta decompilación (total)
    names_applied_num: int = 0  # (salida) de ellas, las de `for` numérico (convención `i`)


# ══════════════════════════════════════════════
# Literales
# ══════════════════════════════════════════════

_KEYWORDS = frozenset(
    "and break do else elseif end false for function if in local nil not or "
    "repeat return then true until while".split()
)
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOTTED = re.compile(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)*$")


def is_ident(s: str) -> bool:
    return bool(_IDENT.match(s)) and s not in _KEYWORDS


_ESC = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _quote_text(t: str) -> str:
    out = []
    for ch in t:
        e = _ESC.get(ch)
        if e is not None:
            out.append(e)
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append("\\%03d" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _quote_bytes(raw: bytes) -> str:
    out = []
    for b in raw:
        ch = chr(b)
        e = _ESC.get(ch)
        if e is not None:
            out.append(e)
        elif 32 <= b < 127:
            out.append(ch)
        else:
            out.append("\\%03d" % b)
    return '"' + "".join(out) + '"'


def lua_string(raw: Optional[bytes], text: Optional[str]) -> str:
    """
    Literal Lua para un string. Si los bytes originales son CP949 válido se
    muestran como texto (hangul); si no, se escapan byte a byte (\\ddd) para
    que recompilar devuelva exactamente los mismos bytes.
    """
    if raw is not None:
        try:
            t = raw.decode("cp949")
            if t.encode("cp949") == raw:
                return _quote_text(t)
        except (UnicodeDecodeError, UnicodeEncodeError):
            pass
        return _quote_bytes(raw)
    return _quote_text(text or "")


# ══════════════════════════════════════════════
# Expresiones
# ══════════════════════════════════════════════

PREC = {
    "or": 1, "and": 2,
    "<": 3, ">": 3, "<=": 3, ">=": 3, "~=": 3, "==": 3,
    "..": 5, "+": 6, "-": 6, "*": 7, "/": 7, "%": 7, "^": 10,
}
RIGHT_ASSOC = {"..", "^"}
UNARY_PREC = 8


def _wrap(e: "Expr", need: int, lv: int, o: Options) -> str:
    s = e.render(lv, o)
    return "(" + s + ")" if e.prec < need else s


def unwrap(e: "Expr") -> "Expr":
    while isinstance(e, Shared) and e.alias is None:
        e = e.inner
    return e


class Expr:
    prec = 100
    open = False

    def render(self, lv: int, o: Options) -> str:
        raise NotImplementedError

    def __str__(self) -> str:
        return self.render(0, Options())


class Shared(Expr):
    """Expresión que puede pasar a ser una variable local a posteriori (alias)."""

    def __init__(self, inner: Expr):
        self.inner = inner
        self.alias: Optional[str] = None

    @property
    def prec(self) -> int:  # type: ignore[override]
        return 100 if self.alias else self.inner.prec

    @property
    def open(self) -> bool:  # type: ignore[override]
        return False if self.alias else self.inner.open

    def render(self, lv, o):
        return self.alias if self.alias else self.inner.render(lv, o)


class Const(Expr):
    def __init__(self, kind: str, value: Any = None, raw: Optional[bytes] = None):
        self.kind = kind  # nil | true | false | num | str
        self.value = value
        self.raw = raw

    @property
    def prec(self) -> int:  # type: ignore[override]
        if self.kind == "num":
            v = self.value
            if v == v and (v < 0 or (v == 0 and math.copysign(1.0, v) < 0)):
                return UNARY_PREC
        return 100

    def render(self, lv, o):
        k = self.kind
        if k == "nil":
            return "nil"
        if k == "true":
            return "true"
        if k == "false":
            return "false"
        if k == "num":
            v = self.value
            if v != v:
                return "(0/0)"
            if v == math.inf:
                return "math.huge"
            if v == -math.inf:
                return "-math.huge"
            return format_number(v)
        return lua_string(self.raw, self.value)


class Name(Expr):
    def __init__(self, name: str, is_global: bool = False):
        self.name = name
        self.is_global = is_global

    def render(self, lv, o):
        return self.name


class Vararg(Expr):
    def render(self, lv, o):
        return "..."


class Paren(Expr):
    def __init__(self, e: Expr):
        self.e = e

    def render(self, lv, o):
        return "(" + self.e.render(lv, o) + ")"


def _is_prefix(e: Expr) -> bool:
    u = unwrap(e)
    return isinstance(u, (Name, Index, Call, Paren, Shared))


def _prefix(e: Expr, lv: int, o: Options) -> str:
    s = e.render(lv, o)
    return s if _is_prefix(e) else "(" + s + ")"


class Index(Expr):
    def __init__(self, obj: Expr, key: Expr):
        self.obj = obj
        self.key = key

    def render(self, lv, o):
        k = unwrap(self.key)
        if isinstance(k, Const) and k.kind == "str" and isinstance(k.value, str) \
                and is_ident(k.value) and (k.raw is None or k.raw.decode("latin-1") == k.value):
            return _prefix(self.obj, lv, o) + "." + k.value
        return _prefix(self.obj, lv, o) + "[" + self.key.render(lv, o) + "]"


class SelfSel(Expr):
    """Resultado de SELF antes de ser llamado: obj:nombre."""

    def __init__(self, obj: Expr, key: Expr):
        self.obj = obj
        self.key = key

    def render(self, lv, o):
        return Index(self.obj, self.key).render(lv, o)


class SelfMark(Expr):
    def __init__(self, obj: Expr):
        self.obj = obj

    def render(self, lv, o):
        return self.obj.render(lv, o)


def _explist(exprs: List[Expr], lv: int, o: Options) -> str:
    parts = []
    last = len(exprs) - 1
    for i, e in enumerate(exprs):
        s = e.render(lv, o)
        if i == last and isinstance(unwrap(e), (Call, Vararg)) and not unwrap(e).open:
            s = "(" + s + ")"
        parts.append(s)
    return ", ".join(parts)


class Call(Expr):
    def __init__(self, fn: Expr, args: List[Expr], method: Optional[str] = None):
        self.fn = fn
        self.args = args
        self.method = method
        self.open = False

    def render(self, lv, o):
        a = _explist(self.args, lv, o)
        if self.method is not None:
            return _prefix(self.fn, lv, o) + ":" + self.method + "(" + a + ")"
        return _prefix(self.fn, lv, o) + "(" + a + ")"


class Bin(Expr):
    def __init__(self, op: str, l: Expr, r: Expr):
        self.op = op
        self.l = l
        self.r = r

    @property
    def prec(self) -> int:  # type: ignore[override]
        return PREC[self.op]

    def render(self, lv, o):
        p = PREC[self.op]
        ra = self.op in RIGHT_ASSOC
        ls = _wrap(self.l, p + 1 if ra else p, lv, o)
        flat = self.op in ("and", "or") and isinstance(self.r, Bin) and self.r.op == self.op
        rs = _wrap(self.r, p if (ra or flat) else p + 1, lv, o)
        return ls + " " + self.op + " " + rs


class Un(Expr):
    prec = UNARY_PREC

    def __init__(self, op: str, e: Expr):
        self.op = op
        self.e = e

    def render(self, lv, o):
        s = _wrap(self.e, UNARY_PREC, lv, o)
        if self.op == "not":
            return "not " + s
        if self.op == "-":
            return "- " + s if s.startswith("-") else "-" + s
        return "#" + s


class Concat(Expr):
    prec = 5

    def __init__(self, parts: List[Expr]):
        self.parts = parts

    def render(self, lv, o):
        n = len(self.parts)
        return " .. ".join(
            _wrap(p, 5 if i == n - 1 else 6, lv, o) for i, p in enumerate(self.parts)
        )


class TableExpr(Expr):
    def __init__(self, array_hint: int, hash_hint: int):
        self.items: List[Tuple[int, Optional[Expr], Expr]] = []  # (orden, clave|None, valor)
        self.array_left = array_hint
        self.hash_left = hash_hint
        # Lua 5.0: el tamaño hash del NEWTABLE solo cuenta los campos 'nombre = v' (no los '[expr] = v').
        # Con tamaño hash 0 ningún 'nombre = v' puede pertenecer al constructor: son sentencias aparte.
        self.named_left = 1 << 30

    def render(self, lv, o):
        if not self.items:
            return "{}"
        items = sorted(self.items, key=lambda t: t[0])
        n = len(items)
        last_idx = n - 1
        strs: List[str] = []
        simple = True
        for i, (_, k, v) in enumerate(items):
            vs = v.render(lv + 1, o)
            if i == last_idx and k is None and isinstance(unwrap(v), (Call, Vararg)) \
                    and not unwrap(v).open:
                vs = "(" + vs + ")"
            if k is None:
                s = vs
            else:
                ku = unwrap(k)
                if isinstance(ku, Const) and ku.kind == "str" and isinstance(ku.value, str) \
                        and is_ident(ku.value) and (ku.raw is None or ku.raw.decode("latin-1") == ku.value):
                    s = ku.value + " = " + vs
                else:
                    s = "[" + k.render(lv + 1, o) + "] = " + vs
            if "\n" in s or isinstance(unwrap(v), (TableExpr, FuncExpr)):
                simple = False
            strs.append(s)
        if simple:
            line = "{ " + ", ".join(strs) + " }"
            if len(line) <= o.inline_max:
                return line
        pad = o.indent * (lv + 1)
        return "{\n" + ",\n".join(pad + s for s in strs) + ",\n" + o.indent * lv + "}"


class FuncExpr(Expr):
    def __init__(self, params: List[str], vararg: bool, body: List["Stmt"],
                 failed: Optional[List[str]] = None, line_range: Optional[Tuple[int, int]] = None):
        self.params = params
        self.vararg = vararg
        self.body = body
        self.failed = failed
        self.line_range = line_range      # (línea inicial, línea final) en el fuente original, si se conocen

    def header(self) -> str:
        ps = list(self.params) + (["..."] if self.vararg else [])
        return "(" + ", ".join(ps) + ")"

    def head(self, o) -> str:
        """Encabezado "(params)" + comentario con el rango de líneas original (si se pidió).
        Solo se añade si el cuerpo empieza en una línea nueva: con el cuerpo vacío (`function() end`) el `--`
        tapararía el resto de la línea (p. ej. el `)` o la `,` que siguen a la función)."""
        h = self.header()
        if o.emit_line_info and self.line_range and (self.failed or self.body):
            a, b = self.line_range
            h += " -- linea %d" % a if a == b else " -- lineas %d-%d" % (a, b)       # ASCII: seguro en cp949
        return h

    def render(self, lv, o):
        return "function" + self.head(o) + self.render_body(lv, o)

    def render_body(self, lv, o) -> str:
        if self.failed:
            pad = o.indent * (lv + 1)
            return "\n" + "\n".join(pad + "-- " + l for l in self.failed) + "\n" + o.indent * lv + "end"
        if not self.body:
            return " end"
        return "\n" + "\n".join(render_block(self.body, lv + 1, o)) + "\n" + o.indent * lv + "end"


# ══════════════════════════════════════════════
# Sentencias
# ══════════════════════════════════════════════

class Stmt:
    def lines(self, lv: int, o: Options, last: bool) -> List[str]:
        raise NotImplementedError


class Anchor(Stmt):
    """Marca de posición (no se imprime): permite declarar un local a posteriori."""

    def lines(self, lv, o, last):
        return []


class Comment(Stmt):
    def __init__(self, text: str):
        self.text = text

    def lines(self, lv, o, last):
        return [o.indent * lv + "-- " + l for l in self.text.split("\n")]


class LocalDecl(Stmt):
    def __init__(self, names: List[str], exprs: List[Expr]):
        self.names = names
        self.exprs = exprs

    def lines(self, lv, o, last):
        s = "local " + ", ".join(self.names)
        if self.exprs:
            s += " = " + _explist_assign(self.exprs, lv, o)
        return [o.indent * lv + s]


def _explist_assign(exprs: List[Expr], lv: int, o: Options) -> str:
    return ", ".join(e.render(lv, o) for e in exprs)


class Assign(Stmt):
    def __init__(self, targets: List[Expr], exprs: List[Expr]):
        self.targets = targets
        self.exprs = exprs

    def lines(self, lv, o, last):
        pad = o.indent * lv
        if len(self.targets) == 1 and len(self.exprs) == 1:
            v = unwrap(self.exprs[0])
            if isinstance(v, FuncExpr) and not v.failed:
                t = self.targets[0].render(lv, o)
                if _DOTTED.match(t):
                    return [pad + "function " + t + v.head(o) + v.render_body(lv, o)]
        return [pad + ", ".join(t.render(lv, o) for t in self.targets)
                + " = " + _explist_assign(self.exprs, lv, o)]


class LocalFunc(Stmt):
    def __init__(self, name: str, fn: FuncExpr):
        self.name = name
        self.fn = fn

    def lines(self, lv, o, last):
        return [o.indent * lv + "local function " + self.name + self.fn.head(o)
                + self.fn.render_body(lv, o)]


class CallStmt(Stmt):
    def __init__(self, call: Expr):
        self.call = call

    def lines(self, lv, o, last):
        return [o.indent * lv + self.call.render(lv, o)]


class Return(Stmt):
    def __init__(self, exprs: List[Expr]):
        self.exprs = exprs

    def lines(self, lv, o, last):
        pad = o.indent * lv
        s = "return" + (" " + _explist(self.exprs, lv, o) if self.exprs else "")
        return [pad + s] if last else [pad + "do " + s + " end"]


class Break(Stmt):
    def lines(self, lv, o, last):
        pad = o.indent * lv
        return [pad + "break"] if last else [pad + "do break end"]


class If(Stmt):
    def __init__(self, branches: List[Tuple[Expr, List[Stmt]]], else_: Optional[List[Stmt]]):
        self.branches = branches
        self.else_ = else_

    def lines(self, lv, o, last):
        pad = o.indent * lv
        out: List[str] = []
        for i, (c, blk) in enumerate(self.branches):
            out.append(pad + ("if " if i == 0 else "elseif ") + c.render(lv, o) + " then")
            out += render_block(blk, lv + 1, o)
        if self.else_ is not None:
            out.append(pad + "else")
            out += render_block(self.else_, lv + 1, o)
        out.append(pad + "end")
        return out


class While(Stmt):
    def __init__(self, cond: Expr, body: List[Stmt]):
        self.cond = cond
        self.body = body

    def lines(self, lv, o, last):
        pad = o.indent * lv
        return [pad + "while " + self.cond.render(lv, o) + " do"] \
            + render_block(self.body, lv + 1, o) + [pad + "end"]


class Repeat(Stmt):
    def __init__(self, body: List[Stmt], cond: Expr):
        self.body = body
        self.cond = cond

    def lines(self, lv, o, last):
        pad = o.indent * lv
        return [pad + "repeat"] + render_block(self.body, lv + 1, o) \
            + [pad + "until " + self.cond.render(lv, o)]


class UntilMark(Stmt):
    """Uso interno: condición final de un repeat-until."""

    def __init__(self, cond: Expr):
        self.cond = cond

    def lines(self, lv, o, last):
        return []


class DoBlock(Stmt):
    """do ... end: delimita el alcance de unos locales (luac libera sus registros al cerrarlo)."""

    def __init__(self, body: List[Stmt]):
        self.body = body

    def lines(self, lv, o, last):
        pad = o.indent * lv
        return [pad + "do"] + render_block(self.body, lv + 1, o) + [pad + "end"]


class NumFor(Stmt):
    def __init__(self, var: str, start: Expr, limit: Expr, step: Optional[Expr], body: List[Stmt]):
        self.var, self.start, self.limit, self.step, self.body = var, start, limit, step, body

    def lines(self, lv, o, last):
        pad = o.indent * lv
        head = "for " + self.var + " = " + self.start.render(lv, o) + ", " + self.limit.render(lv, o)
        if self.step is not None:
            head += ", " + self.step.render(lv, o)
        return [pad + head + " do"] + render_block(self.body, lv + 1, o) + [pad + "end"]


class GenFor(Stmt):
    def __init__(self, names: List[str], exprs: List[Expr], body: List[Stmt]):
        self.names, self.exprs, self.body = names, exprs, body

    def lines(self, lv, o, last):
        pad = o.indent * lv
        head = "for " + ", ".join(self.names) + " in " + _explist_assign(self.exprs, lv, o)
        return [pad + head + " do"] + render_block(self.body, lv + 1, o) + [pad + "end"]


def render_block(stmts: List[Stmt], lv: int, o: Options) -> List[str]:
    out: List[str] = []
    n = len(stmts)
    for i, s in enumerate(stmts):
        out += s.lines(lv, o, i == n - 1)
    return out


# ══════════════════════════════════════════════
# Motor
# ══════════════════════════════════════════════

TEST_OPS = (Op.EQ, Op.LT, Op.LE, Op.TEST, Op.TESTSET)
CMP_OPS = (Op.EQ, Op.LT, Op.LE)
BIN_SYM = {
    Op.ADD: "+", Op.SUB: "-", Op.MUL: "*", Op.DIV: "/", Op.MOD: "%", Op.POW: "^",
}
# Instrucciones que solo calculan valores (sin efecto de sentencia)
_EXPR_OPS = {
    Op.MOVE, Op.LOADK, Op.LOADNIL, Op.GETUPVAL, Op.GETGLOBAL, Op.GETTABLE, Op.SELF,
    Op.ADD, Op.SUB, Op.MUL, Op.DIV, Op.MOD, Op.POW, Op.UNM, Op.NOT, Op.LEN,
    Op.CONCAT, Op.CLOSURE, Op.VARARG,
}


def fb2int(x: int) -> int:
    e = (x >> 3) & 31
    return x if e == 0 else ((x & 7) + 8) << (e - 1)


class LocalVar:
    __slots__ = ("name", "owner", "synthetic")

    def __init__(self, name: str, owner: Optional[list] = None, synthetic: bool = False):
        self.name = name
        self.owner = owner
        self.synthetic = synthetic


class Group:
    __slots__ = ("regs", "expr", "pc")

    def __init__(self, regs: List[int], expr: Expr, pc: int):
        self.regs, self.expr, self.pc = regs, expr, pc


class Pending:
    __slots__ = ("expr", "pc", "seq", "anchor", "group", "container", "assign")


class Ghost:
    # cond: la expresión se evaluó en cortocircuito (a partir del 2º test de una cadena and/or):
    # no se puede sacar fuera de su condición sin cambiar cuándo (o si) se evalúa
    __slots__ = ("shared", "inner", "anchor", "container", "pc", "cond")


class Ctx(NamedTuple):
    loop_exit: Optional[int] = None
    repeat_L: Optional[int] = None
    while_L: Optional[int] = None   # cabecera del while envolvente (luac colapsa saltos hacia ella)
    while_j: Optional[int] = None   # posición del JMP de vuelta de ese while
    break_alt: frozenset = frozenset()  # destinos equivalentes (colapsados) de un break


class Pair:
    __slots__ = ("t", "jmp", "J", "seg_start")

    def __init__(self, t, jmp, J, seg_start):
        self.t, self.jmp, self.J, self.seg_start = t, jmp, J, seg_start


class Chain(NamedTuple):
    cond: Expr
    B: int
    END: int
    last_t: int


def neg(e: Expr) -> Expr:
    if isinstance(e, Un) and e.op == "not":
        return e.e
    if isinstance(e, Bin) and e.op == "==":
        return Bin("~=", e.l, e.r)
    if isinstance(e, Bin) and e.op == "~=":
        return Bin("==", e.l, e.r)
    return Un("not", e)


def _combine(f, a, b):
    """(f and a) or (not f and b), con a/b constantes True/False o expresiones."""
    if a is b:
        return a
    if a is True and b is False:
        return f
    if a is False and b is True:
        return neg(f)
    if a is True:
        return Bin("or", f, b)
    if a is False:
        return Bin("and", neg(f), b)
    if b is False:
        return Bin("and", f, a)
    if b is True:
        return Bin("or", neg(f), a)
    # factorización cuando una rama contiene a la otra (estructuras de luac)
    if isinstance(a, Bin) and a.r is b:
        if a.op == "and":                       # f ? (X and b) : b  ==  (not f or X) and b
            return Bin("and", Bin("or", neg(f), a.l), b)
        if a.op == "or":                        # f ? (X or b) : b   ==  f and X or b
            return Bin("or", Bin("and", f, a.l), b)
    if isinstance(b, Bin) and b.r is a:
        if b.op == "and":                       # f ? a : (Y and a)  ==  (f or Y) and a
            return Bin("and", Bin("or", f, b.l), a)
        if b.op == "or":                        # f ? a : (Y or a)  ==  a or (not f and Y)
            return Bin("or", a, Bin("and", neg(f), b.l))
    return Bin("or", Bin("and", f, a), Bin("and", neg(f), b))


_CMP_SYMS = ("==", "~=", "<", ">", "<=", ">=")


def _is_bool_typed(e) -> bool:
    return (isinstance(e, Un) and e.op == "not") or (isinstance(e, Bin) and e.op in _CMP_SYMS)


def _shared_tail(f, a, b):
    """f ? a : b cuando una rama contiene a la otra (exacto en semántica de valores)."""
    if isinstance(a, Bin) and a.r is b:
        if a.op == "and":
            return Bin("and", Bin("or", neg(f), a.l), b)
        if a.op == "or":
            return Bin("or", Bin("and", f, a.l), b)
    if isinstance(b, Bin) and b.r is a and b.op == "and":
        return Bin("and", Bin("or", f, b.l), a)
    return None


def _combine_value(f, a, b):
    """f ? a : b con semántica de valores Lua; solo formas exactas (si no, NotExpr)."""
    if isinstance(a, bool) and isinstance(b, bool):
        if a is b:
            return a
        if a:
            if _is_bool_typed(f):
                return f
            raise NotExpr()
        return neg(f)
    if b is True:
        return Bin("or", neg(f), a)
    if a is False:
        return Bin("and", neg(f), b)
    if b is False:
        if _is_bool_typed(f):
            return Bin("and", f, a)
        raise NotExpr()
    if a is True:
        if _is_bool_typed(f):
            return Bin("or", f, b)
        raise NotExpr()
    r = _shared_tail(f, a, b)
    if r is None:
        raise NotExpr()
    return r


def _is_const(e: Expr) -> bool:
    return isinstance(unwrap(e), Const)


def regs_rw(ins: Instruction) -> Tuple[Set[int], Set[int]]:
    """Registros (aprox.) leídos y escritos por una instrucción."""
    op, A, B, C = ins.op, ins.A, ins.B, ins.C
    R: Set[int] = set()
    W: Set[int] = set()

    def rk(x):
        if x < 256:
            R.add(x)

    if op == Op.MOVE:
        R.add(B); W.add(A)
    elif op in (Op.LOADK, Op.LOADBOOL, Op.GETUPVAL, Op.GETGLOBAL, Op.NEWTABLE, Op.CLOSURE):
        W.add(A)
    elif op == Op.LOADNIL:
        W.update(range(A, B + 1))
    elif op == Op.GETTABLE:
        R.add(B); rk(C); W.add(A)
    elif op in (Op.SETGLOBAL, Op.SETUPVAL):
        R.add(A)
    elif op == Op.SETTABLE:
        R.add(A); rk(B); rk(C)
    elif op == Op.SELF:
        R.add(B); rk(C); W.update((A, A + 1))
    elif op in BIN_SYM:
        rk(B); rk(C); W.add(A)
    elif op in (Op.UNM, Op.NOT, Op.LEN):
        R.add(B); W.add(A)
    elif op == Op.CONCAT:
        R.update(range(B, C + 1)); W.add(A)
    elif op in CMP_OPS:
        rk(B); rk(C)
    elif op == Op.TEST:
        R.add(A)
    elif op == Op.TESTSET:
        R.add(B); W.add(A)
    elif op in (Op.CALL, Op.TAILCALL):
        R.update(range(A, A + (B if B else 256)))
        W.update(range(A, A + (C - 1 if C > 1 else (256 if C == 0 else 1))))
    elif op == Op.RETURN:
        R.update(range(A, A + (B - 1 if B > 1 else (256 if B == 0 else 0))))
    elif op == Op.FORLOOP and ins.ver == 0x50:
        R.update(range(A, A + 3)); W.add(A)
    elif op == Op.TFORPREP:
        R.add(A); W.update((A, A + 1))
    elif op in (Op.FORLOOP, Op.FORPREP):
        R.update(range(A, A + 4)); W.update(range(A, A + 4))
    elif op == Op.TFORLOOP and ins.ver == 0x50:
        R.update(range(A, A + 3)); W.update(range(A + 2, A + 3 + C))
    elif op == Op.TFORLOOP:
        R.update(range(A, A + 3)); W.update(range(A + 3, A + 3 + C))
    elif op == Op.SETLIST:
        R.update(range(A, A + (B + 1 if B else 256)))
    elif op == Op.VARARG:
        W.update(range(A, A + (B - 1 if B else 256)))
    return R, W


# ── Nombres heurísticos (--names) ───────────────────────────────────────────────────────────────────────────
# Medido con heuristic_harness.py sobre 102 archivos distintos con debug info (uno por grupo, sin versiones repetidas),
# 385 variables de bucle: el nombre sugerido coincide EXACTAMENTE con el original en el 45,7 % de los casos
# (IC 95 %: 41-51 %; misma familia: 2,6 %); la mejor línea base ("siempre el nombre más frecuente") da 19,0 %. Es una SUGERENCIA de legibilidad, no una recuperación.
NAMES_ACCURACY = "45,7 %"
# `for` numerico -> `i`: es una CONVENCION, no una medicion fiable (muestra pequena: 4 aciertos exactos de 15 casos,
# IC 95 % 11-52 %; el nombre real suele ser otro: seq, cnt...). Se documenta como tal.
NAMES_ACCURACY_NUM = "26,7 %"


def names_header(kv: int, num: int) -> str:
    """Cabecera (solo comentarios) que avisa de que los nombres son suposiciones, con la precision medida."""
    out = []
    if kv:
        out.append("-- [decompilador --names] %d variable(s) de `for ... in pairs/ipairs` con nombre SUGERIDO (k/i = clave/indice, "
                   "v = valor): en las pruebas (102 archivos distintos con debug, 385 casos) coinciden con el original "
                   "en el %s de las veces." % (kv, NAMES_ACCURACY))
    if num:
        out.append("-- [decompilador --names] %d variable(s) de `for` numerico llamadas `i` POR CONVENCION, no por evidencia: "
                   "el acierto medido es solo del %s (15 casos) y el nombre original suele ser otro." % (num, NAMES_ACCURACY_NUM))
    out.append("-- Son suposiciones, no los nombres originales: no dependas de ellos para entender el significado de la variable.")
    return "\n".join(out) + "\n"


def _globals_in_tree(func: LubFunction) -> Set[str]:
    """Nombres de globales leídas/escritas (GETGLOBAL/SETGLOBAL) en la función y todas sus anidadas."""
    out: Set[str] = set()
    stack = [func]
    while stack:
        f = stack.pop()
        for i, raw in enumerate(f.code):
            ins = decode_instruction(i, raw, f.lua_version)
            if ins.op in (Op.GETGLOBAL, Op.SETGLOBAL):
                c = f.constants[ins.Bx]
                if c.type == ConstType.STRING:
                    v = c.value
                    out.add(v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v))
        stack.extend(f.protos)
    return out


class FuncDecompiler:
    def __init__(self, func: LubFunction, upnames: List[str], opts: Options):
        self.f = func
        self.o = opts
        self.v50 = func.lua_version == 0x50
        self.ins: List[Instruction] = [decode_instruction(i, r, func.lua_version)
                                       for i, r in enumerate(func.code)]
        self.n = len(self.ins)
        self.upnames = list(upnames)
        self.has_debug = bool(func.locals) and not opts.ignore_debug
        self._glob: Optional[Set[str]] = None   # globales usadas (perezoso, solo con --names)

        # estado simbólico
        self.pend: Dict[int, Pending] = {}
        self.locals: Dict[int, LocalVar] = {}
        self.ghost: Dict[int, Ghost] = {}
        self.out: List[Stmt] = []
        self.root_out: Optional[List[Stmt]] = None
        self.journal: List[tuple] = []     # inserciones en medio de listas (para deshacer en restore)
        self.implicit: Optional[Tuple[LocalDecl, List[Tuple[int, str]]]] = None
        self.seq = 0
        self.multi_reg: Optional[int] = None
        self.expr_mode = 0
        self.v1_target: Optional[int] = None
        self.cur_reads: Set[int] = set()
        self.floor = 0
        self.absorbed: Set[int] = set()
        self.active_headers: Set[int] = set()
        self.ever_defined: Set[int] = set()
        self.cur_end: Optional[int] = None   # fin (pc) del bloque que se está procesando
        self.cur_join: Optional[int] = None  # pc donde confluyen las ramas del if que contiene al bloque actual
        self._join_hint: Optional[int] = None
        self.cur_pc: Optional[int] = None    # pc de la instrucción (o test) que se está procesando
        self.cond_ctx = False                # True mientras se evalúa un test condicional (2º+ de una cadena)

        self._build_debug()
        # Palabras que NO son instrucciones: los MOVE/GETUPVAL que siguen a cada CLOSURE (captura de
        # upvalues) y la palabra-datos que sigue a SETLIST con C == 0 (Lua 5.1; el nº de lote). Ningún
        # escaneo debe tratarlas como código (una palabra-datos puede decodificar a un JMP o a un test).
        self.pseudo_pcs: Set[int] = set()
        for _pc, _i in enumerate(self.ins):
            if _i.op == Op.CLOSURE and _i.Bx < len(self.f.protos):
                for _q in range(_pc + 1, min(_pc + 1 + self.f.protos[_i.Bx].num_upvalues, self.n)):
                    self.pseudo_pcs.add(_q)
            elif _i.op == Op.SETLIST and _i.C == 0 and not self.v50 and _pc + 1 < self.n:
                self.pseudo_pcs.add(_pc + 1)
        # Validación temprana: un opcode inexistente o un CLOSURE a un proto que no existe indican un
        # archivo corrupto o de otro compilador; mejor un error claro que una excepción interna.
        for _pc, _i in enumerate(self.ins):
            if _pc in self.pseudo_pcs:
                continue
            if not getattr(_i, "valid", True):
                raise Unsupported("opcode desconocido %d (0x%08X) en [%d]" % (_i.op, _i.raw, _pc))
            if _i.op == Op.CLOSURE and _i.Bx >= len(self.f.protos):
                raise Unsupported("CLOSURE en [%d] apunta a proto[%d] pero solo hay %d"
                                  % (_pc, _i.Bx, len(self.f.protos)))
        self._prescan()

    # ───────── preparación ─────────

    def _build_debug(self):
        self.decl_at: Dict[int, List[Tuple[int, str]]] = {}
        self.active: List[Tuple[int, str, int, int]] = []
        self.end_at: Dict[int, List[Tuple[int, str]]] = {}
        if not self.has_debug:
            return
        stack = []
        for lv in self.f.locals:
            while stack and stack[-1].end_pc <= lv.start_pc:
                stack.pop()
            reg = len(stack)
            stack.append(lv)
            self.active.append((reg, lv.name, lv.start_pc, lv.end_pc))
            self.decl_at.setdefault(lv.start_pc, []).append((reg, lv.name))
            if not lv.name.startswith("("):
                self.end_at.setdefault(lv.end_pc, []).append((reg, lv.name))

    def _prescan(self):
        I, n = self.ins, self.n
        labels: Set[int] = set()
        ps = self.pseudo_pcs
        for pc, ins in enumerate(I):
            if pc in ps:
                continue
            if ins.op in (Op.JMP, Op.FORPREP, Op.FORLOOP, Op.TFORPREP):
                labels.add(pc + 1 + ins.sBx)
            elif ins.op == Op.LOADBOOL and ins.C:
                labels.add(pc + 2)
        self.genfor_at: Dict[int, int] = {}
        tfor_jmps: Set[int] = set()
        for pc, ins in enumerate(I):
            if pc in ps or (pc + 1) in ps:
                continue
            if ins.op == Op.TFORLOOP and pc + 1 < n and I[pc + 1].op == Op.JMP:
                body = pc + 2 + I[pc + 1].sBx
                j = body - 1
                if 0 <= j < n and I[j].op == Op.JMP and j + 1 + I[j].sBx == pc:
                    self.genfor_at[j] = pc
                    tfor_jmps.update((pc + 1, j))
        self.fornum50: Dict[int, int] = {}
        self.hidden_regs: Set[int] = set()   # registros reservados por un bucle (limite/paso del for numerico 5.0)
        if self.v50:
            for pc, ins in enumerate(I):
                if pc in ps:
                    continue
                if ins.op == Op.SUB and pc + 1 < n and I[pc + 1].op == Op.JMP \
                        and ins.B == ins.A and ins.C == ins.A + 2:
                    F = pc + 2 + I[pc + 1].sBx
                    if 0 <= F < n and I[F].op == Op.FORLOOP and I[F].A == ins.A:
                        self.fornum50[pc] = F
                if ins.op == Op.TFORLOOP and pc + 1 < n and I[pc + 1].op == Op.JMP:
                    tfor_jmps.add(pc + 1)
        # Lua 5.0 compila  while c do B end  como:  JMP -> C; B; C: condición; JMP -> B (si verdadera)
        self.while50: Dict[int, Tuple[int, int, int]] = {}   # pc del JMP inicial -> (cuerpo, cond, último salto)
        w50_js: Set[int] = set()
        if self.v50:
            for pc, ins in enumerate(I):
                if pc in ps:
                    continue
                if ins.op == Op.JMP and ins.sBx < 0 and pc not in tfor_jmps:
                    L = pc + 1 + ins.sBx
                    h = L - 1
                    if h >= 0 and I[h].op == Op.JMP and I[h].sBx > 0:
                        c = h + 1 + I[h].sBx
                        if L < c <= pc:
                            old = self.while50.get(h)
                            self.while50[h] = (L, c, max(pc, old[2]) if old else pc)
                            w50_js.add(pc)
        self.while_at: Dict[int, int] = {}
        self.repeat_at: Dict[int, int] = {}
        for pc, ins in enumerate(I):
            if pc in ps:
                continue
            if ins.op == Op.JMP and ins.sBx < 0 and pc not in tfor_jmps and pc not in w50_js \
                    and not (pc > 0 and I[pc - 1].op in TEST_OPS and (pc - 1) not in ps):
                L = pc + 1 + ins.sBx
                self.while_at[L] = max(self.while_at.get(L, -1), pc)
        for pc, ins in enumerate(I):
            if pc in ps:
                continue
            if ins.op == Op.JMP and ins.sBx < 0 and pc not in tfor_jmps and pc not in w50_js \
                    and pc > 0 and I[pc - 1].op in TEST_OPS and (pc - 1) not in ps:
                L = pc + 1 + ins.sBx
                if self.while_at.get(L, -1) > pc:
                    continue   # salto condicional colapsado hacia la cabecera de un while
                self.repeat_at[L] = max(self.repeat_at.get(L, -1), pc)
        self.labels = labels
        self.loop_heads: Set[int] = set(self.while_at) | set(self.repeat_at) | {v[0] for v in self.while50.values()}

    # ───────── nombres ─────────

    def name_active(self, reg: int, pc: int) -> Optional[str]:
        for r, name, s, e in reversed(self.active):
            if r == reg and s <= pc < e and not name.startswith("("):
                return name
        return None

    def _is_synth(self, name: str) -> bool:
        return bool(re.match(r"^L\d+_\d+$", name)) and not any(name == a[1] for a in self.active)

    def synth(self, reg: int) -> str:
        self.o.name_counter += 1
        return "L%d_%d" % (reg, self.o.name_counter)

    def _name_is_free(self, cand: str, taken: List[str]) -> bool:
        """El nombre sugerido no puede capturar ni tapar nada: no es un local activo, ni un upvalue, ni una global
        usada en la funcion o en sus anidadas."""
        used = {lv.name for lv in self.locals.values()} | set(self.upnames) | set(taken) | {a[1] for a in self.active}
        if cand in used:
            return False
        if self._glob is None:
            self._glob = _globals_in_tree(self.f)
        return cand not in self._glob

    def _heur_numfor_name(self) -> Optional[str]:
        """--names: variable de `for i = a, b` -> `i` (convencion; precision medida baja, ver NAMES_ACCURACY_NUM)."""
        if not self.o.names or not self._name_is_free("i", []):
            return None
        self.o.names_applied += 1
        self.o.names_applied_num += 1
        return "i"

    def _heur_loop_name(self, i: int, nv: int, exprs: List[Expr], taken: List[str]) -> Optional[str]:
        """--names: nombre sugerido para la variable i de `for a, b in pairs(t)` / `ipairs(t)`.
        pairs -> k, v ; ipairs -> i, v.  Solo si el nombre NO puede capturar ni tapar nada."""
        if not self.o.names or i > 1 or not exprs:
            return None
        e = unwrap(exprs[0])
        if not (isinstance(e, Call) and e.method is None and len(e.args) == 1):
            return None
        fn = unwrap(e.fn)
        if not (isinstance(fn, Name) and fn.is_global and fn.name in ("pairs", "ipairs")):
            return None
        cand = ("i" if fn.name == "ipairs" else "k") if i == 0 else "v"
        if not self._name_is_free(cand, taken):
            return None
        self.o.names_applied += 1
        return cand

    def _name_for(self, reg: int, pc: int, names: Optional[Dict[int, str]]) -> str:
        if names and reg in names:
            return names[reg]
        if self.has_debug:
            nm = self.name_active(reg, pc + 1)
            if nm:
                return nm
        return self.synth(reg)

    def K(self, idx: int) -> Const:
        c: LubConstant = self.f.constants[idx]
        if c.type == ConstType.NIL:
            return Const("nil")
        if c.type == ConstType.BOOLEAN:
            return Const("true" if c.value else "false")
        if c.type == ConstType.NUMBER:
            return Const("num", c.value)
        return Const("str", c.value, c.raw)

    # ───────── snapshots (para intentos sobre expresiones) ─────────

    def snap(self):
        return (dict(self.pend), dict(self.locals), dict(self.ghost), len(self.out),
                self.seq, self.multi_reg, set(self.absorbed), self.o.name_counter,
                len(self.journal))

    def restore(self, s):
        self.pend, self.locals, self.ghost = dict(s[0]), dict(s[1]), dict(s[2])
        while len(self.journal) > s[8]:           # deshacer inserciones / retro-declaraciones
            ent = self.journal.pop()
            c, st = ent[1], ent[2]
            for i in range(len(c) - 1, -1, -1):
                if c[i] is st:
                    if ent[0] == "ins":
                        del c[i]
                    else:
                        c[i] = ent[3]
                        ent[4].alias = None
                    break
        del self.out[s[3]:]
        self.seq, self.multi_reg, self.absorbed, self.o.name_counter = s[4], s[5], set(s[6]), s[7]

    # ───────── emisión ─────────

    def emit(self, st: Stmt):
        if self.expr_mode:
            raise NotExpr()
        self.out.append(st)

    def emit_stmt(self, st: Stmt):
        self.flush()
        self.emit(st)

    # ───────── pendientes / locales ─────────

    def _pend_set(self, r: int, expr: Optional[Expr], pc: int, group: Optional[Group] = None,
                  defpc: Optional[int] = None):
        if r in self.pend:
            if self.expr_mode:
                raise NotExpr()
            self.flush()
        lv = self.locals.get(r)
        if lv is not None and lv.synthetic and self.has_debug and not self.expr_mode:
            del self.locals[r]   # según el debug info ese registro era un temporal ya libre
        elif lv is not None and self.expr_mode and self.v1_target != r and group is None:
            del self.locals[r]   # dentro de una condición un registro solo puede ser un temporal
        # Escritura condicional sobre un registro cuyo valor previo ya fue consumido (ghost) en un
        # bloque exterior y que se lee después de este bloque: era un local (x = e; if c then x = e2 end).
        g0 = self.ghost.get(r)
        if (g0 is not None and group is None and not self.expr_mode and r not in self.locals
                and g0.container is not self.out and self.cur_end is not None
                and self._read_before_write(r, self.cur_end)):
            self._retro(r, g0)
        elif (g0 is None and group is None and not self.expr_mode and r not in self.locals
                and r not in self.ever_defined and self.root_out is not None
                and self.out is not self.root_out and self.cur_end is not None
                and (self._read_soon(r, self.cur_end)
                     or (self.cur_join is not None and self.cur_join != self.cur_end
                         and self._read_before_write(r, self.cur_join)))):
            # Primera escritura dentro de un bloque anidado y lectura posterior fuera de él:
            # era un local implícito (luac omite su LOADNIL al inicio de la función).
            self._implicit_local(r)
        if group is None and not self.expr_mode and r not in self.locals and r not in self.pend:
            self._fill_register_gap(r)
        assign = False
        if r in self.locals and group is None:
            if self.v1_target == r:
                pass
            elif self._defer_assign(r, pc):
                assign = True
            else:
                self._assign_local(r, expr)
                return
        self.ghost.pop(r, None)
        self.ever_defined.add(r)
        p = Pending()
        p.assign = assign
        p.expr, p.pc, p.group = expr, pc, group
        p.anchor = Anchor()
        p.container = self.out
        self.out.append(p.anchor)
        self.seq += 1
        p.seq = self.seq
        self.pend[r] = p

    def _fill_register_gap(self, r: int) -> None:
        """
        luac solo escribe un valor nuevo en la cima de la pila. Si el modelo tiene vivos hasta el registro
        `top` y aparece una escritura nueva en r > top + 1, los registros intermedios estaban ocupados por
        locales que el modelo no conoce. Si en uno de ellos hay un ghost (una expresión ya consumida, p. ej.
        en una condición), era un local de un solo uso:  local x = e; if x ~= nil then ... end.
        Se declara a posteriori, igual que cuando se relee ese registro (_retro). Sin ghost, no se hace nada.
        """
        live = set(self.locals) | {k for k in self.pend if k != r}
        top = max(live) if live else -1
        # `obj:metodo(...)` con el nombre del metodo en un registro (cuando ya hay >255 constantes):
        #   LOADK R<r> 'metodo' ; SELF A B R<r>   -> luac reserva A y A+1 ANTES de cargar la clave,
        # asi que A+1 (hueco) NO es un local sino el sitio del `self`.
        skip = None
        if self.cur_pc is not None and self.cur_pc + 1 < self.n:
            nx = self.ins[self.cur_pc + 1]
            if nx.op == Op.SELF and nx.C == r and nx.A + 1 < r:
                skip = nx.A + 1
        for q in range(top + 1, r):
            if q == skip or q in self.hidden_regs:
                continue
            g = self.ghost.get(q)
            if g is None or q in self.locals or q in self.pend or getattr(g, "cond", False):
                continue
            try:
                self._retro(q, g)
            except (Unsupported, NotExpr):
                pass

    def _defer_assign(self, r: int, pc: int) -> bool:
        """x = e seguido de TEST x: puede ser el inicio de  x = e and/or e2."""
        I = self.ins
        return (not self.expr_mode and pc + 2 < self.n and I[pc + 1].op == Op.TEST
                and I[pc + 1].A == r and I[pc + 2].op == Op.JMP)

    def commit_assign(self, r: int):
        p = self.pend.pop(r)
        self.emit_stmt(Assign([Name(self.locals[r].name)], [p.expr]))

    def _assign_local(self, r: int, expr: Expr):
        if self.expr_mode:
            raise NotExpr()
        var = self.locals[r]
        self.ghost.pop(r, None)
        self.flush()
        self.emit(Assign([Name(var.name)], [expr]))

    def define(self, r: int, expr: Expr, pc: int, defpc: Optional[int] = None):
        self._pend_set(r, expr, pc, None, pc if defpc is None else defpc)

    def define_group(self, regs: List[int], expr: Expr, pc: int):
        g = Group(regs, expr, pc)
        for i, r in enumerate(regs):
            self._pend_set(r, expr if i == 0 else None, pc, g)

    def flush(self):
        if not self.pend:
            return
        if self.expr_mode:
            raise NotExpr()
        self._declare(sorted(self.pend, key=lambda r: self.pend[r].seq), None)

    def _flush_upto(self, seq: int):
        regs = [r for r, p in self.pend.items() if p.seq <= seq]
        if regs:
            if self.expr_mode:
                raise NotExpr()
            self._declare(sorted(regs, key=lambda r: self.pend[r].seq), None)

    def materialize(self, r: int):
        if self.expr_mode:
            raise NotExpr()
        p = self.pend.get(r)
        if p is None:
            return
        seq = max(self.pend[x].seq for x in (p.group.regs if p.group else [r]))
        self._flush_upto(seq)

    def _emit_at(self, stmt: Stmt, p: "Pending"):
        """Inserta stmt justo después del ancla de p (orden de definición, no de flush)."""
        if self.expr_mode:
            raise NotExpr()
        c, a = p.container, p.anchor
        for i in range(len(c) - 1, -1, -1):
            if c[i] is a:
                c.insert(i + 1, stmt)
                self.journal.append(("ins", c, stmt))
                return
        self.out.append(stmt)

    def _declare(self, regs: List[int], names: Optional[Dict[int, str]]):
        items = []
        done: Set[int] = set()
        for r in regs:
            if r in done or r not in self.pend:
                continue
            p = self.pend[r]
            if p.assign:
                self.commit_assign(r)
                continue
            if p.group is not None:
                g = p.group
                nm = [self._name_for(x, g.pc, names) for x in g.regs]
                items.append((nm, g.expr, list(g.regs), p))
                done.update(g.regs)
            else:
                items.append(([self._name_for(r, p.pc, names)], p.expr, [r], p))
                done.add(r)
        i = 0

        def is_nil(e):
            return isinstance(e, Const) and e.kind == "nil"

        stmts: List[Tuple[Stmt, "Pending"]] = []
        while i < len(items):
            nm, e, rg, pp = items[i]
            if len(nm) == 1 and is_nil(e):
                j, acc = i, []
                while j < len(items) and len(items[j][0]) == 1 and is_nil(items[j][1]):
                    acc += items[j][0]
                    j += 1
                stmts.append((LocalDecl(acc, []), pp))
                i = j
            else:
                stmts.append((LocalDecl(nm, [e]), pp))
                i += 1
        for nm, e, rg, pp in items:
            for x, name in zip(rg, nm):
                self.pend.pop(x, None)
                self.ghost.pop(x, None)
                self.locals[x] = LocalVar(name, self.out, self.has_debug and self._is_synth(name))
        for s, pp in stmts:
            self._emit_at(s, pp)

    def check_decls(self, pc: int):
        """Modo depuración: declara los locales que, según el debug info, empiezan en pc+1."""
        lst = self.decl_at.get(pc + 1)
        if not lst:
            return
        names = {r: nm for r, nm in lst if not nm.startswith("(") and r in self.pend}
        if not names:
            return
        regs = sorted(names, key=lambda r: self.pend[r].seq)
        first = self.pend[regs[0]].seq
        self._flush_upto(first - 1)
        regs = [r for r in regs if r in self.pend]
        if not regs:
            return
        # una sola sentencia "local a, b = x, y" si no hay grupos salvo el último
        entries = []
        seen: Set[int] = set()
        for r in regs:
            if r in seen:
                continue
            p = self.pend[r]
            if p.group is not None:
                entries.append(([self._name_for(x, p.group.pc, names) for x in p.group.regs],
                                p.group.expr, list(p.group.regs), p))
                seen.update(p.group.regs)
            else:
                entries.append(([names[r]], p.expr, [r], p))
                seen.add(r)
        multi_ok = all(len(e[0]) == 1 for e in entries[:-1])
        if multi_ok and len(entries) > 1:
            allnames = [n for e in entries for n in e[0]]
            self._emit_at(LocalDecl(allnames, [e[1] for e in entries]), entries[0][3])
        else:
            for nm, ex, rg, pp in entries:
                self._emit_at(LocalDecl(nm, [ex]), pp)
        for nm, ex, rg, pp in entries:
            for x, name in zip(rg, nm):
                self.pend.pop(x, None)
                self.ghost.pop(x, None)
                self.locals[x] = LocalVar(name, self.out)

    def read(self, r: int, dst: Optional[int] = None) -> Expr:
        p = self.pend.get(r)
        if p is not None:
            if p.group is not None or (dst is not None and r < dst) or self._higher_survivor(r):
                self.materialize(r)
            else:
                del self.pend[r]
                sh = Shared(p.expr)
                g = Ghost()
                g.shared, g.inner, g.anchor, g.container, g.pc = sh, p.expr, p.anchor, p.container, p.pc
                g.cond = self.cond_ctx
                self.ghost[r] = g
                return sh
        v = self.locals.get(r)
        if v is not None:
            return Name(v.name)
        g = self.ghost.get(r)
        if g is not None:
            return self._retro(r, g)
        # Registro leído sin haber sido escrito: luac omite el LOADNIL de los locales
        # declarados al inicio de la función (los registros ya empiezan en nil).
        if r in self.ever_defined:
            raise Unsupported("el registro R%d se lee fuera del alcance donde se definió" % r)
        # Si ese nil no se vuelve a necesitar (el registro se sobrescribe o no se lee más) y no estamos
        # dentro de un bucle, es el literal nil (p. ej. 'X = nil' como primera sentencia de la función,
        # cuyo LOADNIL luac omite) y no un local: declarar uno desplazaría todos los registros siguientes.
        if (self.cur_pc is not None and not self._read_before_write(r, self.cur_pc + 1)
                and not self._in_loop(self.cur_pc)):
            return Const("nil")
        if self.expr_mode or self.root_out is None:
            raise NotExpr()
        return self._implicit_local(r)

    @staticmethod
    def _relocatable(e: Expr) -> bool:
        """Expresiones que luac deja 'recolocables' (su registro destino se fija al asignarlas)."""
        if isinstance(e, (Concat, Index)):
            return True
        if isinstance(e, Bin):
            return e.op in ("+", "-", "*", "/", "%", "^")
        if isinstance(e, Un):
            return e.op in ("-", "#")
        return False

    def _in_loop(self, pc: int) -> bool:
        """¿Hay un salto hacia atrás que abarque a pc (la instrucción está dentro de un bucle)?"""
        for q in range(pc + 1, self.n):
            if q in self.pseudo_pcs:
                continue
            ins = self.ins[q]
            if ins.op in (Op.JMP, Op.FORLOOP) and ins.sBx < 0 and q + 1 + ins.sBx <= pc:
                return True
        return False

    def _implicit_local(self, r: int) -> Expr:
        """Declara al inicio de la función un local implícito (nil inicial) para el registro r."""
        if r in self.locals:                 # ya declarado: no duplicar la declaración
            return Name(self.locals[r].name)
        name = self.synth(r)
        self.locals[r] = LocalVar(name, None)
        if self.implicit is None or self.implicit[0] not in self.root_out[:1]:
            self.implicit = (LocalDecl([], []), [])
            self.root_out.insert(0, self.implicit[0])
        decl, lst = self.implicit
        lst.append((r, name))
        lst.sort()
        decl.names = [n for _, n in lst]
        return Name(name)

    def _higher_survivor(self, r: int) -> bool:
        """¿Hay un pendiente de registro mayor que esta instrucción no consume? => r es un local."""
        cr = self.cur_reads
        for q, pq in self.pend.items():
            if q > r and q not in cr and not isinstance(pq.expr, (SelfMark, SelfSel)):
                return True
        return False

    def _retro(self, r: int, g: Ghost) -> Expr:
        """Una expresión ya consumida se vuelve a leer: era una variable local."""
        if self.expr_mode:
            raise NotExpr()
        c = g.container
        idx = None
        for i in range(len(c) - 1, -1, -1):
            if c[i] is g.anchor:
                idx = i
                break
        del self.ghost[r]
        if idx is None:
            # El ancla desapareció del bloque: no se puede declarar el local donde corresponde.
            # Mejor un fallo visible (la función queda PARCIAL) que emitir un nombre inventado.
            raise Unsupported("no se encontró el punto de declaración del local R%d" % r)
        name = self._name_for(r, g.pc, None)
        g.shared.alias = name
        decl = LocalDecl([name], [g.inner])
        self.journal.append(("retro", c, decl, g.anchor, g.shared))
        c[idx] = decl
        self.locals[r] = LocalVar(name, c)
        return Name(name)

    def rk(self, x: int, dst: Optional[int] = None) -> Expr:
        return self.K(x - 256) if x >= 256 else self.read(x, dst)

    # ───────── bloques ─────────

    def block(self, start: int, end: int, ctx: Ctx, root: bool = False) -> List[Stmt]:
        saved = self.out
        saved_end = self.cur_end
        saved_join = self.cur_join
        saved_pc = self.cur_pc
        out: List[Stmt] = []
        self.out = out
        self.cur_end = end
        self.cur_join = self._join_hint if self._join_hint is not None else end
        self._join_hint = None
        if root:
            self.root_out = out
        pc = start
        try:
            while pc < end:
                pc = self.step(pc, end, ctx)
            if pc > end:
                raise Unsupported("el bloque se pasa de su límite (%d > %d)" % (pc, end))
            self.flush()
        finally:
            self.out = saved
            self.cur_end = saved_end
            self.cur_join = saved_join
            self.cur_pc = saved_pc
        for r in [r for r, v in self.locals.items() if v.owner is out]:
            del self.locals[r]
        for r in [r for r, g in self.ghost.items() if g.container is out]:
            del self.ghost[r]
        return [s for s in out if not isinstance(s, Anchor)]

    def run_expr(self, start: int, end: int):
        self.expr_mode += 1
        try:
            pc = start
            while pc < end:
                pc = self.step(pc, end, Ctx())
            if pc != end:
                raise NotExpr()
        except Unsupported:
            raise NotExpr()   # algo que no es una expresión pura: el intento se descarta
        finally:
            self.expr_mode -= 1

    def step(self, pc: int, end: int, ctx: Ctx) -> int:
        self.cur_pc = pc
        if pc in self.labels and pc not in self.absorbed:
            if self.expr_mode:
                raise NotExpr()
            self.flush()
        if pc not in self.active_headers:
            if pc in self.repeat_at and not self.expr_mode:
                return self.do_repeat(pc, end, ctx)
            if pc in self.while_at and not self.expr_mode:
                return self.do_while(pc, end, ctx)
        ins = self.ins[pc]
        if self.has_debug and pc in self.end_at and not self.expr_mode:
            for reg, name in self.end_at[pc]:       # el local sale de ámbito: el registro queda libre
                v = self.locals.get(reg)
                if v is not None and v.name == name:
                    del self.locals[reg]
        self.cur_reads = regs_rw(ins)[0]
        nxt = self.dispatch(pc, ins, end, ctx)
        if self.has_debug and not self.expr_mode:
            self.check_decls(nxt - 1)
        return nxt

    # ───────── despacho de instrucciones ─────────

    def dispatch(self, pc: int, ins: Instruction, end: int, ctx: Ctx) -> int:
        op, A, B, C = ins.op, ins.A, ins.B, ins.C
        if op in (Op.SETGLOBAL, Op.SETUPVAL, Op.MOVE) and self.try_multi_assign(pc, ins) is not None:
            return self._multi_next
        if op == Op.MOVE:
            # luac escribe el resultado de una expresión 'recolocable' (concat, aritmética, indexación)
            # directamente en el registro del local destino; un 'OP Rtemp; MOVE Rlocal Rtemp' solo sale
            # si Rtemp era a su vez una variable local (local t = a .. b; v = t).
            pb = self.pend.get(B)
            if (pb is not None and pb.group is None and not self.expr_mode and B > A
                    and A in self.locals and B not in self.locals and self._relocatable(pb.expr)):
                self.materialize(B)
            self.define(A, self.read(B, A), pc)
        elif op == Op.LOADK:
            self.define(A, self.K(ins.Bx), pc)
        elif op == Op.LOADBOOL:
            if C:
                raise Unsupported("LOADBOOL con salto fuera de un patrón conocido")
            self.define(A, Const("true" if B else "false"), pc)
        elif op == Op.LOADNIL:
            for r in range(A, B + 1):
                self.define(r, Const("nil"), pc)
        elif op == Op.GETUPVAL:
            self.define(A, Name(self.upnames[B] if B < len(self.upnames) else "U%d" % B), pc)
        elif op == Op.GETGLOBAL:
            k = self.K(ins.Bx)
            self.define(A, Name(k.value, True), pc)
        elif op == Op.GETTABLE:
            obj = self.read(B, A)
            self.define(A, Index(obj, self.rk(C, A)), pc)
        elif op == Op.SETGLOBAL:
            val = self.read(A)
            self.emit_stmt(Assign([Name(self.K(ins.Bx).value, True)], [val]))
        elif op == Op.SETUPVAL:
            val = self.read(A)
            self.emit_stmt(Assign([Name(self.upnames[B] if B < len(self.upnames) else "U%d" % B)], [val]))
        elif op == Op.SETTABLE:
            return self.op_settable(pc, ins)
        elif op == Op.NEWTABLE:
            # NEWTABLE siempre escribe en el registro libre de la cima de la pila: cualquier
            # local que quede ahí es un temporal obsoleto
            old_local = self.locals.get(A)
            if old_local is not None and not self.expr_mode:
                self._close_dead_local_scope(A, old_local)
            self.locals.pop(A, None)
            # Lua 5.0: el tamaño hash solo cuenta los campos con nombre, no los [expr] = v
            te = TableExpr(fb2int(B), (1 << 30) if self.v50 else fb2int(C))
            if self.v50 and C == 0:
                te.named_left = 0
            self.define(A, te, pc)
        elif op == Op.SELF:
            obj = self.read(B, A)
            key = self.rk(C, A)
            self.locals.pop(A, None)          # SELF solo prepara una llamada: A y A+1 son temporales
            self.locals.pop(A + 1, None)
            self.define(A, SelfSel(obj, key), pc)
            self.define(A + 1, SelfMark(obj), pc)
        elif op == Op.SUB and self.v50 and pc in self.fornum50:
            return self.do_numfor50(pc, end, ctx)
        elif op == Op.TFORPREP:
            return self.do_genfor50(pc, end, ctx)
        elif op in BIN_SYM:
            l = self.rk(B, A)
            r = self.rk(C, A)
            self.define(A, Bin(BIN_SYM[op], l, r), pc)
        elif op == Op.UNM:
            self.define(A, Un("-", self.read(B, A)), pc)
        elif op == Op.NOT:
            self.define(A, neg(self.read(B, A)), pc)
        elif op == Op.LEN:
            self.define(A, Un("#", self.read(B, A)), pc)
        elif op == Op.CONCAT:
            parts = [self.read(r, A) for r in range(B, C + 1)]
            flat: List[Expr] = []
            for p in parts:
                flat.append(p)
            self.define(A, Concat(flat), pc)
        elif op == Op.JMP:
            return self.op_jmp(pc, ins, end, ctx)
        elif op in TEST_OPS:
            return self.do_test(pc, end, ctx)
        elif op in (Op.CALL, Op.TAILCALL):
            return self.op_call(pc, ins)
        elif op == Op.RETURN:
            return self.op_return(pc, ins)
        elif op == Op.CLOSURE:
            return self.op_closure(pc, ins)
        elif op == Op.VARARG:
            v = Vararg()
            if B == 0:
                v.open = True
                self.define(A, v, pc)
                self.multi_reg = A
            elif B == 2:
                self.define(A, v, pc)
            else:
                self.define_group(list(range(A, A + B - 1)), v, pc)
        elif op == Op.SETLIST:
            return self.op_setlist(pc, ins)
        elif op == Op.FORPREP:
            return self.do_numfor(pc, end, ctx)
        elif op == Op.CLOSE:
            pass
        else:
            raise Unsupported("instrucción %s fuera de una estructura reconocida" % op.name)
        return pc + 1

    # ───────── asignación múltiple ─────────

    def _store_target(self, ins: Instruction, vreg: int) -> Optional[Expr]:
        if ins.op == Op.SETGLOBAL and ins.A == vreg:
            return Name(self.K(ins.Bx).value, True)
        if ins.op == Op.SETUPVAL and ins.A == vreg:
            return Name(self.upnames[ins.B] if ins.B < len(self.upnames) else "U%d" % ins.B)
        if ins.op == Op.MOVE and ins.B == vreg and ins.A in self.locals and ins.A not in self.pend:
            return Name(self.locals[ins.A].name)
        return None

    def try_multi_assign(self, pc: int, ins: Instruction) -> Optional[int]:
        """a, b = f()  /  a, b = b, a  (los stores van en orden inverso a los registros)"""
        if self.expr_mode:
            return None
        v = ins.B if ins.op == Op.MOVE else ins.A
        p = self.pend.get(v)
        if p is None:
            return None
        if p.group is not None:
            g = p.group
            if v != g.regs[-1] or len(g.regs) < 2:
                return None
            regs, grp = list(reversed(g.regs)), True
        else:
            regs, r, grp = [v], v - 1, False
            while r in self.pend and self.pend[r].group is None:
                regs.append(r)
                r -= 1
            if len(regs) < 2:
                return None
        targets: List[Expr] = []
        for j, r in enumerate(regs):
            if pc + j >= self.n:
                break
            t = self._store_target(self.ins[pc + j], r)
            if t is None:
                break
            targets.append(t)
        k = len(targets)
        if (grp and k != len(regs)) or k < 2:
            return None
        regs = regs[:k]
        targets.reverse()
        asc = list(reversed(regs))
        if grp:
            exprs = [p.group.expr]
            for r in p.group.regs:
                del self.pend[r]
        else:
            exprs = [self.read(r) for r in asc]
        self.emit_stmt(Assign(targets, exprs))
        self._multi_next = pc + k
        return pc + k

    # ───────── tablas ─────────

    def op_settable(self, pc: int, ins: Instruction) -> int:
        A, B, C = ins.A, ins.B, ins.C
        p = self.pend.get(A)
        if p is not None and p.group is None and isinstance(p.expr, TableExpr):
            te = p.expr
            if (te.hash_left > 0 and (not self.expr_mode or p.seq >= self.floor)
                    and not (te.named_left <= 0 and self._key_is_name(B))):
                key = self.rk(B, A)
                val = self.rk(C, A)
                te.items.append((pc, key, val))
                te.hash_left -= 1
                p.pc = pc
                return pc + 1
            if not self.expr_mode:
                self.materialize(A)  # constructor ya completo: es una variable
        elif p is not None and isinstance(p.expr, FuncExpr) and not self.expr_mode:
            self.materialize(A)
        obj = self.read(A)
        key = self.rk(B, A)                       # registro < objeto => es una variable, no un temporal
        val = self.rk(C, max(A, B if B < 256 else 0))
        self.emit_stmt(Assign([Index(obj, key)], [val]))
        return pc + 1

    def _close_dead_local_scope(self, A: int, old) -> bool:
        """
        Un NEWTABLE sobre el registro de un local ya declarado significa que ese local salió de alcance
        (luac solo reutiliza el registro de la cima de la pila). Se envuelve su región en `do ... end`:
        mismo bytecode al recompilar, y sin acumular locales (Lua admite como máximo 200 por función).
        Solo se hace si A es de verdad la cima: sin locales vivos por encima ni temporales pendientes por debajo.
        """
        out = self.out
        if old.owner is not out:
            return False
        if any(r > A for r in self.locals) or any(r < A for r in self.pend):
            return False
        idx = None
        for i in range(len(out) - 1, -1, -1):
            st = out[i]
            if isinstance(st, LocalDecl) and st.names == [old.name]:
                idx = i
                break
        if idx is None:
            return False
        body = out[idx:]
        out[idx:] = [DoBlock(body)]
        for g in self.ghost.values():          # los anclajes movidos ahora viven en el cuerpo del do
            if g.container is out and any(x is g.anchor for x in body):
                g.container = body
        return True

    def _key_is_name(self, x: int) -> bool:
        """¿La clave del SETTABLE es una constante string que se escribiría como `nombre = v`?"""
        if x >= 256:
            k = unwrap(self.K(x - 256))
        else:
            pb = self.pend.get(x)
            if pb is None or pb.group is not None:
                return False
            k = unwrap(pb.expr)
        return (isinstance(k, Const) and k.kind == "str" and isinstance(k.value, str) and is_ident(k.value)
                and (k.raw is None or k.raw.decode("latin-1") == k.value))

    def op_setlist(self, pc: int, ins: Instruction) -> int:
        A, B, C = ins.A, ins.B, ins.C
        nxt = pc + 1
        if C == 0:
            nxt = pc + 2  # la palabra siguiente es el número de lote
        p = self.pend.get(A)
        if p is None or p.group is not None or not isinstance(p.expr, TableExpr):
            raise Unsupported("SETLIST sobre algo que no es un constructor pendiente")
        if self.expr_mode and p.seq < self.floor:
            raise NotExpr()
        te = p.expr
        if B == 0:
            if self.multi_reg is None:
                raise Unsupported("SETLIST con B=0 sin valor múltiple previo")
            last = self.multi_reg
            self.multi_reg = None
        else:
            last = A + B
        for r in range(A + 1, last + 1):
            pr = self.pend.get(r)
            order = pr.pc if pr is not None else pc
            te.items.append((order, None, self.read(r, A)))
            te.array_left -= 1
        p.pc = pc
        return nxt

    # ───────── llamadas / retorno / closures ─────────

    def op_call(self, pc: int, ins: Instruction) -> int:
        A, B, C = ins.A, ins.B, ins.C
        tail = ins.op == Op.TAILCALL
        fn = self.read(A)
        first = A + 1
        method = None
        uf = unwrap(fn)
        if isinstance(uf, SelfSel):
            mk = self.pend.get(A + 1)
            if mk is None or not isinstance(mk.expr, SelfMark):
                raise Unsupported("llamada a método sin marca SELF")
            del self.pend[A + 1]
            first = A + 2
            k = unwrap(uf.key)
            if isinstance(k, Const) and k.kind == "str" and isinstance(k.value, str) and is_ident(k.value):
                method = k.value
                fn = uf.obj
            else:
                fn = Index(uf.obj, uf.key)
                first = A + 1
                self.pend[A + 1] = mk
        if B == 0:
            if self.multi_reg is None:
                raise Unsupported("CALL con B=0 sin valor múltiple previo")
            last = self.multi_reg
            self.multi_reg = None
        else:
            last = A + B - 1
        args = [self.read(r, A) for r in range(first, last + 1)]
        call = Call(fn, args, method)
        if tail:
            self.emit_stmt(Return([call]))
            call.open = True
            nxt = pc + 1
            if nxt < self.n and self.ins[nxt].op == Op.RETURN:
                nxt += 1
            return nxt
        if C == 1:
            self.emit_stmt(CallStmt(call))
        elif C == 0:
            call.open = True
            self.define(A, call, pc)
            self.multi_reg = A
        elif C == 2:
            self.define(A, call, pc)
        else:
            self.define_group(list(range(A, A + C - 1)), call, pc)
        return pc + 1

    def op_return(self, pc: int, ins: Instruction) -> int:
        A, B = ins.A, ins.B
        if B == 1:
            if pc == self.n - 1:
                return pc + 1  # return implícito al final de la función
            self.emit_stmt(Return([]))
            return pc + 1
        if B == 0:
            if self.multi_reg is None:
                raise Unsupported("RETURN con B=0 sin valor múltiple previo")
            last = self.multi_reg
            self.multi_reg = None
        else:
            last = A + B - 2
        vals = [self.read(r) for r in range(A, last + 1)]
        self.emit_stmt(Return(vals))
        return pc + 1

    def capture_name(self, r: int) -> str:
        if r in self.pend:
            self.materialize(r)
        v = self.locals.get(r)
        if v is not None:
            return v.name
        g = self.ghost.get(r)
        if g is not None:
            return self._retro(r, g).name  # type: ignore[attr-defined]
        # Local nunca escrito (luac omite su LOADNIL al inicio de la funcion) capturado por un
        # closure: se declara como local implicito en vez de inventar un nombre `R<n>` (que seria
        # una global distinta al recompilar).
        if r not in self.ever_defined and not self.expr_mode and self.root_out is not None:
            return self._implicit_local(r).name  # type: ignore[attr-defined]
        return "R%d" % r

    def op_closure(self, pc: int, ins: Instruction) -> int:
        A = ins.A
        child = self.f.protos[ins.Bx]
        nups = child.num_upvalues
        pseudo = self.ins[pc + 1: pc + 1 + nups]
        if len(pseudo) != nups:
            raise Unsupported("CLOSURE truncado")
        selfcap = False
        names: List[Optional[str]] = []
        for p in pseudo:
            if p.op == Op.MOVE:
                if p.B == A and A not in self.locals and A not in self.pend:
                    selfcap = True
                    names.append(None)
                else:
                    names.append(self.capture_name(p.B))
            elif p.op == Op.GETUPVAL:
                names.append(self.upnames[p.B] if p.B < len(self.upnames) else "U%d" % p.B)
            else:
                raise Unsupported("pseudo-instrucción de CLOSURE inesperada")
        nxt = pc + 1 + nups
        if selfcap:
            if self.expr_mode:
                raise NotExpr()
            self.flush()
            name = (self.name_active(A, pc) if self.has_debug else None) or self.synth(A)
            if self.has_debug and not self.name_active(A, pc):
                name = self.name_active(A, pc + 1) or name
            self.locals[A] = LocalVar(name, self.out)
            self.ever_defined.add(A)
            names = [name if n is None else n for n in names]
            fe = make_func(child, names, self.o)
            self.emit(LocalFunc(name, fe))
            return nxt
        fe = make_func(child, names, self.o)  # type: ignore[arg-type]
        self.define(A, fe, nxt - 1)
        return nxt

    # ───────── saltos / break ─────────

    def op_jmp(self, pc: int, ins: Instruction, end: int, ctx: Ctx) -> int:
        target = pc + 1 + ins.sBx
        if pc in self.while50:
            return self.do_while50(pc, end, ctx)
        if pc in self.genfor_at:
            return self.do_genfor(pc, self.genfor_at[pc], end, ctx)
        if target == pc + 1:
            return pc + 1
        if (ctx.loop_exit is not None and target == ctx.loop_exit) or target in ctx.break_alt:
            self.emit_stmt(Break())
            return pc + 1
        raise Unsupported("JMP a [%d] no reconocido (goto/continue)" % target)

    # ───────── condiciones ─────────

    def _is_expr_op(self, ins: Instruction) -> bool:
        if ins.op in _EXPR_OPS:
            return True
        if ins.op == Op.LOADBOOL:
            return ins.C == 0
        if ins.op in (Op.CALL,):
            return ins.C != 1
        return False

    def gather_pairs(self, pc: int) -> List[Pair]:
        I, n = self.ins, self.n
        pairs: List[Pair] = []
        pos, seg = pc, pc
        while pos + 1 < n and I[pos].op in TEST_OPS and I[pos + 1].op == Op.JMP:
            j = pos + 1
            pairs.append(Pair(pos, j, j + 1 + I[j].sBx, seg))
            if I[j].sBx == 0:
                break        # `if c then end` (JMP +0): ambos caminos coinciden; un test siguiente es otra sentencia
            seg = pos + 2
            q = pos + 2
            while q < n and self._is_expr_op(I[q]):
                q += 1
            if q < n and I[q].op in TEST_OPS \
                    and not any(p in self.loop_heads for p in range(pos + 2, q + 1)):
                pos = q          # (un segmento que empieza en una cabecera de bucle no es parte de la condición)
            else:
                break
        return pairs

    def fall_expr(self, ins: Instruction) -> Expr:
        """Condición que se cumple cuando la ejecución cae a través del test."""
        op, A, B, C = ins.op, ins.A, ins.B, ins.C
        if op == Op.TEST:
            e = self.read(A)
            return e if C == 0 else neg(e)
        if op in CMP_OPS:
            # luac evalúa el operando izquierdo (B) antes que el derecho (C) y nunca intercambia los
            # operandos de EQ: con EQ y B > C, si ambos son temporales pendientes, el valor de C ya
            # existía antes de empezar la comparación => era una variable local (local x = f(); if K == x).
            if (op == Op.EQ and B < 256 and C < 256 and B > C and not self.expr_mode
                    and B in self.pend and C in self.pend and C not in self.locals):
                self.materialize(C)
            l = self.rk(B)
            r = self.rk(C)
            sym = {Op.EQ: "==", Op.LT: "<", Op.LE: "<="}[op]
            if op != Op.EQ and ((_is_const(l) and not _is_const(r)) or
                                (B < 256 and C < 256 and C < B)):
                l, r = r, l
                sym = {"<": ">", "<=": ">="}[sym]
            e = Bin(sym, l, r)
            if A == 0:
                return e
            if sym in ("==",):
                return Bin("~=", l, r)
            return Un("not", e)
        raise Unsupported("TESTSET dentro de una condición")

    def _rw_scan(self, pc: int) -> Tuple[Set[int], Set[int]]:
        """regs_rw para un barrido lineal: el `for ... in` (TFORLOOP) escribe sus variables al FINAL del
        bucle, pero en el codigo las lee el cuerpo, que va antes. Se las atribuye al salto inicial
        (JMP en 5.1, TFORPREP en 5.0) para que un barrido lineal no vea una lectura sin escritura previa."""
        R, W = regs_rw(self.ins[pc])
        ins = self.ins[pc]
        t = None
        if pc in self.genfor_at:
            t = self.genfor_at[pc]
        elif ins.op == Op.TFORPREP:
            t = pc + 1 + ins.sBx
        if t is not None and 0 <= t < self.n and self.ins[t].op == Op.TFORLOOP:
            W = set(W) | regs_rw(self.ins[t])[1]
        return R, W

    def _read_soon(self, r: int, start: int, limit: int = 6) -> bool:
        """¿Se lee r en las próximas instrucciones, sin escrituras ni saltos de por medio?"""
        stop = (Op.JMP, Op.RETURN, Op.TAILCALL, Op.FORLOOP, Op.FORPREP, Op.TFORLOOP)
        for pc in range(start, min(self.n, start + limit)):
            if pc in self.pseudo_pcs:
                continue
            R, W = self._rw_scan(pc)
            if r in R:
                return True
            if r in W or self.ins[pc].op in stop:
                return False
        return False

    def _read_before_write(self, r: int, start: int) -> bool:
        for pc in range(start, self.n):
            if pc in self.pseudo_pcs:
                continue
            R, W = self._rw_scan(pc)
            if r in R:
                return True
            if r in W:
                return False
        return False

    def chain_valid(self, pairs: List[Pair], sinks: Dict[int, str]) -> bool:
        m = len(pairs) - 1
        starts = {pairs[j].seg_start: j for j in range(1, len(pairs))}
        for k, p in enumerate(pairs):
            if k == m:
                if p.J not in sinks:
                    return False
            elif p.J not in sinks and not (p.J in starts and starts[p.J] > k):
                return False
        return True

    def _operand_regs(self, ins: Instruction) -> List[int]:
        if ins.op == Op.TEST:
            return [ins.A]
        if ins.op in CMP_OPS:
            return [x for x in (ins.B, ins.C) if x < 256]
        return []

    def read_later_ok(self, pairs: List[Pair]) -> bool:
        """Un pair k>=1 solo se une a la condición si sus temporales no se vuelven a leer."""
        for k in range(1, len(pairs)):
            p = pairs[k]
            for r in self._operand_regs(self.ins[p.t]):
                defined = any(
                    r in regs_rw(self.ins[q])[1] for q in range(p.seg_start, p.t)
                )
                if defined and self._read_before_write(r, p.jmp + 1):
                    return False
        return True

    def build_chain(self, pairs: List[Pair], sinks: Dict[int, str], fall_last: str,
                    tail: Optional[Tuple[int, int, int]] = None):
        s = self.snap()
        try:
            # Un valor pendiente que el primer test consume y que un test POSTERIOR vuelve a leer (sin reescribirlo
            # antes) se usa dos veces: es un local (`local i = Q[a]; if i ~= nil and T[i] ~= nil ...`). Hay que
            # declararlo ahora: dentro de la evaluacion de la condicion (modo expresion) ya no se puede.
            if len(pairs) > 1 and not self.expr_mode:
                first = set(self._operand_regs(self.ins[pairs[0].t]))
                written: Set[int] = set()
                exposed: Set[int] = set()
                for q in range(pairs[1].seg_start, pairs[-1].t + 1):
                    R, W = regs_rw(self.ins[q])
                    exposed |= {r for r in R if r not in written}
                    written |= set(W)
                if tail is not None:
                    exposed |= {r for r in range(tail[0], tail[1]) for r in regs_rw(self.ins[r])[0] if r not in written}
                for r in sorted(first & exposed):
                    if r in self.pend and r not in self.locals:
                        self.materialize(r)
            fs: List[Expr] = []
            for k, p in enumerate(pairs):
                if k > 0:
                    before = set(self.pend)
                    self.absorbed.add(p.seg_start)
                    self.cond_ctx = True
                    try:
                        self.run_expr(p.seg_start, p.t)
                        self.cur_reads = regs_rw(self.ins[p.t])[0]
                        f = self.fall_expr(self.ins[p.t])
                    finally:
                        self.cond_ctx = False
                    if not set(self.pend) <= before:
                        raise NotExpr()
                else:
                    self.cur_reads = regs_rw(self.ins[p.t])[0]
                    f = self.fall_expr(self.ins[p.t])
                fs.append(f)
            if tail is not None:
                Bm, q, A = tail
                before = set(self.pend)
                old_floor, self.floor = self.floor, self.seq + 1
                self.v1_target = A
                self.cond_ctx = True
                try:
                    self.run_expr(Bm, q)
                finally:
                    self.cond_ctx = False
                    self.floor = old_floor
                    self.v1_target = None
                if set(self.pend) - {A} != before - {A} or A not in self.pend \
                        or self.pend[A].group is not None or self.pend[A].pc < Bm:
                    raise NotExpr()
                X = self.pend.pop(A).expr
                return self.eval_dag(fs, pairs, sinks, X, True)
            return self.eval_dag(fs, pairs, sinks, fall_last)
        except NotExpr:
            self.restore(s)
            return None

    def eval_dag(self, fs, pairs, sinks, fall_last, value_mode=False):
        comb = _combine_value if value_mode else _combine
        m = len(pairs) - 1
        starts = {pairs[j].seg_start: j for j in range(1, len(pairs))}
        memo: Dict[int, Any] = {}

        def node(k):
            if k in memo:
                return memo[k]
            p = pairs[k]
            if k < m:
                fall = node(k + 1)
            else:
                fall = fall_last if isinstance(fall_last, Expr) else (fall_last == "T")
            if p.J in sinks:
                jump = sinks[p.J] == "T"
            else:
                jump = node(starts[p.J])
            e = comb(fs[k], fall, jump)
            memo[k] = e
            return e

        res = node(0)
        if res is True:
            return Const("true")
        if res is False:
            return Const("false")
        return res

    def _chain_leaks_local(self, p: "Pair", Bm: int) -> bool:
        """
        Un test que NO es el primero de una cadena `and`/`or` compara un temporal calculado en su
        segmento (p. ej. GETTABLE R3 ... ; EQ R3 nil). En una condicion real ese temporal se libera y
        el cuerpo reutiliza ese mismo registro. Si la primera instruccion del cuerpo escribe en un
        registro MAYOR, el temporal seguia vivo: era un `local` declarado en un `if` anidado
            if s ~= nil then local ap = s.X; if ap ~= nil then ... end end
        y no una cadena `s ~= nil and s.X ~= nil`.
        """
        I, n = self.ins, self.n
        if Bm >= n or Bm in self.pseudo_pcs:
            return False
        regs = [r for r in self._operand_regs(I[p.t])
                if any(r in regs_rw(I[q])[1] for q in range(p.seg_start, p.t))]
        if not regs:
            return False
        W = regs_rw(I[Bm])[1]
        if not W or I[Bm].op in (Op.LOADNIL,):
            return False
        return min(W) > max(regs)

    def parse_cond_chain(self, pc: int, back: bool = False, allow_empty: bool = False) -> Optional[Chain]:
        """back=True: condición de un while de Lua 5.0 (el salto hacia atrás es el camino verdadero).
        allow_empty=True: admite un `if` de cuerpo vacío (el JMP salta a la instrucción siguiente, Jm == Bm)."""
        pairs = self.gather_pairs(pc)
        for m in range(len(pairs) - 1, -1, -1):
            sub = pairs[: m + 1]
            Bm, Jm = sub[-1].jmp + 1, sub[-1].J
            if m >= 1 and not back and self._chain_leaks_local(sub[-1], Bm):
                continue   # el 2º test guarda un local vivo: `if a then local x = e; if x ~= nil ...`
            if Jm == Bm:
                if not allow_empty or back:
                    continue
                # Cuerpo vacío: sea cual sea el resultado, la ejecución sigue en Bm. Solo importa el orden de
                # evaluación en cortocircuito: todos los saltos van a Bm y se tratan como "falso" (cadena `and`).
                sinks = {Jm: "F"}
                if not self.chain_valid(sub, sinks) or not self.read_later_ok(sub):
                    continue
                cond = self.build_chain(sub, sinks, "T")
                if cond is None:
                    continue
                return Chain(cond, Bm, Jm, sub[-1].t)
            sinks = {Jm: "T", Bm: "F"} if back else {Jm: "F", Bm: "T"}
            if back:
                # luac colapsa la salida del bucle hacia el destino final de los JMP que la siguen
                for alt in self._exit_alts(Bm, Ctx()):
                    sinks.setdefault(alt, "F")
            if not self.chain_valid(sub, sinks) or not self.read_later_ok(sub):
                continue
            cond = self.build_chain(sub, sinks, "F" if back else "T")
            if cond is None:
                continue
            return Chain(cond, Bm, Jm, sub[-1].t)
        return None

    def do_test(self, pc: int, end: int, ctx: Ctx) -> int:
        r = self.try_value_bool(pc)
        if r is not None:
            return r
        if self.ins[pc].op in (Op.TEST, Op.TESTSET):
            r = self.try_value_andor(pc, end)
            if r is not None:
                return r
        if self.ins[pc].op in CMP_OPS + (Op.TEST,):
            r = self.try_value_ternary(pc, end)
            if r is not None:
                return r
        if self.ins[pc].op in (Op.TEST, Op.TESTSET):
            p = self.pend.get(self.ins[pc].A) if self.ins[pc].op == Op.TEST else None
            if p is not None and p.assign:
                self.commit_assign(self.ins[pc].A)   # no era x = a and b: es una asignación normal
        return self.do_cond(pc, end, ctx)

    def try_value_bool(self, pc: int) -> Optional[int]:
        """
        x = a == b            (EQ/LT/LE + JMP + LOADBOOL 0 1 + LOADBOOL 1 0)
        x = a <= b or c       (idem, con una cola de valor + JMP antes de los LOADBOOL)
        """
        I = self.ins
        pairs = self.gather_pairs(pc)
        for m in range(len(pairs) - 1, -1, -1):
            sub = pairs[: m + 1]
            if any(I[p.t].op not in CMP_OPS + (Op.TEST,) for p in sub):
                continue
            Bm = sub[-1].jmp + 1
            if Bm + 1 >= self.n:
                continue
            a, b = I[Bm], I[Bm + 1]
            tail = None
            if (a.op == Op.LOADBOOL and a.B == 0 and a.C == 1 and
                    b.op == Op.LOADBOOL and b.A == a.A and b.B == 1 and b.C == 0 and
                    sub[-1].J == Bm + 1):
                sinks = {Bm: "F", Bm + 1: "T"}
                reg, last_abs = a.A, Bm + 2
            else:
                q = Bm
                while q < self.n and self._is_expr_op(I[q]):
                    q += 1
                if not (q > Bm and q + 2 < self.n and I[q].op == Op.JMP and I[q].sBx == 2
                        and I[q + 1].op == Op.LOADBOOL and I[q + 1].B == 0 and I[q + 1].C == 1
                        and I[q + 2].op == Op.LOADBOOL and I[q + 2].A == I[q + 1].A
                        and I[q + 2].B == 1 and I[q + 2].C == 0):
                    continue
                reg = I[q + 1].A
                sinks = {q + 1: "F", q + 2: "T"}
                if sub[-1].J not in sinks:
                    continue
                tail = (Bm, q, reg)
                last_abs = q + 3
            if not self.chain_valid(sub, sinks) or not self.read_later_ok(sub):
                continue
            expr = self.build_chain(sub, sinks, "F", tail)
            if expr is None:
                continue
            self.absorbed.update(range(Bm, last_abs + 1))
            self.absorbed.update(sinks)
            self.define(reg, expr, last_abs - 1)
            return last_abs
        return None

    def _vcombine(self, f: Expr, a: Expr, b: Expr) -> Expr:
        """Valor de (f ? a : b) con semántica de valores Lua; solo formas exactas."""
        if isinstance(a, Bin) and a.r is b:
            if a.op == "and":
                return Bin("and", Bin("or", neg(f), a.l), b)
            if a.op == "or":
                return Bin("or", Bin("and", f, a.l), b)
        if isinstance(b, Bin) and b.r is a and b.op == "and":
            return Bin("and", Bin("or", f, b.l), a)
        raise NotExpr()

    def try_value_ternary(self, pc: int, end: int) -> Optional[int]:
        """
        x = c and V1 or V2   con la condicion c en OTROS registros que el resultado:
            <c>  JMP -> F            (c = comparacion/TEST, posiblemente una cadena `and`)
            <V1 -> R>                (valor si c)
            TEST R 1 ; JMP -> L      (si V1 es verdadero termina; es el `and ... or`)   [o TESTSET R B 1 con V1 = B]
        F:  <V2 -> R>
        L:
        Si V1 puede ser falso/nil el bytecode ya lo contempla (el TEST), asi que `c and V1 or V2` reproduce
        exactamente el mismo comportamiento y el mismo bytecode.
        """
        if self.expr_mode:
            return None
        I, n = self.ins, self.n
        pairs = self.gather_pairs(pc)
        for m in range(len(pairs) - 1, 0, -1):
            p, sub = pairs[m], pairs[:m]
            ti = I[p.t]
            if ti.op not in (Op.TEST, Op.TESTSET) or ti.C != 1:
                continue
            R, q = ti.A, p.t
            B, F, L = sub[-1].jmp + 1, sub[-1].J, p.J
            if F != q + 2 or not (F < L <= min(end, n)) or R in self.locals:
                continue
            if ti.op == Op.TEST and q <= B:
                continue
            sinks = {F: "F", B: "T"}
            if not self.chain_valid(sub, sinks) or not self.read_later_ok(sub):
                continue
            s = self.snap()
            try:
                cond = self.build_chain(sub, sinks, "T")
                if cond is None:
                    raise NotExpr()
                self.absorbed.add(F); self.absorbed.add(L)
                old_floor, self.floor = self.floor, self.seq + 1
                self.v1_target = R
                try:
                    vals: List[Expr] = []
                    if ti.op == Op.TESTSET:
                        before = set(self.pend)
                        self.run_expr(B, q)
                        if self.pend.keys() != before:
                            raise NotExpr()
                        self.cur_reads = {ti.B}
                        vals.append(self.read(ti.B, R))
                    for a2, b2, first in ((B, q, True), (F, L, False)):
                        if ti.op == Op.TESTSET and first:
                            continue
                        before = set(self.pend)
                        self.run_expr(a2, b2)
                        pn = self.pend.get(R)
                        if pn is None or pn.group is not None or pn.pc < a2 or set(self.pend) - {R} != before - {R}:
                            raise NotExpr()
                        vals.append(self.pend.pop(R).expr)
                finally:
                    self.floor = old_floor
                    self.v1_target = None
                merged = Bin("or", Bin("and", cond, vals[0]), vals[1])
            except (NotExpr, Unsupported):
                self.restore(s)
                continue
            self.define(R, merged, L - 1)
            return L
        return None

    def try_value_andor(self, pc: int, end: int) -> Optional[int]:
        """
        x = a or b / a and b / a and b or c / a = a or b or c ...
        Cadena de TEST/TESTSET cuyo resultado queda en el registro A; cada sección recalcula el valor.
        """
        I, n = self.ins, self.n
        if pc + 1 >= n or I[pc + 1].op != Op.JMP:
            return None
        ins0 = I[pc]
        A = ins0.A
        nodes: List[Tuple[int, int, int, int]] = []   # (pc del test, C, destino, registro del valor)
        pos, END = pc, 0
        while True:
            J = pos + 2 + I[pos + 1].sBx
            if J <= pos + 2:
                return None
            nodes.append((pos, I[pos].C, J, I[pos].B if I[pos].op == Op.TESTSET else A))
            END = max(END, J)
            q = pos + 2
            while q < n and q < END and self._is_expr_op(I[q]):
                q += 1
            if q < END and q + 1 < n and I[q].op in (Op.TEST, Op.TESTSET) and I[q].A == A \
                    and I[q + 1].op == Op.JMP:
                pos = q
                continue
            break
        if A in self.locals:
            pa = self.pend.get(A)
            ok = (ins0.op == Op.TESTSET or (pa is not None and pa.assign)
                  or (len(nodes) >= 2 and any(I[nd[0]].op == Op.TESTSET for nd in nodes)))
            if not ok:
                return None
        if END > min(end, n):
            return None
        starts = {nd[0] + 2: j for j, nd in enumerate(nodes)}
        for i, (t, C, J, vr) in enumerate(nodes):
            if J != END and not (J in starts and starts[J] > i):
                return None
        s = self.snap()
        try:
            left0 = self.read(A) if ins0.op == Op.TEST else self.read(ins0.B, A)
            self.absorbed.add(END)
            self.absorbed.update(starts)
            lefts, secs = [left0], []
            old_floor, self.floor = self.floor, self.seq + 1
            self.v1_target = A
            try:
                m = len(nodes)
                for i, (t, C, J, vr) in enumerate(nodes):
                    sec_end = nodes[i + 1][0] if i + 1 < m else END
                    nv = nodes[i + 1][3] if i + 1 < m else A
                    before = set(self.pend)
                    self.run_expr(t + 2, sec_end)
                    pn = self.pend.get(nv)
                    if pn is not None and pn.group is None and pn.pc >= t + 2:
                        if set(self.pend) - {nv} != before - {nv}:
                            raise NotExpr()
                        e = self.pend.pop(nv).expr
                    elif i + 1 < m and t + 2 == sec_end and nv != A and set(self.pend) == before:
                        self.cur_reads = {nv}
                        e = self.read(nv, A)     # TESTSET sobre un valor ya calculado
                    else:
                        raise NotExpr()
                    secs.append(e)
                    lefts.append(e)
            finally:
                self.floor = old_floor
                self.v1_target = None
            after: List[Expr] = [None] * m  # type: ignore[list-item]
            G: List[Expr] = [None] * m      # type: ignore[list-item]
            for i in range(m - 1, -1, -1):
                t, C, J, vr = nodes[i]
                after[i] = secs[i] if i == m - 1 else G[i + 1]
                if J == END:
                    G[i] = Bin("or" if C == 1 else "and", lefts[i], after[i])
                else:
                    Y = after[starts[J]]
                    f = lefts[i]
                    G[i] = self._vcombine(f if C == 0 else neg(f), after[i], Y)
            merged = G[0]
        except NotExpr:
            self.restore(s)
            return None
        self.define(A, merged, END - 1)
        return END

    def _exit_alts(self, exit_: int, ctx: Ctx, j_self: Optional[int] = None) -> frozenset:
        """Destinos equivalentes a la salida de un bucle (cadena de JMPs y cabecera del while externo)."""
        alts = set()
        pc, seen = exit_, 0
        while 0 <= pc < self.n and self.ins[pc].op == Op.JMP and self.ins[pc].sBx >= 0 and seen < 64:
            pc = pc + 1 + self.ins[pc].sBx
            alts.add(pc)
            seen += 1
        if ctx.while_L is not None and exit_ == ctx.while_j:
            alts.add(ctx.while_L)
        alts.discard(exit_)
        return frozenset(alts)

    def _chain_reaches(self, pc: int, target: int) -> bool:
        """¿Desde pc se llega a target siguiendo solo JMPs hacia adelante?"""
        seen = 0
        while 0 <= pc < self.n and seen < 64:
            if pc == target:
                return True
            ins = self.ins[pc]
            if ins.op != Op.JMP or ins.sBx < 0:
                return False
            pc = pc + 1 + ins.sBx
            seen += 1
        return pc == target

    def do_cond(self, pc: int, end: int, ctx: Ctx) -> int:
        if self.expr_mode:
            raise NotExpr()
        ch = self.parse_cond_chain(pc, allow_empty=True)
        if ch is None:
            raise Unsupported("condición no reconocida en [%d]" % pc)
        cond, B, END, lt = ch
        # Salto encadenado: si el falso de esta condición cae fuera del bloque actual pero justo en el
        # destino del JMP de escape que cierra ese bloque (luac fusiona ambos saltos), el 'if' acaba
        # donde acaba el bloque:  if a then (if b then X end) else Y end
        if END > end and end < self.n and self.ins[end].op == Op.JMP and end + 1 + self.ins[end].sBx == END:
            END = end
        if END <= lt and ctx.while_L is not None and END == ctx.while_L:
            END = ctx.while_j   # el falso salta al inicio del bucle: es el final del cuerpo
        if END <= lt:
            if ctx.repeat_L == END:
                self.flush()
                self.emit(UntilMark(cond))
                return B
            raise Unsupported("salto condicional hacia atrás fuera de repeat")
        self.flush()
        then_end, else_end = END, None
        last = END - 1
        if last >= B and self.ins[last].op == Op.JMP:
            t2 = last + 1 + self.ins[last].sBx
            is_break = t2 == ctx.loop_exit or t2 in ctx.break_alt
            if ctx.while_L is not None and t2 == ctx.while_L:
                t2 = ctx.while_j
            if t2 > END and not is_break:
                if t2 <= end:
                    then_end, else_end = last, t2
                elif self._chain_reaches(end, t2):
                    then_end, else_end = last, end
            elif (t2 == END and self.ins[last].sBx == 0 and last not in self.labels
                  and (last == B or (last - 1 >= B and self.ins[last - 1].op not in TEST_OPS
                                     and (last - 1) not in self.pseudo_pcs
                                     and self.ins[last - 1].op != Op.JMP))):
                # `if c then X else end`: el JMP +0 que salta el `else` vacio
                then_end, else_end = last, END
        # 'if c then <cuerpo> else break end' al final del cuerpo de un bucle: luac encadena los saltos
        # (el falso de la condición va directo a la salida del bucle) y el else queda como un JMP-break
        # detrás del JMP que salta sobre él hasta el final del cuerpo:
        #     [q] JMP -> end ; [q+1] JMP -> salida del bucle ; [end] (continuación del bucle)
        if else_end is None and (END == ctx.loop_exit or END in ctx.break_alt) and end - 2 >= B:
            q = end - 2
            if (self.ins[q].op == Op.JMP and self.ins[q + 1].op == Op.JMP
                    and q + 1 + self.ins[q].sBx == end):
                t3 = q + 2 + self.ins[q + 1].sBx
                if (ctx.loop_exit is not None and t3 == ctx.loop_exit) or t3 in ctx.break_alt:
                    then_b = self.block(B, q, ctx)
                    self.emit(If([(cond, then_b)], [Break()]))
                    return end
        if else_end is not None:
            self._join_hint = else_end     # las ramas confluyen en else_end (no en el JMP que cierra el then)
        then_b = self.block(B, then_end, ctx)
        self._join_hint = None
        branches = [(cond, then_b)]
        else_b: Optional[List[Stmt]] = None
        nxt = END
        if else_end is not None:
            eb = self.block(END, else_end, ctx)
            nxt = else_end
            if len(eb) == 1 and isinstance(eb[0], If):
                branches += eb[0].branches
                else_b = eb[0].else_
            elif eb or else_end == END:
                else_b = eb          # (else vacio explicito: `if c then X else end`)
            elif eb:
                else_b = eb
        self.emit(If(branches, else_b))
        return nxt

    # ───────── bucles ─────────

    def first_test(self, L: int) -> Optional[int]:
        q = L
        while q < self.n and self._is_expr_op(self.ins[q]):
            q += 1
        if q + 1 < self.n and self.ins[q].op in TEST_OPS and self.ins[q + 1].op == Op.JMP:
            return q
        return None

    def do_while(self, L: int, end: int, ctx: Ctx) -> int:
        j = self.while_at[L]
        exit_ = j + 1
        self.active_headers.add(L)
        try:
            s = self.snap()
            cond: Optional[Expr] = None
            body_start = L
            t = self.first_test(L)
            if t is not None:
                try:
                    self.absorbed.add(L)
                    self.run_expr(L, t)
                    ch = self.parse_cond_chain(t)
                    if ch is not None and (ch.END == exit_ or ch.END in self._exit_alts(exit_, ctx)):
                        cond, body_start = ch.cond, ch.B
                    else:
                        raise NotExpr()
                except NotExpr:
                    self.restore(s)
                    cond = None
            if cond is None:
                cond, body_start = Const("true"), L
            self.flush()
            body = self.block(body_start, j, Ctx(exit_, None, L, j, self._exit_alts(exit_, ctx)))
            self.emit(While(cond, body))
            return exit_
        finally:
            self.active_headers.discard(L)

    def do_repeat(self, L: int, end: int, ctx: Ctx) -> int:
        j = self.repeat_at[L]
        self.active_headers.add(L)
        try:
            self.flush()
            body = self.block(L, j + 1, Ctx(j + 1, L, None, None, self._exit_alts(j + 1, ctx)))
            if not body or not isinstance(body[-1], UntilMark):
                raise Unsupported("repeat sin condición final reconocible")
            stmts, cond = body[:-1], body[-1].cond
            hoisted: List[str] = []
            if self.v50:
                stmts, cond = _fold_until_temp(stmts, cond)
                stmts, hoisted = _hoist_for_until(stmts, cond)
            if hoisted:
                self.emit(LocalDecl(hoisted, []))
            self.emit(Repeat(stmts, cond))
            return j + 1
        finally:
            self.active_headers.discard(L)

    def do_numfor(self, pc: int, end: int, ctx: Ctx) -> int:
        ins = self.ins[pc]
        A = ins.A
        F = pc + 1 + ins.sBx
        if not (0 <= F < self.n and self.ins[F].op == Op.FORLOOP and self.ins[F].A == A):
            raise Unsupported("FORPREP sin FORLOOP")
        if self.expr_mode:
            raise NotExpr()
        self.cur_reads = {A, A + 1, A + 2}
        e1, e2, e3 = self.read(A), self.read(A + 1), self.read(A + 2)
        self.flush()
        name = (self.name_active(A + 3, pc + 1) if self.has_debug else None) or self._heur_numfor_name() or self.synth(A + 3)
        step = None
        u = unwrap(e3)
        if not (isinstance(u, Const) and u.kind == "num" and u.value == 1):
            step = e3
        self.locals[A + 3] = LocalVar(name, None)
        self.ever_defined.update((A, A + 1, A + 2, A + 3))
        try:
            body = self.block(pc + 1, F, Ctx(F + 1, None, None, None, self._exit_alts(F + 1, ctx)))
        finally:
            self.locals.pop(A + 3, None)
        self.emit(NumFor(name, e1, e2, step, body))
        return F + 1

    def do_while50(self, h: int, end: int, ctx: Ctx) -> int:
        """Lua 5.0:  JMP -> C; cuerpo; C: condición (salta de vuelta al cuerpo si es verdadera)."""
        if self.expr_mode:
            raise NotExpr()
        L, c, j = self.while50[h]
        exit_ = j + 1
        self.flush()
        body = self.block(L, c, Ctx(exit_, None, None, None, self._exit_alts(exit_, ctx)))
        if c == j and self.ins[j].op == Op.JMP:
            cond: Expr = Const("true")                 # while true do ... end
        else:
            t = self.first_test(c)
            if t is None:
                raise Unsupported("while sin condición reconocible en [%d]" % c)
            self.absorbed.add(c)
            self.run_expr(c, t)
            ch = self.parse_cond_chain(t, back=True)
            if ch is None or ch.END != L or ch.last_t + 1 != j:
                raise Unsupported("condición de while no reconocida en [%d]" % c)
            cond = ch.cond
        self.emit_stmt(While(cond, body))
        return exit_

    def do_numfor50(self, pc: int, end: int, ctx: Ctx) -> int:
        """Lua 5.0:  LOADK x3; SUB A A A+2; JMP -> FORLOOP; cuerpo; FORLOOP A. La variable es R(A)."""
        if self.expr_mode:
            raise NotExpr()
        A = self.ins[pc].A
        F = self.fornum50[pc]
        self.cur_reads = {A, A + 1, A + 2}
        e1, e2, e3 = self.read(A), self.read(A + 1), self.read(A + 2)
        self.flush()
        body_start = pc + 2
        name = (self.name_active(A, body_start) if self.has_debug else None) or self._heur_numfor_name() or self.synth(A)
        step = None
        u = unwrap(e3)
        if not (isinstance(u, Const) and u.kind == "num" and u.value == 1):
            step = e3
        self.locals[A] = LocalVar(name, None)
        self.ever_defined.update((A, A + 1, A + 2))
        # En 5.0 la variable es R(A) y el limite/paso (R(A+1), R(A+2)) quedan POR ENCIMA de ella: sin esto el hueco de
        # registros se tomaba por locales de un solo uso y se declaraban antes del `for` (reordenando el bytecode).
        hidden = {A + 1, A + 2} - self.hidden_regs
        self.hidden_regs |= hidden
        try:
            body = self.block(body_start, F, Ctx(F + 1, None, None, None, self._exit_alts(F + 1, ctx)))
        finally:
            self.locals.pop(A, None)
            self.hidden_regs -= hidden
        self.emit(NumFor(name, e1, e2, step, body))
        return F + 1

    def do_genfor50(self, pc: int, end: int, ctx: Ctx) -> int:
        """
        Lua 5.0:  explist ajustada a (nvars+2) valores en R(A)..; TFORPREP A -> TFORLOOP;
        cuerpo; TFORLOOP A C; JMP -> cuerpo.  Variables visibles: R(A+2)..R(A+1+nvars).
        """
        if self.expr_mode:
            raise NotExpr()
        ins = self.ins[pc]
        A = ins.A
        T = pc + 1 + ins.sBx
        if not (0 <= T + 1 < self.n and self.ins[T].op == Op.TFORLOOP and self.ins[T].A == A
                and self.ins[T + 1].op == Op.JMP and T + 2 + self.ins[T + 1].sBx == pc + 1):
            raise Unsupported("TFORPREP sin TFORLOOP reconocible")
        nvars = self.ins[T].C + 1
        nregs = nvars + 2
        body_start = pc + 1
        p = self.pend.get(A)
        if p is not None and p.group is not None and p.group.regs == list(range(A, A + nregs)):
            exprs = [p.group.expr]
            for r in p.group.regs:
                del self.pend[r]
        else:
            self.cur_reads = set(range(A, A + nregs))
            exprs = [self.read(r) for r in range(A, A + nregs)]
            while len(exprs) > 1 and isinstance(unwrap(exprs[-1]), Const) \
                    and unwrap(exprs[-1]).kind == "nil":
                exprs.pop()
        self.flush()
        names = []
        for i in range(nvars):
            reg = A + 2 + i
            nm = (self.name_active(reg, body_start) if self.has_debug else None) \
                or self._heur_loop_name(i, nvars, exprs, names) or self.synth(reg)
            names.append(nm)
            self.locals[reg] = LocalVar(nm, None)
            self.ever_defined.add(reg)
        self.ever_defined.update((A, A + 1))
        try:
            body = self.block(body_start, T, Ctx(T + 2, None, None, None, self._exit_alts(T + 2, ctx)))
        finally:
            for i in range(nvars):
                self.locals.pop(A + 2 + i, None)
        self.emit(GenFor(names, exprs, body))
        return T + 2

    def do_genfor(self, jmp_pc: int, T: int, end: int, ctx: Ctx) -> int:
        if self.expr_mode:
            raise NotExpr()
        tf = self.ins[T]
        A, nv = tf.A, tf.C
        body_start = jmp_pc + 1
        p = self.pend.get(A)
        if p is not None and p.group is not None and p.group.regs[:3] == [A, A + 1, A + 2] \
                and len(p.group.regs) == 3:
            exprs = [p.group.expr]
            for r in p.group.regs:
                del self.pend[r]
        else:
            self.cur_reads = {A, A + 1, A + 2}
            exprs = [self.read(A), self.read(A + 1), self.read(A + 2)]
            while len(exprs) > 1 and isinstance(unwrap(exprs[-1]), Const) \
                    and unwrap(exprs[-1]).kind == "nil":
                exprs.pop()
        self.flush()
        names = []
        for i in range(nv):
            nm = (self.name_active(A + 3 + i, body_start) if self.has_debug else None) \
                or self._heur_loop_name(i, nv, exprs, names) or self.synth(A + 3 + i)
            names.append(nm)
            self.locals[A + 3 + i] = LocalVar(nm, None)
            self.ever_defined.add(A + 3 + i)
        try:
            body = self.block(body_start, T, Ctx(T + 2, None, None, None, self._exit_alts(T + 2, ctx)))
        finally:
            for i in range(nv):
                self.locals.pop(A + 3 + i, None)
        self.emit(GenFor(names, exprs, body))
        return T + 2

    # ───────── punto de entrada ─────────

    def _is_vararg(self) -> bool:
        return bool(self.f.is_vararg) if self.v50 else bool(self.f.is_vararg & 2)

    def params(self) -> List[str]:
        names = []
        for i in range(self.f.num_params):
            nm = (self.name_active(i, 0) if self.has_debug else None)
            if not nm:
                self.o.name_counter += 1
                nm = "A%d_%d" % (i, self.o.name_counter)
            names.append(nm)
            self.locals[i] = LocalVar(nm, None)
            self.ever_defined.add(i)
        if (self.v50 and self.f.is_vararg) or (not self.v50 and (self.f.is_vararg & 1)):
            # Lua 5.0 / 5.1 (LUA_COMPAT_VARARG): las funciones con ... reservan el registro
            # siguiente a los parametros para la tabla implicita `arg` (HASARG = bit 0 en 5.1).
            # Sin esto, un `arg` leido en el cuerpo se declaraba como un `local` extra y el
            # recompilado desplazaba todos los registros (+1).
            self.locals[self.f.num_params] = LocalVar("arg", None)
            self.ever_defined.add(self.f.num_params)
        return names

    def run(self) -> FuncExpr:
        params = self.params()
        pre: List[Stmt] = []
        if self.has_debug and not self.v50:
            names = []
            for reg, nm in sorted(self.decl_at.get(0, [])):
                if reg >= self.f.num_params and not nm.startswith("(") \
                        and not (nm == "arg" and reg == self.f.num_params
                                 and (self.f.is_vararg if self.v50 else self.f.is_vararg & 1)):
                    names.append(nm)
                    self.locals[reg] = LocalVar(nm, None)
            if names:
                pre.append(LocalDecl(names, []))
        body = pre + self.block(0, self.n, Ctx(), root=True)
        return FuncExpr(params, self._is_vararg(), body, line_range=_line_range(self.f))


def _names_in(e: Any, acc: Set[str]) -> None:
    """Nombres (no globales) referenciados en una expresión."""
    if isinstance(e, Name):
        if not e.is_global:
            acc.add(e.name)
    elif isinstance(e, Shared):
        if e.alias:
            acc.add(e.alias)
        else:
            _names_in(e.inner, acc)
    elif isinstance(e, (Bin,)):
        _names_in(e.l, acc); _names_in(e.r, acc)
    elif isinstance(e, (Un, Paren)):
        _names_in(e.e, acc)
    elif isinstance(e, Concat):
        for p in e.parts:
            _names_in(p, acc)
    elif isinstance(e, Index):
        _names_in(e.obj, acc); _names_in(e.key, acc)
    elif isinstance(e, Call):
        _names_in(e.fn, acc)
        for a in e.args:
            _names_in(a, acc)
    elif isinstance(e, TableExpr):
        for _, k, v in e.items:
            if k is not None:
                _names_in(k, acc)
            _names_in(v, acc)


def _count_name(node: Any, n: str) -> int:
    """Apariciones del local `n` (no global) en un arbol de expresiones."""
    if isinstance(node, Name):
        return 1 if (node.name == n and not node.is_global) else 0
    if isinstance(node, (list, tuple)):
        return sum(_count_name(x, n) for x in node)
    if isinstance(node, Expr):
        return sum(_count_name(v, n) for v in vars(node).values() if isinstance(v, (Expr, list, tuple)))
    return 0


def _subst_name(node: Any, n: str, e: Expr) -> Any:
    """Copia del arbol con el local `n` sustituido por la expresion `e`."""
    import copy
    if isinstance(node, Name):
        return e if (node.name == n and not node.is_global) else node
    if isinstance(node, list):
        return [_subst_name(x, n, e) for x in node]
    if isinstance(node, tuple):
        return tuple(_subst_name(x, n, e) for x in node)
    if isinstance(node, Expr):
        c = copy.copy(node)
        for k, v in vars(node).items():
            if isinstance(v, (Expr, list, tuple)):
                setattr(c, k, _subst_name(v, n, e))
        return c
    return node


def _fold_until_temp(stmts: List[Stmt], cond: Expr) -> Tuple[List[Stmt], Expr]:
    """
    Lua 5.0: el bloque del repeat termina ANTES del `until`, asi que un local del cuerpo ya no existe al evaluar la
    condicion y su registro se reutiliza como temporal de la condicion:
        repeat local x = G() P(x) until y      ->   ... CALL R0; ... ; GETGLOBAL R0 'y'; TEST R0
    Sin debug info esa ultima escritura parece `x = y` (reasignacion). Como el local del cuerpo no es visible en el
    `until`, lo que la condicion lee es ese temporal: se pliega dentro de la condicion.
    """
    while stmts and isinstance(stmts[-1], Assign) and len(stmts[-1].targets) == 1 and len(stmts[-1].exprs) == 1:
        t = unwrap(stmts[-1].targets[0])
        if not isinstance(t, Name) or t.is_global:
            break
        n, e = t.name, stmts[-1].exprs[0]
        if not any(isinstance(st, LocalDecl) and n in st.names for st in stmts[:-1]):
            break                                # `n` viene de FUERA del repeat: es una asignacion real
        if not _count_name(cond, n):
            break
        if _count_name(e, n):
            # `n = H ; n = n(1)`: el temporal se construye en varios pasos sobre el mismo registro -> unirlos
            p = stmts[-2] if len(stmts) >= 2 else None
            if not (isinstance(p, Assign) and len(p.targets) == 1 and len(p.exprs) == 1
                    and isinstance(unwrap(p.targets[0]), Name) and unwrap(p.targets[0]).name == n
                    and _count_name(p.exprs[0], n) == 0 and _count_name(e, n) == 1):
                break
            stmts = stmts[:-2] + [Assign(stmts[-1].targets, [_subst_name(e, n, p.exprs[0])])]
            continue
        ue = unwrap(e)
        if _count_name(cond, n) != 1 and not isinstance(ue, (Name, Const)):
            break                                # no duplicar una expresion con posibles efectos
        cond = _subst_name(cond, n, e)
        stmts = stmts[:-1]
    return stmts, cond


def _hoist_for_until(stmts: List[Stmt], cond: Expr) -> Tuple[List[Stmt], List[str]]:
    """
    Lua 5.0: los locales declarados en el cuerpo de un repeat NO son visibles en el `until`.
    Si la condición usa alguno por su nombre, se declara antes del repeat y dentro se asigna.
    """
    used: Set[str] = set()
    _names_in(cond, used)
    if not used:
        return stmts, []
    out: List[Stmt] = []
    hoisted: List[str] = []
    for st in stmts:
        if isinstance(st, LocalDecl) and any(n in used for n in st.names):
            hoisted.extend(st.names)
            out.append(Assign([Name(n) for n in st.names], st.exprs or [Const("nil")]))
        else:
            out.append(st)
    return out, hoisted


# cp949 (la codificación para recompilar kRO) no tiene las letras acentuadas del español: se escribirían como '?'.
# Los comentarios que genera el decompilador se transliteran para que se lean igual en cualquier codificación.
_ES_ASCII = str.maketrans("áéíóúüñÁÉÍÓÚÜÑ¿¡", "aeiouunAEIOUUN?!")


def _ascii_es(text: str) -> str:
    return text.translate(_ES_ASCII)


def _failure_lines(func: LubFunction, err: Exception) -> List[str]:
    lines = [_ascii_es("[decompilador] no se pudo reconstruir esta función: %s: %s"
                       % (type(err).__name__, err)), "Disassembly:"]
    try:
        lines += disassemble_function(func).splitlines()
    except Exception:
        pass
    return lines


def _line_range(func: LubFunction) -> Optional[Tuple[int, int]]:
    """Líneas del archivo fuente original donde estaba la función (None para el chunk principal o si no constan)."""
    a, b = func.line_defined, func.last_line_defined
    if a > 0 and b >= a:
        return (a, b)
    return None


def make_func(func: LubFunction, upnames: List[str], opts: Options) -> FuncExpr:
    try:
        return FuncDecompiler(func, upnames, opts).run()
    except Exception as e:  # noqa: BLE001
        if not opts.fallback:
            raise
        ps = ["A%d_%d" % (i, i + 1) for i in range(func.num_params)]
        va = bool(func.is_vararg) if func.lua_version == 0x50 else bool(func.is_vararg & 2)
        return FuncExpr(ps, va, [], _failure_lines(func, e), line_range=_line_range(func))


# ══════════════════════════════════════════════
# API pública
# ══════════════════════════════════════════════

def decompile_lub(lub: Lub, options: Optional[Options] = None) -> str:
    """Devuelve el Lua reconstruido del chunk principal de un LUB."""
    o = options or Options()
    o.name_counter = 0
    o.names_applied = 0
    o.names_applied_num = 0
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
    fe = make_func(lub.main_function, [], o)
    if fe.failed:
        return "\n".join("-- " + l for l in fe.failed) + "\n"
    lines = render_block(fe.body, 0, o)
    text = "\n".join(lines) + ("\n" if lines else "")
    if o.names and o.names_applied:
        text = names_header(o.names_applied - o.names_applied_num, o.names_applied_num) + text      # solo comentarios: no altera el bytecode
    return text


def decompile_function(func: LubFunction, options: Optional[Options] = None,
                       upvalue_names: Tuple[str, ...] = ()) -> str:
    """Devuelve `function(...) ... end` para una función concreta."""
    o = options or Options()
    o.name_counter = 0
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
    return make_func(func, list(upvalue_names), o).render(0, o)


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Decompila un .lub (Lua 5.1) a Lua legible.")
    ap.add_argument("archivo")
    ap.add_argument("-o", "--output", help="archivo de salida (por defecto, stdout)")
    ap.add_argument("--encoding", default="utf-8",
                    help="codificación del archivo de salida (usa cp949 si vas a recompilar para kRO)")
    ap.add_argument("--indent", default="tab", help="'tab' o número de espacios (por defecto: tab)")
    ap.add_argument("--ignore-debug", action="store_true",
                    help="ignora los nombres de locales del debug info")
    ap.add_argument("--names", action="store_true",
                    help="nombres SUGERIDOS para las variables de 'for ... in pairs/ipairs' (k/i, v) en vez de L4_2. "
                         "Heuristica: coincide con el nombre original solo en el " + NAMES_ACCURACY + " de los casos medidos. "
                         "Desactivado por defecto; no cambia el bytecode.")
    ap.add_argument("--line-info", action="store_true",
                    help="añade a cada función '-- lineas A-B': su posición en el archivo fuente original")
    ap.add_argument("--no-fallback", action="store_true",
                    help="propaga el error en vez de comentar la función problemática")
    a = ap.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    opts = Options(indent="\t" if a.indent == "tab" else " " * int(a.indent),
                   ignore_debug=a.ignore_debug, fallback=not a.no_fallback, emit_line_info=a.line_info,
                   names=a.names)
    with open(a.archivo, "rb") as fh:
        lub = Lub.from_bytes(fh.read())
    text = decompile_lub(lub, opts)
    if a.output:
        with open(a.output, "w", encoding=a.encoding, errors="replace", newline="\n") as fh:
            fh.write(text)
        print("Escrito: %s (%d líneas)" % (a.output, text.count("\n")))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
