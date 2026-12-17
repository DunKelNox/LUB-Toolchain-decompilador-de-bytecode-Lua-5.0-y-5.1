"""Reglas de nombres. Cada una: rule(ctx) -> {sintetico: Suggestion}. Solo proponen; el arnes las mide.
Todas son lexicas sobre el Lua sin debug (los nombres sinteticos L<reg>_<n> / A<i>_<n> ya tienen el ambito resuelto
por el decompilador). Cuando se porten al decompilador, deben operar sobre el arbol, no sobre texto."""
from __future__ import annotations
import re
from typing import Dict
from heuristic_core import Ctx, Suggestion

S = r"[LA]\d+_\d+"
LUA_KW = {"and", "break", "do", "else", "elseif", "end", "false", "for", "function", "if", "in", "local", "nil",
          "not", "or", "repeat", "return", "then", "true", "until", "while"}


def _safe(name: str) -> str:
    return name + "_" if name in LUA_KW else name


def _camel(s: str) -> str:
    return s[:1].lower() + s[1:]


def _singular(w: str):
    lw = w.lower()
    if len(w) < 4 or not lw.endswith("s") or lw.endswith("ss"):
        return None
    if lw.endswith("ies"): return w[:-3] + "y"
    if lw.endswith(("sses", "xes", "ches", "shes")): return w[:-2]
    return w[:-1]


def rule_loop_numeric(ctx: Ctx) -> Dict[str, Suggestion]:
    """for L = a, b do  ->  i"""
    return {m.group(1): Suggestion("i", "NUMERIC_LOOP_INDEX", "medium", "variable de control de for numerico")
            for m in re.finditer(rf"\bfor\s+({S})\s*=", ctx.lua)}


def rule_loop_kv(ctx: Ctx) -> Dict[str, Suggestion]:
    """for A, B in pairs(..) -> k, v   |   in ipairs(..) -> i, v   (convencion medida en el corpus, no 'index'/'item')"""
    out = {}
    for m in re.finditer(rf"\bfor\s+({S})\s*,\s*({S})\s+in\s+([\w.]+)\s*\(", ctx.lua):
        a, b, it = m.groups()
        last = it.rsplit(".", 1)[-1]
        if last not in ("pairs", "ipairs"):      # string.gmatch, myipairs, etc.: no aplica
            continue
        first = "i" if last == "ipairs" else "k"
        out[a] = Suggestion(first, "GENERIC_LOOP_KEY", "medium", f"1a variable de for ... in {it}")
        out[b] = Suggestion("v", "GENERIC_LOOP_VALUE", "medium", f"2a variable de for ... in {it}")
    return out


def rule_loop_elem_singular(ctx: Ctx) -> Dict[str, Suggestion]:
    """for _, L in ipairs(enemies) -> enemy   (solo si el iterable es un identificador plural con nombre propio)"""
    out = {}
    for m in re.finditer(rf"\bfor\s+({S})\s*,\s*({S})\s+in\s+(?:[\w.]*\.)?i?pairs\s*\(\s*(?:[\w.]+\.)?([A-Za-z_]\w*)\s*\)", ctx.lua):
        _, b, it = m.groups()
        if re.match(S + "$", it): continue
        sg = _singular(it)
        if sg:
            out[b] = Suggestion(_safe(_camel(sg)), "GENERIC_LOOP_ELEMENT", "low", f"singular de '{it}'")
    return out


def rule_counter_acc(ctx: Ctx) -> Dict[str, Suggestion]:
    """L = L + 1 -> count ;  L = L + expr -> total ;  L = L .. expr -> text   (solo locales, no parametros)"""
    out = {}
    for m in re.finditer(rf"\b({S})\s*=\s*\1\s*\.\.", ctx.lua):
        out[m.group(1)] = Suggestion("text", "STRING_ACCUMULATOR", "low", "L = L .. x")
    for m in re.finditer(rf"\b({S})\s*=\s*\1\s*\+\s*(\d+(?:\.\d+)?|[A-Za-z_]\w*)", ctx.lua):
        v, rhs = m.groups()
        if v.startswith("A"): continue
        if rhs == "1": out[v] = Suggestion("count", "COUNTER", "low", "L = L + 1")
        else: out.setdefault(v, Suggestion("total", "NUMERIC_ACCUMULATOR", "low", "L = L + expr"))
    return out


_GET = re.compile(rf"\blocal\s+({S})\s*=\s*(?:[\w.]+[.:])?(Get|Calc|Find|Search)([A-Z]\w{{2,}})\s*\(")
_GET_BLACK = {"Size", "Table", "String", "Number", "Type"}


def rule_get_prefix(ctx: Ctx) -> Dict[str, Suggestion]:
    """local L = GetSkillLevel(..) -> skillLevel (lista negra y escape de palabras reservadas)"""
    out = {}
    for m in _GET.finditer(ctx.lua):
        v, _, rest = m.groups()
        if rest in _GET_BLACK: continue
        out[v] = Suggestion(_safe(_camel(rest)), "FROM_GETTER", "low", f"resultado de {m.group(2)}{rest}")
    return out


_FIELD = re.compile(rf"\blocal\s+({S})\s*=\s*[A-Za-z_][\w.\[\]\"']*\.([A-Za-z_]\w*)[ \t]*(?:\r?\n|;|$)")


def rule_table_field(ctx: Ctx) -> Dict[str, Suggestion]:
    """local L = obj.Name -> name"""
    out = {}
    for m in _FIELD.finditer(ctx.lua):
        v, fld = m.groups()
        if fld in LUA_KW: continue
        out[v] = Suggestion(_safe(_camel(fld)), "FROM_FIELD", "low", f"campo '.{fld}'")
    return out


RULES = {
    "loop_numeric": rule_loop_numeric,
    "loop_kv": rule_loop_kv,
    "loop_elem_singular": rule_loop_elem_singular,
    "counter_acc": rule_counter_acc,
    "get_prefix": rule_get_prefix,
    "table_field": rule_table_field,
}
