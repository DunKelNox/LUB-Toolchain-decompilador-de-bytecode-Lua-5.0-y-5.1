"""Comparacion de nombres en tres niveles (se reportan por separado; nunca se mezclan):
   exacto  : igual ignorando mayusculas, '_' y sufijos numericos  (skillLevel == skill_level == skillLevel2)
   familia : misma familia semantica, con familias DISJUNTAS      (i ~ idx ~ index ;  k ~ key ;  v ~ val ~ value)
   (distinto en caso contrario)
'i' y 'j' NO son de la misma familia a proposito: confundirlos es un fallo real."""
from __future__ import annotations
import re

_SYN = re.compile(r"^[LA]\d+_\d+$")

# familias disjuntas: cada nombre canonico aparece en una sola
FAMILIES = {
    "idx": {"i", "idx", "index", "nindex", "ii"},
    "key": {"k", "key", "keyname"},
    "val": {"v", "val", "value"},
    "item": {"item", "element", "elem", "e"},
    "cnt": {"count", "cnt", "num", "n"},
    "sum": {"total", "sum", "acc"},
    "txt": {"text", "str", "s", "string"},
    "tbl": {"t", "tbl", "table"},
}
_REV = {n: fam for fam, names in FAMILIES.items() for n in names}
assert len(_REV) == sum(len(v) for v in FAMILIES.values()), "las familias deben ser disjuntas"


def is_synthetic(name: str) -> bool:
    return bool(_SYN.match(name or ""))


def exact_key(name: str) -> str:
    if is_synthetic(name):                       # L4_2 no es un nombre comparable: se deja tal cual
        return (name or "").lower()
    n = (name or "").lower().replace("_", "")
    return re.sub(r"\d+$", "", n) or n


def family_key(name: str) -> str:
    k = exact_key(name)
    return "fam:" + _REV[k] if k in _REV else k


def match_level(suggested: str, real: str) -> str:
    """'exacto' | 'familia' | 'distinto'"""
    if exact_key(suggested) == exact_key(real):
        return "exacto"
    if family_key(suggested) == family_key(real):
        return "familia"
    return "distinto"


def group_key(path: str) -> str:
    """Archivos que son versiones del mismo (luafiles50/514, 2024/2026, _f) comparten grupo.
    Toda validacion que aprenda de otros archivos debe excluir el grupo completo."""
    import os
    b = os.path.basename(path.replace("\\", "/")).lower()
    b = re.sub(r"\.(lub|lua)$", "", b)
    b = re.sub(r"(_f|_krpri|_kr|_en|_new|v\d+)$", "", b)
    return b
