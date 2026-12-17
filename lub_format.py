"""
lub_format.py — Lector de archivos LUB (Lua 5.0 y 5.1 bytecode) para Ragnarok Online.

Diseñado para integrarse en DKN Asset Studio II (backend puro, sin Qt).

Basado en el formato oficial de Lua 5.0 y 5.1 (ldump.c / lundump.c) y en la
estructura usada por GRF Editor (Tokeiburu).

Uso básico:
    from backend.lub_format import Lub, is_compiled_lub

    if is_compiled_lub(data):
        lub = Lub.from_bytes(data)
        print(lub.header)
        print(lub.main_function)
        print(lub.main_function.constants)
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, List, Optional, Union


# ──────────────────────────────────────────────
# Constantes del formato
# ──────────────────────────────────────────────

LUA_SIGNATURE = b"\x1bLua"
LUA_VERSION_5_0 = 0x50
LUA_VERSION_5_1 = 0x51
LUA_TEST_NUMBER_50 = 3.14159265358979323846e7   # número de prueba de la cabecera de Lua 5.0

# Tipos de constantes (Lua 5.1)
class ConstType(IntEnum):
    NIL = 0
    BOOLEAN = 1
    NUMBER = 3
    STRING = 4


# ──────────────────────────────────────────────
# Excepciones
# ──────────────────────────────────────────────

class LubError(Exception):
    """Error genérico al leer un LUB."""


class LubFormatError(LubError):
    """El archivo no es un LUB válido o la versión no está soportada."""


class LubTruncatedError(LubError):
    """Se acabaron los bytes antes de terminar de leer una estructura."""


# ──────────────────────────────────────────────
# Helpers de lectura binaria
# ──────────────────────────────────────────────

_SIGNED_FMT = {1: "b", 2: "h", 4: "i", 8: "q"}
_UNSIGNED_FMT = {1: "B", 2: "H", 4: "I", 8: "Q"}


def decode_lua_string(raw: bytes) -> str:
    """Decodifica bytes de un string Lua: cp949 (kRO) y, si falla, latin-1."""
    if not raw:
        return ""
    try:
        return raw.decode("cp949")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


class BinaryReader:
    """Lector binario simple con soporte de endianness y tamaños variables."""

    def __init__(self, data: bytes, little_endian: bool = True, strict: bool = False):
        self.data = data
        self.pos = 0
        self.little_endian = little_endian
        self._endian = "<" if little_endian else ">"
        self.strict = strict                 # True: las anomalías no fatales lanzan LubFormatError
        self.warnings: List[str] = []        # anomalías no fatales detectadas al leer

    def warn(self, msg: str) -> None:
        """Registra una anomalía no fatal (o la convierte en error si strict=True)."""
        if self.strict:
            raise LubFormatError(msg)
        self.warnings.append(msg)

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def can_read(self, n: int = 1) -> bool:
        return self.remaining() >= n

    def _need(self, n: int) -> None:
        if not self.can_read(n):
            raise LubTruncatedError(
                f"Se esperaban {n} bytes más, pero solo quedan {self.remaining()} "
                f"(offset {self.pos})"
            )

    def read_bytes(self, n: int) -> bytes:
        self._need(n)
        result = self.data[self.pos : self.pos + n]
        self.pos += n
        return result

    def read_byte(self) -> int:
        return self.read_bytes(1)[0]

    def read_bool(self) -> bool:
        return bool(self.read_byte())

    def read_int(self, size: int = 4) -> int:
        """Lee un entero con signo del tamaño indicado (normalmente 4)."""
        fmt = _SIGNED_FMT.get(size)
        if fmt is None:
            raise LubFormatError(f"Tamaño de entero no soportado: {size}")
        return struct.unpack(self._endian + fmt, self.read_bytes(size))[0]

    def read_uint(self, size: int = 4) -> int:
        """Lee un entero sin signo."""
        fmt = _UNSIGNED_FMT.get(size)
        if fmt is None:
            raise LubFormatError(f"Tamaño de entero no soportado: {size}")
        return struct.unpack(self._endian + fmt, self.read_bytes(size))[0]

    def read_size_t(self, size: int = 4) -> int:
        return self.read_uint(size)

    def read_number(self, size: int = 8) -> float:
        """Lee un lua_Number (normalmente double de 8 bytes)."""
        if size == 8:
            return struct.unpack(self._endian + "d", self.read_bytes(8))[0]
        if size == 4:
            return struct.unpack(self._endian + "f", self.read_bytes(4))[0]
        raise LubFormatError(f"Tamaño de lua_Number no soportado: {size}")

    def read_string_bytes(self, size_t_size: int = 4) -> Optional[bytes]:
        """
        Lee un string de Lua sin decodificar:
        - size_t length (incluye el \\0 final)
        - length bytes (el último es \\0)
        - Si length == 0 → None (string nulo)
        Devuelve los bytes SIN el \\0 final.
        """
        length = self.read_size_t(size_t_size)
        if length == 0:
            return None
        raw = self.read_bytes(length)
        if raw and raw[-1] == 0:
            raw = raw[:-1]
        else:
            self.warn(f"String sin terminador \\0 (offset {self.pos - length}, longitud {length})")
        return raw

    def read_string(self, size_t_size: int = 4) -> Optional[str]:
        """
        Lee un string de Lua y lo decodifica (ver decode_lua_string).
        En clientes kRO los strings suelen venir en CP949.
        """
        raw = self.read_string_bytes(size_t_size)
        if raw is None:
            return None
        return decode_lua_string(raw)


# ──────────────────────────────────────────────
# Header
# ──────────────────────────────────────────────

@dataclass
class LubHeader:
    magic: str
    version: int                  # 0x51 = 5.1
    major: int
    minor: int
    format: int                   # normalmente 0
    little_endian: bool
    size_of_int: int
    size_of_size_t: int
    size_of_instruction: int
    size_of_number: int
    integral_flag: int            # 0 = floating point (lo normal)
    bit_sizes: tuple = (6, 8, 9, 9)   # Lua 5.0: SIZE_OP, SIZE_A, SIZE_B, SIZE_C

    @property
    def is_lua_51(self) -> bool:
        return self.version == LUA_VERSION_5_1

    @property
    def is_lua_50(self) -> bool:
        return self.version == LUA_VERSION_5_0

    def __str__(self) -> str:
        endian = "little" if self.little_endian else "big"
        extra = f", format={self.format}" if self.version != LUA_VERSION_5_0 else ""
        return (
            f"LubHeader(Lua {self.major}.{self.minor}{extra}, "
            f"{endian}-endian, int={self.size_of_int}, size_t={self.size_of_size_t}, "
            f"instr={self.size_of_instruction}, number={self.size_of_number})"
        )


def _parse_header(reader: BinaryReader) -> LubHeader:
    magic_bytes = reader.read_bytes(4)
    if magic_bytes != LUA_SIGNATURE:
        raise LubFormatError(
            f"Firma inválida: {magic_bytes!r} (se esperaba {LUA_SIGNATURE!r})"
        )

    version = reader.read_byte()
    major = (version >> 4) & 0x0F
    minor = version & 0x0F

    if version not in (LUA_VERSION_5_0, LUA_VERSION_5_1):
        raise LubFormatError(
            f"Versión de Lua no soportada: {major}.{minor} (0x{version:02X}). "
            "Se soportan Lua 5.0 (0x50) y 5.1 (0x51)."
        )
    if version == LUA_VERSION_5_0:
        return _parse_header_50(reader, version, major, minor)

    format_ = reader.read_byte()
    endian_byte = reader.read_byte()
    if endian_byte not in (0, 1):
        raise LubFormatError(f"Byte de endianness inválido: {endian_byte} (se esperaba 0 o 1)")
    little_endian = endian_byte == 1
    if format_ != 0:
        # Lua 5.1 oficial usa formato 0; otro valor indica una variante/fork del compilador
        reader.warn(f"Formato de cabecera Lua 5.1 no estándar: {format_} (el oficial es 0)")

    # Actualizamos el endian del reader
    reader.little_endian = little_endian
    reader._endian = "<" if little_endian else ">"

    size_of_int = reader.read_byte()
    size_of_size_t = reader.read_byte()
    size_of_instruction = reader.read_byte()
    size_of_number = reader.read_byte()
    integral_flag = reader.read_byte()

    # Validaciones básicas de tamaños típicos de RO
    if size_of_int not in (4, 8):
        raise LubFormatError(f"Tamaño de int no soportado: {size_of_int}")
    if size_of_size_t not in (4, 8):
        raise LubFormatError(f"Tamaño de size_t no soportado: {size_of_size_t}")
    if integral_flag != 0:
        raise LubFormatError(
            "lua_Number entero (integral flag = 1) no soportado: "
            "se esperaba punto flotante"
        )
    if size_of_instruction not in (4,):
        raise LubFormatError(f"Tamaño de Instruction no soportado: {size_of_instruction}")
    if size_of_number not in (4, 8):
        raise LubFormatError(f"Tamaño de lua_Number no soportado: {size_of_number}")
    if size_of_number == 4:
        reader.warn("lua_Number de 4 bytes (float): inusual en Ragnarok (usa double de 8); "
                    "el archivo podría estar corrupto o ser de otro compilador")

    return LubHeader(
        magic="\\x1bLua",
        version=version,
        major=major,
        minor=minor,
        format=format_,
        little_endian=little_endian,
        size_of_int=size_of_int,
        size_of_size_t=size_of_size_t,
        size_of_instruction=size_of_instruction,
        size_of_number=size_of_number,
        integral_flag=integral_flag,
    )


def _parse_header_50(reader: BinaryReader, version: int, major: int, minor: int) -> LubHeader:
    """
    Cabecera de Lua 5.0 (ldump.c, DumpHeader):
      firma(4) versión(1) endian(1) sizeof(int)(1) sizeof(size_t)(1) sizeof(Instruction)(1)
      SIZE_OP(1) SIZE_A(1) SIZE_B(1) SIZE_C(1) sizeof(lua_Number)(1) TEST_NUMBER(lua_Number)
    """
    endian_byte = reader.read_byte()
    if endian_byte not in (0, 1):
        raise LubFormatError(f"Byte de endianness inválido: {endian_byte} (se esperaba 0 o 1)")
    little_endian = endian_byte == 1
    reader.little_endian = little_endian
    reader._endian = "<" if little_endian else ">"

    size_of_int = reader.read_byte()
    size_of_size_t = reader.read_byte()
    size_of_instruction = reader.read_byte()
    bits = (reader.read_byte(), reader.read_byte(), reader.read_byte(), reader.read_byte())
    size_of_number = reader.read_byte()

    if size_of_int not in (4, 8):
        raise LubFormatError(f"Tamaño de int no soportado: {size_of_int}")
    if size_of_size_t not in (4, 8):
        raise LubFormatError(f"Tamaño de size_t no soportado: {size_of_size_t}")
    if size_of_instruction not in (4, 8):
        raise LubFormatError(f"Tamaño de Instruction no soportado: {size_of_instruction}")
    if size_of_number not in (4, 8):
        raise LubFormatError(f"Tamaño de lua_Number no soportado: {size_of_number}")
    if bits != (6, 8, 9, 9):
        raise LubFormatError(
            f"Layout de instrucción no soportado: SIZE_OP/A/B/C = {bits} "
            "(se esperaba 6/8/9/9, el de Lua 5.0 estándar)."
        )
    if size_of_number == 4:
        reader.warn("lua_Number de 4 bytes (float): inusual en Ragnarok (usa double de 8); "
                    "el archivo podría estar corrupto o ser de otro compilador")
    test = reader.read_number(size_of_number)
    if abs(test - LUA_TEST_NUMBER_50) > 1e-3 * LUA_TEST_NUMBER_50:
        raise LubFormatError(
            f"Número de prueba de la cabecera inválido ({test!r}): "
            "formato de lua_Number no soportado."
        )
    return LubHeader(
        magic="\\x1bLua", version=version, major=major, minor=minor, format=0,
        little_endian=little_endian, size_of_int=size_of_int, size_of_size_t=size_of_size_t,
        size_of_instruction=size_of_instruction, size_of_number=size_of_number,
        integral_flag=0, bit_sizes=bits,
    )


# ──────────────────────────────────────────────
# Constantes
# ──────────────────────────────────────────────

def format_number(v: float) -> str:
    """
    Formatea un lua_Number de forma legible.
    Enteros "normales" sin decimales; el resto con repr() (1e+20, inf, nan...).
    Conserva el signo de -0.0.
    """
    if isinstance(v, float) and v.is_integer() and abs(v) < 1e15:
        if v == 0 and math.copysign(1.0, v) < 0:
            return "-0"
        return str(int(v))
    return repr(v)


@dataclass
class LubConstant:
    type: ConstType
    value: Any
    raw: Optional[bytes] = None   # bytes originales (solo strings), sin \\0 final

    def __str__(self) -> str:
        if self.type == ConstType.NIL:
            return "nil"
        if self.type == ConstType.BOOLEAN:
            return "true" if self.value else "false"
        if self.type == ConstType.NUMBER:
            return format_number(self.value)
        if self.type == ConstType.STRING:
            return repr(self.value)
        return f"<unknown {self.type}>"


def _parse_constant(reader: BinaryReader, header: LubHeader) -> LubConstant:
    t = reader.read_byte()
    if t == ConstType.NIL:
        return LubConstant(ConstType.NIL, None)
    if t == ConstType.BOOLEAN:
        return LubConstant(ConstType.BOOLEAN, reader.read_bool())
    if t == ConstType.NUMBER:
        return LubConstant(ConstType.NUMBER, reader.read_number(header.size_of_number))
    if t == ConstType.STRING:
        raw = reader.read_string_bytes(header.size_of_size_t)
        value = None if raw is None else decode_lua_string(raw)
        return LubConstant(ConstType.STRING, value, raw)
    raise LubFormatError(f"Tipo de constante desconocido: {t}")


# ──────────────────────────────────────────────
# Locales y upvalues (debug)
# ──────────────────────────────────────────────

@dataclass
class LubLocal:
    name: str
    start_pc: int
    end_pc: int


@dataclass
class LubUpvalue:
    name: str


# ──────────────────────────────────────────────
# Función
# ──────────────────────────────────────────────

@dataclass
class LubFunction:
    source_name: Optional[str]
    line_defined: int
    last_line_defined: int
    num_upvalues: int
    num_params: int
    is_vararg: int
    max_stack: int

    code: List[int] = field(default_factory=list)          # instrucciones (uint32)
    constants: List[LubConstant] = field(default_factory=list)
    protos: List["LubFunction"] = field(default_factory=list)  # funciones anidadas

    # Debug info (puede estar stripped)
    line_info: List[int] = field(default_factory=list)
    locals: List[LubLocal] = field(default_factory=list)
    upvalue_names: List[str] = field(default_factory=list)
    lua_version: int = 0x51      # 0x50 o 0x51: decide cómo se decodifican las instrucciones
    source_name_raw: Optional[bytes] = None   # bytes originales del nombre de fuente (para recompilar sin pérdida)

    def __str__(self) -> str:
        name = self.source_name or "<anonymous>"
        return (
            f"LubFunction({name!r}, lines {self.line_defined}-{self.last_line_defined}, "
            f"params={self.num_params}, upvals={self.num_upvalues}, "
            f"stack={self.max_stack}, code={len(self.code)}, "
            f"consts={len(self.constants)}, protos={len(self.protos)})"
        )


def _read_count(reader: BinaryReader, header: LubHeader, what: str, min_elem: int = 1) -> int:
    """
    Lee un contador (int) y verifica que sea plausible: n >= 0 y que n elementos de, al menos,
    `min_elem` bytes cada uno quepan en lo que queda del archivo. Así un contador corrupto se
    detecta ANTES de intentar reservar/leer millones de elementos.
    """
    n = reader.read_int(header.size_of_int)
    if n < 0 or n * min_elem > reader.remaining():
        raise LubFormatError(
            f"Contador inválido para {what}: {n} (offset {reader.pos}, "
            f"quedan {reader.remaining()} bytes, mínimo {min_elem} por elemento)"
        )
    return n


# Cotas MÍNIMAS en bytes por elemento (nunca superiores al tamaño real: un archivo válido no las viola)
def _min_proto_size(header: LubHeader) -> int:
    # source(size_t) + lineDefined(int) [+ lastLineDefined(int) en 5.1] + 4 bytes + 6 contadores(int)
    ints = 6 + (2 if header.version == LUA_VERSION_5_1 else 1)
    return header.size_of_size_t + ints * header.size_of_int + 4


def _check_function_fields(reader: BinaryReader, what: str, version: int, num_upvalues: int,
                           num_params: int, is_vararg: int, max_stack: int) -> None:
    """Valida (como advertencias) los campos escalares de una función."""
    if version == LUA_VERSION_5_1:
        # 5.1: bit0 = HASARG, bit1 = ISVARARG, bit2 = NEEDSARG
        if is_vararg & ~0x07:
            reader.warn(f"{what}: is_vararg={is_vararg} tiene bits desconocidos (Lua 5.1 usa los bits 0-2)")
    elif is_vararg not in (0, 1):
        reader.warn(f"{what}: is_vararg={is_vararg} inesperado en Lua 5.0 (se esperaba 0 o 1)")
    if max_stack < 2:
        reader.warn(f"{what}: maxstacksize={max_stack} (luac nunca genera menos de 2)")
    if num_params > max_stack:
        reader.warn(f"{what}: {num_params} parámetros pero maxstacksize={max_stack}")


_MAX_NESTING = 200   # igual que LUAI_MAXCCALS de Lua: una anidación mayor es un archivo corrupto/hostil


def _parse_function(reader: BinaryReader, header: LubHeader, depth: int = 0) -> LubFunction:
    if depth > _MAX_NESTING:
        raise LubFormatError(f"Funciones anidadas a más de {_MAX_NESTING} niveles (archivo corrupto)")
    source_raw = reader.read_string_bytes(header.size_of_size_t)
    source_name = None if source_raw is None else decode_lua_string(source_raw)
    line_defined = reader.read_int(header.size_of_int)
    last_line_defined = reader.read_int(header.size_of_int)

    num_upvalues = reader.read_byte()
    num_params = reader.read_byte()
    is_vararg = reader.read_byte()
    max_stack = reader.read_byte()
    _check_function_fields(reader, f"función en offset {reader.pos}", header.version,
                           num_upvalues, num_params, is_vararg, max_stack)

    # Código
    code_count = _read_count(reader, header, "código", header.size_of_instruction)
    code: List[int] = []
    for _ in range(code_count):
        # Instruction es normalmente uint32
        instr = reader.read_uint(header.size_of_instruction)
        code.append(instr)

    # Constantes
    const_count = _read_count(reader, header, "constantes", 1)
    constants: List[LubConstant] = []
    for _ in range(const_count):
        constants.append(_parse_constant(reader, header))

    # Prototipos (funciones anidadas)
    proto_count = _read_count(reader, header, "prototipos", _min_proto_size(header))
    protos: List[LubFunction] = []
    for _ in range(proto_count):
        protos.append(_parse_function(reader, header, depth + 1))

    # Debug: line info
    line_count = _read_count(reader, header, "line info", header.size_of_int)
    line_info: List[int] = []
    for _ in range(line_count):
        line_info.append(reader.read_int(header.size_of_int))

    # Debug: locals
    local_count = _read_count(reader, header, "locals", header.size_of_size_t + 2 * header.size_of_int)
    locals_: List[LubLocal] = []
    for _ in range(local_count):
        name = reader.read_string(header.size_of_size_t) or ""
        start_pc = reader.read_int(header.size_of_int)
        end_pc = reader.read_int(header.size_of_int)
        locals_.append(LubLocal(name, start_pc, end_pc))

    # Debug: upvalue names
    upval_count = _read_count(reader, header, "upvalues", header.size_of_size_t)
    upvalue_names: List[str] = []
    for _ in range(upval_count):
        name = reader.read_string(header.size_of_size_t) or ""
        upvalue_names.append(name)
    if upval_count not in (0, num_upvalues):
        reader.warn(f"función con {num_upvalues} upvalues pero {upval_count} nombres de upvalue")

    return LubFunction(
        source_name=source_name,
        line_defined=line_defined,
        last_line_defined=last_line_defined,
        num_upvalues=num_upvalues,
        num_params=num_params,
        is_vararg=is_vararg,
        max_stack=max_stack,
        code=code,
        constants=constants,
        protos=protos,
        line_info=line_info,
        locals=locals_,
        upvalue_names=upvalue_names,
        lua_version=header.version,
        source_name_raw=source_raw,
    )


def _parse_function_50(reader: BinaryReader, header: LubHeader, depth: int = 0) -> LubFunction:
    """
    Función de Lua 5.0 (ldump.c, DumpFunction). Orden de campos:
      source, lineDefined, nups, numparams, is_vararg, maxstacksize,
      lineinfo, locvars, upvalue names, constantes (+ prototipos), código.
    """
    if depth > _MAX_NESTING:
        raise LubFormatError(f"Funciones anidadas a más de {_MAX_NESTING} niveles (archivo corrupto)")
    source_raw = reader.read_string_bytes(header.size_of_size_t)
    source_name = None if source_raw is None else decode_lua_string(source_raw)
    line_defined = reader.read_int(header.size_of_int)
    num_upvalues = reader.read_byte()
    num_params = reader.read_byte()
    is_vararg = reader.read_byte()
    max_stack = reader.read_byte()
    _check_function_fields(reader, f"función en offset {reader.pos}", header.version,
                           num_upvalues, num_params, is_vararg, max_stack)

    line_count = _read_count(reader, header, "line info", header.size_of_int)
    line_info = [reader.read_int(header.size_of_int) for _ in range(line_count)]

    local_count = _read_count(reader, header, "locals", header.size_of_size_t + 2 * header.size_of_int)
    locals_: List[LubLocal] = []
    for _ in range(local_count):
        name = reader.read_string(header.size_of_size_t) or ""
        start_pc = reader.read_int(header.size_of_int)
        end_pc = reader.read_int(header.size_of_int)
        locals_.append(LubLocal(name, start_pc, end_pc))

    upval_count = _read_count(reader, header, "upvalues", header.size_of_size_t)
    upvalue_names = [reader.read_string(header.size_of_size_t) or "" for _ in range(upval_count)]
    if upval_count not in (0, num_upvalues):
        reader.warn(f"función con {num_upvalues} upvalues pero {upval_count} nombres de upvalue")

    const_count = _read_count(reader, header, "constantes", 1)
    constants = [_parse_constant(reader, header) for _ in range(const_count)]

    proto_count = _read_count(reader, header, "prototipos", _min_proto_size(header))
    protos = [_parse_function_50(reader, header, depth + 1) for _ in range(proto_count)]

    code_count = _read_count(reader, header, "código", header.size_of_instruction)
    code = [reader.read_uint(header.size_of_instruction) & 0xFFFFFFFF for _ in range(code_count)]

    return LubFunction(
        source_name=source_name, line_defined=line_defined, last_line_defined=0,
        num_upvalues=num_upvalues, num_params=num_params, is_vararg=is_vararg,
        max_stack=max_stack, code=code, constants=constants, protos=protos,
        line_info=line_info, locals=locals_, upvalue_names=upvalue_names,
        lua_version=header.version, source_name_raw=source_raw,
    )


# ──────────────────────────────────────────────
# API principal
# ──────────────────────────────────────────────

def is_compiled_lub(data: bytes) -> bool:
    """Devuelve True si los bytes empiezan con la firma de Lua bytecode."""
    return len(data) >= 4 and data[:4] == LUA_SIGNATURE


def _explain_not_lub(data: bytes) -> str:
    """Mensaje de error específico según lo que parezca el archivo."""
    if not data:
        return "Archivo vacío"
    if data[:3] == b"\x1bLJ":
        return "Bytecode de LuaJIT (firma ESC 'LJ'): no soportado; solo Lua 5.0 y 5.1"
    head = data[:256]
    if data[:3] == b"\xef\xbb\xbf" or all(b in (9, 10, 13) or 32 <= b < 127 or b >= 128 for b in head):
        return "No es un LUB compilado: parece código fuente Lua en texto plano"
    return f"No es un archivo LUB compilado (firma incorrecta: {data[:4]!r})"


def _text_conversion_hint(data: bytes) -> str:
    """
    Si el archivo parece un bytecode que paso por una conversion de TEXTO (los 0x00 convertidos en 0x20), lo explica.
    Rastro tipico: un tamano de cadena de 1 byte seguido de tres espacios y el '@' del nombre de la fuente
    (`13 20 20 20 40`, cuando deberia ser `13 00 00 00 40`) y/o bytes de cabecera que valen 0x20 en vez de 0x00.
    """
    import re
    head = data[:96]
    if re.search(rb"[\x01-\x7f]   [@=]", head):
        return ("el archivo parece CORRUPTO, no un formato nuevo: los bytes 0x00 fueron sustituidos por 0x20 (espacio) "
                "por una conversion de texto (editor, portapapeles...). No se puede recuperar con seguridad: usa una copia "
                "binaria intacta del original.")
    return ""


@dataclass
class Lub:
    """Representa un archivo .lub completo."""

    header: LubHeader
    main_function: LubFunction
    raw_size: int = 0
    trailing_bytes: bytes = b""   # bytes sobrantes tras la función principal (padding, etc.)
    warnings: List[str] = field(default_factory=list)   # anomalías no fatales detectadas al leer

    @classmethod
    def from_bytes(cls, data: bytes, strict: bool = False) -> "Lub":
        """
        Lee un LUB. Con strict=False (por defecto) las anomalías no fatales (string sin \\0 final,
        lua_Number de 4 bytes, is_vararg raro, formato de cabecera no estándar...) se acumulan en
        `Lub.warnings`; con strict=True cualquiera de ellas lanza LubFormatError.
        """
        data = bytes(data)
        if not is_compiled_lub(data):
            raise LubFormatError(_explain_not_lub(data))

        reader = BinaryReader(data, little_endian=True, strict=strict)  # se ajusta al leer el header
        try:
            header = _parse_header(reader)
            main = (_parse_function_50(reader, header) if header.is_lua_50
                    else _parse_function(reader, header))
        except LubFormatError as e:
            hint = _text_conversion_hint(data)
            if hint and hint not in str(e):
                raise LubFormatError(f"{e} -- {hint}") from None
            raise
        except RecursionError:
            raise LubFormatError("Estructura demasiado anidada (archivo corrupto)") from None

        # En un LUB bien formado no deberían quedar bytes, pero algunos
        # archivos de RO pueden tener padding. Se conservan en trailing_bytes
        # (no se lanza error para ser tolerantes).
        trailing = reader.read_bytes(reader.remaining())

        return cls(header=header, main_function=main, raw_size=len(data),
                   trailing_bytes=trailing, warnings=list(reader.warnings))

    @property
    def version(self) -> int:
        return self.header.version

    def __str__(self) -> str:
        return f"Lub({self.header}, main={self.main_function})"


# ──────────────────────────────────────────────
# Utilidades de inspección (útiles para debug)
# ──────────────────────────────────────────────

def dump_function(func: LubFunction, indent: int = 0) -> str:
    """Devuelve una representación legible de la función y sus protos."""
    pad = "  " * indent
    lines = [
        f"{pad}{func}",
        f"{pad}  source: {func.source_name!r}",
        f"{pad}  params: {func.num_params}  upvalues: {func.num_upvalues}  "
        f"vararg: {func.is_vararg}  maxstack: {func.max_stack}",
        f"{pad}  code: {len(func.code)} instructions",
        f"{pad}  constants ({len(func.constants)}):",
    ]
    for i, c in enumerate(func.constants):
        lines.append(f"{pad}    [{i}] {c}")

    if func.locals:
        lines.append(f"{pad}  locals ({len(func.locals)}):")
        for loc in func.locals:
            lines.append(f"{pad}    {loc.name}  pc {loc.start_pc}-{loc.end_pc}")

    if func.upvalue_names:
        lines.append(f"{pad}  upvalues: {func.upvalue_names}")

    if func.protos:
        lines.append(f"{pad}  nested functions ({len(func.protos)}):")
        for p in func.protos:
            lines.append(dump_function(p, indent + 2))

    return "\n".join(lines)


def summarize_lub(lub: Lub) -> str:
    """Resumen rápido de un LUB."""
    total_funcs = 1
    total_code = len(lub.main_function.code)
    total_consts = len(lub.main_function.constants)

    def walk(f: LubFunction):
        nonlocal total_funcs, total_code, total_consts
        for p in f.protos:
            total_funcs += 1
            total_code += len(p.code)
            total_consts += len(p.constants)
            walk(p)

    walk(lub.main_function)

    return (
        f"{lub.header}\n"
        f"Funciones totales: {total_funcs}\n"
        f"Instrucciones totales: {total_code}\n"
        f"Constantes totales: {total_consts}\n"
        f"Tamaño del archivo: {lub.raw_size} bytes"
        + (f"\nBytes sobrantes al final: {len(lub.trailing_bytes)}" if lub.trailing_bytes else "")
        + "".join(f"\nAdvertencia: {w}" for w in lub.warnings)
    )


# ──────────────────────────────────────────────
# Prueba rápida (solo si se ejecuta directamente)
# ──────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    from pathlib import Path

    if len(sys.argv) < 2:
        print("Uso: python lub_format.py <archivo.lub>")
        sys.exit(1)

    path = Path(sys.argv[1])
    data = path.read_bytes()

    if not is_compiled_lub(data):
        print("No parece un LUB compilado.")
        sys.exit(1)

    try:
        lub = Lub.from_bytes(data)
        print(summarize_lub(lub))
        print()
        print(dump_function(lub.main_function))
    except LubError as e:
        print(f"Error: {e}")
        sys.exit(1)
