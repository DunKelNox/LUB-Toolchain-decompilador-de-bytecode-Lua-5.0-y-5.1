#!/usr/bin/env python3
"""
Tests de robustez de lub_format.py / lub_disasm.py / lub_decompile.py ante archivos corruptos,
truncados, de otros formatos o con anomalías. Fabrican los archivos con lub_asm.py.

Ejecutar (con lub_asm.py junto a este archivo):   python test_robustness.py -v
"""
import struct
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE if (HERE / "lub_format.py").exists() else HERE.parent
for p in (str(HERE), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lub_asm import Fn, I, IBx, assemble                                        # noqa: E402
from lub_format import (Lub, LubFormatError, LubTruncatedError, format_number,   # noqa: E402
                        is_compiled_lub)
from lub_disasm import decode_instruction, disassemble_function, format_instruction  # noqa: E402
from lub_decompile import (FuncDecompiler, Ghost, Options, Unsupported,           # noqa: E402
                           decompile_lub)

RET = I('RETURN', 0, 1, 0)
# Desplazamientos en un chunk 5.1 ensamblado por lub_asm (little-endian, int=4, size_t=4):
OFF_FORMAT, OFF_ENDIAN, OFF_NUMSIZE = 5, 6, 10
OFF_CODECOUNT = 12 + 4 + 8 + 4          # cabecera(12) + source(size_t) + 2 ints + 4 bytes


def good(**kw) -> bytes:
    return assemble(Fn(code=[RET], **kw))


def patched(data: bytes, off: int, new: bytes) -> bytes:
    return data[:off] + new + data[off + len(new):]


class ArchivosQueNoSonLub(unittest.TestCase):
    def test_vacio(self):
        with self.assertRaisesRegex(LubFormatError, "vacío"):
            Lub.from_bytes(b"")

    def test_texto_plano(self):
        with self.assertRaisesRegex(LubFormatError, "texto plano"):
            Lub.from_bytes(b"-- filename : x.lub\nfunction f() return 1 end\n")

    def test_luajit(self):
        with self.assertRaisesRegex(LubFormatError, "LuaJIT"):
            Lub.from_bytes(b"\x1bLJ\x02\x00\x00")

    def test_binario_desconocido(self):
        self.assertFalse(is_compiled_lub(b"\x00\x01\x02\x03\x04"))
        with self.assertRaisesRegex(LubFormatError, "firma incorrecta"):
            Lub.from_bytes(b"\x00\x01\x02\x03\x04\x05")

    def test_version_no_soportada(self):
        with self.assertRaisesRegex(LubFormatError, "no soportada"):
            Lub.from_bytes(patched(good(), 4, b"\x52"))

    def test_acepta_bytearray_y_memoryview(self):
        d = good()
        self.assertEqual(len(Lub.from_bytes(bytearray(d)).main_function.code), 1)
        self.assertEqual(len(Lub.from_bytes(memoryview(d)).main_function.code), 1)


class ArchivosCorruptos(unittest.TestCase):
    def test_truncado(self):
        d = good()
        for cut in (5, 13, 20, 30, len(d) - 1):
            with self.subTest(cut=cut), self.assertRaises((LubTruncatedError, LubFormatError)):
                Lub.from_bytes(d[:cut])

    def test_contador_de_codigo_enorme(self):
        with self.assertRaisesRegex(LubFormatError, "Contador inválido"):
            Lub.from_bytes(patched(good(), OFF_CODECOUNT, struct.pack("<i", 0x10000000)))

    def test_contador_negativo(self):
        with self.assertRaisesRegex(LubFormatError, "Contador inválido"):
            Lub.from_bytes(patched(good(), OFF_CODECOUNT, struct.pack("<i", -5)))

    def test_contador_que_pasaba_la_validacion_laxa(self):
        # n <= bytes restantes (validación antigua) pero n * 4 > bytes restantes (validación nueva)
        d = good()
        restantes = len(d) - OFF_CODECOUNT - 4
        n = restantes // 2
        self.assertLessEqual(n, restantes)
        with self.assertRaisesRegex(LubFormatError, "mínimo 4 por elemento"):
            Lub.from_bytes(patched(d, OFF_CODECOUNT, struct.pack("<i", n)))

    def test_endianness_invalida(self):
        with self.assertRaisesRegex(LubFormatError, "endianness"):
            Lub.from_bytes(patched(good(), OFF_ENDIAN, b"\x02"))

    def test_anidacion_excesiva(self):
        f = Fn(code=[RET])
        for _ in range(250):
            f = Fn(code=[RET], protos=[f])
        with self.assertRaisesRegex(LubFormatError, "anidadas"):
            Lub.from_bytes(assemble(f))

    def test_anidacion_razonable_ok(self):
        f = Fn(code=[RET])
        for _ in range(50):
            f = Fn(code=[RET], protos=[f])
        self.assertEqual(Lub.from_bytes(assemble(f)).warnings, [])


class AnomaliasNoFatales(unittest.TestCase):
    """Se registran en Lub.warnings; con strict=True se convierten en error."""

    def check(self, data: bytes, patron: str):
        lub = Lub.from_bytes(data)
        self.assertTrue(any(patron in w for w in lub.warnings), lub.warnings)
        with self.assertRaisesRegex(LubFormatError, patron):
            Lub.from_bytes(data, strict=True)

    def test_archivo_valido_sin_advertencias(self):
        lub = Lub.from_bytes(assemble(Fn(code=[IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0)], consts=["hola", 3.5, None, True])))
        self.assertEqual(lub.warnings, [])

    def test_string_sin_terminador_cero(self):
        d = assemble(Fn(code=[RET], consts=["hola"]))
        i = d.index(b"hola\x00")
        self.check(patched(d, i + 4, b"X"), "terminador")

    def test_numero_de_4_bytes(self):
        self.check(patched(good(), OFF_NUMSIZE, b"\x04"), "4 bytes")

    def test_formato_de_cabecera_no_estandar(self):
        self.check(patched(good(), OFF_FORMAT, b"\x01"), "no estándar")

    def test_is_vararg_con_bits_desconocidos(self):
        self.check(assemble(Fn(code=[RET], vararg=0x20)), "is_vararg")

    def test_maxstack_menor_que_2(self):
        self.check(assemble(Fn(code=[RET], maxstack=1)), "maxstacksize")

    def test_mas_parametros_que_pila(self):
        self.check(assemble(Fn(code=[RET], nparams=5, maxstack=3)), "parámetros")

    def test_source_name_raw_se_conserva(self):
        self.assertIsNone(Lub.from_bytes(good()).main_function.source_name_raw)


class Disassembler(unittest.TestCase):
    def dis(self, fn: Fn) -> str:
        return disassemble_function(Lub.from_bytes(assemble(fn)).main_function)

    def test_opcode_inexistente(self):
        ins = decode_instruction(0, 0x32 | (3 << 6))
        self.assertFalse(ins.valid)
        self.assertEqual(format_instruction(ins, []), "UNKNOWN_50 raw=0x000000F2")

    def test_tforprep_no_existe_en_51(self):
        self.assertFalse(decode_instruction(0, 38 | (1 << 6), 0x51).valid)

    def test_opcodes_validos_siguen_validos(self):
        for op in range(38):
            self.assertTrue(decode_instruction(0, op, 0x51).valid, op)

    def test_closure_a_proto_inexistente(self):
        t = self.dis(Fn(code=[IBx('CLOSURE', 0, 5), RET]))
        self.assertIn("ERROR: CLOSURE apunta a proto[5] pero solo hay 0", t)

    def test_setlist_c0_al_final(self):
        t = self.dis(Fn(code=[I('NEWTABLE', 0, 0, 0), I('SETLIST', 0, 1, 0)]))
        self.assertIn("ERROR: SETLIST con C=0 al final", t)

    def test_captura_invalida(self):
        inner = Fn(code=[RET], nups=1)
        t = self.dis(Fn(code=[IBx('CLOSURE', 0, 0), I('ADD', 0, 0, 0), RET], protos=[inner]))
        self.assertIn(".capture  upval[0] <- INVALID", t)


class DecompiladorAnteBytecodeInvalido(unittest.TestCase):
    def dec(self, fn: Fn) -> str:
        return decompile_lub(Lub.from_bytes(assemble(fn)), Options(ignore_debug=True))

    def test_opcode_desconocido(self):
        self.assertIn("Unsupported: opcode desconocido 50", self.dec(Fn(code=[0x32 | (3 << 6), RET])))

    def test_closure_a_proto_inexistente(self):
        self.assertIn("Unsupported: CLOSURE en [0] apunta a proto[5]", self.dec(Fn(code=[IBx('CLOSURE', 0, 5), RET])))

    def test_sigue_decompilando_el_resto(self):
        # una función inválida no impide decompilar las demás del archivo
        mala = Fn(code=[0x32 | (3 << 6), RET])
        buena = Fn(code=[IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0), RET], consts=[7.0])
        main = Fn(code=[IBx('CLOSURE', 0, 0), IBx('SETGLOBAL', 0, 0), IBx('CLOSURE', 0, 1), IBx('SETGLOBAL', 0, 1), RET],
                  consts=["mala", "buena"], protos=[mala, buena])
        t = self.dec(main)
        self.assertIn("no se pudo reconstruir", t)
        self.assertIn("return 7", t)


class Varios(unittest.TestCase):
    def test_format_number_conserva_cero_negativo(self):
        self.assertEqual(format_number(-0.0), "-0")
        self.assertEqual(format_number(0.0), "0")
        self.assertEqual(format_number(3.0), "3")


class DefensasInternasDelDecompilador(unittest.TestCase):
    """Casos que el corpus real no alcanza: se prueban llamando a los métodos internos directamente."""

    @staticmethod
    def decompilador() -> FuncDecompiler:
        func = Lub.from_bytes(assemble(Fn(code=[RET]))).main_function
        return FuncDecompiler(func, [], Options(ignore_debug=True))

    def test_retro_sin_ancla_falla_en_voz_alta(self):
        d = self.decompilador()
        g = Ghost()
        g.shared, g.inner, g.anchor, g.container, g.pc = None, None, object(), [], 0
        d.ghost[3] = g
        with self.assertRaisesRegex(Unsupported, "punto de declaración del local R3"):
            d._retro(3, g)

    def test_implicit_local_es_idempotente(self):
        d = self.decompilador()
        d.root_out = []
        n1 = d._implicit_local(1).name
        n2 = d._implicit_local(1).name
        self.assertEqual(n1, n2)
        self.assertEqual(len(d.root_out), 1)               # una sola declaración
        self.assertEqual(d.implicit[1], [(1, n1)])         # y un solo nombre registrado


class BytecodeCorruptoPorConversionDeTexto(unittest.TestCase):
    """GRF 2: skilldescript.lua / skillinfolist.lua llegaron con los 0x00 cambiados por 0x20. El error debe decirlo
    (antes sugeria un formato nuevo: 'lua_Number entero')."""
    H50 = bytes.fromhex("1b4c75615001040404060809090 83f9368e7f57d411b2020204073" .replace(" ", "") + "6b696c6c64657363726970745f")
    H51 = bytes.fromhex("1b4c756151200104040408201320202040736b696c6c696e666f6c6973742e6c7561202020202020")

    def _msg(self, data):
        from lub_format import Lub, LubFormatError
        with self.assertRaises(LubFormatError) as cm:
            Lub.from_bytes(data + b"\x20" * 50)
        return str(cm.exception)

    def test_cabecera_50_corrupta(self):
        self.assertIn("CORRUPTO", self._msg(self.H50))

    def test_cabecera_51_corrupta(self):
        m = self._msg(self.H51)
        self.assertIn("CORRUPTO", m); self.assertIn("0x00", m)

    def test_un_archivo_sin_ese_rastro_no_recibe_la_pista(self):
        from lub_format import Lub, LubFormatError
        with self.assertRaises(LubFormatError) as cm:
            Lub.from_bytes(b"\x1bLuaQ\x00\x01\x04\x04\x04\x08\x01" + b"\x00" * 40)     # integral=1 de verdad
        self.assertNotIn("CORRUPTO", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
