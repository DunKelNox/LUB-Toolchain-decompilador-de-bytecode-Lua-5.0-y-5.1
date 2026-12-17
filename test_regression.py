#!/usr/bin/env python3
"""
Tests de regresión del decompilador LUB (etapa 1: A3 — registros leídos "fuera de alcance").

Usan archivos reales del corpus (carpetas 'lua files' y 'luafiles514' junto a los scripts).
Si una carpeta no existe, los tests que la necesitan se saltan.

Ejecutar (desde la carpeta de los scripts):
    python tests\test_regression.py -v          (si está en la subcarpeta tests)
    python test_regression.py -v                (si está junto a los scripts)
Si el corpus está en otra carpeta:  set LUB_CORPUS_ROOT=C:\\ruta\\que\\contiene\\las\\carpetas
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE if (HERE / "lub_format.py").exists() else HERE.parent   # funciona en tests\ o junto a los scripts
sys.path.insert(0, str(ROOT))

from lub_format import Lub                       # noqa: E402
from lub_decompile import Options, decompile_lub  # noqa: E402

import os
CORPUS = Path(os.environ.get("LUB_CORPUS_ROOT", ROOT))   # carpeta que contiene "lua files" y "luafiles514"
C50 = CORPUS / "lua files"
C51 = CORPUS / "luafiles514" / "lua files"
FAIL = "no se pudo reconstruir"


def decomp(path: Path, ignore_debug: bool) -> str:
    lub = Lub.from_bytes(path.read_bytes())
    return decompile_lub(lub, Options(ignore_debug=ignore_debug))


@unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1: no existe %s" % C51)
class Etapa1_A3_51(unittest.TestCase):
    """x = e; if c then x = e2 end; ...usa x...  (sin debug info)  y  local implícito asignado en un if."""

    FILES = [
        "exmacro/tactic_exmacro.lub",
        "newskillinfo/skillinfo_f.lub",
        "premiumcampain/premiumcampain_msg_f.lub",
        "skillinfoz/skillinfo_f.lub",
        "stateicon/stateiconinfo_f.lub",
        "wndinfo.lub",
    ]

    def test_sin_debug_completo(self):
        for rel in self.FILES:
            with self.subTest(rel):
                self.assertNotIn(FAIL, decomp(C51 / rel, True))

    def test_normal_completo(self):
        for rel in self.FILES:
            with self.subTest(rel):
                self.assertNotIn(FAIL, decomp(C51 / rel, False))

    def test_local_reasignado_en_if(self):
        # T1: la lectura posterior al if usa el MISMO local, no uno nuevo
        t = decomp(C51 / "exmacro/tactic_exmacro.lub", True)
        self.assertRegex(t, r"local (\w+) = UserTacticInfoList\[\w+\]\n\s+if \1 == nil then\n\s+\1 = TacticInfo\n\s+end")
        self.assertRegex(t, r"return (\w+)\.bUsing, \1\.nMainSelNum")

    def test_local_implicito_asignado_en_if(self):
        t = decomp(C51 / "wndinfo.lub", True)
        self.assertRegex(t, r"local (\w+)\n\s+local (\w+) = GetWindowString\(\w+\)\n\s+if \2 ~= nil then\n\s+\1 = _G\[\2\]\n\s+end")

    def test_no_inventa_local_implicito_en_temporales(self):
        # Regresión del primer intento: un temporal de string.sub(v, s_pos + 7, -1) dentro de un if
        # no debe convertirse en 'local L14_3' implícito.
        t = decomp(C51 / "skillinfoz/skillinfo_f.lub", False)
        self.assertIn('local temp = subStr .. "^FF1493" .. string.sub(v, s_pos + 7, -1)', t)
        self.assertNotIn("local L14_3\n", t)


@unittest.skipUnless(C50.is_dir(), "falta el corpus 5.0: no existe %s" % C50)
class Etapa1_A3_50(unittest.TestCase):
    FILES = ["skillinfoz/skillinfo_f.lub", "stateicon/stateiconinfo_f.lub"]

    def test_sin_debug_completo(self):
        for rel in self.FILES:
            with self.subTest(rel):
                self.assertNotIn(FAIL, decomp(C50 / rel, True))


@unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1: no existe %s" % C51)
class Etapa2_Comparaciones_y_nil(unittest.TestCase):
    """EQ con B > C (el valor de C ya existía => local) y 'X = nil' sin local espurio."""

    def test_eq_operando_derecho_era_local(self):
        # original: local t = GetLayerSizeType(x); if LAYER_SMALL == t   (sin debug no se ve el local)
        t = decomp(C51 / "spreditinfo/_new_2dlayerdir_f.lub", True)
        self.assertRegex(t, r"local (\w+) = GetLayerSizeType\(\w+\)\n\s+if LAYER_SMALL == \1 then")

    def test_nil_temporal_no_crea_local(self):
        # luac omite el LOADNIL al inicio de la función: 'X = nil' no debe declarar un local
        for rel, var in (("exmacro/init_exmacro.lub", "SaveData_ExMacro_FileNames"),
                         ("skillinfoz/skillinfo_f.lub", "JobInheritTable")):
            for ign in (False, True):
                with self.subTest(rel, ignore_debug=ign):
                    t = decomp(C51 / rel, ign)
                    self.assertIn("%s = nil\n\t%s = {}" % (var, var), t)
                    self.assertNotRegex(t, r"local L\d+_\d+\n\t%s = L" % var)

    def test_move_a_local_desde_temporal_recolocable(self):
        # original: local temp = a .. b .. c; v = temp   (CONCAT en Rtemp + MOVE Rlocal Rtemp).
        # luac escribiría el CONCAT directo en el local, así que sin debug el temporal debe ser un local.
        t = decomp(C51 / "skillinfoz/skillinfo_f.lub", True)
        self.assertRegex(t, r'local (L\d+_\d+) = subStr \.\. "\^FF1493" \.\. string\.sub\([^\n]*\)\n\s+(L\d+_\d+) = \1\n')


@unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1: no existe %s" % C51)
class Etapa3_Saltos_encadenados(unittest.TestCase):
    """luac fusiona saltos: 'else break' al final de un bucle y 'if' interior que termina con el exterior."""

    JOBNAME = [C51.parent / "datainfo" / "jobname_f.lub", C51 / "datainfo" / "jobname_f.lub"]

    def test_else_break_en_for_in(self):
        for ign in (False, True):
            with self.subTest(ignore_debug=ign):
                t = decomp(C51 / "chatwndinfo/chatwndinfo_f.lub", ign)
                self.assertNotIn(FAIL, t)
                self.assertRegex(t, r"if \w+ ~= nil then\n\s+SetSubChatWndOption\([^\n]*\)\n\s+else\n\s+break\n\s+end")

    def test_if_interior_termina_con_el_exterior(self):
        for f in self.JOBNAME:
            if not f.is_file():
                continue
            for ign in (False, True):
                with self.subTest(f.parent.name, ignore_debug=ign):
                    t = decomp(f, ign)
                    self.assertNotIn(FAIL, t)
                    self.assertRegex(t, r"if \w+ == true then\n\s+if PetIllustNameTable_Eng\[(\w+)\] ~= nil then\n\s+\w+ = PetIllustNameTable_Eng\[\1\]\n\s+end\n\s+else\n\s+return GetPetIllustName\(\1\)\n\s+end")


@unittest.skipUnless(C50.is_dir(), "falta el corpus 5.0: no existe %s" % C50)
class Etapa3_Saltos_encadenados_50(unittest.TestCase):
    def test_completos(self):
        for rel in ("chatwndinfo/chatwndinfo_f.lub", "datainfo/jobname_f.lub"):
            for ign in (False, True):
                with self.subTest(rel, ignore_debug=ign):
                    self.assertNotIn(FAIL, decomp(C50 / rel, ign))


@unittest.skipUnless(C50.is_dir(), "falta el corpus 5.0: no existe %s" % C50)
class Etapa7_NewTable_50(unittest.TestCase):
    """Lua 5.0: el hint de tamaño hash del NEWTABLE solo cuenta los campos 'nombre = v'.
    Con hint 0, 'nombre = v' son sentencias sueltas (no campos del constructor); '[expr] = v' sí van dentro."""

    def test_nombre_igual_v_con_hint_cero_son_sentencias(self):
        for ign in (False, True):
            with self.subTest("1@ma_b", ignore_debug=ign):
                t = decomp(C50 / "effecttool/1@ma_b.lub", ign)
                self.assertRegex(t, r"local (\w+) = \{\}\n\1\.dir1 = \{ -2, 2, -2 \}\n\1\.dir2 = ")

    def test_optioninfo(self):
        t = decomp(C50 / "optioninfo/optioninfo.lub", False)
        self.assertRegex(t, r"local (\w+) = \{\}\n\1\.Window_XPos = -1\n\1\.Window_YPos = -1\n")
        # las claves '["/hunting"] = v' (no son 'nombre = v') siguen dentro del constructor
        self.assertIn('["/hunting"] = MsgStrID.MSI_HUNTING,', t)

    def test_corchetes_siguen_en_el_constructor(self):
        # 'AccNameTable = { [ACCESSORY_IDs.X] = "...", ... }': claves '[expr]' no cuentan para el hint hash
        t = decomp(C50 / "datainfo/accname.lub", False)
        self.assertRegex(t, r"AccNameTable = \{\n\t\[ACCESSORY_IDs\.\w+\] = ")

    def test_tablas_en_do_end(self):
        # 29 tablas que reutilizan R1: cada una es un local dentro de do ... end (no 29 locales acumulados)
        t = decomp(C50 / "effecttool/1@ma_b.lub", False)
        self.assertGreaterEqual(t.count("\ndo\n"), 28)
        self.assertRegex(t, r"local (\w+) = \{\}\ndo\n\tlocal (\w+) = \{\}\n\t\2\.dir1 = .*\n(?:\t.*\n)*?\t\1\[0\] = \2\nend\n")


@unittest.skipUnless(C50.is_dir(), "falta el corpus 5.0: no existe %s" % C50)
class Etapa9_Huecos_de_registros(unittest.TestCase):
    """Un salto en la numeración de registros revela un local de un solo uso que sin debug no se ve."""

    def test_local_de_un_solo_uso_50(self):
        t = decomp(C50 / "skilleffectinfo/skilleffectinfo_f.lub", True)
        self.assertRegex(t, r"function HaveSkillEffectInfo\(\w+\)\n\tlocal (\w+) = SKILL_EFFECT_INFO_LIST\[\w+\]\n\tif \1 ~= nil then")
        t = decomp(C50 / "spreditinfo/2dlayerdir_f.lub", True)
        self.assertRegex(t, r"local (\w+) = GetLayerSizeType\(robeID\)\n\tif \1 == LAYER_BIG and ")

    @unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1")
    def test_lectura_condicional_no_se_saca_de_la_condicion_51(self):
        # IsSkillUsesAp: `info ~= nil and info.ApAmount ~= nil`: la lectura de ApAmount es condicional
        for ign in (False, True):
            with self.subTest(ignore_debug=ign):
                t = decomp(C51 / "skillinfoz/skillinfo_f.lub", ign)
                self.assertNotRegex(t, r"local \w+ = \w+\.ApAmount")
                self.assertRegex(t, r"if \w+ ~= nil and \w+\.ApAmount ~= nil then")


@unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1: no existe %s" % C51)
class Etapa11_LineInfo(unittest.TestCase):
    """--line-info: '-- líneas A-B' por función, sin alterar nada más."""

    @staticmethod
    def quitar(t):
        import re
        return re.sub(r" -- lineas? \d+(-\d+)?(?=\n)", "", t)

    def test_rango_de_una_funcion_real(self):
        lub = Lub.from_bytes((C51 / "skillinfoz/skillinfo_f.lub").read_bytes())
        t = decompile_lub(lub, Options(emit_line_info=True))
        self.assertIn("function IsSkillUsesAp(SkillID) -- lineas 448-461\n", t)

    def test_solo_agrega_comentarios(self):
        for rel in ("skillinfoz/skillinfo_f.lub", "wndinfo.lub", "chatwndinfo/chatwndinfo_f.lub"):
            for ign in (False, True):
                with self.subTest(rel, ignore_debug=ign):
                    lub = Lub.from_bytes((C51 / rel).read_bytes())
                    a = decompile_lub(lub, Options(ignore_debug=ign))
                    b = decompile_lub(lub, Options(ignore_debug=ign, emit_line_info=True))
                    self.assertIn("-- linea", b)
                    self.assertEqual(self.quitar(b), a)

    def test_el_resultado_se_puede_escribir_en_cp949_sin_perdidas(self):
        # lub_decompile.py --line-info --encoding cp949: ningún comentario debe salir como '?'
        lub = Lub.from_bytes((C51 / "skillinfoz/skillinfo_f.lub").read_bytes())
        t = decompile_lub(lub, Options(emit_line_info=True))
        self.assertEqual(t.encode("cp949").decode("cp949"), t)
        self.assertNotIn("?", [l for l in t.splitlines() if "-- linea" in l][0])


if __name__ == "__main__":
    unittest.main()
