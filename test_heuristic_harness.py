import unittest, collections
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from heuristic_normalize import match_level, exact_key, is_synthetic, group_key, FAMILIES
from heuristic_core import align, evaluate_rule, FileData, Suggestion, Ctx
from lub_asm import Fn, I, IBx, assemble


class Normalizacion(unittest.TestCase):
    def test_exacto_ignora_mayusculas_guiones_y_sufijo(self):
        self.assertEqual(match_level("skillLevel", "skill_level"), "exacto")
        self.assertEqual(match_level("skillLevel2", "SkillLevel"), "exacto")

    def test_familia(self):
        self.assertEqual(match_level("i", "idx"), "familia")
        self.assertEqual(match_level("k", "key"), "familia")
        self.assertEqual(match_level("v", "value"), "familia")

    def test_i_y_j_son_distintos(self):
        self.assertEqual(match_level("i", "j"), "distinto")

    def test_k_no_es_indice(self):                       # el plan original los mezclaba
        self.assertEqual(match_level("k", "i"), "distinto")

    def test_familias_disjuntas(self):
        todos = [n for v in FAMILIES.values() for n in v]
        self.assertEqual(len(todos), len(set(todos)))

    def test_sintetico(self):
        self.assertTrue(is_synthetic("L4_2")); self.assertTrue(is_synthetic("A0_1"))
        self.assertFalse(is_synthetic("i"))
        self.assertEqual(exact_key("L4_2"), "l4_2")

    def test_grupo_agrupa_versiones(self):
        a = group_key("2024/luafiles514/SkillInfoZ/skillinfo_f.lub")
        b = group_key("2026\\luafiles50\\skillinfo.lub")
        self.assertEqual(a, b)


def _lub(locals_):
    # local foo = G(); return foo, foo   (usado 2 veces: sobrevive como local con y sin debug)
    fn = Fn(code=[IBx('GETGLOBAL', 0, 0), I('CALL', 0, 1, 2), I('MOVE', 1, 0, 0), I('RETURN', 0, 3, 0), I('RETURN', 0, 1, 0)],
            consts=["G"], maxstack=3, locals=locals_)
    return assemble(fn)


class Alineacion(unittest.TestCase):
    def test_empareja_sintetico_con_real(self):
        res, why = align(_lub([("foo", 2, 4)]))
        self.assertEqual(why, "ok")
        lua, names = res
        self.assertEqual(list(names.values()), ["foo"])
        self.assertTrue(is_synthetic(list(names)[0]))
        self.assertIn(list(names)[0], lua)

    def test_local_de_un_solo_uso_no_alinea(self):
        # limitacion conocida: con debug el local se materializa y sin debug se inlinea => flujos distintos => se excluye
        fn = Fn(code=[IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0)], consts=[1.0], maxstack=2, locals=[("foo", 1, 2)])
        res, why = align(assemble(fn))
        self.assertIsNone(res); self.assertEqual(why, "tokens_distintos")

    def test_sin_debug_se_descarta(self):
        res, why = align(_lub([]))
        self.assertIsNone(res); self.assertEqual(why, "sin_debug")


def _fd(group, lua, names):
    return FileData(group + ".lub", group, lua, names)


class Evaluacion(unittest.TestCase):
    def test_acierto_fallo_y_cobertura(self):
        files = [_fd("a", "x", {"L0_1": "foo", "L1_2": "bar", "L2_3": "baz"})]
        rule = lambda ctx: {"L0_1": Suggestion("foo"), "L1_2": Suggestion("nope")}
        r = evaluate_rule("t", rule, files)
        self.assertEqual((r.total_truth, r.suggested, r.exacto, r.distinto), (3, 2, 1, 1))
        self.assertEqual(r.confusions[("nope", "bar")], 1)

    def test_objetivo_sin_nombre_real_se_ignora(self):
        files = [_fd("a", "x", {"L0_1": "foo"})]
        r = evaluate_rule("t", lambda c: {"L9_9": Suggestion("zzz")}, files)
        self.assertEqual(r.suggested, 0)

    def test_linea_base_excluye_el_grupo_propio(self):
        # 'v' aparece 2 veces en el grupo a y 1 en b: para los de a la base solo ve b ('v'), para b ve a ('v')
        files = [_fd("a", "x", {"L0_1": "v", "L1_2": "v"}), _fd("b", "x", {"L0_1": "v"})]
        rule = lambda c: {s: Suggestion("v") for s in ("L0_1", "L1_2")}
        r = evaluate_rule("t", rule, files)
        self.assertEqual(r.exacto, 3); self.assertEqual(r.baseline_exacto, 3)

    def test_linea_base_sin_otros_grupos_no_puntua(self):
        files = [_fd("a", "x", {"L0_1": "v"})]
        r = evaluate_rule("t", lambda c: {"L0_1": Suggestion("v")}, files)
        self.assertEqual(r.baseline_exacto, 0)       # no hay otro grupo del que aprender

    def test_excepcion_en_regla_no_tumba_el_arnes(self):
        def mala(ctx): raise ValueError("boom")
        r = evaluate_rule("t", mala, [_fd("a", "x", {"L0_1": "v"})])
        self.assertEqual(r.skipped_timeout, 1)


class CorpusFuente(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.d = Path(tempfile.mkdtemp())

    def test_fuente_valida_aporta_nombres_reales(self):
        from heuristic_core import load_source_corpus
        (self.d / "a.lua").write_text("function f(items)\n for k, v in pairs(items) do P(k, v) end\n return items, items\nend\n")
        files, st = load_source_corpus([self.d])
        self.assertEqual(len(files), 1)
        self.assertIn("items", files[0].names.values()); self.assertIn("k", files[0].names.values())

    def test_duplicados_exactos_cuentan_una_vez(self):
        from heuristic_core import load_source_corpus
        src = "function f(a) local b = G(a)\n return b, b, a, a end\n"
        (self.d / "x.lua").write_text(src); (self.d / "x.lub").write_text(src)
        files, st = load_source_corpus([self.d])
        self.assertEqual((len(files), st["duplicado"]), (1, 1))

    def test_sintaxis_no_5_1_se_descarta_sin_romper(self):
        from heuristic_core import load_source_corpus
        (self.d / "mal.lua").write_text("goto fin\n::fin::\n")
        files, st = load_source_corpus([self.d])
        self.assertEqual((len(files), st["no_compila_5.1"]), (0, 1))

    def test_bytecode_se_ignora_en_modo_fuente(self):
        from heuristic_core import load_source_corpus
        (self.d / "b.lub").write_bytes(b"\x1bLua")
        files, st = load_source_corpus([self.d])
        self.assertEqual((len(files), st["es_bytecode"]), (0, 1))

    def test_bom_utf8_se_tolera(self):
        from heuristic_core import load_source_corpus
        (self.d / "bom.lua").write_bytes(b"\xef\xbb\xbffunction f(a) local b = G(a)\n return b, b, a, a end\n")
        files, st = load_source_corpus([self.d]); self.assertEqual(len(files), 1)


class AlineamientoTolerante(unittest.TestCase):
    def test_declaracion_multiple_con_y_sin_debug(self):
        from heuristic_core import _pair_tolerant, _tokens
        ctx = "print(1) print(2) print(3) print(4) print(5) print(6)"
        named = _tokens("local temp, temp2 = 0\n" + ctx + "\nlocal x = G(1, 2, 3, 4)\nreturn x, x\n" + ctx)
        anon = _tokens("local L0_4 = 0\nlocal L1_5\n" + ctx + "\nlocal L2_6 = G(1, 2, 3, 4)\nreturn L2_6, L2_6\n" + ctx)
        m = _pair_tolerant(named, anon)
        self.assertEqual(m.get("L2_6"), "x")             # local totalmente dentro de bloques coincidentes: se empareja
        self.assertNotIn("L0_4", m)                      # declarado en una zona que cambio de forma: se descarta
        self.assertNotIn("L1_5", m)                      # (y jamas se asocia a 'temp2' por el borde del bloque)

    def test_sintetico_ambiguo_se_descarta(self):
        from heuristic_core import _pair_tolerant, _tokens
        m = _pair_tolerant(_tokens("f(a) g(b)"), _tokens("f(L0_1) g(L0_1)"))
        self.assertNotIn("L0_1", m)

    def test_verificacion_estricta_detecta_desfase_casual(self):
        from heuristic_core import _pair_strict
        self.assertIsNone(_pair_strict(["a", "b"], ["L1_1", "L1_1"]))   # un sintetico con dos nombres => conflicto


class Reglas(unittest.TestCase):
    def test_loop_kv_ignora_iteradores_que_no_son_pairs(self):
        import heuristic_rules as R
        o = R.rule_loop_kv(Ctx("f", "for L1_1, L2_2 in string.gmatch(A0_1) do end\nfor L3_3, L4_4 in myipairs(A0_1) do end", {}))
        self.assertEqual(o, {})

    def setUp(self):
        import heuristic_rules as R; self.R = R

    def ctx(self, lua): return Ctx("f.lub", lua, {})

    def test_loop_kv(self):
        o = self.R.rule_loop_kv(self.ctx("for L4_2, L5_3 in pairs(A0_1) do end\nfor L6_4, L7_5 in ipairs(A0_1) do end"))
        self.assertEqual([o[s].name for s in ("L4_2", "L5_3", "L6_4", "L7_5")], ["k", "v", "i", "v"])

    def test_loop_numeric(self):
        self.assertEqual(self.R.rule_loop_numeric(self.ctx("for L1_1 = 1, 3 do end"))["L1_1"].name, "i")

    def test_singular_y_palabras_reservadas(self):
        o = self.R.rule_loop_elem_singular(self.ctx("for L1_1, L2_2 in ipairs(enemies) do end"))
        self.assertEqual(o["L2_2"].name, "enemy")
        self.assertEqual(self.R._safe("end"), "end_")

    def test_contador_vs_acumulador(self):
        o = self.R.rule_counter_acc(self.ctx("L1_1 = L1_1 + 1\nL2_2 = L2_2 + L3_3\nL4_4 = L4_4 .. L5_5"))
        self.assertEqual([o[s].name for s in ("L1_1", "L2_2", "L4_4")], ["count", "total", "text"])

    def test_el_scan_no_se_cuelga_con_texto_largo(self):
        import time; t = time.time()
        self.R.rule_counter_acc(self.ctx("L1_1 = L2_2 + 1\n" * 20000))
        self.assertLess(time.time() - t, 3)


if __name__ == "__main__":
    unittest.main()
