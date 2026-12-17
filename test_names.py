"""--names: los nombres sugeridos jamas deben cambiar el significado del programa.
Cada caso compila una fuente 5.1 (lupa), decompila con names=True, recompila y exige bytecode IDENTICO."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from lupa import lua51
except ImportError:
    lua51 = None
from lub_format import Lub
import lub_decompile as D
import batch_test_lub as B

if lua51:
    _rt = lua51.LuaRuntime(unpack_returned_tuples=True, encoding=None)
    _dump = _rt.eval("function(src) return string.dump(assert(loadstring(src)), true) end")


def comp(src): return bytes(_dump(src.encode()))


def run(src, names=True):
    o = D.Options(ignore_debug=True, names=names)
    out = D.decompile_lub(Lub.from_bytes(comp(src)), o)
    a = B.sig(Lub.from_bytes(comp(src)).main_function, True)
    b = B.sig(Lub.from_bytes(comp(out)).main_function, True)
    return out, a == b, o


@unittest.skipIf(lua51 is None, "requiere lupa")
class Names(unittest.TestCase):
    def test_pairs_ipairs_se_renombran_y_recompilan_identico(self):
        out, same, o = run("local t = {}\nfor k0, v0 in pairs(t) do P(k0, v0) end\nfor i0, v0 in ipairs(t) do P(i0, v0) end")
        self.assertTrue(same, out)
        self.assertIn("for k, v in pairs(", out); self.assertIn("for i, v in ipairs(", out)
        self.assertEqual(o.names_applied, 4)

    def test_desactivado_por_defecto(self):
        out, same, o = run("local t = {}\nfor a, b in pairs(t) do P(a, b) end", names=False)
        self.assertTrue(same); self.assertNotIn("for k, v", out); self.assertEqual(o.names_applied, 0)
        self.assertNotIn("--names", out)

    def test_cabecera_documenta_que_son_sugerencias(self):
        out, _, _ = run("local t = {}\nfor a, b in pairs(t) do P(a, b) end")
        self.assertTrue(out.startswith("-- [decompilador --names]"))
        self.assertIn("SUGERIDO", out); self.assertIn(D.NAMES_ACCURACY, out)

    def test_sin_cambios_no_hay_cabecera(self):
        out, _, o = run("local x = 1\nP(x)")
        self.assertEqual(o.names_applied, 0); self.assertNotIn("--names", out)

    def test_no_tapa_una_global_llamada_k(self):
        # `k` global leida dentro del bucle: un `local k` la tapariamos y cambiaria el significado
        out, same, o = run("local t = {}\nfor a, b in pairs(t) do P(a, k) end")
        self.assertTrue(same, out); self.assertNotIn("for k,", out)

    def test_no_tapa_una_global_v_en_una_funcion_anidada(self):
        out, same, o = run("local t = {}\nfor a, b in pairs(t) do P(function() return v end) end")
        self.assertTrue(same, out); self.assertNotIn(", v in", out)

    def test_no_tapa_un_upvalue(self):
        # padre con debug (upvalue 'k') e hija sin nombres: la hija no debe llamar 'k' a su variable de bucle
        lub = Lub.from_bytes(comp("local k = 5\nfunction f(t) for a, b in pairs(t) do P(a, k) end end"))
        inner = lub.main_function.protos[0]
        out = D.decompile_function(inner, D.Options(ignore_debug=True, names=True), upvalue_names=("k",))
        self.assertNotIn("for k,", out)          # 'k' ya es un upvalue visible: se queda sintetico
        self.assertIn(", v in pairs", out)       # 'v' si esta libre
        out2 = D.decompile_function(inner, D.Options(ignore_debug=True, names=True), upvalue_names=("zzz",))
        self.assertIn("for k, v in pairs", out2)

    def test_bucles_anidados_no_reutilizan_el_nombre(self):
        out, same, o = run("local t = {}\nfor a, b in pairs(t) do for c, d in pairs(b) do P(a, b, c, d) end end")
        self.assertTrue(same, out)
        self.assertEqual(out.count("for k, v in pairs"), 1)      # el interior queda con nombres sinteticos

    def test_iteradores_que_no_son_pairs_no_se_tocan(self):
        out, same, o = run("for a, b in string.gmatch('x', 'y') do P(a, b) end\nfor c, d in next, {} do P(c, d) end")
        self.assertTrue(same, out); self.assertEqual(o.names_applied, 0)

    def test_pairs_redefinido_como_local_no_aplica(self):
        out, same, o = run("local pairs = Q\nfor a, b in pairs({}) do P(a, b) end")
        self.assertTrue(same, out); self.assertEqual(o.names_applied, 0)

    # ── for numerico -> `i` (convencion) ──
    def test_for_numerico_se_llama_i(self):
        out, same, o = run("for a = 1, 3 do P(a) end")
        self.assertTrue(same, out); self.assertIn("for i = 1, 3 do", out)
        self.assertEqual((o.names_applied, o.names_applied_num), (1, 1))

    def test_for_numerico_anidado_no_repite_i(self):
        out, same, o = run("for a = 1, 3 do for b = 1, 3 do P(a, b) end end")
        self.assertTrue(same, out); self.assertEqual(out.count("for i ="), 1)

    def test_for_numerico_no_tapa_una_global_i(self):
        out, same, o = run("for a = 1, 3 do P(a, i) end")
        self.assertTrue(same, out); self.assertNotIn("for i =", out)

    def test_for_numerico_dentro_de_ipairs_no_choca(self):
        out, same, o = run("local t = {}\nfor a, b in ipairs(t) do for c = 1, 3 do P(a, b, c) end end")
        self.assertTrue(same, out)
        self.assertIn("for i, v in ipairs", out); self.assertNotIn("for i = 1", out)

    def test_cabecera_distingue_convencion_de_medicion(self):
        out, _, _ = run("for a = 1, 3 do P(a) end")
        self.assertIn("POR CONVENCION", out); self.assertIn(D.NAMES_ACCURACY_NUM, out)
        self.assertNotIn(D.NAMES_ACCURACY, out)             # no se atribuye al `for` numerico la cifra de pairs/ipairs
        out2, _, _ = run("local t = {}\nfor a, b in pairs(t) do P(a, b) end")
        self.assertNotIn("POR CONVENCION", out2); self.assertIn(D.NAMES_ACCURACY, out2)

    def test_for_numerico_desactivado_por_defecto(self):
        out, same, o = run("for a = 1, 3 do P(a) end", names=False)
        self.assertTrue(same); self.assertNotIn("for i =", out)


if __name__ == "__main__":
    unittest.main()
