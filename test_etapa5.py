"""Regresion de la etapa 5: cada caso compila una fuente Lua 5.1 (lupa), la decompila, la recompila y exige
bytecode identico. Se omite si lupa no esta instalado."""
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


def comp(src):
    return bytes(_dump(src.encode()))


def roundtrip(src):
    o = D.Options(); o.ignore_debug = True
    out = D.decompile_lub(Lub.from_bytes(comp(src)), o)
    a = B.sig(Lub.from_bytes(comp(src)).main_function, True)
    b = B.sig(Lub.from_bytes(comp(out)).main_function, True)
    return out, a == b


@unittest.skipIf(lua51 is None, "requiere lupa")
class Etapa5(unittest.TestCase):
    def check(self, src, must=None):
        out, same = roundtrip(src)
        self.assertTrue(same, out)
        if must:
            self.assertIn(must, out)

    def test_arg_implicito_en_vararg(self):      # adventureguide_f / enchantlist_f
        self.check("function f(a, ...)\n for i, v in ipairs(arg) do G(i, v) end\nend")

    def test_temporal_en_for_in_no_es_local(self):
        self.check("function f(a, ...)\n for i, v in ipairs(arg) do\n if type(v) ~= 'string' then M('x' .. 8 + i) end\n end\n"
                   " local t = { A = a, R = {} }\n for k, v in ipairs(arg) do t.R[k] = v end\n a.C[1] = t\nend")

    def test_local_escrito_en_ramas_y_leido_despues(self):   # cashemotionlist_f sin debug
        self.check("function f(p, q)\n local a, s\n if nil == q or '' == q then a = X s = Y else a = q .. '.a' s = q .. '.s' end\n"
                   " local i = 1\n return a, s, i\nend")

    def test_closure_captura_local_nunca_escrito(self):
        self.check("local a, b\nfunction f(x) return a, b, x end\nprint(f)")

    def test_local_vivo_dentro_de_if_anidado(self):          # skillinfo_f
        self.check("function f(id) local s = L[id]\n local a\n if s ~= nil then local ap = s.ApAmount\n"
                   " if ap ~= nil then return true end end\n return false end")

    def test_if_vacio_al_final_no_se_une_al_siguiente(self): # equipmentproperties p3274
        self.check("function f(x, y)\n if 8 < x then A(1)\n if 0 < y then end end\n if 10 < x then B(2) end\nend")

    def test_else_vacio_explicito(self):                      # equipmentproperties p251
        self.check("function f(a)\n local v = 0\n v = G(2046)\n if v < 3 then else end\nend")

    def test_self_con_clave_en_registro(self):                # enchantlist (>255 constantes)
        pre = "\n".join('X("s%d")' % i for i in range(300))
        self.check(pre + "\nTable[6].Slot[0]:SetEnchant(0, 'a', 5)\nTable[6].Slot[0]:Add('a', 'b', 1, { 'S', 10 })")

    # ── etapa 6: `cond and V1 or V2` con la condicion en otros registros (qatoolchangejob.lub) ──
    def test_ternario_con_comparacion_nil(self):
        self.check("function f(t, v) table.insert(t, v[1], nil == v[2] and 1 or v[2]) end",
                   "nil == A1_2[2] and 1 or A1_2[2]")

    def test_ternario_con_test_simple(self):
        self.check("function f(v, p) local x = p and 1 or 2 return x end", "A1_2 and 1 or 2")

    def test_ternario_cadena_and(self):
        self.check("function f(a, b, c) return a and b and c and 1 or 2 end")

    def test_ternario_con_testset(self):      # antes: 'TESTSET dentro de una condicion' (funcion sin reconstruir)
        self.check("function f(a, b) return a < b and a or b end", "A0_1 < A1_2 and A0_1 or A1_2")

    def test_ternario_no_confunde_if_else_de_asignacion(self):
        self.check("function f(c) local x\n if c then x = 1 else x = 2 end\n return x end")
        self.check("function f(c, d) local x\n if c then x = 1 end\n if x then P() else x = 2 end\n return x end")

    # ── etapa 7: local previo consumido por el 1er test y releido por el 2o (emotionlist_f.lub, sin debug) ──
    def test_local_previo_releido_en_cadena_con_else(self):
        self.check("function f(a)\n local i = Q[a]\n if i ~= nil and T[i] ~= nil then return 1 else return 2 end\nend",
                   "if L1_2 ~= nil and T[L1_2] ~= nil then")

    def test_emotionlist_forma_real(self):
        self.check("function f(idx)\n local info = ORDER[idx + 1]\n if info ~= nil and EmotionList[info] ~= nil then\n"
                   " local msg = EmotionList[info].msgStr\n if msg ~= nil then return msg else return '' end\n"
                   " else\n return ''\n end\nend")

    def test_cadena_de_tres_y_or_con_local_previo(self):
        self.check("function f(a)\n local i = Q[a]\n if i ~= nil and T[i] ~= nil and U[i] ~= nil then return 1 else return 2 end\nend")
        self.check("function f(a)\n local i = Q[a]\n if i == nil or T[i] == nil then return 1 else return 2 end\nend")

    def test_temporales_normales_no_se_declaran_como_local(self):
        out, same = roundtrip("function f(a, b)\n if a.x ~= nil and b.y ~= nil then P() else Q() end\nend")
        self.assertTrue(same); self.assertNotIn("local", out)


if __name__ == "__main__":
    unittest.main()
