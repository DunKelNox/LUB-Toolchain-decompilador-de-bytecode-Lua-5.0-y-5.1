"""Pruebas de Lua 5.0 con un luac 5.0 REAL: compila la fuente, decompila, recompila y exige bytecode identico.
Busca el compilador en la variable de entorno LUAC50, o `luac.exe` / `luac50` / `luac` del PATH (y de la carpeta actual).
Se omite si no encuentra un luac que genere bytecode 5.0.
    set LUAC50=C:\\ruta\\luac.exe        (Windows)        export LUAC50=/ruta/luac50   (Linux)"""
import os, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lub_format import Lub
import lub_decompile as D
import batch_test_lub as B


def _find_luac():
    cands = [os.environ.get("LUAC50"), "./luac.exe", "luac.exe", "luac50", "luac"]
    for c in cands:
        if not c:
            continue
        p = shutil.which(c) or (c if os.path.exists(c) else None)
        if not p:
            continue
        try:
            with tempfile.TemporaryDirectory() as d:
                i, o = os.path.join(d, "i.lua"), os.path.join(d, "o.out")
                Path(i).write_text("x = 1")
                r = subprocess.run([p, "-o", o, i], capture_output=True, timeout=30)
                if r.returncode == 0 and Path(o).read_bytes()[:5] == b"\x1bLua\x50":
                    return p
        except Exception:
            pass
    return None


LUAC = _find_luac()


def comp(src: str) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        i, o = os.path.join(d, "i.lua"), os.path.join(d, "o.out")
        Path(i).write_bytes(src.encode())
        r = subprocess.run([LUAC, "-o", o, i], capture_output=True, timeout=30)
        if r.returncode:
            raise RuntimeError(r.stderr.decode("latin-1"))
        return Path(o).read_bytes()


def roundtrip(src: str, ignore_debug: bool = True):
    lub = Lub.from_bytes(comp(src))
    out = D.decompile_lub(lub, D.Options(ignore_debug=ignore_debug))
    a = B.sig(lub.main_function, ignore_debug)
    b = B.sig(Lub.from_bytes(comp(out)).main_function, ignore_debug)
    return out, a == b


@unittest.skipIf(LUAC is None, "no hay un luac 5.0 (define LUAC50)")
class Lua50(unittest.TestCase):
    def check(self, src, must=None):
        for ign in (True, False):
            out, same = roundtrip(src, ign)
            self.assertTrue(same, ("sin_debug" if ign else "debug") + "\n" + out)
        if must:
            self.assertIn(must, roundtrip(src)[0])

    # ── for numerico: en 5.0 la variable es R(A) y limite/paso quedan por ENCIMA (effecttoolutil.lub) ──
    def test_for_limite_con_llamada(self):
        self.check("function f(t) for i = 0, table.getn(t) do P(i) end end", "for L1_2 = 0, table.getn(")

    def test_for_limite_paso_expresiones(self):
        self.check("function f(a, b) for i = a, b.n, a.step do P(i) end end")

    def test_for_anidados_con_llamadas(self):
        self.check("function f(t, u) for i = 1, table.getn(t) do for j = 1, table.getn(u) do P(i, j) end end end")

    def test_for_con_locales_en_el_cuerpo(self):
        self.check("function f(t) for i = 1, getn(t) do local a = G(i) local b = H(a) P(a, b) end end")

    def test_for_con_break_y_return(self):
        self.check("function f(t) for i = 1, getn(t) do if t[i] == 3 then break end end return 1 end")
        self.check("function f(t) for i = 1, getn(t) do if t[i] then return i end end return nil end")

    # ── repeat ... until: el cuerpo termina antes del until y el temporal de la condicion reutiliza el registro ──
    def test_repeat_condicion_global(self):
        self.check("function f() repeat local x = G() P(x) until y end")

    def test_repeat_condicion_comparacion(self):
        self.check("function f(a) local i = 0 repeat i = i + 1 local x = G(i) until x == a or i > 10 return i end")

    def test_repeat_condicion_llamada(self):
        self.check("function f() repeat local x = G() P(x) until H(1) end")
        self.check("function f(o) repeat local x = G() P(x) until o:done(x) end")

    def test_repeat_con_local_externo_no_se_pliega(self):
        self.check("function f(a) local x = 1 repeat P(x) x = H() until x == a end")
        self.check("function f(a) local x repeat x = G() until x end")

    def test_repeat_anidado(self):
        self.check("function f() repeat local x = G() repeat local z = H() P(z) until w P(x) until y end")

    # ── construcciones generales de 5.0 ──
    def test_construcciones_varias(self):
        for src in (
            "function f(a,b) local x = a and b or 3 return x end",
            "function f(t, v) table.insert(t, v[1], nil == v[2] and 1 or v[2]) end",
            "function f(...) local n = arg.n for i=1,n do P(arg[i]) end return unpack(arg) end",
            "function f(n) local function fib(k) if k < 2 then return k end return fib(k-1) + fib(k-2) end return fib(n) end",
            "function f() local n = 0 return function() n = n + 1 return n end end",
            "function f(t) for k, v in pairs(t) do if type(v) == 'table' then f(v) else P(k, v) end end end",
        ):
            self.check(src)


if __name__ == "__main__":
    unittest.main()
