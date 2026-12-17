#!/usr/bin/env python3
"""
Tests de lub_extract.py: serialización exacta, extracción de funciones y elección de funciones fallidas.

Ejecutar (con lub_asm.py junto a este archivo):   python test_extract.py -v
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE if (HERE / "lub_format.py").exists() else HERE.parent
for p in (str(HERE), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lub_asm import Fn, I, IBx, assemble                          # noqa: E402
from lub_format import Lub, LubError                               # noqa: E402
import lub_decompile as D                                          # noqa: E402
import lub_extract as X                                            # noqa: E402

CORPUS = Path(os.environ.get("LUB_CORPUS_ROOT", ROOT))
C51 = CORPUS / "luafiles514"
C50 = CORPUS / "lua files"
RET = I('RETURN', 0, 1, 0)


def lubs(carpeta):
    for f in sorted(carpeta.rglob("*.lub")):
        raw = f.read_bytes()
        try:
            yield f, raw, Lub.from_bytes(raw)
        except LubError:
            pass


class Serializacion(unittest.TestCase):
    def test_ida_y_vuelta_sintetica(self):
        inner = Fn(code=[I('GETUPVAL', 0, 0, 0), I('RETURN', 0, 2, 0), RET], nups=1, lines=(3, 5), locals=[("x", 1, 3)])
        main = Fn(code=[IBx('LOADK', 0, 0), IBx('CLOSURE', 1, 0), I('MOVE', 0, 0, 0), IBx('SETGLOBAL', 1, 1), RET],
                  consts=["hola", "g", 3.5, None, True], protos=[inner], maxstack=3)
        data = assemble(main)
        lub = Lub.from_bytes(data)
        self.assertEqual(X.dump_lub(lub), data)
        self.assertEqual(Lub.from_bytes(X.dump_lub(lub)).main_function, lub.main_function)

    @unittest.skipUnless(C51.is_dir() or C50.is_dir(), "falta el corpus")
    def test_todo_el_corpus_se_reescribe_byte_a_byte(self):
        n = 0
        for carpeta in (C51, C50):
            if not carpeta.is_dir():
                continue
            for f, raw, lub in lubs(carpeta):
                with self.subTest(f.name):
                    self.assertEqual(X.dump_lub(lub), raw)
                n += 1
        self.assertGreater(n, 100)


class Extraccion(unittest.TestCase):
    def sintetico(self):
        bad1 = Fn(code=[0x32 | (3 << 6), RET], maxstack=2)                              # opcode inexistente (2 instr.)
        bad2 = Fn(code=[0x33 | (3 << 6), I('MOVE', 0, 0, 0), I('MOVE', 0, 0, 0), I('MOVE', 0, 0, 0), RET], maxstack=2)
        bad3 = Fn(code=[IBx('CLOSURE', 0, 9), RET], maxstack=2)                         # CLOSURE a un proto inexistente
        ok = Fn(code=[IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0), RET], consts=[7.0], maxstack=2)
        code = []
        for k in range(4):
            code += [IBx('CLOSURE', 0, k), IBx('SETGLOBAL', 0, k)]
        return Lub.from_bytes(assemble(Fn(code=code + [RET], consts=["a", "b", "c", "d"], protos=[bad1, bad2, bad3, ok], maxstack=2)))

    def test_get_function(self):
        lub = self.sintetico()
        self.assertEqual(len(X.get_function(lub.main_function, "main.p1").code), 5)
        self.assertEqual(len(X.get_function(lub.main_function, "main").protos), 4)
        for mala in ("p1", "main.p9", "main.x", "main.p0.p0"):
            with self.assertRaises(ValueError):
                X.get_function(lub.main_function, mala)

    def test_la_funcion_extraida_se_decompila_igual(self):
        lub = self.sintetico()
        ok = X.get_function(lub.main_function, "main.p3")
        extraido = Lub.from_bytes(X.dump_lub(lub, ok))
        self.assertEqual(extraido.main_function, ok)
        self.assertEqual(D.decompile_lub(extraido, D.Options(ignore_debug=True)).strip(), "return 7")

    def test_fallidas_una_por_causa_y_la_mas_pequena(self):
        lub = self.sintetico()
        fallos = X.failed_functions(lub)
        self.assertEqual(sorted(p for p, _ in fallos), ["main.p0", "main.p1", "main.p2"])
        rep = X.representativas(fallos, lub, 10)
        self.assertEqual(sorted(p for p, _ in rep), ["main.p0", "main.p2"])      # p0 y p1 comparten causa: gana p0 (2 instr.)

    def test_el_limite_se_respeta(self):
        lub = self.sintetico()
        self.assertEqual(len(X.representativas(X.failed_functions(lub), lub, 1)), 1)

    @unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1")
    def test_funcion_real_extraida_decompila_igual_que_en_el_archivo(self):
        f = next(p for p in C51.rglob("skillinfo_f.lub") if p.parent.name == "skillinfoz")
        lub = Lub.from_bytes(f.read_bytes())
        fn = X.get_function(lub.main_function, "main.p16")
        solo = Lub.from_bytes(X.dump_lub(lub, fn))
        t_solo = D.decompile_lub(solo, D.Options())
        # dentro del archivo la función sale como `function(...) <cuerpo> end`; extraída pasa a ser el cuerpo principal
        cuerpo = [l[1:] if l.startswith("\t") else l for l in D.decompile_function(fn, D.Options()).strip().splitlines()[1:-1]]
        self.assertEqual(t_solo.strip().splitlines(), cuerpo)
        self.assertNotIn("no se pudo reconstruir", t_solo)


class LineaDeComandos(unittest.TestCase):
    def test_extrae_a_una_carpeta(self):
        lub = Extraccion().sintetico()
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "grande.lub"
            src.write_bytes(X.dump_lub(lub))
            out = Path(d) / "repro"
            old = sys.argv
            sys.argv = ["lub_extract.py", str(src), "--fallidas", "5", "--func", "main.p3", "-o", str(out)]
            try:
                self.assertEqual(X.main(), 0)
            finally:
                sys.argv = old
            nombres = sorted(p.name for p in out.glob("*.lub"))
            self.assertEqual(nombres, ["grande__main.p0.lub", "grande__main.p2.lub", "grande__main.p3.lub"])
            for p in out.glob("*.lub"):
                Lub.from_bytes(p.read_bytes())                  # cada archivo es un .lub válido


if __name__ == "__main__":
    unittest.main()
