#!/usr/bin/env python3
"""
Tests de lub_equiv.py (equivalencia por flujo de datos). Incluye una prueba de mutaciones sobre el corpus real:
se cambia UN operando de registro y el análisis debe detectarlo salvo que el cambio sea neutro.

Ejecutar (con lub_asm.py junto a este archivo):   python test_equiv.py -v
"""
import os
import random
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE if (HERE / "lub_format.py").exists() else HERE.parent
for p in (str(HERE), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lub_asm import Fn, I, IBx, IsBx, assemble                  # noqa: E402
from lub_format import Lub, LubError                             # noqa: E402
from lub_disasm import Op, decode_instruction                    # noqa: E402
import lub_equiv as E                                            # noqa: E402

CORPUS = Path(os.environ.get("LUB_CORPUS_ROOT", ROOT))
C51 = CORPUS / "luafiles514" / "lua files"
C50 = CORPUS / "lua files"
RET = I('RETURN', 0, 1, 0)
K = lambda i: 256 + i


def fn(f: Fn):
    return Lub.from_bytes(assemble(f)).main_function


def cmp(a: Fn, b: Fn):
    return E.compare_function(fn(a), fn(b))


class CasosSinteticos(unittest.TestCase):
    def hidden(self, shift):
        """if LIST[p] ~= nil then return true end return false  (los temporales empiezan en R1+shift)"""
        t, r = 1 + shift, 2 + shift
        return Fn(code=[IBx('GETGLOBAL', t, 0), I('GETTABLE', t, t, 0), I('EQ', 1, t, K(1)), IsBx('JMP', 0, 2),
                        I('LOADBOOL', r, 1, 0), I('RETURN', r, 2, 0), I('LOADBOOL', t, 0, 0), I('RETURN', t, 2, 0), RET],
                  consts=['LIST', None], nparams=1, maxstack=6)

    def test_identica(self):
        self.assertIsNone(cmp(self.hidden(0), self.hidden(0)))

    def test_desplazamiento_de_registros_es_equivalente(self):
        self.assertIsNone(cmp(self.hidden(0), self.hidden(1)))
        self.assertIsNone(cmp(self.hidden(0), self.hidden(2)))

    def test_variable_equivocada_se_detecta(self):
        # E) MOVE R2 R0 frente a MOVE R2 R1: solo cambia un registro, pero lee OTRA variable
        a = Fn(code=[I('MOVE', 2, 0, 0), I('RETURN', 2, 2, 0), RET], nparams=2)
        b = Fn(code=[I('MOVE', 2, 1, 0), I('RETURN', 2, 2, 0), RET], nparams=2)
        r = cmp(a, b)
        self.assertEqual(r[0], "DIFF")
        self.assertIn("MOVE", r[1])

    def test_operandos_intercambiados_en_resta_no_conmutativa(self):
        a = Fn(code=[I('SUB', 4, 3, 1), I('RETURN', 4, 2, 0), RET], nparams=4)
        b = Fn(code=[I('SUB', 4, 1, 3), I('RETURN', 4, 2, 0), RET], nparams=4)
        self.assertEqual(cmp(a, b)[0], "DIFF")

    def test_operando_distinto_en_la_lectura_de_la_clave(self):
        a = self.hidden(0)
        b = self.hidden(0)
        b.code[1] = I('GETTABLE', 1, 1, 1)       # lee R1 como clave en vez del parámetro R0
        self.assertEqual(cmp(a, b)[0], "DIFF")

    def ramas(self, reg_else):
        # if p then x = 1 else x = 2 end; return x      (x vive en R1; en la variante mala el else escribe otro registro)
        return Fn(code=[I('TEST', 0, 0, 0), IsBx('JMP', 0, 2), IBx('LOADK', 1, 0), IsBx('JMP', 0, 1),
                        IBx('LOADK', reg_else, 1), I('RETURN', 1, 2, 0), RET], consts=[1.0, 2.0], nparams=1)

    def test_union_de_ramas(self):
        self.assertIsNone(cmp(self.ramas(1), self.ramas(1)))
        r = cmp(self.ramas(1), self.ramas(2))        # el else escribe R2 pero se devuelve R1
        self.assertEqual(r[0], "DIFF")

    def test_renombrado_consistente_con_ramas(self):
        def f(x):
            return Fn(code=[I('TEST', 0, 0, 0), IsBx('JMP', 0, 2), IBx('LOADK', x, 0), IsBx('JMP', 0, 1),
                            IBx('LOADK', x, 1), I('RETURN', x, 2, 0), RET], consts=[1.0, 2.0], nparams=1)
        self.assertIsNone(cmp(f(1), f(3)))

    def test_resultados_multiples_f_de_g(self):
        def f(s):      # return f(g())  con la pila desplazada s registros
            return Fn(code=[IBx('GETGLOBAL', 1 + s, 0), IBx('GETGLOBAL', 2 + s, 1), I('CALL', 2 + s, 1, 0),
                            I('CALL', 1 + s, 0, 0), I('RETURN', 1 + s, 0, 0), RET], consts=['f', 'g'])
        self.assertIsNone(cmp(f(0), f(2)))

    def test_captura_de_upvalue(self):
        inner = Fn(code=[I('GETUPVAL', 0, 0, 0), I('RETURN', 0, 2, 0), RET], nups=1)

        def f(cap):    # local t = {}; return function() return t end   (el cierre captura el registro 'cap')
            return Fn(code=[I('NEWTABLE', 1, 0, 0), IBx('CLOSURE', 2, 0), I('MOVE', 0, cap, 0), I('RETURN', 2, 2, 0), RET],
                      protos=[inner], nparams=1)
        self.assertIsNone(cmp(f(1), f(1)))
        self.assertEqual(cmp(f(1), f(0))[0], "DIFF")       # captura el parámetro en vez de la tabla

    def test_distinto_numero_de_instrucciones(self):
        a = Fn(code=[RET])
        b = Fn(code=[I('MOVE', 0, 0, 0), RET])
        self.assertEqual(cmp(a, b)[0], "DIFF")

    def test_opcode_sin_modelar_es_noverif_no_diff(self):
        a = Fn(code=[0x32 | (3 << 6), RET])                # opcode 50 inexistente
        self.assertEqual(cmp(a, a)[0], "NOVERIF")

    def test_funciones_anidadas_y_clasificacion(self):
        def lub(inner):
            return Lub.from_bytes(assemble(Fn(code=[IBx('CLOSURE', 0, 0), IBx('SETGLOBAL', 0, 0), RET],
                                              consts=['f'], protos=[inner])))
        ok = Fn(code=[I('MOVE', 2, 0, 0), I('RETURN', 2, 2, 0), RET], nparams=2)
        mal = Fn(code=[I('MOVE', 2, 1, 0), I('RETURN', 2, 2, 0), RET], nparams=2)
        self.assertEqual(E.classify(lub(ok), lub(ok)), ("VERIFICADA", ""))
        tipo, detalle = E.classify(lub(ok), lub(mal))
        self.assertEqual(tipo, "SOSPECHOSA")
        self.assertTrue(detalle.startswith("main.p0:"), detalle)       # la diferencia está en la función ANIDADA

    def test_sin_verificar_si_la_funcion_es_enorme(self):
        old = E.MAX_INSTR
        E.MAX_INSTR = 3
        try:
            a = Fn(code=[I('MOVE', 1, 0, 0)] * 6 + [RET], nparams=1)
            self.assertEqual(E.classify(Lub.from_bytes(assemble(a)), Lub.from_bytes(assemble(a)))[0], "SIN_VERIFICAR")
        finally:
            E.MAX_INSTR = old


# ───────────────────────── corpus real ─────────────────────────

def cargar(carpeta):
    out = []
    for f in sorted(carpeta.rglob("*.lub")):
        try:
            out.append((f, Lub.from_bytes(f.read_bytes())))
        except LubError:
            pass
    return out


def funciones(lub):
    def rec(f, p):
        yield p, f
        for k, c in enumerate(f.protos):
            yield from rec(c, f"{p}.p{k}")
    yield from rec(lub.main_function, "main")


@unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1: no existe %s" % C51)
class CorpusReal51(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lubs = cargar(C51)

    def test_toda_funcion_es_equivalente_a_si_misma(self):
        noverif = []
        for f, lub in self.lubs:
            for p, fun in funciones(lub):
                r = E.compare_function(fun, fun)
                if r is not None:
                    noverif.append((f.name, p, r))
        self.assertEqual(noverif, [])

    def test_p16_de_skillinfo_simulado(self):
        # IsSkillUsesAp: el recompilado solo difiere en [8] LOADBOOL y [9] RETURN (R4 -> R3): benigno
        lub = next(l for f, l in self.lubs if f.parent.name == "skillinfoz" and f.name == "skillinfo_f.lub")
        orig = lub.main_function.protos[16]
        new = type(orig)(**{**orig.__dict__, "code": list(orig.code)})
        a = lambda w, v: (w & ~(0xFF << 6)) | (v << 6)
        self.assertEqual(decode_instruction(8, orig.code[8], 0x51).A, 4)
        new.code[8], new.code[9] = a(new.code[8], 3), a(new.code[9], 3)
        self.assertIsNone(E.compare_function(orig, new))
        # y una variante dañada: GETTABLE [5] lee otro registro como tabla
        mal = type(orig)(**{**orig.__dict__, "code": list(new.code)})
        w = mal.code[5]
        mal.code[5] = (w & ~(0x1FF << 23)) | (0 << 23)           # B: R1 -> R0
        self.assertEqual(E.compare_function(orig, mal)[0], "DIFF")

    def test_mutaciones_de_un_operando_se_detectan(self):
        """Cambia UN registro leído por otro registro cualquiera: el análisis debe detectarlo casi siempre
        (las no detectadas son cambios neutros: el otro registro contenía exactamente el mismo valor)."""
        rnd = random.Random(12345)
        casos = detectados = 0
        for f, lub in self.lubs:
            for p, fun in funciones(lub):
                if len(fun.code) > 3000 or len(fun.code) < 6:
                    continue
                try:
                    _, _, fx = E.analyze(fun)
                except E.Unverifiable:
                    continue
                cand = []
                for pc, (reads, *_r) in fx.items():
                    ins = decode_instruction(pc, fun.code[pc], 0x51)
                    op = int(ins.op)
                    if op == int(Op.MOVE):
                        cand.append((pc, "B"))
                    elif op in (int(Op.SETGLOBAL), int(Op.TEST)) or op == int(Op.SETUPVAL):
                        cand.append((pc, "A"))
                    elif op in (int(Op.GETTABLE), int(Op.UNM), int(Op.NOT), int(Op.LEN)):
                        cand.append((pc, "B"))
                if not cand:
                    continue
                pc, campo = rnd.choice(cand)
                w = fun.code[pc]
                ins = decode_instruction(pc, w, 0x51)
                old = getattr(ins, campo)
                nuevo = rnd.choice([r for r in range(0, max(4, fun.max_stack)) if r != old])
                shift, mask = (6, 0xFF) if campo == "A" else (23, 0x1FF)
                mut = type(fun)(**{**fun.__dict__, "code": list(fun.code)})
                mut.code[pc] = (w & ~(mask << shift)) | (nuevo << shift)
                casos += 1
                if E.compare_function(fun, mut) is not None:
                    detectados += 1
        self.assertGreater(casos, 300)
        self.assertGreaterEqual(detectados / casos, 0.90, f"{detectados}/{casos}")
        print(f"\n   [mutaciones] detectadas {detectados} de {casos} ({100 * detectados / casos:.1f}%)")


@unittest.skipUnless(C50.is_dir(), "falta el corpus 5.0: no existe %s" % C50)
class CorpusReal50(unittest.TestCase):
    def test_toda_funcion_es_equivalente_a_si_misma(self):
        malas = []
        for f, lub in cargar(C50):
            for p, fun in funciones(lub):
                r = E.compare_function(fun, fun)
                if r is not None:
                    malas.append((f.name, p, r))
        self.assertEqual(malas, [])


class IntegracionConElHarness(unittest.TestCase):
    """batch_test_lub.struct_status y el reporte distinguen los tres tipos de ESTRUCTURA."""

    @staticmethod
    def lub(code, **kw):
        return Lub.from_bytes(assemble(Fn(code=code, **kw)))

    def test_struct_status(self):
        import batch_test_lub as B
        ok = self.lub([I('MOVE', 2, 0, 0), I('RETURN', 2, 2, 0), RET], nparams=2)
        mal = self.lub([I('MOVE', 2, 1, 0), I('RETURN', 2, 2, 0), RET], nparams=2)
        despl = self.lub([I('MOVE', 3, 0, 0), I('RETURN', 3, 2, 0), RET], nparams=2)
        self.assertEqual(B.struct_status(ok, despl), ("ESTRUCTURA", ""))
        est, det = B.struct_status(ok, mal)
        self.assertEqual(est, "ESTRUCTURA_SOSPECHOSA")
        self.assertIn("MOVE", det)
        old = E.MAX_INSTR
        E.MAX_INSTR = 1
        try:
            self.assertEqual(B.struct_status(ok, despl)[0], "ESTRUCTURA_SIN_VERIFICAR")
        finally:
            E.MAX_INSTR = old

    def test_reporte_muestra_los_tres_estados(self):
        import batch_test_lub as B
        import tempfile
        d = Path(tempfile.mkdtemp())
        (d / "a.lub").write_bytes(assemble(Fn(code=[RET])))
        opts = {"roundtrip": False, "save_lua": None, "save_all": False, "luac50": None}
        res = [B.analyze_file(str(d / "a.lub"), "a.lub", opts) for _ in range(3)]
        for r, st, det in zip(res, ("ESTRUCTURA", "ESTRUCTURA_SOSPECHOSA", "ESTRUCTURA_SIN_VERIFICAR"),
                              ("1ª dif", "main.p0: [1] MOVE: el operando 1 lee valores de distintas instrucciones", "función muy grande")):
            r["rel"] = r["rel"] + st if "rel" in r else st
            for m in r["modes"].values():
                m["roundtrip"], m["rt_detail"] = st, det
        out = d / "r.txt"
        B.write_report(res, d, 1.0, opts, 1, 60.0, out)
        txt = out.read_text(encoding="utf-8")
        for st in ("ESTRUCTURA_SOSPECHOSA", "ESTRUCTURA_SIN_VERIFICAR"):
            self.assertIn(f"recompilado: {st}", txt)
        self.assertIn("flujo de datos se VERIFICÓ idéntico", txt)       # leyenda
        self.assertIn("COMPLETO  ESTRUCTURA_SIN_VERIFICAR", txt)        # columnas separadas en el listado


class LaFormaTambienSeVerifica(unittest.TestCase):
    """lub_equiv no puede dar por equivalentes dos bytecodes que hacen operaciones distintas aunque su flujo de
    datos coincida (ADD frente a SUB, LOADK 1 frente a LOADK 999...): debe ser autosuficiente."""

    @staticmethod
    def F(code, **k):
        return Fn(code=code, nparams=k.pop("np", 3), maxstack=6, **k)

    def casos(self):
        F = self.F
        p1 = Fn(code=[I('ADD', 0, 0, 1), I('RETURN', 0, 2, 0), RET], nparams=2)
        p2 = Fn(code=[I('SUB', 0, 0, 1), I('RETURN', 0, 2, 0), RET], nparams=2)
        return [
            ("ADD frente a SUB", F([I('ADD', 0, 1, 2), I('RETURN', 0, 2, 0), RET]), F([I('SUB', 0, 1, 2), I('RETURN', 0, 2, 0), RET])),
            ("LOADK 1 frente a 999", F([IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0), RET], consts=[1.0]),
             F([IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0), RET], consts=[999.0])),
            ("GETGLOBAL a frente a b", F([IBx('GETGLOBAL', 0, 0), I('RETURN', 0, 2, 0), RET], consts=['a']),
             F([IBx('GETGLOBAL', 0, 0), I('RETURN', 0, 2, 0), RET], consts=['b'])),
            ("SETGLOBAL a frente a b", F([IBx('SETGLOBAL', 0, 0), RET], consts=['a']), F([IBx('SETGLOBAL', 0, 0), RET], consts=['b'])),
            ("GETUPVAL 0 frente a 1", F([I('GETUPVAL', 0, 0, 0), I('RETURN', 0, 2, 0), RET], nups=2),
             F([I('GETUPVAL', 0, 1, 0), I('RETURN', 0, 2, 0), RET], nups=2)),
            ("EQ A=1 frente a A=0", F([I('EQ', 1, 0, 1), IsBx('JMP', 0, 0), RET]), F([I('EQ', 0, 0, 1), IsBx('JMP', 0, 0), RET])),
            ("LOADBOOL true frente a false", F([I('LOADBOOL', 0, 1, 0), I('RETURN', 0, 2, 0), RET]),
             F([I('LOADBOOL', 0, 0, 0), I('RETURN', 0, 2, 0), RET])),
            ("CALL C=2 frente a C=3", F([IBx('GETGLOBAL', 0, 0), I('CALL', 0, 1, 2), I('RETURN', 0, 2, 0), RET], consts=['f']),
             F([IBx('GETGLOBAL', 0, 0), I('CALL', 0, 1, 3), I('RETURN', 0, 2, 0), RET], consts=['f'])),
            ("TEST C=0 frente a C=1", F([I('TEST', 0, 0, 0), IsBx('JMP', 0, 0), RET]), F([I('TEST', 0, 0, 1), IsBx('JMP', 0, 0), RET])),
            ("SETLIST lote 1 frente a 2", F([I('NEWTABLE', 3, 0, 0), IBx('LOADK', 4, 0), I('SETLIST', 3, 1, 1), RET], consts=[1.0]),
             F([I('NEWTABLE', 3, 0, 0), IBx('LOADK', 4, 0), I('SETLIST', 3, 1, 2), RET], consts=[1.0])),
            ("CLOSURE proto[0] frente a proto[1]", Fn(code=[IBx('CLOSURE', 0, 0), I('RETURN', 0, 2, 0), RET], protos=[p1, p2]),
             Fn(code=[IBx('CLOSURE', 0, 1), I('RETURN', 0, 2, 0), RET], protos=[p1, p2])),
            ("distinto nº de parámetros", F([I('RETURN', 0, 1, 0)], np=1), F([I('RETURN', 0, 1, 0)], np=2)),
        ]

    def test_operaciones_distintas_se_detectan(self):
        for nombre, a, b in self.casos():
            with self.subTest(nombre):
                r = cmp(a, b)
                self.assertIsNotNone(r, "se dio por equivalente")
                self.assertEqual(r[0], "DIFF")

    def test_mismo_flujo_pero_distinta_operacion_es_sospechosa_en_classify(self):
        def lub(op):
            return Lub.from_bytes(assemble(Fn(code=[I(op, 0, 1, 2), I('RETURN', 0, 2, 0), RET], nparams=3)))
        tipo, detalle = E.classify(lub('ADD'), lub('SUB'))
        self.assertEqual(tipo, "SOSPECHOSA")
        self.assertIn("ADD", detalle)

    def test_los_renombrados_legitimos_siguen_verificandose(self):
        F = self.F
        # constantes en otro orden y desplazamiento de registros no son diferencias reales
        self.assertIsNone(cmp(F([IBx('GETGLOBAL', 0, 0), IBx('GETGLOBAL', 1, 1), I('RETURN', 0, 3, 0)], consts=['a', 'b']),
                              F([IBx('GETGLOBAL', 0, 1), IBx('GETGLOBAL', 1, 0), I('RETURN', 0, 3, 0)], consts=['b', 'a'])))
        self.assertIsNone(cmp(F([I('MOVE', 3, 0, 0), I('RETURN', 3, 2, 0), RET], np=2),
                              F([I('MOVE', 4, 0, 0), I('RETURN', 4, 2, 0), RET], np=2)))


@unittest.skipUnless(C51.is_dir(), "falta el corpus 5.1: no existe %s" % C51)
class NuncaMenosEstrictoQueSig(unittest.TestCase):
    """Propiedad: si el harness (sig, modo estructura) distingue dos funciones, lub_equiv también debe hacerlo."""

    def test_mutaciones_cualquier_campo(self):
        import batch_test_lub as B
        rnd = random.Random(2024)
        campos = {"A": (6, 0xFF), "C": (14, 0x1FF), "B": (23, 0x1FF), "Bx": (14, 0x3FFFF)}
        casos = distintas_sig = 0
        incumplidas = []
        for f, lub in cargar(C51):
            for p, fun in funciones(lub):
                if not 6 <= len(fun.code) <= 3000:
                    continue
                for _ in range(3):
                    pc = rnd.randrange(len(fun.code))
                    campo = rnd.choice(list(campos))
                    sh, mask = campos[campo]
                    w = fun.code[pc]
                    mut = type(fun)(**{**fun.__dict__, "code": list(fun.code)})
                    mut.code[pc] = (w & ~(mask << sh) & 0xFFFFFFFF) | (rnd.randrange(mask + 1) << sh)
                    try:
                        sd = B.sig(fun, False)[0] != B.sig(mut, False)[0]
                    except (IndexError, KeyError):
                        continue                                 # mutación que apunta a una constante inexistente
                    casos += 1
                    if sd:
                        distintas_sig += 1
                        if E.compare_function(fun, mut) is None:
                            incumplidas.append((f.name, p, pc, campo))
        self.assertGreater(distintas_sig, 200)           # muestra suficiente para que la propiedad signifique algo
        self.assertEqual(incumplidas[:5], [], f"lub_equiv dio por equivalentes {len(incumplidas)} de {distintas_sig}")
        print(f"\n   [propiedad] {distintas_sig} mutaciones que sig distingue: lub_equiv las detectó todas")


if __name__ == "__main__":
    unittest.main()
