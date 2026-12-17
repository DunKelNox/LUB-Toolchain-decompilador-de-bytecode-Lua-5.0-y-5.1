#!/usr/bin/env python3
"""
Tests con bytecode SINTÉTICO (ensamblado con lub_asm.py) para patrones que el corpus real no contiene.

Ejecutar (desde la carpeta de los scripts), con lub_asm.py junto a este archivo:
    python tests\\test_synthetic.py -v        o        python test_synthetic.py -v
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE if (HERE / "lub_format.py").exists() else HERE.parent
for p in (str(HERE), str(ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lub_asm import Fn, I, IBx, IsBx, assemble        # noqa: E402
from lub_format import Lub                              # noqa: E402
from lub_decompile import Options, decompile_lub       # noqa: E402


def dec(fn: Fn, ignore_debug: bool = True) -> str:
    return decompile_lub(Lub.from_bytes(assemble(fn)), Options(ignore_debug=ignore_debug)).strip()


class A1_PseudoInstrucciones(unittest.TestCase):
    """La palabra-datos tras SETLIST con C == 0 (lote > 511) no es una instrucción."""

    @staticmethod
    def tabla_y_llamada(data):
        # return { 1 }, g()    con SETLIST C=0 (+ palabra-datos) o C=1 (control)
        code = [I('NEWTABLE', 0, 0, 0), IBx('LOADK', 1, 0), I('SETLIST', 0, 1, 0 if data is not None else 1)]
        if data is not None:
            code.append(data)
        code += [IBx('GETGLOBAL', 1, 1), I('CALL', 1, 1, 2), I('RETURN', 0, 3, 0), I('RETURN', 0, 1, 0)]
        return Fn(code=code, consts=[1.0, 'g'], maxstack=4)

    def test_control(self):
        self.assertEqual(dec(self.tabla_y_llamada(None)), "return { 1 }, (g())")

    def test_palabra_datos_que_decodifica_a_jmp(self):
        # JMP +1 crearía un label fantasma y partiría la expresión en locales
        self.assertEqual(dec(self.tabla_y_llamada(IsBx('JMP', 0, 1))), "return { 1 }, (g())")

    def test_palabra_datos_numero_de_lote(self):
        self.assertEqual(dec(self.tabla_y_llamada(600)), "return { 1 }, (g())")


class T3_T4_T6(unittest.TestCase):
    def test_local_function_recursiva(self):
        inner = Fn(code=[I('GETUPVAL', 0, 0, 0), I('RETURN', 0, 2, 0), I('RETURN', 0, 1, 0)], nups=1, maxstack=2)
        main = Fn(code=[IBx('CLOSURE', 0, 0), I('MOVE', 0, 0, 0), I('RETURN', 0, 1, 0)], protos=[inner], maxstack=2)
        t = dec(main)
        self.assertRegex(t, r"local function (\w+)\(\)\n\treturn \1\nend")

    def test_swap(self):
        # a, b = b, a : temporales y stores de derecha a izquierda (así lo emite luac)
        sw = [I('MOVE', 3, 1, 0), I('MOVE', 4, 0, 0), I('MOVE', 1, 4, 0), I('MOVE', 0, 3, 0)]
        self.assertEqual(dec(Fn(code=sw + [I('RETURN', 0, 1, 0)], nparams=2, maxstack=6)), "A0_1, A1_2 = A1_2, A0_1")

    def test_swap_en_bucle(self):
        body = [I('MOVE', 7, 1, 0), I('MOVE', 8, 0, 0), I('MOVE', 1, 8, 0), I('MOVE', 0, 7, 0)]
        code = [IBx('LOADK', 3, 0), I('MOVE', 4, 2, 0), IBx('LOADK', 5, 0), IsBx('FORPREP', 3, 4)] + body \
            + [IsBx('FORLOOP', 3, -5), I('RETURN', 0, 1, 0)]
        t = dec(Fn(code=code, consts=[1.0], nparams=3, maxstack=9))
        self.assertRegex(t, r"for \w+ = 1, A2_3 do\n\tA0_1, A1_2 = A1_2, A0_1\nend")

    def test_x_or_tabla(self):
        # JobInheritTable = JobInheritTable or {}   (TEST A C=1 / JMP / NEWTABLE)
        code = [IBx('GETGLOBAL', 0, 0), I('TEST', 0, 0, 1), IsBx('JMP', 0, 1), I('NEWTABLE', 0, 0, 0),
                IBx('SETGLOBAL', 0, 0), I('RETURN', 0, 1, 0)]
        self.assertEqual(dec(Fn(code=code, consts=['JobInheritTable'], maxstack=2)),
                         "JobInheritTable = JobInheritTable or {}")

    def test_x_and_y_con_test_c0(self):
        # TEST A C=0 es 'and' (no 'or')
        code = [IBx('GETGLOBAL', 0, 0), I('TEST', 0, 0, 0), IsBx('JMP', 0, 1), IBx('LOADK', 0, 1),
                IBx('SETGLOBAL', 0, 2), I('RETURN', 0, 1, 0)]
        self.assertEqual(dec(Fn(code=code, consts=['y', 5.0, 'x'], maxstack=2)), "x = y and 5")


class LocalesDeDebug(unittest.TestCase):
    """lub_asm puede emitir locales de debug: ejercita el modo normal (con nombres) frente a sin_debug."""

    def test_local_con_nombre_de_debug(self):
        fn = Fn(code=[IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0), I('RETURN', 0, 1, 0)], consts=[1.0],
                maxstack=2, locals=[("foo", 1, 3)])
        self.assertEqual(dec(fn, ignore_debug=False), "local foo = 1\nreturn foo")

    def test_local_reasignado_en_if_con_y_sin_debug(self):
        # local t = X; if t == nil then t = Y end; return t     (patrón A3 sin necesitar el corpus)
        fn = Fn(code=[IBx('GETGLOBAL', 0, 0), I('EQ', 0, 0, 257), IsBx('JMP', 0, 1), IBx('GETGLOBAL', 0, 2),
                      I('RETURN', 0, 2, 0), I('RETURN', 0, 1, 0)],
                consts=['X', None, 'Y'], maxstack=2, locals=[("t", 1, 6)])
        self.assertEqual(dec(fn, ignore_debug=False), "local t = X\nif t == nil then\n\tt = Y\nend\nreturn t")
        self.assertRegex(dec(fn, ignore_debug=True),
                         r"local (\w+) = X\nif \1 == nil then\n\t\1 = Y\nend\nreturn \1")

    def test_line_info_vacio(self):
        lub = Lub.from_bytes(assemble(Fn(code=[I('RETURN', 0, 1, 0)], line_info=False)))
        self.assertEqual(lub.main_function.line_info, [])
        self.assertEqual(lub.warnings, [])


class AlcanceDeLocalesPorNewTable(unittest.TestCase):
    """NEWTABLE sobre el registro de un local ya declarado => ese local salió de alcance: do ... end."""

    @staticmethod
    def tablas(n):
        K = lambda i: 256 + i
        code = [I('NEWTABLE', 0, 0, 0)]
        consts = [1.0]
        for k in range(n):
            consts += ["campo%d" % k]
            code += [I('NEWTABLE', 1, 0, 0), I('SETTABLE', 1, K(len(consts) - 1), K(0)), I('SETTABLE', 0, K(0), 1)]
        consts += ["t"]
        code += [IBx('SETGLOBAL', 0, len(consts) - 1), I('RETURN', 0, 1, 0)]
        return Fn(code=code, consts=consts, maxstack=4)

    def test_envuelve_las_regiones_en_do_end(self):
        t = dec(self.tablas(2))
        self.assertRegex(t, r"local (\w+) = \{\}\ndo\n\tlocal (\w+) = \{\}\n\t\2\.campo0 = 1\n\t\1\[1\] = \2\nend\n"
                            r"local (\w+) = \{\}\n\3\.campo1 = 1\n\1\[1\] = \3\nt = \1")

    def test_no_supera_el_limite_de_200_locales(self):
        # 250 tablas consecutivas: sin do...end serían 251 locales y Lua no compilaría
        t = dec(self.tablas(250))
        self.assertEqual(t.count("do\n"), 249)
        vivos = max(len([l for l in t.splitlines()[max(0, i - 3):i + 1] if l.lstrip().startswith("local ")])
                    for i in range(len(t.splitlines())))
        self.assertLessEqual(vivos, 3)


class HuecosEnLaPilaDeRegistros(unittest.TestCase):
    """luac solo escribe valores nuevos en la cima de la pila: un salto de registros delata un local oculto."""

    @staticmethod
    def ap_amount(reg_true):
        # local info = LIST[id]; if info ~= nil then [local ap = info.ApAmount;] if ap ~= nil then return true end end
        # return false.     reg_true = 3 -> hay un local oculto en R2;  reg_true = 2 -> la comparación es en línea
        return Fn(code=[IBx('GETGLOBAL', 1, 0), I('GETTABLE', 1, 1, 0), I('EQ', 1, 1, 258), IsBx('JMP', 0, 5),
                        I('GETTABLE', 2, 1, 257), I('EQ', 1, 2, 258), IsBx('JMP', 0, 2),
                        I('LOADBOOL', reg_true, 1, 0), I('RETURN', reg_true, 2, 0),
                        I('LOADBOOL', 2, 0, 0), I('RETURN', 2, 2, 0), I('RETURN', 0, 1, 0)],
                  consts=['LIST', 'ApAmount', None], nparams=1, maxstack=5)

    def test_local_oculto_se_declara(self):
        t = dec(self.ap_amount(3))
        self.assertRegex(t, r"local (\w+) = LIST\[A0_1\]\nif \1 ~= nil then\n\tlocal (\w+) = \1\.ApAmount\n"
                            r"\tif \2 ~= nil then\n\t\treturn true\n\tend\nend\nreturn false")

    def test_sin_hueco_queda_en_linea(self):
        t = dec(self.ap_amount(2))
        # sin hueco de registros la segunda lectura NO es un local: es la cadena `a ~= nil and a.X ~= nil`
        self.assertRegex(t, r"local (\w+) = LIST\[A0_1\]\nif \1 ~= nil and \1\.ApAmount ~= nil then\n"
                            r"\treturn true\nend\nreturn false")

    def test_no_saca_una_lectura_condicional_fuera_de_su_condicion(self):
        # Forma real de IsSkillUsesAp (skillinfo_f.lub): el LOADBOOL va en R4 porque R3 (la lectura
        # `.ApAmount`) sigue vivo => era `if info ~= nil then local ap = info.ApAmount; if ap ~= nil ...`.
        # La lectura debe quedar DENTRO del `if info ~= nil` (declararla antes evaluaria `.ApAmount` con
        # info nil) y recompila a bytecode identico (la forma `a and a.b` daria R3 en vez de R4).
        fn = Fn(code=[IBx('GETGLOBAL', 1, 0), I('GETTABLE', 1, 1, 0), I('LOADNIL', 2, 2, 0), I('EQ', 1, 1, 257),
                      IsBx('JMP', 0, 5), I('GETTABLE', 3, 1, 258), I('EQ', 1, 3, 257), IsBx('JMP', 0, 2),
                      I('LOADBOOL', 4, 1, 0), I('RETURN', 4, 2, 0), I('LOADBOOL', 3, 0, 0), I('RETURN', 3, 2, 0),
                      I('RETURN', 0, 1, 0)],
                  consts=['LIST', None, 'ApAmount'], nparams=1, maxstack=6)
        t = dec(fn)
        self.assertRegex(t, r"if (\w+) ~= nil then\n\tlocal (\w+) = \1\.ApAmount\n\tif \2 ~= nil then\n"
                            r"\t\treturn true\n\tend\nend\nreturn false")


class RangoDeLineasPorFuncion(unittest.TestCase):
    """Options.emit_line_info añade '-- líneas A-B' (posición en el fuente original) a cada función."""

    @staticmethod
    def con_funcion(inner, destino="g"):
        return Fn(code=[IBx('CLOSURE', 0, 0), IBx('SETGLOBAL', 0, 0), I('RETURN', 0, 1, 0)], consts=[destino],
                  protos=[inner], maxstack=2)

    @staticmethod
    def texto(fn_, emit):
        return decompile_lub(Lub.from_bytes(assemble(fn_)), Options(ignore_debug=True, emit_line_info=emit))

    def cuerpo(self, lines):
        return Fn(code=[IBx('LOADK', 0, 0), I('RETURN', 0, 2, 0), I('RETURN', 0, 1, 0)], consts=[1.0],
                  maxstack=2, lines=lines)

    def test_apagado_por_defecto(self):
        t = self.texto(self.con_funcion(self.cuerpo((10, 14))), False)
        self.assertNotIn("--", t)

    def test_rango_en_el_encabezado(self):
        t = self.texto(self.con_funcion(self.cuerpo((10, 14))), True)
        self.assertIn("function g() -- lineas 10-14\n", t)

    def test_funcion_de_una_sola_linea(self):
        t = self.texto(self.con_funcion(self.cuerpo((7, 7))), True)
        self.assertIn("function g() -- linea 7\n", t)

    def test_sin_lineas_no_hay_comentario(self):
        t = self.texto(self.con_funcion(self.cuerpo((0, 0))), True)
        self.assertNotIn("--", t)

    def test_funcion_vacia_como_argumento_no_lleva_comentario(self):
        # f(function() end, 1): un '--' tras 'function()' taparía ', 1)' y rompería la sintaxis
        vacia = Fn(code=[I('RETURN', 0, 1, 0)], maxstack=2, lines=(3, 3))
        main = Fn(code=[IBx('GETGLOBAL', 0, 0), IBx('CLOSURE', 1, 0), IBx('LOADK', 2, 1), I('CALL', 0, 3, 1),
                        I('RETURN', 0, 1, 0)], consts=['f', 1.0], protos=[vacia], maxstack=4)
        t = self.texto(main, True)
        self.assertIn("f(function() end, 1)", t)
        self.assertNotIn("--", t)

    def test_funcion_no_reconstruida_conserva_el_rango(self):
        mala = Fn(code=[0x32 | (3 << 6), I('RETURN', 0, 1, 0)], maxstack=2, lines=(20, 25))
        t = self.texto(self.con_funcion(mala), True)
        self.assertIn("g = function() -- lineas 20-25\n", t)       # las no reconstruidas se muestran como asignación
        self.assertIn("no se pudo reconstruir", t)

    def test_el_chunk_principal_no_lleva_rango(self):
        t = self.texto(self.con_funcion(self.cuerpo((10, 14))), True)
        self.assertEqual(t.count("-- linea"), 1)

    def test_los_comentarios_se_escriben_en_cp949_sin_perder_letras(self):
        # cp949 no tiene letras acentuadas: los comentarios generados deben ser ASCII para no salir como '?'
        mala = Fn(code=[0x32 | (3 << 6), I('RETURN', 0, 1, 0)], maxstack=2, lines=(20, 25))
        t = self.texto(self.con_funcion(mala), True)
        self.assertNotIn("función", t)
        t.encode("cp949")                                   # estricto: no debe lanzar
        self.assertEqual([c for c in t if ord(c) > 127], [])


class IfConCuerpoVacio(unittest.TestCase):
    """`if cond then end` (el JMP salta a la instrucción siguiente). Aparece en el cliente 2026: scripts de equipo
    cuyo cuerpo quedó vacío. Antes la función entera quedaba sin reconstruir ('condición no reconocida')."""

    K = staticmethod(lambda i: 256 + i)

    def test_main_p576_del_cliente_2026(self):
        K = self.K
        fn = Fn(code=[IBx('GETGLOBAL', 0, 0), IBx('LOADK', 1, 1), IBx('LOADK', 2, 2), I('CALL', 0, 3, 1), IBx('GETGLOBAL', 0, 3),
                      IBx('LOADK', 1, 4), I('CALL', 0, 2, 2), I('LT', 0, K(2), 0), IsBx('JMP', 0, 0), I('RETURN', 0, 1, 0)],
                consts=['AddAttrTolerace', 4.0, 7.0, 'GetRefineLevel', 10.0], maxstack=3)
        self.assertEqual(dec(fn), "AddAttrTolerace(4, 7)\nif GetRefineLevel(10) > 7 then\nend")

    def test_main_p1315_del_cliente_2026(self):
        K = self.K
        c = [0.0, 'GetRefineLevel', 2.0, 'math', 'floor', 'GetSkillLevel', 21.0, 'SetEquipTempValue', 5.0, 'AddExtParam', 200.0, 167.0, 10.0, 8.0]
        code = [IBx('LOADK', 0, 0), IBx('LOADK', 1, 0), IBx('LOADK', 2, 0), IBx('GETGLOBAL', 3, 1), IBx('LOADK', 4, 2), I('CALL', 3, 2, 2),
                I('MOVE', 0, 3, 0), IBx('GETGLOBAL', 3, 3), I('GETTABLE', 3, 3, K(4)), I('DIV', 4, 0, K(2)), I('CALL', 3, 2, 2),
                I('MOVE', 1, 3, 0), IBx('GETGLOBAL', 3, 5), IBx('LOADK', 4, 6), I('CALL', 3, 2, 2), I('MOVE', 2, 3, 0),
                IBx('GETGLOBAL', 3, 7), IBx('LOADK', 4, 0), I('MOVE', 5, 2, 0), I('CALL', 3, 3, 1), I('LT', 0, 2, K(8)), IsBx('JMP', 0, 1),
                IBx('LOADK', 2, 8), IBx('GETGLOBAL', 3, 9), IBx('LOADK', 4, 0), IBx('LOADK', 5, 10), I('MUL', 6, 1, K(8)), I('CALL', 3, 4, 1),
                IBx('GETGLOBAL', 3, 9), IBx('LOADK', 4, 0), IBx('LOADK', 5, 11), IBx('LOADK', 6, 12), I('CALL', 3, 4, 1),
                I('LT', 0, K(13), 0), IsBx('JMP', 0, 0), I('RETURN', 0, 1, 0)]
        t = dec(Fn(code=code, consts=c, maxstack=7))
        self.assertNotIn("no se pudo reconstruir", t)
        self.assertTrue(t.endswith("if L0_1 > 8 then\nend"), t[-60:])

    def test_if_vacio_en_medio_del_codigo(self):
        fn = Fn(code=[IBx('GETGLOBAL', 0, 0), I('TEST', 0, 0, 0), IsBx('JMP', 0, 0), IBx('GETGLOBAL', 0, 1), I('CALL', 0, 1, 1),
                      I('RETURN', 0, 1, 0)], consts=['x', 'f'], maxstack=2)
        self.assertEqual(dec(fn), "if x then\nend\nf()")

    def test_if_vacio_con_dos_condiciones(self):
        # if a and b then end: los dos saltos van a la instrucción siguiente; b solo se evalúa si a es verdadero
        fn = Fn(code=[IBx('GETGLOBAL', 0, 0), I('TEST', 0, 0, 0), IsBx('JMP', 0, 3), IBx('GETGLOBAL', 0, 1), I('TEST', 0, 0, 0),
                      IsBx('JMP', 0, 0), I('RETURN', 0, 1, 0)], consts=['a', 'b'], maxstack=2)
        self.assertEqual(dec(fn), "if a and b then\nend")

    def test_if_vacio_anidado(self):
        fn = Fn(code=[IBx('GETGLOBAL', 0, 0), I('TEST', 0, 0, 0), IsBx('JMP', 0, 5), IBx('GETGLOBAL', 0, 1), I('TEST', 0, 0, 0),
                      IsBx('JMP', 0, 0), IBx('GETGLOBAL', 0, 2), I('CALL', 0, 1, 1), I('RETURN', 0, 1, 0)],
                consts=['a', 'b', 'c'], maxstack=2)
        self.assertEqual(dec(fn), "if a then\n\tif b then\n\tend\n\tc()\nend")

    def test_los_if_normales_no_cambian(self):
        # con cuerpo no vacío, la misma condición sigue saliendo como siempre
        fn = Fn(code=[IBx('GETGLOBAL', 0, 0), I('TEST', 0, 0, 0), IsBx('JMP', 0, 2), IBx('GETGLOBAL', 0, 1), I('CALL', 0, 1, 1),
                      I('RETURN', 0, 1, 0)], consts=['x', 'f'], maxstack=2)
        self.assertEqual(dec(fn), "if x then\n\tf()\nend")


if __name__ == "__main__":
    unittest.main()
