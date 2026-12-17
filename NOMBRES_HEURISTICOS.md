# `--names`: nombres sugeridos para variables de bucle

**Es una sugerencia de legibilidad, no una recuperación del nombre original.**
En las pruebas, el nombre sugerido coincide *exactamente* con el original en el **45,7 %** de los casos
(intervalo de confianza 95 %: 41–51 %). En el ~54 % restante la variable tenía otro nombre (a menudo uno específico del
dominio: `ContentsInfo`, `questId`, `emotionType`...). Un `k` o `v` indica *el rol* (clave/valor del bucle), no el
significado de la variable.

## Qué hace

Hay **dos reglas con respaldo muy distinto**. La cabecera del archivo generado las separa para que no se confundan.

**1. `for ... in pairs(t)` / `for ... in ipairs(t)` — medida (45,7 %).**

| Iterador | 1ª variable | 2ª variable |
|---|---|---|
| `pairs`  | `k` | `v` |
| `ipairs` | `i` | `v` |

**2. `for i = a, b` (numérico) — por CONVENCIÓN, no por evidencia.**
La variable se llama `i`. En las pruebas solo acierta 4 de 15 casos (26,7 %, intervalo 11–52 %): la muestra es pequeña y
el nombre real suele ser otro (`seq`, `cnt`...). Se mantiene porque `i` es el nombre universal de un índice y no afirma
nada falso sobre la variable (a diferencia de `count`, descartado por eso). No uses la cifra del 45,7 % para esta regla.
En los corpus actuales afecta a muy pocas variables (27 renombres en 759 archivos, frente a 578 de `pairs`/`ipairs`).

Cualquier otra variable (3ª en adelante, iteradores distintos de `pairs`/`ipairs`...) conserva su nombre sintético
(`L4_2`). Con debug info, los nombres originales siempre tienen prioridad sobre la sugerencia.

## Uso

```
python lub_decompile.py archivo.lub --names
python batch_test_lub.py "luafiles 2026" -o reporte.txt --names      # verifica que el roundtrip sigue IDENTICO
```

Desactivado por defecto. Cuando se aplica, el archivo de salida lleva al inicio una cabecera de comentario que
indica cuántas variables se renombraron y la precisión medida. Los comentarios no afectan al bytecode.

## Garantías de seguridad (el nombre nunca cambia el significado del programa)

La sugerencia se descarta, y la variable conserva su nombre sintético, si el nombre candidato:

- ya es un **local activo** (p. ej. bucles anidados: el interior no reutiliza `k`/`v` del exterior),
- es un **upvalue** visible en la función,
- coincide con una **global** leída o escrita en la función o en cualquiera de sus funciones anidadas
  (un `local k` taparía esa global y cambiaría el significado),
- aparece como `pairs`/`ipairs` redefinido localmente (el iterador debe ser la global real).

En bucles numéricos anidados solo el exterior se llama `i`; el interior conserva su nombre sintético.

Verificación: con `--names` los corpus mantienen el resultado sin `--names` (`IDENTICO` en todo el bytecode 5.1
comparable; `SINTAXIS_OK`/`IDENTICO` en 5.0).

## Cómo se midió el 45,7 %

`heuristic_harness.py` decompila cada `.lub` con debug info dos veces (con y sin nombres originales) y empareja cada
nombre sintético con el real.

**Importante: se mide con un solo archivo por grupo (`--dedup`).** Un mismo archivo aparece en varias versiones
(original / inglés / español, v1 / v2, 2024 / 2025 / 2026) y repetirlo cuenta los mismos bucles varias veces.
Corpus: 271 archivos con debug → 102 grupos distintos → 1 669 nombres reales, de los que `loop_kv` cubre 385 (23,1 %).

| Nivel | Casos | % |
|---|---|---|
| Exacto | 176 | 45,7 % |
| Misma familia (`k`~`key`, `v`~`value`) | 10 | 2,6 % |
| Distinto | 199 | 51,7 % |
| *Línea base: predecir siempre el nombre real más frecuente* | 73 | 19,0 % |

Sin deduplicar (1 007 casos, con versiones repetidas) el resultado es 43,2 % exacto: la conclusión no cambia.
La estimación anterior de este documento (38,4 %) se hizo con un corpus más pequeño (145 archivos, 81 grupos).

Reproducir la medición:

```
python heuristic_harness.py "luafiles 2024" "luafiles 2025" "luafiles 2026" "luafiles 2007" --cache nombres.json --dedup --rule loop_kv
```

## Limitaciones conocidas

- La medición solo incluye locales que sobreviven sin debug info; un local de un solo uso se inlinea y no se evalúa.
- El corpus procede de un único origen (Gravity/RO); la precisión puede ser distinta en otros códigos. Código más
  antiguo o de ejemplo suele usar `i, v`/`k, v`; código reciente usa más nombres de dominio (`questId`).
- Si cambia el corpus o la regla, hay que re-medir y actualizar `NAMES_ACCURACY` en `lub_decompile.py`.
