# LUB Toolchain — decompilador de bytecode Lua 5.0 / 5.1

Decompila scripts compilados de **Ragnarok Online** (`.lub` / `.lua` en bytecode de **Lua 5.0 y 5.1**) a código Lua legible
y **verifica el resultado**: recompila el Lua generado y lo compara con el bytecode original.

> Sin dependencias externas para decompilar (solo Python estándar). `lupa` y un `luac` 5.0 son opcionales y se usan únicamente para la verificación.

## Resultados

Prueba masiva sobre cuatro colecciones de scripts del cliente (más una quinta de apoyo). En todas, **el 100 % de las funciones se reconstruye**
y **todos los archivos de bytecode recompilan a bytecode idéntico**, tanto en modo normal como en modo `sin_debug` (ignorando los nombres de locales, como vienen la mayoría de los `.lub` de RO).

| Colección  | Archivos | Bytecode (5.0 / 5.1) | Funciones | Reconstruidas | `IDENTICO` normal | `IDENTICO` sin_debug | Tiempo |
|------------|---------:|---------------------:|----------:|--------------:|------------------:|---------------------:|-------:|
| 2007       |       81 |          63 (3 / 60) |       199 |         100 % |           63 / 63 |              22 / 22 |   21 s |
| 2024       |      359 |       331 (62 / 269) |     1.050 |         100 % |         331 / 331 |              89 / 89 |  116 s |
| 2025       |      498 |        485 (0 / 485) |    12.896 |         100 % |         485 / 485 |              77 / 77 |  201 s |
| 2026       |      901 |       867 (61 / 806) |    24.612 |         100 % |         867 / 867 |            181 / 181 |  372 s |
| 2026 (GSF) |       38 |          38 (0 / 38) |    12.999 |         100 % |           38 / 38 |                9 / 9 |   65 s |

Las colecciones pueden compartir archivos entre sí, por lo que no se suman. Los reportes completos están en [`docs/`].

Rendimiento: un archivo de 8,5 MB con 12.948 funciones (`equipmentproperties.lub`) se decompila en unos 13 s.

Lo que **no** es bytecode válido se clasifica y se explica, no se oculta: en la colección 2026 hay 2 archivos corruptos por conversión de texto
(ver [Limitaciones](#limitaciones-conocidas)) y algunos scripts en texto plano que no compilan.

## Qué hace el pipeline

1. **Clasifica** cada archivo: bytecode, texto, binario/otro o bytecode corrupto.
2. **Parsea y desensambla** el bytecode (`lub_format.py`, `lub_disasm.py`).
3. **Decompila** (`lub_decompile.py`) y **recompila** el resultado: con `lupa` (Lua 5.1) y, para Lua 5.0, con un `luac` 5.0 externo.
4. **Compara** el bytecode recompilado con el original y lo resume en un reporte `.txt` y un `.csv` con el mismo nombre.

## Requisitos

- Python 3 (probado con 3.12 en Linux y 3.14 en Windows).
- `pip install -r requirements.txt` (instala `lupa`): necesario para recompilar y comparar bytecode 5.1. Sin `lupa` el reporte se genera, pero sin recompilación.
- Opcional: un `luac` de **Lua 5.0** (`luac.exe`) para comparar también los `.lub` 5.0. Sin él, los 5.0 solo se validan por sintaxis (`SINTAXIS_OK`).
  El repositorio no incluye binarios: compila uno desde las fuentes de Lua 5.0.x (<https://www.lua.org/ftp/>) y pásalo con `--luac50`.

## Uso

```
python batch_test_lub.py "carpeta" --luac50 "luac.exe" --names -o reporte.txt
```

La carpeta se recorre de forma recursiva. Opciones:

| Opción            | Efecto                                                                |
|-------------------|-----------------------------------------------------------------------|
| `-o ARCHIVO`      | Reporte `.txt` (el `.csv` se escribe junto a él con el mismo nombre). |
| `--luac50 RUTA`   | `luac` de Lua 5.0 para comparar el bytecode 5.0.                      |
| `--names`         | Decompila con nombres sugeridos en bucles `for..in` (heurística, no los originales; ver [`NOMBRES_HEURISTICOS.md`](NOMBRES_HEURISTICOS.md)) y verifica que el resultado siga idéntico.                        |
| `--jobs N`        | Procesos en paralelo.                                                 |
| `--timeout S`     | Segundos máximos por archivo (120 por defecto).                       |
| `--ext .lub,.lua` | Extensiones a analizar.                                               |
| `--no-roundtrip`  | No recompilar (solo parsear y decompilar).                            |
| `--save-lua DIR`  | Guarda el Lua decompilado de los casos con problemas (`--save-all`: de todos). |
| `--limit N`       | Solo los primeros N archivos (pruebas rápidas).                       |

Para inspeccionar un solo archivo: `python test_lub_parser.py archivo.lub --summary` (también `--dump`, `--code`, `--function-tree`, `--stats`).

## Tests

```
python test_synthetic.py
python test_robustness.py
python test_etapa5.py            # requiere lupa
python test_names.py             # requiere lupa
python test_heuristic_harness.py
python test_equiv.py
python test_extract.py
python test_regression.py
python test_lua50.py             # requiere un luac 5.0 real (carpeta, PATH o variable LUAC50); se omite si no lo encuentra
```

Se ejecutan automáticamente en GitHub Actions (sin `luac` 5.0, por lo que `test_lua50.py` se omite allí).

## Interpretar el reporte

### Tipo de archivo (sección 1)

| Tipo                | Significado                                                                    |
|---------------------|--------------------------------------------------------------------------------|
| `BYTECODE`          | Empieza por la firma de Lua. Se desglosa por versión (5.0 / 5.1).              |
| `TEXTO`             | Script en texto. Se cuenta cuántos son `.lua` y cuántos `.lub`, cuántos los generó GRF Editor y cuántos no compilan. |
| `PARSE_ERROR`       | Tiene firma de bytecode pero no se puede leer. Se agrupa por causa (p. ej. corrupto por conversión de texto). |
| `BINARIO/OTRO`      | Vacío, LuaJIT, UTF-16, con bytes NUL o con una firma desconocida.              |
| `TIMEOUT` / `CRASH` | El análisis superó el límite de tiempo o el proceso falló. Son bugs a revisar. |

### Estado de la recompilación

| Estado                     | Significado                                                                                   |
|----------------------------|-----------------------------------------------------------------------------------------------|
| `IDENTICO`                 | El Lua decompilado, recompilado, da el mismo bytecode (constantes comparadas por valor).      |
| `SINTAXIS_OK`              | (Lua 5.0 sin `--luac50`) el Lua generado es válido; el bytecode no se compara.                |
| `ESTRUCTURA`               | Solo cambian los números de registro y el flujo de datos se verificó idéntico: equivalente.   |
| `ESTRUCTURA_SOSPECHOSA`    | Solo cambian registros, pero alguna lectura recibe valores de otras instrucciones: **revisar**. |
| `ESTRUCTURA_SIN_VERIFICAR` | Solo cambian registros, pero no se pudo analizar el flujo de datos (función muy grande, etc.). |
| `DIFIERE`                  | El bytecode recompilado es distinto: revisar (puede ser equivalente, p. ej. un temporal).     |
| `NO_COMPILA`               | El Lua generado tiene un error de sintaxis: es un **bug** del decompilador.                   |
| `PARCIAL`                  | Alguna función quedó como comentario (no se pudo reconstruir).                                |
| `ERROR_RT` / `ERROR_LUAC`  | Falló la comparación, o no se pudo ejecutar `luac` (revisar la ruta; no es un bug del decompilador). |

### Secciones del reporte

1. Archivos por tipo. 2. Parser y desensamblador. 3. Decompilación (modo normal y `sin_debug`). 4. Causas de funciones no reconstruidas.
5. Desglose por carpeta. 6. Rendimiento. 7. Archivos con problemas. 8. Listado completo. 9. Texto que no compila. 10. Texto de GRF Editor que compila.

## Limitaciones conocidas

- **Archivos corruptos por conversión de texto.** Si un editor o el portapapeles sustituyó los bytes `0x00` por `0x20`, el bytecode no se puede recuperar con seguridad. Salen como `PARSE_ERROR` ("corrupto") y hace falta una copia binaria del archivo.
- **Texto generado por GRF Editor.** El marcador `-- Using GRF Editor Decompiler` indica que el `.lub` es el texto que dejó ese decompilador, no el original. Algunas cadenas pueden haber perdido caracteres (aparecen `?`) y algún archivo puede no compilar (sección 9). El original no se puede recuperar de ese texto.
- **Texto que no compila sin ser de GRF Editor.** Puede ser un fragmento (p. ej. entradas de tabla sin la tabla que las contiene). La sección 9 muestra la línea que falla.
- **Bytes sobrantes tras el bytecode.** Algunos archivos traen datos después del final de la función principal. El decompilador no pierde nada, pero el archivo no es byte a byte lo que el decompilador reproduciría.
- **Lua 5.0 sin `--luac50`:** solo se valida la sintaxis, no el bytecode.
- **`--names`:** los nombres sugeridos son una heurística, no los nombres originales.
- Los nombres de variables locales solo se conservan si el archivo trae debug info.

## Estructura del repositorio

| Archivo                      | Función                                                       |
|------------------------------|---------------------------------------------------------------|
| `lub_format.py`              | Parser del formato de bytecode 5.0 / 5.1                      |
| `lub_disasm.py`              | Desensamblador                                                |
| `lub_decompile.py`           | Decompilador                                                  |
| `lub_equiv.py`, `lub_asm.py` | Comparación de equivalencia y ensamblado para la verificación |
| `lub_extract.py`             | Extracción de datos de los scripts                            |
| `batch_test_lub.py`          | Prueba masiva y generación de reportes                        |
| `diff_recompile.py`          | Diferencias de recompilación de un archivo                    |
| `heuristic_*.py`             | Arnés de heurísticas de nombres (`--names`)                   |
| `test_*.py`                  | Tests                                                         |
| `docs/reportes/`             | Reportes de las pruebas masivas                               |

## Aviso legal

Proyecto independiente, sin relación con Gravity Co., Ltd. ni con los autores de Ragnarok Online. *Ragnarok Online* es marca de sus respectivos propietarios.
Este repositorio **no incluye archivos del juego**: solo las herramientas. Úsalas con archivos que tengas derecho a analizar.

## Licencia
MIT
