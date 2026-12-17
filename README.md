# Toolchain LUB — decompilador y prueba masiva

Decompila los scripts compilados de Ragnarok Online (`.lub` / `.lua` en bytecode de **Lua 5.0 y 5.1**) a código Lua
legible, y verifica el resultado recompilándolo y comparándolo con el original.

## Qué hace el pipeline

1. **Clasifica** cada archivo: bytecode, texto, binario/otro o bytecode corrupto.
2. **Parsea y desensambla** el bytecode (`lub_format.py`, `lub_disasm.py`).
3. **Decompila** (`lub_decompile.py`) y **recompila** el resultado: con `lupa` (Lua 5.1) y, para Lua 5.0, con un `luac` 5.0 externo.
4. **Compara** el bytecode recompilado con el original y lo resume en un reporte (`.txt`) y un `.csv` con el mismo nombre.

## Requisitos

- Python 3 (probado con 3.14).
- `pip install lupa` — necesario para recompilar y comparar bytecode 5.1. Sin lupa el reporte se genera, pero sin recompilación.
- Opcional: un `luac` de **Lua 5.0** (`luac.exe`) para comparar también los `.lub` 5.0. Sin él, los 5.0 solo se validan por sintaxis (`SINTAXIS_OK`).

## Cómo correrlo

```
python batch_test_lub.py "carpeta" --luac50 "luac.exe" --names -o reporte.txt
```

La carpeta se recorre de forma recursiva. Opciones:

| Opción | Efecto |
|---|---|
| `-o ARCHIVO` | Reporte `.txt` (el `.csv` se escribe junto a él con el mismo nombre). |
| `--luac50 RUTA` | `luac` de Lua 5.0 para comparar el bytecode 5.0. |
| `--names` | Decompila con nombres sugeridos en bucles `for..in` (heurística, no los originales; ver `NOMBRES_HEURISTICOS.md`) y verifica que el resultado siga idéntico. |
| `--jobs N` | Procesos en paralelo. |
| `--timeout S` | Segundos máximos por archivo (120 por defecto). |
| `--ext .lub,.lua` | Extensiones a analizar. |
| `--no-roundtrip` | No recompilar (solo parsear y decompilar). |
| `--save-lua DIR` | Guarda el Lua decompilado de los casos con problemas (`--save-all`: de todos). |
| `--limit N` | Solo los primeros N archivos (pruebas rápidas). |

Antes de generar reportes conviene correr los tests: `test_synthetic.py`, `test_robustness.py`, `test_etapa5.py`,
`test_names.py`, `test_heuristic_harness.py` y `test_lua50.py` (este necesita un `luac` 5.0 real, en la carpeta o en la variable `LUAC50`).

## Qué esperar

- **Bytecode válido:** todas las funciones se reconstruyen y el resultado es `IDENTICO` al original. En la carpeta de 2007 (63 bytecode):
  63/63 `IDENTICO` en modo normal y 22/22 en modo `sin_debug`. Los `.lub` 5.0 dan `IDENTICO` con `--luac50` y `SINTAXIS_OK` sin él.
- **`PARSE_ERROR`:** solo en archivos corruptos (ver limitaciones).
- **`TEXTO`:** los `.lua` fuente y los `.lub` que en realidad son texto. No se decompilan: solo se comprueba que compilen.
- **`BINARIO`:** archivos que no son bytecode de Lua ni texto (vacíos, LuaJIT, UTF-16, con bytes NUL). Es habitual que haya 0.

## Tipo de archivo (sección 1 del reporte)

| Tipo | Significado |
|---|---|
| `BYTECODE` | Empieza por la firma de Lua. Se desglosa por versión (5.0 / 5.1). |
| `TEXTO` | Script en texto. Se cuenta cuántos son `.lua` y cuántos `.lub`, cuántos los generó GRF Editor y cuántos no compilan. |
| `PARSE_ERROR` | Tiene firma de bytecode pero no se puede leer. Se agrupa por causa (p. ej. corrupto por conversión de texto). |
| `BINARIO/OTRO` | Vacío, LuaJIT, UTF-16, con bytes NUL o con una firma desconocida. |
| `TIMEOUT` / `CRASH` | El análisis superó el límite de tiempo o el proceso falló. Son bugs a revisar. |

## Estado de la recompilación

| Estado | Significado |
|---|---|
| `IDENTICO` | El Lua decompilado, recompilado, da el mismo bytecode (constantes comparadas por valor). |
| `SINTAXIS_OK` | (Lua 5.0 sin `--luac50`) el Lua generado es válido; el bytecode no se compara. |
| `ESTRUCTURA` | Solo cambian los números de registro y el flujo de datos se verificó idéntico: equivalente. |
| `ESTRUCTURA_SOSPECHOSA` | Solo cambian registros, pero alguna lectura recibe valores de otras instrucciones: **revisar**. |
| `ESTRUCTURA_SIN_VERIFICAR` | Solo cambian registros, pero no se pudo analizar el flujo de datos (función muy grande, etc.). |
| `DIFIERE` | El bytecode recompilado es distinto: revisar (puede ser equivalente, p. ej. un temporal). |
| `NO_COMPILA` | El Lua generado tiene un error de sintaxis: es un **bug** del decompilador. |
| `PARCIAL` | Alguna función quedó como comentario (no se pudo reconstruir). |
| `ERROR_RT` / `ERROR_LUAC` | Falló la comparación, o no se pudo ejecutar `luac` (revisar la ruta; no es un bug del decompilador). |

El modo **`sin_debug`** repite la decompilación ignorando los nombres de locales, que es como vienen la mayoría de los `.lub` de RO.

## Secciones del reporte

1. Archivos por tipo. 2. Parser y desensamblador (incluye la lista de archivos con bytes sobrantes). 3. Decompilación (modo normal y `sin_debug`).
4. Causas de funciones no reconstruidas. 5. Desglose por carpeta. 6. Rendimiento. 7. Archivos con problemas.
8. Listado completo. 9. Texto que no compila. 10. Texto de GRF Editor que compila.

## Limitaciones conocidas

- **Archivos corruptos por conversión de texto.** Si un editor o el portapapeles sustituyó los bytes `0x00` por `0x20`, el bytecode no se puede
  recuperar con seguridad. Salen como `PARSE_ERROR` ("corrupto") y hace falta una copia binaria del archivo.
- **Texto generado por GRF Editor.** El marcador `-- Using GRF Editor Decompiler` indica que el `.lub` es el texto que dejó ese decompilador, no el original.
  Algunas cadenas pueden haber perdido caracteres (aparecen `?`), y algún archivo puede no compilar (sección 9). Se listan en las secciones 9 y 10.
  El original no se puede recuperar de ese texto.
- **Texto que no compila sin ser de GRF Editor.** Puede ser un fragmento (p. ej. entradas de tabla sin la tabla que las contiene). La sección 9 muestra la línea que falla.
- **Bytes sobrantes tras el bytecode.** Algunos archivos traen datos después del final de la función principal. En la carpeta de 2007 son dos
  (`efstids.lub`, 437 bytes; `stateiconimginfo.lub`, 659 bytes). No es relleno de alineación: el contenido repite datos del propio archivo y empieza a mitad
  de una cadena, lo que apunta al resto de una versión anterior más larga. El decompilador no pierde nada (los dos dan `IDENTICO`), pero el archivo no es byte a byte
  lo que el decompilador reproduciría.
- **Lua 5.0 sin `--luac50`:** solo se valida la sintaxis, no el bytecode.
- **`--names`:** los nombres sugeridos son una heurística, no los nombres originales.

## Archivos

`lub_format.py` (parser), `lub_disasm.py`, `lub_decompile.py`, `lub_equiv.py`, `lub_asm.py`, `lub_extract.py`, `batch_test_lub.py` (prueba masiva),
`diff_recompile.py` (diferencias de recompilación de un archivo), `heuristic_*.py` (arnés de heurísticas de nombres), `test_*.py`, `NOMBRES_HEURISTICOS.md` y `LEEME.txt` (notas de la entrega).
