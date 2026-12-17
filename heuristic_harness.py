#!/usr/bin/env python3
"""heuristic_harness.py - mide reglas de nombres contra los nombres reales del debug info.

  python heuristic_harness.py "luafiles 2024" "luafiles 2026" --rule all --cache nombres.json
  python heuristic_harness.py "luafiles 2026" --dry-run
  python heuristic_harness.py --source "mis_lua" --rule all            # solo codigo fuente Lua 5.1 (.lua)
  python heuristic_harness.py "luafiles 2026" --source "mis_lua"       # compilados con debug + fuentes
  python heuristic_harness.py "luafiles 2026" --rule loop_kv --report csv -o loop_kv.csv --verbose
"""
from __future__ import annotations
import argparse, csv, sys, collections
from pathlib import Path
from heuristic_core import load_corpus, load_source_corpus, save_cache, load_cache, evaluate_rule
from heuristic_normalize import match_level


def pct(a, b): return f"{100.0 * a / b:5.1f}%" if b else "   -  "


def print_result(r, top):
    cov = pct(r.suggested, r.total_truth)
    print(f"\n=== Regla: {r.rule} ===")
    print(f"  Cobertura        : {r.suggested} de {r.total_truth} locales con nombre real ({cov})")
    if r.suggested:
        print(f"  Exacto           : {r.exacto:5d}  {pct(r.exacto, r.suggested)}   (linea base 'siempre el mas frecuente': {pct(r.baseline_exacto, r.suggested)})")
        print(f"  Misma familia    : {r.familia:5d}  {pct(r.familia, r.suggested)}   (ej. i ~ idx)")
        print(f"  Distinto         : {r.distinto:5d}  {pct(r.distinto, r.suggested)}")
        lift = r.exacto - r.baseline_exacto
        print(f"  Mejora s/ base   : {'+' if lift >= 0 else ''}{lift} aciertos exactos")
    if r.skipped_timeout:
        print(f"  ! {r.skipped_timeout} archivo(s) abortados por tiempo o error")
    if r.confusions:
        print("  Confusiones mas frecuentes (sugerido -> real):")
        for (s, real), n in r.confusions.most_common(top):
            lvl = "familia" if match_level(s, real) == "familia" else "distinto"
            print(f"     {n:4d}  {s} -> {real}   [{lvl}]")


def main():
    ap = argparse.ArgumentParser(description="Arnes de evaluacion de reglas de nombres.")
    ap.add_argument("carpetas", nargs="*", help="carpetas con .lub compilados (con debug info)")
    ap.add_argument("--source", action="append", default=[], metavar="CARPETA",
                    help="carpeta con codigo FUENTE Lua 5.1 (.lua o .lub en texto); se compila con debug en memoria. Repetible")
    ap.add_argument("--rule", default="all", help="nombre de regla o 'all'")
    ap.add_argument("--report", choices=["txt", "csv"], default="txt")
    ap.add_argument("-o", "--output")
    ap.add_argument("--cache", help="JSON con el corpus alineado (se crea si no existe; evita re-decompilar)")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--dedup", action="store_true",
                    help="un solo archivo por grupo (el de mas nombres). Imprescindible para cifras honestas: las versiones "
                         "repetidas de un mismo archivo (original/ingles/espanol, v1/v2) repiten los mismos casos")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--top", type=int, default=6, help="confusiones a mostrar por regla")
    a = ap.parse_args()

    cache = Path(a.cache) if a.cache else None
    if cache and cache.exists():
        files, stats = load_cache(cache), collections.Counter(cache="reutilizado")
    else:
        for c in a.carpetas:
            if not Path(c).is_dir():
                print(f"ERROR: no existe la carpeta: {c}", file=sys.stderr); return 2
        if not a.carpetas and not a.source:
            ap.error("indica carpetas de .lub y/o --source CARPETA")
        for c in a.source:
            if not Path(c).is_dir():
                print(f"ERROR: no existe la carpeta: {c}", file=sys.stderr); return 2
        files, stats = load_corpus([Path(c) for c in a.carpetas], a.limit) if a.carpetas else ([], collections.Counter())
        if a.source:
            sf, ss = load_source_corpus([Path(c) for c in a.source], a.limit)
            files += sf
            stats.update({"fuente_" + k: v for k, v in ss.items()})
        if cache: save_cache(files, cache)
    if a.dedup:
        best = {}
        for f in files:
            if f.group not in best or len(f.names) > len(best[f.group].names):
                best[f.group] = f
        files = list(best.values())
    import signal
    if not hasattr(signal, "SIGALRM"):
        print("Aviso: en Windows no hay SIGALRM; el limite de tiempo por archivo/regla NO se aplica. "
              "Si una regla se cuelga, interrumpe con Ctrl+C.", file=sys.stderr)
    total = sum(len(f.names) for f in files)
    groups = len({f.group for f in files})
    params = sum(1 for f in files for s in f.names if s.startswith("A"))
    print(f"Corpus{' (1 por grupo)' if a.dedup else ''}: {len(files)} archivos con debug alineados | {groups} grupos distintos (versiones del mismo archivo = 1 grupo)")
    print(f"        estados: {dict(stats)}")
    print(f"        locales con nombre real: {total}  (parametros: {params}, locales: {total - params})")
    if a.dry_run:
        return 0

    from heuristic_rules import RULES
    if a.rule == "all": todo = list(RULES.items())
    elif a.rule in RULES: todo = [(a.rule, RULES[a.rule])]
    else:
        print(f"ERROR: regla desconocida '{a.rule}'. Disponibles: {', '.join(RULES)}", file=sys.stderr); return 2
    results = [evaluate_rule(n, r, files, verbose=a.verbose) for n, r in todo]

    if a.report == "csv":
        out = Path(a.output or f"heuristic_{a.rule}.csv")
        with out.open("w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh); w.writerow(["regla", "archivo", "sintetico", "real", "sugerido", "nivel", "rol", "confianza"])
            for r in results:
                for row in r.rows: w.writerow([r.rule, *row])
        print(f"CSV: {out.resolve()}")
    else:
        for r in results: print_result(r, a.top)
    return 0


if __name__ == "__main__":
    sys.exit(main())
