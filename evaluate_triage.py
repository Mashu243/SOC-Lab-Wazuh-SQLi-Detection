#!/usr/bin/env python3
"""Faza 3 — pomiar dokladnosci AI Triage vs reczne etykiety.
SOC-Lab-Wazuh-SQLi-Detection

Porownuje data/triage/triage_*.csv (verdict AI) z data/labels.csv (label reczny)
i liczy: dokladnosc, precision/recall dla TP, macierz pomylek.
TP = atak, reszta (FP/benign) = nie-atak, w uproszczeniu binarnym.
Wiersze bez etykiety recznej sa pomijane.

Uzycie (terminal PyCharma):
    python evaluate_triage.py
    python evaluate_triage.py data/triage/triage_2026-12-12_2048.csv
    python evaluate_triage.py data/triage/triage_2026-12-12_2048.csv data/labels.csv
"""
import csv
import sys
from collections import Counter
from pathlib import Path


def load_labels(path: Path) -> dict[str, str]:
    out = {}
    if not path.exists():
        return out
    for r in csv.DictReader(path.open(encoding="utf-8")):
        if r.get("alert_id") and r.get("label"):
            out[r["alert_id"]] = r["label"].strip()
    return out


def load_triage(path: Path) -> list[dict]:
    return list(csv.DictReader(path.open(encoding="utf-8")))


def main() -> int:
    triage_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if triage_path is None:
        files = sorted(Path("data/triage").glob("triage_*.csv"))
        if not files:
            print("Brak plikow data/triage/triage_*.csv — najpierw odpal ai_triage.py.", file=sys.stderr)
            return 2
        triage_path = files[-1]
        print(f"Uzywam najnowszego: {triage_path}")
    labels_path = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("data/labels.csv")
    labels = load_labels(labels_path)
    rows = load_triage(triage_path)

    # macierz: (reczne, AI) — binarnie TP vs nie-TP
    cm = Counter()
    compared = 0
    for r in rows:
        aid = r.get("alert_id", "")
        manual = labels.get(aid)
        if not manual:
            continue
        ai = (r.get("verdict") or "").strip()
        manual_bin = "TP" if manual == "TP" else "nie-TP"
        ai_bin = "TP" if ai == "TP" else "nie-TP"
        cm[(manual_bin, ai_bin)] += 1
        compared += 1

    if not compared:
        print("Brak wspolnych alertow z etykieta reczna — triage byl na innych alertach niz labels.csv.")
        print("Odpal ai_triage.py z wiekszym --lookback-minutes, zeby objal te same alerty co w labels.csv.")
        return 0

    tp = cm[("TP", "TP")]
    fn = cm[("TP", "nie-TP")]
    fp = cm[("nie-TP", "TP")]
    tn = cm[("nie-TP", "nie-TP")]
    acc = (tp + tn) / compared if compared else 0
    prec = tp / (tp + fp) if (tp + fp) else 0
    rec = tp / (tp + fn) if (tp + fn) else 0
    print(f"Porownane alerty: {compared}")
    print(f"Dokladnosc: {acc:.2%}")
    print(f"Precision (TP): {prec:.2%}  — ile z tego, co AI uznalo za TP, naprawde bylo TP")
    print(f"Recall (TP):    {rec:.2%}  — ile prawdziwych TP AI wykrylo")
    print("Macierz pomylek (reczne -> AI):")
    print(f"  TP -> TP: {tp}   TP -> nie-TP: {fn}  (przegapione ataki)")
    print(f"  nie-TP -> TP: {fp}   nie-TP -> nie-TP: {tn}  (falszywe alarmy)")
    if fn:
        print("Przegapione TP — sprawdz je w triage CSV, to najwazniejsze do poprawy promptu.")
    if fp:
        print("Falszywe TP — sprawdz je w triage CSV, AI jest za agresywne.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
