#!/usr/bin/env python3
"""Auto-etykietowanie data/labels.csv na podstawie reguly (Faza 1, wstepne).

To NIE jest AI — to deterministyczna mapa, bo w labie wiesz, co wygenerowales:
  * 100002/100010/100011/100013/100014/100015 — znane ataki z Juice Shop / Twoje testy -> TP
  * reguly systemowe 5xx (503, 504, 510, 5402, 5501, 5502) — zdarzenia agenta, nie atak -> benign
  * 100012 (404) i wszystko inne bez mapy — zostaje puste do recznej weryfikacji.
Zasada: skrypt uzupelnia TYLKO puste wiersze (label == ""), niczego nie nadpisuje.
Po uruchomieniu ZWERYFIKUJ plik przed commitem — to Twoje dane treningowe.

Uzycie (terminal PyCharma, w folderze projektu):
    python label_alerts.py
    python label_alerts.py data/labels.csv
"""
import csv
import sys
from pathlib import Path

ATTACK_MAP = {
    "31106": ("web_attack", "T1190"),
    "31122": ("web_attack", "T1190"),
    "100002": ("sqli", "T1190"),
    "100010": ("sqli", "T1190"),
    "100011": ("sqli", "T1190"),
    "100013": ("dir_scan", "T1083"),
    "100014": ("traversal", "T1083"),
    "100015": ("xss", "T1059.007"),
    "100020": ("sqli", "T1190"),
    "100021": ("sqli", "T1190"),
    "100022": ("scan", "T1083"),
    "100023": ("scan", "T1083"),
    "100024": ("traversal", "T1083"),
    "100025": ("xss", "T1059.007"),
}
SYSTEM_RULES = {"502", "503", "504", "506", "510", "533", "5402", "5501", "5502", "651", "19003", "19010"}

def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/labels.csv")
    if not path.exists():
        print(f"Nie ma pliku: {path}", file=sys.stderr)
        return 2
    rows = list(csv.DictReader(path.open(newline="", encoding="utf-8")))
    if not rows:
        print("Plik jest pusty.")
        return 0
    tp = fp = benign = skipped = left = 0
    for r in rows:
        if (r.get("label") or "").strip():
            skipped += 1
            continue
        rule = (r.get("rule_id") or "").strip()
        if rule in ATTACK_MAP:
            attack, mitre = ATTACK_MAP[rule]
            r["label"] = "TP"
            r.setdefault("attack", attack)
            if not (r.get("attack") or "").strip():
                r["attack"] = attack
            if not (r.get("mitre") or "").strip():
                r["mitre"] = mitre
            if not (r.get("notes") or "").strip():
                r["notes"] = "moj test z Kali / Juice Shop"
            tp += 1
        elif rule in SYSTEM_RULES:
            r["label"] = "benign"
            if not (r.get("notes") or "").strip():
                r["notes"] = "zdarzenie systemowe agenta"
            benign += 1
        else:
            left += 1
    fieldnames = list(rows[0].keys())
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)
    print(f"Zaktualizowano {path}: TP={tp} benign={benign} FP={fp} "
          f"pominieto (juz oznaczone)={skipped} zostalo pustych={left}")
    if left:
        print("Puste wiersze zostawilem do recznej weryfikacji — otworz plik i je dopisz.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
