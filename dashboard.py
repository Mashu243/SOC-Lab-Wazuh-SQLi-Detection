#!/usr/bin/env python3
"""Faza 6 — prosty dashboard SOC Lab, tylko odczyt, bez blokowania.
SOC-Lab-Wazuh-SQLi-Detection

Uruchomienie w PyCharmie, w folderze projektu:
    pip install streamlit pandas
    streamlit run dashboard.py
Potem otwórz w przeglądarce: http://localhost:8501

Czyta lokalne pliki:
    data/labels.csv
    data/triage/triage_*.csv
Nic nie wysyła, nic nie blokuje.
"""
import csv
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
LABELS = ROOT / "data" / "labels.csv"
TRIAGE_DIR = ROOT / "data" / "triage"

st.set_page_config(page_title="SOC Lab — AI Triage", layout="wide")
st.title("SOC Lab — AI Triage Dashboard")
st.caption("Tylko odczyt. Blokada tylko ze skryptu wazuh_auto_block.py, z flagami --ai-approved i --execute-block.")

# --- wczytywanie ---
labels_df = pd.DataFrame()
if LABELS.exists():
    labels_df = pd.read_csv(LABELS, dtype={"alert_id": str, "rule_id": str})
else:
    st.warning("Brak data/labels.csv — najpierw odpal collect_alerts.py.")

triage_files = sorted(TRIAGE_DIR.glob("triage_*.csv")) if TRIAGE_DIR.exists() else []
triage_df = pd.DataFrame()
chosen = None
if triage_files:
    chosen = st.sidebar.selectbox("Plik triage", [f.name for f in triage_files], index=len(triage_files) - 1)
    triage_df = pd.read_csv(TRIAGE_DIR / chosen, dtype={"alert_id": str, "rule_id": str})
else:
    st.warning("Brak plików data/triage/triage_*.csv — najpierw odpal ai_triage.py.")

# --- łączenie: etykieta ręczna + werdykt AI ---
df = pd.DataFrame()
if not triage_df.empty:
    df = triage_df.copy()
    if not labels_df.empty:
        m = labels_df[["alert_id", "label"]].rename(columns={"label": "label_reczny"})
        df = df.merge(m, on="alert_id", how="left")
    df["label_reczny"] = df.get("label_reczny", pd.Series(dtype=str)).fillna("")
    df["zgodnosc"] = df.apply(
        lambda r: "zgodne" if r["label_reczny"] and (
            (r["label_reczny"] == "TP") == (r["verdict"] == "TP")
        ) else ("brak etykiety" if not r["label_reczny"] else "NIEZGODNE"),
        axis=1,
    )
elif not labels_df.empty:
    df = labels_df.copy()
    df["verdict"] = ""
    df["confidence"] = ""
    df["summary_pl"] = ""
    df["label_reczny"] = df["label"]
    df["zgodnosc"] = ""

if df.empty:
    st.stop()

# --- metryki ---
c1, c2, c3, c4 = st.columns(4)
c1.metric("Alerty w triage", len(df))
c2.metric("AI: TP", int((df.get("verdict") == "TP").sum()) if "verdict" in df else 0)
c3.metric("AI: benign", int((df.get("verdict") == "benign").sum()) if "verdict" in df else 0)
c4.metric("Niezgodne z etykietą", int((df.get("zgodnosc") == "NIEZGODNE").sum()) if "zgodnosc" in df else 0)

# --- filtry ---
st.sidebar.header("Filtry")
verdicts = sorted(df["verdict"].dropna().unique().tolist()) if "verdict" in df else []
verdict_sel = st.sidebar.multiselect("Werdykt AI", verdicts, default=verdicts)
labels_sel = st.sidebar.multiselect(
    "Etykieta ręczna", sorted(df["label_reczny"].dropna().unique().tolist()),
    default=sorted(df["label_reczny"].dropna().unique().tolist()),
)
rules_sel = st.sidebar.multiselect(
    "Reguła", sorted(df["rule_id"].dropna().unique().tolist()),
    default=sorted(df["rule_id"].dropna().unique().tolist()),
)
q = st.sidebar.text_input("Szukaj w ID / IP / podsumowaniu", "")

view = df.copy()
if verdict_sel:
    view = view[view["verdict"].isin(verdict_sel)]
if labels_sel:
    view = view[view["label_reczny"].isin(labels_sel)]
if rules_sel:
    view = view[view["rule_id"].isin(rules_sel)]
if q:
    ql = q.lower()
    view = view[view.astype(str).apply(lambda row: ql in " ".join(row.values).lower(), axis=1)]

cols = [c for c in ["alert_id", "rule_id", "rule_level", "src_ip", "verdict", "confidence", "severity", "label_reczny", "zgodnosc"] if c in view.columns]
st.subheader(f"Kolejka alertów — {len(view)} z {len(df)}")
st.dataframe(view[cols], use_container_width=True, hide_index=True)

# --- szczegóły ---
st.subheader("Szczegóły alertu")
if not view.empty:
    aid = st.selectbox("Wybierz alert_id", view["alert_id"].tolist())
    row = view[view["alert_id"] == aid].iloc[0]
    st.json({k: ("" if pd.isna(v) else v) for k, v in row.items()})
    if row.get("summary_pl"):
        st.markdown(f"**Wyjaśnienie AI po polsku:** {row['summary_pl']}")
    if row.get("reasoning"):
        st.markdown(f"**Uzasadnienie:** {row['reasoning']}")
    if row.get("recommended_action"):
        st.markdown(f"**Zalecana akcja:** {row['recommended_action']}")
