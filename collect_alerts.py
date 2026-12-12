#!/usr/bin/env python3
"""
Faza 1 — zbieranie i oznaczanie alertów z Wazuh do AI Triage.
SOC-Lab-Wazuh-SQLi-Detection

Pobiera alerty z API Wazuh, zapisuje surowe JSON do data/raw/,
i generuje szkielet labels.csv do ręcznego oznaczenia (TP / FP / benign).

Użycie:
    cp .env.example .env   # i uzupełnij hasło
    python3 collect_alerts.py --no-verify-ssl
    python3 collect_alerts.py --no-verify-ssl --lookback-minutes 60 --limit 500

Wymaga: WAZUH_INDEXER_URL, WAZUH_INDEXER_USERNAME, WAZUH_INDEXER_PASSWORD
w zmiennych środowiskowych lub w pliku .env (ładowany, jeśli jest).
Haslo indexera to haslo admin do dashboardu (domyslnie SecretPassword,
w docker-compose jako INDEXER_PASSWORD).

UWAGA WAZUH 4.14: Manager API (port 55000) NIE MA juz endpointu /alerts
(zwraca 404). Alerty sa tylko w Indexerze (OpenSearch, port 9200,
indeks wazuh-alerts-*). Dlatego alerty pobieramy z Indexera.
WAZUH_BASE_URL / wazuh-wui nie sa juz potrzebne do pobierania alertow.
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Mapowanie Twoich reguł -> sugestia ataku i MITRE (do weryfikacji ręcznej!)
RULE_MAP: dict[str, tuple[str, str]] = {
    "100002": ("sqli", "T1190"),
    "100010": ("sqli", "T1190"),
    "100011": ("sqli", "T1190"),
    "100012": ("scan", "T1083"),
    "100013": ("scan", "T1083"),
    "100014": ("traversal", "T1083"),
    "100015": ("xss", "T1059.007"),
    "100020": ("sqli", "T1190"),
    "100021": ("sqli", "T1190"),
    "100022": ("scan", "T1083"),
    "100023": ("scan", "T1083"),
    "100024": ("traversal", "T1083"),
    "100025": ("xss", "T1059.007"),
    "92900": ("lsass", "T1003.001"),
}


def load_dotenv(path: Path = Path(".env")) -> None:
    """Prosty loader .env — bez zewnętrznych zależności."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Pobieranie alertów Wazuh do AI Triage.")
    p.add_argument("--base-url", default=os.getenv("WAZUH_BASE_URL"),
                   help="Adres API Wazuh (tylko do wyliczenia hosta Indexera), "
                        "np. https://192.168.118.133:55000")
    p.add_argument("--indexer-url", default=os.getenv("WAZUH_INDEXER_URL"),
                   help="Adres Indexera, np. https://192.168.118.133:9200; "
                        "jesli pusty, wyliczany z --base-url (ten sam host, port 9200)")
    p.add_argument("--indexer-username", default=os.getenv("WAZUH_INDEXER_USERNAME", "admin"))
    p.add_argument("--indexer-password", default=os.getenv("WAZUH_INDEXER_PASSWORD"),
                   help="Haslo admin do Indexera/dashboardu (INDEXER_PASSWORD)")
    # Zachowane dla zgodnosci ze starym .env; nie sa uzywane do alertow.
    p.add_argument("--username", default=os.getenv("WAZUH_USERNAME", "wazuh-wui"))
    p.add_argument("--password", default=os.getenv("WAZUH_PASSWORD"))
    p.add_argument("--rule-ids", default=os.getenv("WAZUH_RULE_IDS", ""),
                   help="Opcjonalnie: tylko te rule.id, np. 100011,100013,100015")
    p.add_argument("--min-level", type=int, default=int(os.getenv("WAZUH_MIN_LEVEL", "0")))
    p.add_argument("--lookback-minutes", type=int,
                   default=int(os.getenv("WAZUH_LOOKBACK_MINUTES", "1440")),
                   help="Ile minut wstecz (domyślnie 1440 = 24 h)")
    p.add_argument("--limit", type=int, default=500)
    p.add_argument("--output-dir", default="data/raw")
    p.add_argument("--labels", default="data/labels.csv")
    p.add_argument("--no-verify-ssl", action="store_true",
                   help="Wyłącz walidację certyfikatu (tylko lab)")
    p.add_argument("--timeout", type=int, default=20)
    return p.parse_args()


def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_json(method: str, url: str, *, headers: dict, payload: dict | None = None,
               timeout: int = 20, verify_ssl: bool = True) -> Any:
    # OpenSearch (Indexer) wymaga Content-Type: application/json,
    # inaczej zwraca 406. urllib bez tego naglowka wysyla
    # application/x-www-form-urlencoded.
    headers = dict(headers)
    if payload is not None:
        headers.setdefault("Content-Type", "application/json")
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url=url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=_ssl_context(verify_ssl)) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} dla {url}: {exc.read().decode(errors='ignore')}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Błąd połączenia {url}: {exc}") from exc


def get_token(base_url: str, username: str, password: str, verify_ssl: bool) -> str:
    # UWAGA: ?raw=true zwraca token jako CZYSTY TEKST (JWT), a nie JSON,
    # wiec nie wolno go parsowac przez json.loads — stad JSONDecodeError.
    # Czytamy odpowiedz jako tekst.
    creds = base64.b64encode(f"{username}:{password}".encode()).decode()
    url = f"{base_url.rstrip('/')}/security/user/authenticate?raw=true"
    req = urllib.request.Request(url=url, headers={"Authorization": f"Basic {creds}"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20,
                                    context=_ssl_context(verify_ssl)) as resp:
            body = resp.read().decode("utf-8").strip()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} dla {url}: {exc.read().decode(errors='ignore')}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Błąd połączenia {url}: {exc}") from exc
    if not body:
        raise RuntimeError("API Wazuh zwróciło pusty token.")
    if body.startswith("{"):
        try:
            data = json.loads(body)
            token = data.get("data", {}).get("token") if isinstance(data, dict) else None
            if token:
                return str(token).strip()
        except json.JSONDecodeError:
            pass
    return body


def default_indexer_url(base_url: str | None) -> str:
    host = urllib.parse.urlparse(base_url or "").hostname or "localhost"
    return f"https://{host}:9200"


def get_alerts(indexer_url: str, username: str, password: str,
               lookback_minutes: int, limit: int, verify_ssl: bool) -> list[dict]:
    """Alerty z Indexera (OpenSearch), nie z Manager API /alerts (404 w 4.14)."""
    creds = base64.b64encode(f"{username}:{password}".encode()).decode()
    url = f"{indexer_url.rstrip('/')}/wazuh-alerts-*/_search"
    payload = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gte": f"now-{lookback_minutes}m"}}},
        ]}},
    }
    resp = _http_json("POST", url,
                      headers={"Authorization": f"Basic {creds}"},
                      payload=payload, verify_ssl=verify_ssl)
    hits = resp.get("hits", {}).get("hits", []) if isinstance(resp, dict) else []
    alerts: list[dict] = []
    for hit in hits:
        src = hit.get("_source") if isinstance(hit, dict) else None
        if not isinstance(src, dict):
            continue
        src = dict(src)
        src.setdefault("id", hit.get("_id", ""))
        alerts.append(src)
    return alerts


def parse_ts(value: str) -> dt.datetime | None:
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            parsed = dt.datetime.strptime(value.strip(), fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def extract_ip(alert: dict) -> str:
    data = alert.get("data") or {}
    for key in ("srcip", "src_ip", "ip"):
        if isinstance(data.get(key), str):
            return data[key]
    agent = alert.get("agent") or {}
    return agent.get("ip", "") if isinstance(agent, dict) else ""


def main() -> int:
    load_dotenv()
    args = parse_args()
    if not args.indexer_password:
        print("Brak WAZUH_INDEXER_PASSWORD — to haslo admin do dashboardu/indexera "
              "(INDEXER_PASSWORD, domyslnie SecretPassword), nie haslo wazuh-wui. "
              "Ustaw je w .env.", file=sys.stderr)
        return 2

    verify = not args.no_verify_ssl
    rule_ids = {x.strip() for x in args.rule_ids.split(",") if x.strip()}
    threshold = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=args.lookback_minutes)
    indexer_url = args.indexer_url or default_indexer_url(args.base_url)

    try:
        alerts = get_alerts(indexer_url, args.indexer_username, args.indexer_password,
                            args.lookback_minutes, args.limit, verify)
    except RuntimeError as exc:
        print(f"Błąd API: {exc}", file=sys.stderr)
        return 1

    kept: list[dict] = []
    for alert in alerts:
        rule = alert.get("rule") or {}
        rule_id = str(rule.get("id", ""))
        if rule_ids and rule_id not in rule_ids:
            continue
        if int(rule.get("level", 0)) < args.min_level:
            continue
        ts = parse_ts(str(alert.get("timestamp", "")))
        if ts and ts < threshold:
            continue
        kept.append(alert)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M")
    raw_path = out_dir / f"alerts_{stamp}.jsonl"
    with raw_path.open("w", encoding="utf-8") as f:
        for alert in kept:
            f.write(json.dumps(alert, ensure_ascii=False) + "\n")

    # labels.csv — dopisuj, nie nadpisuj oznaczonych wierszy
    labels_path = Path(args.labels)
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    if labels_path.exists():
        with labels_path.open(encoding="utf-8") as f:
            seen = {row["alert_id"] for row in csv.DictReader(f) if row.get("alert_id")}
    new_rows = 0
    with labels_path.open("a", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["alert_id", "timestamp", "rule_id", "rule_level",
                           "agent", "src_ip", "attack", "mitre", "label", "notes"])
        if not seen and labels_path.stat().st_size == 0:
            writer.writeheader()
        for alert in kept:
            alert_id = str(alert.get("id", ""))
            if alert_id in seen:
                continue
            rule = alert.get("rule") or {}
            rule_id = str(rule.get("id", ""))
            attack, mitre = RULE_MAP.get(rule_id, ("", ""))
            writer.writerow({
                "alert_id": alert_id,
                "timestamp": alert.get("timestamp", ""),
                "rule_id": rule_id,
                "rule_level": rule.get("level", ""),
                "agent": (alert.get("agent") or {}).get("name", ""),
                "src_ip": extract_ip(alert),
                "attack": attack,
                "mitre": mitre,
                "label": "",  # uzupełnij ręcznie: TP / FP / benign
                "notes": "",
            })
            new_rows += 1

    print(f"Pobrane alerty: {len(alerts)}")
    print(f"Po filtrze: {len(kept)}")
    print(f"Surowe dane: {raw_path}")
    print(f"Nowe wiersze w {labels_path}: {new_rows}")
    print("Następny krok: otwórz labels.csv i uzupełnij kolumnę label (TP / FP / benign).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
