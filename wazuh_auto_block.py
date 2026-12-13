#!/usr/bin/env python3
"""
Faza 5 — bezpieczna, automatyczna odpowiedz Wazuh (Active Response) z bramka AI.
SOC-Lab-Wazuh-SQLi-Detection

BEZPIECZNA WERSJA — roznice wzgledem starej:
  * ZERO hasel / IP na sztywno w kodzie. Wszystko z .env / zmiennych srodowiskowych.
  * DRY-RUN domyslnie: bez --execute-block NIC nie jest blokowane.
  * BEZ --ai-approved NIC nie jest blokowane na podstawie AI.
    Stara sciezka (tylko reguly) nadal dziala, ale sciezka AI jest
    scislejsza i wymaga pliku triage.
  * Bramka AI (tylko gdy --ai-approved):
      verdict == TP AND confidence >= 0.90 AND rule.level >= 10
      AND min. 3 alerty TP z tego samego IP w oknie czasu.
    Gemma lokalnie daje wszystkim 0.9, wiec sam prog confidence
    nic nie odroznia — dopiero polaczenie z level >= 10 i liczba
    alertow robi robote. Benign 502 (level 3) odpada na level.
  * Kolejka ludzka: TP z confidence 0.60-0.89 trafia do
    data/queue/human_review.csv, nie jest blokowany automatycznie.
  * Allowlista: nigdy nie blokuj 127.0.0.1, IP managera Wazuh
    (wyciagane z WAZUH_BASE_URL) ani IP z ALLOWLIST_IPS.
  * Kazda decyzja jest logowana do blocked_ips.log (audyt)
    oraz do SQLite data/blocks.db (tabela blocks).
  * Blokada jest CZASOWA: domyslnie firewall-drop3600, czyli 3600 s (1 h),
    po czym Wazuh sam wysyla "delete" i usuwa regule z iptables.
  * --unblock NIE wysyla juz komendy przez API, bo stockowy Wazuh
    nie potrafi odblokowac przez API (komenda z arguments ["delete"]
    dodawala drugi DROP zamiast usuwac). --unblock wypisuje tylko
    polecenia do recznego usuniecia reguly na agencie Kali.

Potok Fazy 5 (dwa kroki, audytowalny):
    1. python ai_triage.py --provider ollama --model gemma3:4b ... (albo chmura)
       -> data/triage/triage_YYYY-MM-DD_HHMM.csv
    2. python wazuh_auto_block.py --no-verify-ssl --triage-file data/triage/triage_*.csv
           --ai-approved
       najpierw DRY-RUN, potem dopiero:
       python wazuh_auto_block.py --no-verify-ssl --triage-file ... --ai-approved --execute-block

Uzycie (z katalogu repo, na maszynie, ktora widzi Wazuh):
    cp .env.example .env   # i uzupelnij haslo
    python3 wazuh_auto_block.py --no-verify-ssl
    python3 wazuh_auto_block.py --no-verify-ssl --execute-block --agent-id 001
    python3 wazuh_auto_block.py --no-verify-ssl --unblock 192.168.1.50 --agent-id 001

Wymaga: WAZUH_BASE_URL, WAZUH_USERNAME, WAZUH_PASSWORD
(Manager API, do Active Response) oraz WAZUH_INDEXER_URL,
WAZUH_INDEXER_USERNAME, WAZUH_INDEXER_PASSWORD (Indexer, do alertow)
w zmiennych srodowiskowych lub w pliku .env (ladowany, jesli jest).
Haslo indexera to haslo admin do dashboardu (domyslnie SecretPassword,
w docker-compose jako INDEXER_PASSWORD) — NIE haslo wazuh-wui.

UWAGA WAZUH 4.14: Manager API (port 55000) NIE MA juz endpointu /alerts
(zwraca 404). Alerty sa tylko w Indexerze (OpenSearch, port 9200,
indeks wazuh-alerts-*). Dlatego alerty pobieramy z Indexera,
a Manager API sluzy tylko do tokenu i Active Response.

UWAGA DO LABU: atakujesz Juice Shop zwykle z Kali, czyli z IP
prywatnego. Dlatego prywatne IP NIE sa automatycznie na allowliscie.
Jesli wpiszesz IP Kali do ALLOWLIST_IPS, test blokady nic nie zablokuje.
Po tescie odblokuj IP flaga --unblock albo restartem agenta.
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import ipaddress
import json
import os
import sqlite3
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

# Tylko te reguly moga doprowadzic do blokady (wysoki poziom, korelacja).
BLOCK_RULE_IDS = {"100002", "100011", "100013", "100014", "100015", "100020", "100021", "100023", "100024", "100025"}
MIN_LEVEL = 7
MIN_ALERTS_PER_IP = 3
# Bramka AI (Faza 5): scislejsza niz stara sciezka regulowa.
AI_MIN_LEVEL = 10
AI_MIN_CONFIDENCE = 0.90
AI_QUEUE_MIN_CONFIDENCE = 0.60
DEFAULT_LOOKBACK_MINUTES = 30
DEFAULT_AGENT_ID = "005"
LOG_FILE = Path("blocked_ips.log")
DEFAULT_DB_FILE = Path("data/blocks.db")
DEFAULT_QUEUE_FILE = Path("data/queue/human_review.csv")


def load_dotenv(path: Path = Path(".env")) -> None:
    """Prosty loader .env — bez zewnetrznych zaleznosci."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Bezpieczna automatyczna blokada IP z alertow Wazuh (dry-run domyslnie)."
    )
    p.add_argument("--base-url", default=os.getenv("WAZUH_BASE_URL"),
                   help="Adres API Wazuh, np. https://192.168.1.10:55000")
    p.add_argument("--username", default=os.getenv("WAZUH_USERNAME", "wazuh-wui"))
    p.add_argument("--password", default=os.getenv("WAZUH_PASSWORD"))
    p.add_argument("--indexer-url", default=os.getenv("WAZUH_INDEXER_URL"),
                   help="Adres Indexera, np. https://192.168.1.10:9200; "
                        "jesli pusty, wyliczany z --base-url (ten sam host, port 9200)")
    p.add_argument("--indexer-username", default=os.getenv("WAZUH_INDEXER_USERNAME", "admin"))
    p.add_argument("--indexer-password", default=os.getenv("WAZUH_INDEXER_PASSWORD"),
                   help="Haslo admin do Indexera/dashboardu (INDEXER_PASSWORD)")
    p.add_argument("--agent-id", default=os.getenv("WAZUH_AGENT_ID", DEFAULT_AGENT_ID),
                   help="Agent, na ktorym ma zadzialac firewall-drop (domyslnie 001)")
    p.add_argument("--lookback-minutes", type=int, default=DEFAULT_LOOKBACK_MINUTES)
    p.add_argument("--limit", type=int, default=200)
    p.add_argument("--min-alerts", type=int, default=MIN_ALERTS_PER_IP,
                   help="Ile alertow z IP w oknie czasu, zeby zablokowac (domyslnie 3)")
    p.add_argument("--allowlist", default=os.getenv("ALLOWLIST_IPS", ""),
                   help="Dodatkowe IP, ktorych nigdy nie blokuj, po przecinku")
    p.add_argument("--execute-block", action="store_true",
                   help="DOPERO ta flaga naprawde blokuje. Bez niej tylko dry-run.")
    p.add_argument("--ai-approved", action="store_true",
                   help="Wlacz bramke AI: blokuj tylko alerty z triage (verdict TP, "
                        "confidence >= --min-confidence, level >= --ai-min-level). "
                        "Bez tej flagi AI nie ma wplywu na blokowanie.")
    p.add_argument("--triage-file", default="",
                   help="Plik data/triage/triage_*.csv z ai_triage.py. "
                        "Jesli pusty i --ai-approved, uzywany jest najnowszy plik z data/triage/.")
    p.add_argument("--ai-model", default=os.getenv("AI_MODEL", "gemma3:4b"),
                   help="Model, ktory zrobil triage — tylko do logu/audytu (domyslnie gemma3:4b).")
    p.add_argument("--min-confidence", type=float, default=AI_MIN_CONFIDENCE,
                   help="Minimalna pewnosc AI do blokady (domyslnie 0.90).")
    p.add_argument("--ai-min-level", type=int, default=AI_MIN_LEVEL,
                   help="Minimalny rule.level do blokady przez AI (domyslnie 10).")
    p.add_argument("--queue-file", default=str(DEFAULT_QUEUE_FILE),
                   help="Plik kolejki ludzkiej dla TP z confidence 0.60-0.89.")
    p.add_argument("--db-file", default=str(DEFAULT_DB_FILE),
                   help="SQLite z decyzjami o blokadzie (domyslnie data/blocks.db).")
    p.add_argument("--block-seconds", type=int, default=3600,
                   help="Na ile sekund zablokowac (domyslnie 3600 = 1 h); "
                        "po tym czasie Wazuh sam odblokowuje (komenda firewall-drop3600)")
    p.add_argument("--unblock", metavar="IP",
                   help="Odblokuj podane IP (zamiast blokowac) i zakoncz.")
    p.add_argument("--no-verify-ssl", action="store_true",
                   help="Wylacz walidacje certyfikatu (tylko lab)")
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
        raise RuntimeError(f"Blad polaczenia {url}: {exc}") from exc


def get_token(base_url: str, username: str, password: str, verify_ssl: bool) -> str:
    # UWAGA: ?raw=true zwraca token jako CZYSTY TEKST (JWT), a nie JSON,
    # wiec nie wolno go parsowac przez json.loads — stad wczesniejszy
    # JSONDecodeError w _http_json. Czytamy odpowiedz jako tekst.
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
        raise RuntimeError(f"Blad polaczenia {url}: {exc}") from exc
    if not body:
        raise RuntimeError("API Wazuh zwrocilo pusty token.")
    # Na wszelki wypadek: gdyby serwer zwrocil JSON {"data": {"token": ...}}
    if body.startswith("{"):
        try:
            data = json.loads(body)
            token = data.get("data", {}).get("token") if isinstance(data, dict) else None
            if token:
                return str(token).strip()
        except json.JSONDecodeError:
            pass
    return body


def default_indexer_url(base_url: str) -> str:
    host = urllib.parse.urlparse(base_url).hostname or "localhost"
    return f"https://{host}:9200"


def get_alerts(indexer_url: str, username: str, password: str,
               lookback_minutes: int, limit: int, verify_ssl: bool) -> list[dict]:
    """Alerty z Indexera (OpenSearch), nie z Manager API /alerts (404 w 4.14).

    Filtrowanie po czasie jest w zapytaniu DSL; po regulach/poziomie
    filtrujemy pozniej w Pythonie, zeby nie zalezec od typow pol w indeksie.
    """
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
    # Juice Shop log nie ma data.srcip — atakujacy to sam agent Kali,
    # wiec IP bierzemy z agent.ip jako fallback (tak samo jak collect_alerts).
    # W produkcji to byloby IP monitorowanego hosta, nie atakujacego —
    # w labie, gdzie atakujesz z Kali, to jest wlasnie IP atakujacego.
    # Uwaga Faza 5: alerty maja src_ip ::ffff:172.17.0.1 (IPv4 w IPv6).
    # iptables na Kali nie zrozumie tego zapisu, wiec ucinamy prefix
    # ::ffff: i blokujemy czyste IPv4 172.17.0.1.
    data = alert.get("data") or {}
    ip = ""
    for key in ("srcip", "src_ip", "ip"):
        if isinstance(data.get(key), str) and data[key]:
            ip = data[key]
            break
    if not ip:
        agent = alert.get("agent") or {}
        if isinstance(agent, dict) and isinstance(agent.get("ip"), str) and agent["ip"]:
            ip = agent["ip"]
    if ip.startswith("::ffff:"):
        ip = ip[len("::ffff:"):]
    return ip


def build_allowlist(base_url: str, extra: str) -> set[str]:
    allow: set[str] = {"127.0.0.1", "::1"}
    host = urllib.parse.urlparse(base_url).hostname
    if host:
        allow.add(host)
    for ip in extra.split(","):
        ip = ip.strip()
        if ip:
            allow.add(ip)
    return allow


def load_triage(path: Path) -> dict[str, dict]:
    """Wczytaj triage CSV: alert_id -> {verdict, confidence}."""
    out: dict[str, dict] = {}
    if not path.exists():
        raise RuntimeError(f"Brak pliku triage: {path}")
    for r in csv.DictReader(path.open(encoding="utf-8")):
        aid = (r.get("alert_id") or "").strip()
        if not aid:
            continue
        try:
            conf = float(r.get("confidence") or 0)
        except ValueError:
            conf = 0.0
        out[aid] = {"verdict": (r.get("verdict") or "").strip(),
                    "confidence": conf,
                    "rule_id": r.get("rule_id", ""),
                    "severity": r.get("severity", "")}
    return out


def newest_triage_file() -> Path | None:
    files = sorted(Path("data/triage").glob("triage_*.csv"))
    return files[-1] if files else None


def log_to_db(db_file: Path, action: str, ip: str, detail: str, model: str) -> None:
    try:
        db_file.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(db_file))
        con.execute("CREATE TABLE IF NOT EXISTS blocks "
                    "(ts TEXT, action TEXT, ip TEXT, detail TEXT, model TEXT)")
        con.execute("INSERT INTO blocks VALUES (?,?,?,?,?)",
                    (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                     action, ip, detail, model))
        con.commit()
        con.close()
    except Exception as exc:  # SQLite to audyt, nie blokada — blad nie moze przerwac triage
        print(f"Uwaga: nie zapisano do SQLite {db_file}: {exc}", file=sys.stderr)


def write_queue(queue_file: Path, rows: list[dict]) -> None:
    if not rows:
        return
    queue_file.parent.mkdir(parents=True, exist_ok=True)
    exists = queue_file.exists()
    with queue_file.open("a", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["alert_id", "rule_id", "rule_level", "src_ip",
                                          "verdict", "confidence", "reason"])
        if not exists:
            w.writeheader()
        for r in rows:
            w.writerow(r)


def log_action(action: str, ip: str, detail: str) -> None:
    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    line = f"{stamp} {action} {ip} {detail}\n"
    print(line.strip())
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(line)


def run_active_response(base_url: str, token: str, agent_id: str, ip: str,
                        block_seconds: int, verify_ssl: bool, timeout: int) -> dict:
    """Blokada czasowa: komenda firewall-drop<sekundy>, np. firewall-drop3600.
    Wazuh sam wysyla potem "delete" i usuwa regule po tym czasie.
    NIE uzywac arguments ["delete"] — stockowy Wazuh tego nie obsluguje
    i dodaje drugi DROP zamiast usuwac (sprawdzone 12.12.2026 w logu agenta)."""
    params = urllib.parse.urlencode({"agents_list": agent_id})
    url = f"{base_url.rstrip('/')}/active-response?{params}"
    payload = {
        "command": f"firewall-drop{int(block_seconds)}",
        "alert": {"data": {"srcip": ip}},
    }
    return _http_json("PUT", url, headers={"Authorization": f"Bearer {token}"},
                      payload=payload, timeout=timeout, verify_ssl=verify_ssl)


def main() -> int:
    load_dotenv()
    args = parse_args()
    if not args.base_url or not args.password:
        print("Brak WAZUH_BASE_URL lub WAZUH_PASSWORD — ustaw je w .env.", file=sys.stderr)
        return 2
    if not args.unblock and not args.indexer_password:
        print("Brak WAZUH_INDEXER_PASSWORD — to haslo admin do dashboardu/indexera "
              "(INDEXER_PASSWORD, domyslnie SecretPassword), nie haslo wazuh-wui. "
              "Ustaw je w .env.", file=sys.stderr)
        return 2

    verify = not args.no_verify_ssl
    allowlist = build_allowlist(args.base_url, args.allowlist)
    indexer_url = args.indexer_url or default_indexer_url(args.base_url)

    # Bramka AI: wczytaj triage PRZED kontaktem z Wazuh, zeby blad pliku
    # nie konczyl sie polowicznym blokowaniem.
    triage: dict[str, dict] = {}
    triage_path: Path | None = None
    if args.ai_approved:
        if args.triage_file:
            triage_path = Path(args.triage_file)
        else:
            triage_path = newest_triage_file()
        if triage_path is None:
            print("Brak pliku triage w data/triage/ — najpierw odpal ai_triage.py.", file=sys.stderr)
            return 2
        try:
            triage = load_triage(triage_path)
        except RuntimeError as exc:
            print(f"Blad triage: {exc}", file=sys.stderr)
            return 2
        print(f"Bramka AI WLACZONA: {triage_path} ({len(triage)} ocen, model {args.ai_model}, "
              f"prog confidence >= {args.min_confidence}, level >= {args.ai_min_level})")
    else:
        print("Bramka AI WYLACZONA: blokowanie tylko na regulach, AI nie ma wplywu.")

    try:
        token = get_token(args.base_url, args.username, args.password, verify)

        # Tryb odblokowania: stockowy Wazuh NIE potrafi odblokowac przez API.
        # Wyslanie arguments ["delete"] dodawalo drugi DROP (log agenta 12.12.2026).
        # Dlatego nie wysylamy zadnej komendy API — wypisujemy tylko
        # polecenia do recznego usuniecia na agencie Kali.
        if args.unblock:
            ip = args.unblock.strip()
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                print(f"Nieprawidlowy IP: {ip}", file=sys.stderr)
                return 2
            print(f"Stockowy Wazuh nie odblokowuje przez API. Usun recznie na Kali:")
            print(f"  sudo iptables -D INPUT -s {ip} -j DROP")
            print(f"  sudo iptables -L INPUT -n | grep {ip}")
            print(f"  (powtarzaj pierwsza komende, az grep nic nie pokaze)")
            print(f"Albo na agencie: sudo /var/ossec/active-response/bin/firewall-drop delete - {ip}")
            log_action("UNBLOCK-MANUAL", ip, f"agent={args.agent_id}")
            return 0

        alerts = get_alerts(indexer_url, args.indexer_username, args.indexer_password,
                            args.lookback_minutes, args.limit, verify)
    except RuntimeError as exc:
        print(f"Blad API: {exc}", file=sys.stderr)
        return 1

    threshold = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=args.lookback_minutes)
    counts: Counter[str] = Counter()
    rules_seen: dict[str, set[str]] = {}
    agent_for_ip: dict[str, str] = {}
    ai_conf: dict[str, list[float]] = {}
    queue_rows: list[dict] = []
    skipped_no_ai = 0
    skipped_verdict = 0
    for alert in alerts:
        rule = alert.get("rule") or {}
        rule_id = str(rule.get("id", ""))
        if rule_id not in BLOCK_RULE_IDS:
            continue
        level = int(rule.get("level", 0))
        # Stara sciezka: level >= 7. Sciezka AI: level >= 10 (sprawdzane nizej).
        if level < MIN_LEVEL:
            continue
        ts = parse_ts(str(alert.get("timestamp", "")))
        if ts and ts < threshold:
            continue
        ip = extract_ip(alert)
        if not ip:
            continue
        alert_id = str(alert.get("id", ""))
        if args.ai_approved:
            entry = triage.get(alert_id)
            if entry is None:
                skipped_no_ai += 1
                continue
            conf = float(entry.get("confidence", 0))
            verdict = str(entry.get("verdict", ""))
            if verdict != "TP":
                skipped_verdict += 1
                continue
            if level < args.ai_min_level:
                continue
            if conf >= args.min_confidence:
                pass  # liczy sie do blokady
            elif conf >= AI_QUEUE_MIN_CONFIDENCE:
                queue_rows.append({
                    "alert_id": alert_id, "rule_id": rule_id, "rule_level": level,
                    "src_ip": ip, "verdict": verdict, "confidence": conf,
                    "reason": f"TP, confidence {conf} < {args.min_confidence} — do recznej akceptacji",
                })
                continue
            else:
                continue
            ai_conf.setdefault(ip, []).append(conf)
        counts[ip] += 1
        rules_seen.setdefault(ip, set()).add(rule_id)
        agent_id = (alert.get("agent") or {}).get("id")
        if agent_id:
            agent_for_ip.setdefault(ip, str(agent_id))

    if args.ai_approved:
        print(f"AI: pomijam bez oceny: {skipped_no_ai}, pomijam nie-TP: {skipped_verdict}, "
              f"do kolejki ludzkiej: {len(queue_rows)}")
        write_queue(Path(args.queue_file), queue_rows)
        if queue_rows:
            print(f"Kolejka ludzka zapisana: {args.queue_file} ({len(queue_rows)} alertow)")

    candidates = {ip: n for ip, n in counts.items() if n >= args.min_alerts}
    if not candidates:
        print(f"Brak IP spelniajacych prog: >= {args.min_alerts} alertow "
              f"(reguly {sorted(BLOCK_RULE_IDS)}, level >= {MIN_LEVEL}) "
              f"w ostatnich {args.lookback_minutes} min.")
        if args.ai_approved:
            print("W trybie AI licza sie tylko alerty TP z confidence >= "
                  f"{args.min_confidence} i level >= {args.ai_min_level}.")
        return 0

    print(f"DRY-RUN: {'NIE' if not args.execute_block else 'TAK'} — "
          f"flaga --execute-block {'nie ustawiona' if not args.execute_block else 'ustawiona'}.")
    if args.ai_approved:
        print(f"AI: wymagane --ai-approved + --execute-block, zeby naprawde zablokowac.")
    for ip, n in sorted(candidates.items(), key=lambda x: -x[1]):
        if ip in allowlist:
            print(f"SKIP (allowlista): {ip} — {n} alertow, reguly {sorted(rules_seen[ip])}")
            log_action("SKIPPED-ALLOWLIST", ip, f"alerts={n} rules={sorted(rules_seen[ip])}")
            log_to_db(Path(args.db_file), "SKIPPED-ALLOWLIST", ip,
                      f"alerts={n} rules={sorted(rules_seen[ip])}", args.ai_model)
            continue
        target_agent = agent_for_ip.get(ip, args.agent_id)
        detail = f"alerts={n} rules={sorted(rules_seen[ip])} agent={target_agent} block_seconds={args.block_seconds}"
        if args.ai_approved:
            confs = ai_conf.get(ip, [])
            detail += f" ai_model={args.ai_model} ai_conf={confs} ai_gate=TP,conf>={args.min_confidence},level>={args.ai_min_level}"
        if not args.execute_block:
            print(f"DRY-RUN: zablokowalbym {ip} — {detail}")
            log_action("DRY-RUN", ip, detail)
            log_to_db(Path(args.db_file), "DRY-RUN", ip, detail, args.ai_model)
            continue
        try:
            resp = run_active_response(args.base_url, token, target_agent, ip,
                                       args.block_seconds, verify, args.timeout)
            # API zwraca 200 nawet gdy komenda nie zostala wyslana (blad 1652).
            # Sprawdzamy liczbe, inaczej log BLOCKED klamie.
            affected = 0
            if isinstance(resp, dict):
                affected = int((resp.get("data") or {}).get("total_affected_items") or 0)
                if resp.get("error"):
                    affected = 0
            if affected == 0:
                raise RuntimeError(f"API nie zablokowalo (total_affected_items=0): {resp}")
            log_action("BLOCKED", ip, f"{detail} api={resp}")
            log_to_db(Path(args.db_file), "BLOCKED", ip, f"{detail} api={resp}", args.ai_model)
        except RuntimeError as exc:
            log_action("FAILED", ip, f"{detail} error={exc}")
            log_to_db(Path(args.db_file), "FAILED", ip, f"{detail} error={exc}", args.ai_model)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
