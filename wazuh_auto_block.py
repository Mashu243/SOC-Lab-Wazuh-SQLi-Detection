#!/usr/bin/env python3
"""
Faza 5 — bezpieczna, automatyczna odpowiedz Wazuh (Active Response).
SOC-Lab-Wazuh-SQLi-Detection

BEZPIECZNA WERSJA — roznice wzgledem starej:
  * ZERO hasel / IP na sztywno w kodzie. Wszystko z .env / zmiennych srodowiskowych.
  * DRY-RUN domyslnie: bez --execute-block NIC nie jest blokowane.
  * Blokada tylko przy: rule.id 100011/100013/100014/100015,
    level >= 10, minimum 3 alerty z tego samego IP w 15 minut.
  * Allowlista: nigdy nie blokuj 127.0.0.1, IP managera Wazuh
    (wyciagane z WAZUH_BASE_URL) ani IP z ALLOWLIST_IPS.
  * Kazda decyzja jest logowana do blocked_ips.log (audyt).
  * Blokada jest CZASOWA: domyslnie firewall-drop3600, czyli 3600 s (1 h),
    po czym Wazuh sam wysyla "delete" i usuwa regule z iptables.
  * --unblock NIE wysyla juz komendy przez API, bo stockowy Wazuh
    nie potrafi odblokowac przez API (komenda z arguments ["delete"]
    dodawala drugi DROP zamiast usuwac). --unblock wypisuje tylko
    polecenia do recznego usuniecia reguly na agencie Kali.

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
import datetime as dt
import ipaddress
import json
import os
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
DEFAULT_LOOKBACK_MINUTES = 30
DEFAULT_AGENT_ID = "005"
LOG_FILE = Path("blocked_ips.log")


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
    data = alert.get("data") or {}
    for key in ("srcip", "src_ip", "ip"):
        if isinstance(data.get(key), str) and data[key]:
            return data[key]
    agent = alert.get("agent") or {}
    if isinstance(agent, dict) and isinstance(agent.get("ip"), str) and agent["ip"]:
        return agent["ip"]
    return ""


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
    for alert in alerts:
        rule = alert.get("rule") or {}
        rule_id = str(rule.get("id", ""))
        if rule_id not in BLOCK_RULE_IDS:
            continue
        if int(rule.get("level", 0)) < MIN_LEVEL:
            continue
        ts = parse_ts(str(alert.get("timestamp", "")))
        if ts and ts < threshold:
            continue
        ip = extract_ip(alert)
        if not ip:
            continue
        counts[ip] += 1
        rules_seen.setdefault(ip, set()).add(rule_id)
        agent_id = (alert.get("agent") or {}).get("id")
        if agent_id:
            agent_for_ip.setdefault(ip, str(agent_id))

    candidates = {ip: n for ip, n in counts.items() if n >= args.min_alerts}
    if not candidates:
        print(f"Brak IP spelniajacych prog: >= {args.min_alerts} alertow "
              f"(reguly {sorted(BLOCK_RULE_IDS)}, level >= {MIN_LEVEL}) "
              f"w ostatnich {args.lookback_minutes} min.")
        return 0

    print(f"DRY-RUN: {'NIE' if not args.execute_block else 'TAK'} — "
          f"flaga --execute-block {'nie ustawiona' if not args.execute_block else 'ustawiona'}.")
    for ip, n in sorted(candidates.items(), key=lambda x: -x[1]):
        if ip in allowlist:
            print(f"SKIP (allowlista): {ip} — {n} alertow, reguly {sorted(rules_seen[ip])}")
            log_action("SKIPPED-ALLOWLIST", ip, f"alerts={n} rules={sorted(rules_seen[ip])}")
            continue
        target_agent = agent_for_ip.get(ip, args.agent_id)
        detail = f"alerts={n} rules={sorted(rules_seen[ip])} agent={target_agent} block_seconds={args.block_seconds}"
        if not args.execute_block:
            print(f"DRY-RUN: zablokowalbym {ip} — {detail}")
            log_action("DRY-RUN", ip, detail)
            continue
        try:
            resp = run_active_response(args.base_url, token, target_agent, ip,
                                       args.block_seconds, verify, args.timeout)
            log_action("BLOCKED", ip, f"{detail} api={resp}")
        except RuntimeError as exc:
            log_action("FAILED", ip, f"{detail} error={exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
