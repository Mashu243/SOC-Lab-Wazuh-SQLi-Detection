#!/usr/bin/env python3
"""
Faza 2 — AI Triage alertów Wazuh (TYLKO DO ODCZYTU).
SOC-Lab-Wazuh-SQLi-Detection

Pobiera alerty z Indexera Wazuh (jak collect_alerts.py), wysyla je
do darmowego modelu chmurowego (domyslnie NVIDIA Build, OpenAI-compatible)
i zapisuje ocene w scislym JSON — NIGDY niczego nie blokuje, nie wysyla
Active Response ani nie zmienia czegokolwiek w Wazuh. To tylko analiza.

Wejscie: Indexer (domyslnie) albo --input data/raw/alerts_*.jsonl
Wyjscie: data/triage/triage_YYYY-MM-DD_HHMM.json (+ .jsonl i .csv)
         + podsumowanie na ekranie (ile TP / FP / benign, co jest high/critical)

Klucz AI:
    cp .env.example .env   # i uzupelnij AI_API_KEY (nigdy nie commituj .env)
    # klucz NVIDIA Build: https://build.nvidia.com — darmowy, tylko do testow
    # w .env: AI_API_KEY=nvapi-TWOJ_KLUCZ
    # opcjonalnie: AI_MODEL=z-ai/glm-5.3-flash (domyslny)
    # Kimi K2.6 zakonczyl zycie 2026-11-15 (HTTP 410) — nie uzywac.
    #             AI_BASE_URL=https://integrate.api.nvidia.com/v1 (domyslny)

Uzycie:
    python ai_triage.py --no-verify-ssl --lookback-minutes 60 --limit 10
    python ai_triage.py --no-verify-ssl --input data/raw/alerts_2026-12-12_2027.jsonl --limit 10
    python ai_triage.py --dry-run --lookback-minutes 60 --limit 5   # bez klucza, bez wysylki do AI

UWAGA: darmowe API moze uzywac promptow do treningu — nie wysylaj
danych klientow ani sekretow. W labie alerty sa Twoje, wiec jest OK.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_MODEL = "z-ai/glm-5.3-flash"
DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"

VERDICTS = {"TP", "FP", "benign"}
SEVERITIES = {"low", "medium", "high", "critical"}
ACTIONS = {"monitor", "investigate", "block", "ignore"}

SYSTEM_PROMPT = (
    "Jestes analitykiem SOC. Oceniasz alerty Wazuh z domowego labu (OWASP Juice Shop na Kali). "
    "Zwroc TYLKO poprawny JSON, bez zadnego innego tekstu, bez markdown, bez komentarzy. "
    "Format: {\"results\": [{\"alert_id\": str, \"verdict\": \"TP\"|\"FP\"|\"benign\", "
    "\"confidence\": 0.0-1.0, \"severity\": \"low\"|\"medium\"|\"high\"|\"critical\", "
    "\"attack_type\": str, \"summary_pl\": str, \"recommended_action\": "
    "\"monitor\"|\"investigate\"|\"block\"|\"ignore\", \"reasoning\": str}]}. "
    "summary_pl: jedno zdanie po polsku. reasoning: max 2 zdania. "
    "Reguly 100020/100021 (SQLi w URL), 100024 (traversal), 100025 (XSS) oraz 100002 / SQLITE_ERROR po celowym zapytaniu to TP. "
    "Reguly systemowe agenta 503/504/506/510/533/5402/5501/5502/651 to benign. "
    "Wbudowane reguly webowe 31106/31122 po zapytaniu z <script>, ../ lub ' OR 1=1 to TP. "
    "Jesli nie jestes pewien, daj verdict benign i confidence ponizej 0.6, "
    "a recommended_action monitor — nigdy nie zgaduj TP z wysoka pewnoscia."
)


def load_dotenv(path: Path = Path(".env")) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AI Triage alertow Wazuh — tylko do odczytu.")
    p.add_argument("--base-url", default=os.getenv("WAZUH_BASE_URL"))
    p.add_argument("--indexer-url", default=os.getenv("WAZUH_INDEXER_URL"))
    p.add_argument("--indexer-username", default=os.getenv("WAZUH_INDEXER_USERNAME", "admin"))
    p.add_argument("--indexer-password", default=os.getenv("WAZUH_INDEXER_PASSWORD"))
    p.add_argument("--input", default="", help="Zamiast Indexera: plik data/raw/alerts_*.jsonl")
    p.add_argument("--labels", default="data/labels.csv", help="Przyklady do promptu (opcjonalnie)")
    p.add_argument("--rule-ids", default=os.getenv("WAZUH_RULE_IDS", ""))
    p.add_argument("--min-level", type=int, default=int(os.getenv("WAZUH_MIN_LEVEL", "0")))
    p.add_argument("--lookback-minutes", type=int, default=60)
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--batch-size", type=int, default=5, help="Ile alertow w jednym zapytaniu do AI")
    p.add_argument("--output-dir", default="data/triage")
    p.add_argument("--api-key", default=os.getenv("AI_API_KEY") or os.getenv("NVIDIA_API_KEY"))
    p.add_argument("--model", default=os.getenv("AI_MODEL", DEFAULT_MODEL))
    p.add_argument("--ai-base-url", default=os.getenv("AI_BASE_URL", DEFAULT_BASE_URL))
    p.add_argument("--no-think", action="store_true",
                   help="Ollama qwen3: wylacz myslenie (reasoning_effort=none + /no_think). "
                        "Obowiazkowe lokalnie na CPU — inaczej model mysli setki tokenow i przekracza timeout.")
    p.add_argument("--provider", default="auto", choices=["auto", "openai", "ollama"],
                   help="ollama = natywne API Ollamy /api/chat z think=false (pewniejsze niz /v1). "
                        "Uzyj --provider ollama razem z --ai-base-url http://localhost:11434/v1 "
                        "albo http://localhost:11434")
    p.add_argument("--dry-run", action="store_true", help="Nie wysylaj nic do AI, pokaz tylko co by wyslal")
    p.add_argument("--no-verify-ssl", action="store_true", help="Wylacz walidacje certyfikatu Wazuh (tylko lab)")
    p.add_argument("--timeout", type=int, default=60)
    return p.parse_args()


def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_json(method: str, url: str, *, headers: dict, payload: dict | None = None,
               timeout: int = 60, verify_ssl: bool = True) -> Any:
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
        raise RuntimeError(f"HTTP {exc.code} dla {url}: {exc.read().decode(errors='ignore')[:500]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Blad polaczenia {url}: {exc}") from exc
    except TimeoutError as exc:
        raise RuntimeError(f"Timeout ({timeout}s) dla {url}: model nie odpowiedzial w czasie. "
                           "Lokalnie na CPU uzyj --no-think i --batch-size 1.") from exc


def default_indexer_url(base_url: str | None) -> str:
    host = urllib.parse.urlparse(base_url or "").hostname or "localhost"
    return f"https://{host}:9200"


def get_alerts(indexer_url: str, username: str, password: str,
               lookback_minutes: int, limit: int, verify_ssl: bool) -> list[dict]:
    creds = base64.b64encode(f"{username}:{password}".encode()).decode()
    url = f"{indexer_url.rstrip('/')}/wazuh-alerts-*/_search"
    payload = {"size": limit, "sort": [{"timestamp": {"order": "desc"}}],
               "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{lookback_minutes}m"}}}]}}}
    resp = _http_json("POST", url, headers={"Authorization": f"Basic {creds}"},
                      payload=payload, verify_ssl=verify_ssl)
    hits = resp.get("hits", {}).get("hits", []) if isinstance(resp, dict) else []
    alerts = []
    for hit in hits:
        src = hit.get("_source") if isinstance(hit, dict) else None
        if not isinstance(src, dict):
            continue
        src = dict(src)
        src.setdefault("id", hit.get("_id", ""))
        alerts.append(src)
    return alerts


def load_alerts_from_file(path: Path) -> list[dict]:
    alerts = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            alerts.append(json.loads(line))
    return alerts


def extract_ip(alert: dict) -> str:
    data = alert.get("data") or {}
    for key in ("srcip", "src_ip", "ip"):
        if isinstance(data.get(key), str) and data[key]:
            return data[key]
    agent = alert.get("agent") or {}
    return agent.get("ip", "") if isinstance(agent, dict) else ""


def slim(alert: dict) -> dict:
    """Tylko pola potrzebne AI — bez tokenow, bez calych logow systemowych."""
    rule = alert.get("rule") or {}
    return {
        "alert_id": str(alert.get("id", "")),
        "timestamp": alert.get("timestamp", ""),
        "rule_id": str(rule.get("id", "")),
        "rule_level": rule.get("level", ""),
        "rule_description": rule.get("description", ""),
        "agent": (alert.get("agent") or {}).get("name", ""),
        "src_ip": extract_ip(alert),
        "location": alert.get("location", ""),
        "full_log": str(alert.get("full_log", ""))[:500],
        "data": {k: v for k, v in (alert.get("data") or {}).items()
                 if k in ("srcip", "src_ip", "url", "protocol", "id", "user")},
    }


def few_shot_examples(labels_path: Path) -> str:
    if not labels_path.exists():
        return ""
    try:
        rows = list(csv.DictReader(labels_path.open(encoding="utf-8")))
    except Exception:
        return ""
    tp = [r for r in rows if r.get("label") == "TP"][:2]
    benign = [r for r in rows if r.get("label") == "benign"][:2]
    parts = []
    for r in tp + benign:
        parts.append(f"- rule {r.get('rule_id')} level {r.get('rule_level')} "
                     f"src_ip {r.get('src_ip')} -> {r.get('label')} ({r.get('attack') or 'system'})")
    return "\n".join(parts) if parts else ""


def call_ai(base_url: str, api_key: str, model: str, batch: list[dict],
            examples: str, timeout: int, no_think: bool = False) -> list[dict]:
    user = "Ocen te alerty Wazuh. Zwroc TYLKO JSON w podanym formacie.\n"
    if examples:
        user += f"Przyklady oznaczone recznie w labie:\n{examples}\n"
    user += "Alerty do oceny:\n" + json.dumps(batch, ensure_ascii=False, indent=1)
    if no_think:
        # qwen3 w Ollamie: /no_think w tresci + reasoning_effort=none w API OpenAI.
        # Samo "think": false jest na /v1/chat/completions ignorowane przez Ollame.
        user = "/no_think\n" + user
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
        "temperature": 0.0,
        "max_tokens": 2000,
    }
    if no_think:
        payload["reasoning_effort"] = "none"
    resp = _http_json("POST", f"{base_url.rstrip('/')}/chat/completions",
                      headers={"Authorization": f"Bearer {api_key}"},
                      payload=payload, timeout=timeout, verify_ssl=True)
    try:
        msg = resp["choices"][0]["message"]
        content = msg.get("content")
        if content is None:
            # GLM czasem zwraca pusta tresc, a rozumowanie w reasoning_content
            content = msg.get("reasoning_content")
        if content is None:
            raise RuntimeError(
                "AI zwrocilo pusta odpowiedz (content=None). "
                "Sprobuj mniejszy --batch-size (np. 2) albo inny model, np. --model openai/gpt-oss-20b. "
                f"Surowa odpowiedz: {str(resp)[:300]}")
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(f"Nieoczekiwana odpowiedz AI: {str(resp)[:300]}") from exc
    return parse_ai_json(content)


def call_ai_ollama(base_url: str, model: str, batch: list[dict],
                   examples: str, timeout: int) -> list[dict]:
    """Natywne API Ollamy /api/chat — tu think=false naprawde dziala.

    Wczesniejsza wersja przez /v1/chat/completions z reasoning_effort=none
    na tym laptopie nadal przekraczala 180s: albo starsza Ollama ignoruje
    reasoning_effort, albo szablon qwen3 i tak otwiera blok myslenia.
    Natywne API przyjmuje "think": false na najwyzszym poziomie.
    Dodatkowo ograniczamy kontekst do 4096 i odpowiedz do 1000 tokenow,
    zeby CPU nie mielil ogromnego KV cache.
    """
    user = "Ocen te alerty Wazuh. Zwroc TYLKO JSON w podanym formacie.\n"
    if "qwen" in model.lower():
        # tylko qwen3 rozumie /no_think; dla gemmy to bylby zwykly tekst
        user = "/no_think\n" + user
    if examples:
        user += f"Przyklady oznaczone recznie w labie:\n{examples}\n"
    user += "Alerty do oceny:\n" + json.dumps(batch, ensure_ascii=False, indent=1)
    # base_url moze byc .../v1 albo czysty http://localhost:11434 — ucinamy /v1
    root = base_url.rstrip("/")
    if root.endswith("/v1"):
        root = root[:-3].rstrip("/")
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
        "stream": False,
        "think": False,
        "options": {
            "temperature": 0.0,
            "num_ctx": 4096,
            "num_predict": 1000,
        },
    }
    resp = _http_json("POST", f"{root}/api/chat",
                      headers={}, payload=payload, timeout=timeout, verify_ssl=True)
    try:
        msg = resp["message"]
        content = msg.get("content")
        if content is None:
            raise RuntimeError(f"Ollama zwrocila pusta odpowiedz. Surowa: {str(resp)[:300]}")
    except (KeyError, TypeError) as exc:
        raise RuntimeError(f"Nieoczekiwana odpowiedz Ollamy: {str(resp)[:300]}") from exc
    return parse_ai_json(content)


def parse_ai_json(content: str) -> list[dict]:
    """Wyciagnij JSON nawet jesli model dodal troche tekstu wokol."""
    if not isinstance(content, str):
        raise RuntimeError(f"AI zwrocilo odpowiedz nie-tekstowa: {content!r}"[:300])
    content = content.strip()
    # usun ewentualny blok myslenia qwen3: <think>...</think>
    content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL)
    # usun ewentualne ```json ... ```
    content = re.sub(r"^```(?:json)?\s*", "", content)
    content = re.sub(r"\s*```$", "", content)
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", content, re.DOTALL)
        if not m:
            raise RuntimeError(f"AI nie zwrocilo poprawnego JSON: {content[:300]}")
        data = json.loads(m.group(0))
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise RuntimeError("AI zwrocilo JSON bez listy 'results'.")
    return results


def validate(results: list[dict], batch: list[dict]) -> list[dict]:
    by_id = {r.get("alert_id"): r for r in batch}
    out = []
    for r in results:
        if not isinstance(r, dict):
            continue
        aid = str(r.get("alert_id", ""))
        if aid not in by_id:
            continue
        verdict = r.get("verdict")
        if verdict not in VERDICTS:
            verdict = "benign"
        try:
            conf = float(r.get("confidence", 0.5))
        except (TypeError, ValueError):
            conf = 0.5
        conf = max(0.0, min(1.0, conf))
        severity = r.get("severity") if r.get("severity") in SEVERITIES else "low"
        action = r.get("recommended_action") if r.get("recommended_action") in ACTIONS else "monitor"
        out.append({
            "alert_id": aid,
            "rule_id": by_id[aid].get("rule_id", ""),
            "rule_level": by_id[aid].get("rule_level", ""),
            "src_ip": by_id[aid].get("src_ip", ""),
            "verdict": verdict,
            "confidence": round(conf, 2),
            "severity": severity,
            "attack_type": str(r.get("attack_type", ""))[:80],
            "summary_pl": str(r.get("summary_pl", ""))[:300],
            "recommended_action": action,
            "reasoning": str(r.get("reasoning", ""))[:500],
            "model_verdict_raw": r,
        })
    # alerty, na ktore AI nie odpowiedzialo — oznacz jako do recznej weryfikacji
    seen = {r["alert_id"] for r in out}
    for b in batch:
        if b["alert_id"] not in seen:
            out.append({**b, "verdict": "benign", "confidence": 0.0, "severity": "low",
                        "attack_type": "", "summary_pl": "Brak odpowiedzi AI — do recznej weryfikacji.",
                        "recommended_action": "monitor", "reasoning": "", "model_verdict_raw": {}})
    return out


def main() -> int:
    load_dotenv()
    args = parse_args()
    verify = not args.no_verify_ssl

    if args.input:
        alerts = load_alerts_from_file(Path(args.input))
    else:
        if not args.indexer_password:
            print("Brak WAZUH_INDEXER_PASSWORD w .env — potrzebne do pobrania alertow z Indexera.", file=sys.stderr)
            return 2
        indexer_url = args.indexer_url or default_indexer_url(args.base_url)
        try:
            alerts = get_alerts(indexer_url, args.indexer_username, args.indexer_password,
                                args.lookback_minutes, args.limit, verify)
        except RuntimeError as exc:
            print(f"Blad API Wazuh: {exc}", file=sys.stderr)
            return 1

    rule_ids = {x.strip() for x in args.rule_ids.split(",") if x.strip()}
    slimmed = []
    for a in alerts:
        rule = a.get("rule") or {}
        if rule_ids and str(rule.get("id", "")) not in rule_ids:
            continue
        if int(rule.get("level", 0)) < args.min_level:
            continue
        slimmed.append(slim(a))
    slimmed = slimmed[:args.limit]
    if not slimmed:
        print("Brak alertow do oceny (po filtrze).")
        return 0

    examples = few_shot_examples(Path(args.labels))

    if args.dry_run:
        print(f"DRY-RUN: ocenilbym {len(slimmed)} alertow modelem {args.model}, bez wysylki do AI.")
        print("Pierwszy alert wyslany do AI wygladalby tak:")
        print(json.dumps(slimmed[0], ensure_ascii=False, indent=1)[:1000])
        return 0

    if not args.api_key and args.provider != "ollama":
        print("Brak AI_API_KEY (albo NVIDIA_API_KEY) w .env.\n"
              "Klucz NVIDIA Build (darmowy, do testow): https://build.nvidia.com\n"
              "W .env dopisz: AI_API_KEY=nvapi-TWOJ_KLUCZ\n"
              "Nigdy nie commituj .env.", file=sys.stderr)
        return 2

    use_ollama = args.provider == "ollama" or (
        args.provider == "auto" and "localhost:11434" in args.ai_base_url and args.no_think)

    all_results: list[dict] = []
    for i in range(0, len(slimmed), max(1, args.batch_size)):
        batch = slimmed[i:i + args.batch_size]
        try:
            if use_ollama:
                results = call_ai_ollama(args.ai_base_url, args.model, batch, examples, args.timeout)
            else:
                results = call_ai(args.ai_base_url, args.api_key, args.model, batch, examples, args.timeout, no_think=args.no_think)
        except (RuntimeError, AttributeError, TypeError, ValueError, TimeoutError) as exc:
            print(f"Blad AI (batch {i // args.batch_size + 1}): {exc}", file=sys.stderr)
            continue
        all_results.extend(validate(results, batch))

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M")
    json_path = out_dir / f"triage_{stamp}.json"
    json_path.write_text(json.dumps(all_results, ensure_ascii=False, indent=2), encoding="utf-8")
    csv_path = out_dir / f"triage_{stamp}.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["alert_id", "rule_id", "rule_level", "src_ip",
                                          "verdict", "confidence", "severity", "attack_type",
                                          "summary_pl", "recommended_action", "reasoning"])
        w.writeheader()
        for r in all_results:
            w.writerow({k: r.get(k, "") for k in w.fieldnames})

    from collections import Counter
    counts = Counter(r["verdict"] for r in all_results)
    print(f"Ocenione alerty: {len(all_results)} (TP={counts.get('TP', 0)} "
          f"FP={counts.get('FP', 0)} benign={counts.get('benign', 0)})")
    print(f"Wynik JSON: {json_path}")
    print(f"Wynik CSV:  {csv_path}")
    high = [r for r in all_results if r["severity"] in ("high", "critical") and r["verdict"] == "TP"]
    if high:
        print("Do sprawdzenia w pierwszej kolejnosci (TP, high/critical):")
        for r in high:
            print(f"  - {r['alert_id']} rule {r['rule_id']} {r['src_ip']} — {r['summary_pl']}")
    else:
        print("Brak TP o severity high/critical w tej paczce.")
    print("To tylko analiza — nic nie zostalo zablokowane ani zmienione w Wazuh.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
