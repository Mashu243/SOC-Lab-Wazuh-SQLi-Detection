# Raport IR — atak XSS i Path Traversal na OWASP Juice Shop
Data incydentu: 13 grudnia 2026
Lab: SOC-Lab-Wazuh-SQLi-Detection, Wazuh 4.10.0, Docker, Ubuntu VM
Systemy: Juice Shop na Kali, agent Wazuh 005, manager 192.168.118.133
Raport: Faza 6, na podstawie prawdziwego ataku z laba, nie wymyślony
Plik do repo: `docs/example-report-xss-traversal-2026-12-13.md`

## 1. Podsumowanie
13 grudnia 2026 z hosta Kali przeprowadzono testowy atak na OWASP Juice Shop: XSS i Path Traversal na endpoint `/rest/products/search`. Wazuh wykrył atak regułami własnymi 100024 i 100025. Lokalny model gemma3:4b otriage'ował 10 alertów, 7 jako TP. Po bramce AI i dry-run wykonano jedną prawdziwą blokadę IP `172.17.0.1` na 3600 sekund, zweryfikowaną na agencie Kali w iptables. Blokada sama wygasła po godzinie. Ewaluacja triage: dokładność 90,00%, precision TP 85,71%, recall TP 100,00%. Jedyny fałszywy TP to reguła 510, rootcheck, oznaczona ręcznie jako benign.

## 2. Oś czasu
Wszystkie czasy CET, o ile nie zaznaczono inaczej.

- 13.12, ok. 15:15 — atak z Kali, curle XSS i traversal na Juice Shop
- 13.12, 14:15:36–14:15:42 UTC — wpisy w `/home/kali/juice-shop/logs/access.log.2026-12-13`, źródło `::ffff:172.17.0.1`, HTTP 200
- 13.12, 15:17 — zbiórka 1440 min: 20 alertów, 17 nowych wierszy w `data/labels.csv`
- 13.12, 15:28 — triage lokalny gemma3:4b, plik `data/triage/triage_2026-12-13_1528.csv`
- 13.12, 15:29 — dry-run blokady: zablokowałby `172.17.0.1`, 6 alertów
- 13.12, 16:17 — prawdziwa blokada, `BLOCKED 172.17.0.1`, agent 005, 3600 s
- 13.12, 16:19 — weryfikacja na Kali: iptables DROP, `active-responses.log` 10:17:53 EST
- 13.12, 17:02 — ewaluacja: 10 porównanych, dokładność 90,00%
- 13.12, 17:17:54 — auto-odblokowanie: iptables bez reguły, log `firewall-drop delete` 11:17:54 EST

## 3. IoC
- IP atakującego, po odcięciu prefixu `::ffff:`: `172.17.0.1`
- Agent Wazuh: Kali, id 005, IP `192.168.118.128`
- Cel: Juice Shop, `http://localhost:3000/rest/products/search?q=`
- Payload XSS: `<script>alert(1)</script>`
- Payload traversal: `%2e%2e%2f%2e%2e%2fetc%2fpasswd`

## 4. Detekcja — Wazuh
- Reguła 100024 Path Traversal, level 11, 3 alerty TP w triage z 15:28
- Reguła 100025 XSS, level 10, 3 alerty TP w triage z 15:28
- Reguły są dziećmi 31100 i 31108, wzorce pcre2 na polu `url`, plik `juiceshop_rules.xml` v2.3
- Pozostałe alerty w triage: 533, 19003, 19012, 510, wszystkie systemowe

## 5. Triage AI — gemma3:4b, lokalnie, Ollama
- Plik: `data/triage/triage_2026-12-13_1528.csv`
- Model: gemma3:4b, Ollama na ThinkPadzie, około 1-2 minuty na alert na CPU
- Wynik: 10 ocen, TP=7, FP=0, benign=3, według AI
- TP według AI: 6x reguły 100024 i 100025 z `172.17.0.1` oraz 1x reguła 510 z `192.168.118.128`
- Ręczne etykiety: 6x TP dla 100024 i 100025, 4x benign dla 533, 19003, 19012 i 510

## 6. Ewaluacja
Plik `data/labels.csv` po dolabelowaniu: 156 wierszy, 0 bez etykiety.
Polecenie: `python evaluate_triage.py data\triage\triage_2026-12-13_1528.csv`

- Porównane alerty: 10
- Dokładność: 90,00%
- Precision TP: 85,71%
- Recall TP: 100,00%
- TP -> TP: 6, TP -> nie-TP: 0
- nie-TP -> TP: 1, nie-TP -> nie-TP: 3

Jedyny fałszywy TP to reguła 510. Gemma uznała alert rootcheck za malware, bo w logu jest fraza o zainfekowanym `/bin/passwd`. W tym labie wszystkie wcześniejsze alerty 510 były oznaczane jako benign, zdarzenie systemowe agenta. Wniosek: model jest za agresywny na zdarzeniach systemowych, a sama pewność 0.9 nie odróżnia TP od FP.

## 7. Reakcja
Bramka AI: verdict TP, confidence >= 0.90, rule.level >= 10, min. 3 alerty TP z tego samego IP, IP nie na allowliście, flagi `--ai-approved` i `--execute-block`.

- Dry-run 15:29: `DRY-RUN would block 172.17.0.1`, 6 alertów, confidence [0.9, 0.95, 0.9, 0.95, 0.9, 0.9]
- Prawdziwa blokada 16:17: API `total_affected_items: 1`, `affected_items: ['005']`, `total_failed_items: 0`, `error: 0`, `AR command was sent to all agents`
- Weryfikacja na Kali: `iptables -A INPUT -s 172.17.0.1/32 -j DROP` oraz `FORWARD`, log `firewall-drop add` dla `172.17.0.1` o 10:17:53 EST
- Reguła 510 nie została zablokowana, bo 510 nie jest na liście reguł blokowalnych
- Auto-odblokowanie 17:17:54: iptables bez reguły DROP dla `172.17.0.1`, log `firewall-drop delete` o 11:17:54 EST, dokładnie 3600 s po `add`

## 8. Mapowanie MITRE ATT&CK
- T1190 Exploit Public-Facing Application — atak na aplikację webową Juice Shop
- T1083 File and Directory Discovery — Path Traversal, próba odczytu `/etc/passwd`
- T1059.007 JavaScript — XSS, wstrzyknięcie `<script>alert(1)</script>` w parametr zapytania

## 9. Rekomendacje
- W aplikacjach webowych: parametryzacja zapytań, walidacja i enkodowanie danych wejściowych, WAF przed aplikacją.
- W labie: utrzymać próg blokady TP + confidence >= 0.90 + level >= 10 + min. 3 alerty z IP.
- Reguły systemowe, w tym 510, nie powinny trafiać na listę blokowalną i nie powinny same decydować o blokadzie.
- Przy edycji `ossec.conf` w Dockerze: edytować plik w miejscu w kontenerze, zachować właściciela `root:wazuh` i prawa `640`, restartować tylko usługi Wazuh, nie cały kontener. `docker cp` zmienia właściciela na `root:root` i może położyć managera.

## 10. Dowody
- `data/raw/alerts_2026-12-13_1517.jsonl` i `alerts_2026-12-13_1518.jsonl`
- `data/triage/triage_2026-12-13_1528.csv`
- `data/labels.csv`, 156 wierszy
- `blocked_ips.log`, wpis `BLOCKED 172.17.0.1` z 15:17:52 UTC
- `data/blocks.db`, tabela `blocks`
- `/var/ossec/logs/active-responses.log` na Kali, wpisy `add` 10:17:53 EST i `delete` 11:17:54 EST

## 11. Jak odtworzyć atak
Na Kali:
```bash
curl -s "http://localhost:3000/rest/products/search?q=<script>alert(1)</script>" > /dev/null
curl -s "http://localhost:3000/rest/products/search?q=%2e%2e%2f%2e%2e%2fetc%2fpasswd" > /dev/null
```
Powtórzyć każdy 2-3 razy. W PyCharmie, w projekcie `SOC-Lab-Wazuh-SQLi-Detection`:
```bash
python collect_alerts.py --no-verify-ssl --lookback-minutes 30 --limit 20
python ai_triage.py --no-verify-ssl --lookback-minutes 30 --limit 10 --batch-size 1 --timeout 300 --ai-base-url http://localhost:11434 --model gemma3:4b --provider ollama
python evaluate_triage.py
python wazuh_auto_block.py --no-verify-ssl --ai-approved --ai-model gemma3:4b --lookback-minutes 30 --limit 200
```
Ostatnia komenda to tylko dry-run. Prawdziwa blokada wymaga dodania `--execute-block`.
