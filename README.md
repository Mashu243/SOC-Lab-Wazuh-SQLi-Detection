#  Home SOC Lab: Analiza Telemetrii i Inżynieria Detekcji w Wazuh SIEM

![SIEM](https://img.shields.io/badge/SIEM-Wazuh-blue?style=for-the-badge)
![Environment](https://img.shields.io/badge/Lab-VMware%20%7C%20Docker-informational?style=for-the-badge)
![OS](https://img.shields.io/badge/OS-Ubuntu%20%7C%20Kali%20Linux%20%7C%20Windows%2010-blueviolet?style=for-the-badge)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-T1190%20%7C%20T1083%20%7C%20T1059%20%7C%20T1003.001-red?style=for-the-badge)

English version: [README_ENG.md](README_ENG.md)

##  1. Cel projektu
Celem projektu było zaprojektowanie, wdrożenie oraz przetestowanie środowiska **Security Operations Center (SOC)** w warunkach laboratoryjnych. Projekt odzwierciedla pełny cykl pracy analityka SOC Tier 1 oraz Detection Engineera:
1. Zbudowanie architektury zbierania logów z podatnej aplikacji webowej (**OWASP Juice Shop**) oraz stacji roboczej (**Windows 10** z Sysmonem).
2. Przeprowadzenie kontrolowanych symulacji ataków webowych (SQLi, XSS, Path Traversal) oraz ataków na endpoint (OS Credential Dumping - LSASS) przy użyciu **Atomic Red Team**.
3. Analizę surowej telemetrii i identyfikację wskaźników kompromitacji (IoC).
4. Opracowanie własnych reguł detekcji w języku XML, korelacja zdarzeń oraz mapowanie logiki do matrycy **MITRE ATT&CK**.
5. AI-assisted triage alertów i automatyczną, bezpieczną reakcję z bramką AI (sekcje 10–11).

---

##  2. Architektura Laboratorium

Środowisko zostało zwirtualizowane przy użyciu hiperwizora **VMware Workstation** i podzielone na segmenty:

| Komponent | System / Technologia | Rola w środowisku |
| :--- | :--- | :--- |
| **Wazuh Server (SIEM)** | Ubuntu Server (Docker Compose) | Centralny menedżer logów (`wazuh-manager`), silnik analityczny, indeksowanie oraz wizualizacja. |
| **Monitorowany Host Web** | Kali Linux (`kali-endpoint`) | Host uruchamiający cel ataków webowych – **OWASP Juice Shop** (Node.js / SQLite). |
| **Monitorowany Endpoint** | Windows 10 | Stacja robocza z wdrożonym systemem **Sysmon**, cel testów Atomic Red Team (kradzież poświadczeń). |

---

## 3. Konfiguracja potoku logów (Web & Endpoint)

### Logi aplikacyjne (Juice Shop / Kali):
Aktualny potok, od 12.12.2026. Kontener Juice Shop został odtworzony z zamontowanym katalogiem logów, a agent Wazuh na Kali czyta bezpośrednio pliki Apache access log:

```bash
# Na Kali, kontener Juice Shop z montowaniem logów
# ~/juice-shop/logs na hoście -> /juice-shop/logs w kontenerze
# Katalog na hoście wymaga chmod 777, bo kontener zapisuje jako uid 65532
chmod 777 ~/juice-shop/logs
```

Agent Wazuh na Kali monitoruje:
```xml
<localfile>
  <location>/home/kali/juice-shop/logs/access.log.*</location>
  <log_format>apache</log_format>
</localfile>
```

Uwaga: stary potok `docker logs -f juiceshop >> /var/log/juiceshop/access.log` i format `syslog` są nieaktualne. Plik `/var/log/juiceshop/access.log` jest nieaktualny i nie zawiera prawdziwych wpisów Apache z adresem źródłowym. Prawdziwe wpisy SQLi/XSS/traversal, z `src_ip ::ffff:172.17.0.1`, pochodzą z `~/juice-shop/logs/access.log.*` w formacie apache.

### Logi endpointowe (Sysmon / Windows 10):
Zainstalowano agenta Wazuh oraz system Sysmon (z dedykowaną konfiguracją XML). W pliku `ossec.conf` na maszynie Windows zdefiniowano subskrypcję kanału zdarzeń:
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

---

##  4. Symulacja Ataku i Analiza Wskaźników (Web)

Przeprowadzono próbę manipulacji zapytaniem bazodanowym w endpoincie wyszukiwarki produktów za pomocą ładunku SQL Injection:
```bash
curl -s "http://localhost:3000/rest/products/search?q='''%20OR%201=1--" > /dev/null
```
Brak parametryzacji zapytania wywołał błąd wykonania silnika SQLite, zarejestrowany w strumieniu: `Error: SQLITE_ERROR: incomplete input`.

* **Widok z perspektywy atakującego (Kali Linux):**
  
  ![Terminal Kali - Ataki](wazuh_img/kali_attacks.png)

---

##  5. Inżynieria Detekcji (Reguły Customowe)

Aktualne reguły, plik `juiceshop_rules.xml`, zaktualizowane 12.12.2026 do ID **100020–100025**. Stare ID 100010–100015 zostały usunięte, bo nigdy nie odpalały: `local_rules.xml` już definiuje 100010 jako regułę LSASS Sysmon, a 100002 jako regułę SQLITE_ERROR SQLi, a stare wzorce celowały w stary log błędów zamiast w zdekodowane pole `url`.

Reguły webowe są dziećmi 31100 i 31108, a wzorce pcre2 działają na polu `url` wyciągniętym przez dekoder, nie na całym logu:

| Reguła | Level | Opis | MITRE |
| :--- | :--- | :--- | :--- |
| 100020 | 7 | Juice Shop: pojedynczy atak SQL Injection w URL | T1190 |
| 100021 | 12 | Wielokrotne ataki SQLi, frequency 5 w 60 s, dziecko 100020 | T1190 |
| 100022 | 3 | Zasób nie odnaleziony, HTTP 404 | — |
| 100023 | 10 | Automatyczne skanowanie katalogów, seria 404, frequency 8 w 30 s | T1083 |
| 100024 | 11 | Path Traversal, w tym `/etc/passwd` | T1083 |
| 100025 | 10 | XSS | T1059.007 |

Uwaga: reguła 100022 dla 404 nie odpala się w tym labie, bo Juice Shop to SPA i zwraca HTTP 200 dla nieistniejących ścieżek.

Przykład, reguła 100024:
```xml
<rule id="100024" level="11">
  <if_sid>31100,31108</if_sid>
  <url type="pcre2">(?i)(\.\./|%2e%2e|%252e|/etc/passwd|/etc/shadow)</url>
  <description>Juice Shop: Wykryto probe ataku Directory / Path Traversal</description>
  <mitre>
    <id>T1083</id>
  </mitre>
</rule>
```
* **Widok reguł w Wazuh Dashboard:**
  ![Niestandardowe reguły Wazuh](wazuh_img/custom_rules.png)

---

##  6. Symulacja i Detekcja Kradzieży Poświadczeń (Windows LSASS)

W ramach testowania bezpieczeństwa stacji roboczej (Endpoint Security), wykorzystano framework **Atomic Red Team** do przeprowadzenia symulacji zrzutu pamięci procesu LSASS (Technika MITRE: **T1003.001**). Testy wykonano w systemie Windows 10 z zainstalowanym Sysmonem (Event ID 10 - ProcessAccess).

Wykonano trzy warianty ataku:

**Wariant 1: Użycie narzędzia ProcDump (T1003.001-1)**
![Zrzut ProcDump](wazuh_img/lsass_dump.png)

**Wariant 2: Użycie systemowej biblioteki comsvcs.dll - LoLBin (T1003.001-2)**
![Zrzut comsvcs](wazuh_img/lsass_dump2.png)

**Wariant 3: Użycie bezpośrednich wywołań systemowych i unhookingu API (T1003.001-3)**
![Zrzut Dumpert](wazuh_img/lsass_dump3.png)

### Wynik Detekcji w Wazuh SIEM
Analiza w panelu *Threat Hunting* udowodniła, że Wazuh poprawnie interpretuje telemetrię z Sysmona. System zareagował alertami o **poziomie krytycznym (Level 12)** na podstawie potężnej, wbudowanej reguły `92900`, skutecznie flagując warianty oparte na zewnętrznych payloadach (np. ProcDump).

* **Detekcja dostępu do LSASS w panelu Wazuh:**
  ![Detekcja LSASS](wazuh_img/attacks_lsass.png)

---

##  7. Wizualizacja i Triage w Dashboardzie (Threat Hunting)

Zdarzenia napływające z agentów są na bieżąco korelowane i prezentowane w module *Threat Hunting*.
* **Zarejestrowane alerty w panelu Discover:**
  ![Alerty Wazuh](wazuh_img/wazuh_logs.png)
  ![Alerty Wazuh2](wazuh_img/wazuh_logs2.png)

---

##  8. Napotkane problemy i Troubleshooting (Wnioski)

Podczas wdrażania napotkano na problemy, których rozwiązanie dostarczyło cennej wiedzy z zakresu działania systemów SIEM oraz EDR:

1. **Konflikty w silniku analitycznym (Nadpisywanie reguł):**
   * *Objaw:* Zdarzenia Sysmona z Windows 10 (Event ID 10) były błędnie klasyfikowane jako atak webowy *Path Traversal* dla Juice Shopu.
   * *Rozwiązanie:* Zdiagnozowano problem przy użyciu narzędzia `wazuh-logtest`. Okazało się, że zbyt ogólna reguła dla Juice Shopu (szukająca znaków `../` lub `\`) przechwytywała ścieżki systemowe Windowsa (np. `C:\Windows\System32\rundll32.exe`). Wymusiło to uszczegółowienie reguł webowych (dodanie tagów `<match>GET|POST</match>`), co przywróciło prawidłową klasyfikację logów z endpointów.

2. **Ciche blokowanie procesów (LoLBins vs EDR/Defender):**
   * *Objaw:* Wykonanie zrzutu pamięci wariantem drugim (`comsvcs.dll`) nie generowało alertów w SIEM, mimo prawidłowej składni reguł.
   * *Rozwiązanie:* Analiza wykazała, że ataki typu LoLBin (wykorzystujące natywne pliki systemu operacyjnego) są agresywniej monitorowane przez mechanizmy ochronne Windows Defender i EDR. Proces był zabijany u źródła tak szybko, że system operacyjny nie zdążył wypchnąć zdarzenia "ProcessAccess" do dziennika Sysmona. Udowadnia to różnicę między błędem detekcji SIEM a skuteczną, natywną prewencją endpointa.

3. **Problem z formatowaniem XML (Błąd `invalid token`):**
   * Zastąpiono znaki specjalne HTML (np. `<script`) uniwersalnymi wzorcami Regex, aby parser XML menedżera nie odrzucał reguł customowych.

4. **Active Response nie działał, potem manager przestał czytać konfigurację (13.12.2026):**
   * *Objaw:* API Wazuh odrzucało `firewall-drop3600` błędem 1652, „The command used is not defined in the configuration.”
   * *Przyczyna 1:* w `ossec.conf` był tylko zakomentowany placeholder `<active-response>`, bez prawdziwego bloku. Naprawa: dopisanie bloku z `<command>firewall-drop</command>`, `<location>local</location>`, `<rules_id>100024,100025</rules_id>` i `<timeout>3600</timeout>`.
   * *Przyczyna 2:* podmiana pliku przez `docker cp` zmieniła właściciela na `root:root`, a procesy Wazuh działają jako użytkownik `wazuh` i nie mogły odczytać pliku. `wazuh-db` padał błędem 1226, a demony `modulesd`, `analysisd`, `execd`, `db` i `remoted` nie startowały. Naprawa: `chown root:wazuh` i `chmod 640` na `/var/ossec/etc/ossec.conf` w kontenerze, potem restart tylko usług `wazuh-control restart`, nie całego kontenera, bo restart kontenera może odtworzyć starą konfigurację.
   * *Lekcja:* przy edycji konfiguracji w kontenerze edytować plik w miejscu, sprawdzić właściciela, uprawnienia i treść w środku kontenera przed restartem, i mieć kopię zapasową.

---

##  9. Automatyzacja blokowania podejrzanych IP (Python)

Skrypt `wazuh_auto_block.py`, dry-run domyślnie. Zero haseł i IP na sztywno w kodzie, wszystko z lokalnego `.env`, szablon: `.env.example`. Prawdziwy `.env` nigdy nie trafia do repo.

Alerty pobierane są z Indexera (port 9200, indeksy `wazuh-alerts-*`), bo Manager API nie ma endpointu `/alerts`. Manager API służy tylko do tokenu i Active Response.

Reguły, które mogą doprowadzić do blokady: `100002, 100011, 100013, 100014, 100015, 100020, 100021, 100023, 100024, 100025`, domyślnie level >= 7 i min. 3 alerty z IP w oknie czasu.

### Szybki start
```bash
cp .env.example .env   # i uzupełnij hasło
# Tryb bez zmian (podgląd)
python3 wazuh_auto_block.py --no-verify-ssl

# Realne blokowanie IP, tylko z bramką AI (sekcja 10)
python3 wazuh_auto_block.py --no-verify-ssl --triage-file data/triage/triage_2026-12-13_1528.csv --ai-approved --ai-model gemma3:4b --lookback-minutes 120 --limit 200 --execute-block
```

### Bramka AI i bezpieczniki
Blokada przez AI tylko, gdy wszystko się zgadza: verdict TP, confidence >= 0.90, rule.level >= 10, min. 3 alerty TP z tego samego IP. TP z confidence 0.60–0.89 trafia do kolejki ludzkiej `data/queue/human_review.csv`, nie jest blokowany. IP z allowlisty, w tym `127.0.0.1` i host managera, nigdy nie są blokowane. Każda decyzja jest logowana do `blocked_ips.log` i SQLite `data/blocks.db`. Blokada jest czasowa, domyślnie `firewall-drop3600`, czyli 3600 s, po czym Wazuh sam wysyła `delete`. Nieudane wywołanie API loguje `FAILED`, nie `BLOCKED`. `--unblock` nie wysyła komendy przez API, bo stockowy Wazuh tego nie obsługuje, tylko wypisuje ręczne polecenia usunięcia reguły na Kali.

---

## 10. AI-assisted triage alertów (Python)

Rozszerzenie laba o półautomatyczny triage alertów z Wazuh, mierzony na ręcznie oznaczonych danych — nie „AI, które samo decyduje”, tylko narzędzie wspomagające analityka, z ewaluacją względem ground truth.

### Potok

1. **Zbieranie** — `collect_alerts.py` pobiera alerty z Wazuh Indexera (port 9200, indeksy `wazuh-alerts-*`) w trybie tylko-do-odczytu; poświadczenia czyta wyłącznie z lokalnego `.env` (szablon: `.env.example`).
2. **Etykietowanie** — `label_alerts.py` + ręczna weryfikacja w `data/labels.csv` (TP / FP / benign). Stan na 13.12.2026: **156 oznaczonych alertów, 0 pustych**.
3. **Triage** — `ai_triage.py` wysyła alerty do modelu językowego i wymusza odpowiedź w ścisłym formacie JSON: werdykt TP/FP/benign wraz z uzasadnieniem i confidence. Wyniki lądują w `data/triage/`. Działa w dwóch trybach: chmurowym (`z-ai/glm-5.3-flash`, klucz API tylko z lokalnego `.env`) oraz w pełni lokalnym przez Ollamę (`gemma3:4b` na CPU, bez wysyłania logów poza lab; ok. 1–2 min/alert). Skrypt jest tylko-do-odczytu — niczego nie blokuje.
4. **Ewaluacja** — `evaluate_triage.py` porównuje werdykty AI z ręcznymi etykietami i liczy dokładność oraz precision/recall dla klasy TP.
5. **AI-gated blokada** — `wazuh_auto_block.py`, sekcja 9.

### Wyniki (12–13.12.2026)

Cztery pomiary na alertach z żywych symulacji ataków (SQLi 100020/100021, XSS 100025, path traversal 100024):

| Pomiar | Model | Alertów | Dokładność | Precision (TP) | Recall (TP) | Przegapione TP | Fałszywe alarmy |
|---|---|---|---|---|---|---|---|
| 1 | chmura | 18 (10 TP, 8 nie-TP) | 100% | 100% | 100% | 0 | 0 |
| 2 | chmura | 8 (7 TP, 1 nie-TP) | 100% | 100% | 100% | 0 | 0 |
| 3 | lokalnie, gemma3:4b | 8 (7 TP, 1 nie-TP) | 100% | 100% | 100% | 0 | 0 |
| 4 | lokalnie, gemma3:4b | 10 (6 TP, 4 nie-TP) | 90% | 85,71% | 100% | 0 | 1 |

13.12.2026 cały łańcuch zadziałał end-to-end na żywo: świeże ataki XSS/path traversal na Juice Shop → alerty 100024/100025 → lokalny triage `gemma3:4b` (TP, confidence 0.9–0.95) → bramka AI → prawdziwa blokada `172.17.0.1` na agencie Kali przez API Wazuh (`total_affected_items: 1`), potwierdzona regułą DROP w `iptables` i wpisem `firewall-drop add` w `active-responses.log`. Blokada sama wygasła po 3600 s, potwierdzone wpisem `firewall-drop delete` i brakiem reguły w `iptables`.

### Ograniczenia (uczciwie)

- Mała próbka ewaluacyjna (44 alerty łącznie) i alerty z własnego laba — wynik pokazuje, że potok działa end-to-end, a nie że model jest nieomylny na produkcji. Lokalny `gemma3:4b` zwracał płaskie confidence 0.9 dla wszystkich alertów, więc próg bramki opiera się na słabo skalibrowanej pewności.
- W pomiarze 4 model pomylił się na regule 510, rootcheck, uznając zdarzenie systemowe za malware. W tym labie wszystkie wcześniejsze alerty 510 były benign. To pokazuje, że AI jest za agresywne na zdarzeniach systemowych, a sama pewność nie odróżnia TP od FP.
- `qwen3:4b` w Ollama 0.40.22 nie dał się przełączyć w tryb bez myślenia, `--think=false` i `/no_think` nie wyłączały Thinking, a triage timeoutował. Dlatego lokalnie używany jest `gemma3:4b`, który nie myśli.
- Reguła 404 (100022) nie odpala się w tym labie: Juice Shop to SPA i zwraca HTTP 200 dla nieistniejących ścieżek.
- Kolejne kroki: większy, bardziej zróżnicowany zbiór etykiet (w tym FP i benign z normalnego ruchu), kalibracja confidence oraz raport/dashboard z blokad i werdyktów.

---

## 11. Raport IR i dashboard (Faza 6)

- Przykładowy raport z prawdziwego incydentu: `docs/example-report-xss-traversal-2026-12-13.md`, atak XSS i Path Traversal z 13.12.2026, z osią czasu, IoC, mapowaniem MITRE, triage AI, blokadą i auto-odblokowaniem.
- Prosty dashboard, tylko do odczytu, `dashboard.py` (Streamlit + pandas). Czyta `data/labels.csv` i `data/triage/triage_*.csv`, pokazuje metryki, kolejkę alertów z filtrami i szczegóły alertu z wyjaśnieniem AI po polsku. Nic nie blokuje.
```bash
pip install streamlit pandas
python -m streamlit run dashboard.py
# http://localhost:8501
```
Uwaga: na Windows z instalacją użytkownika `streamlit` może nie być w PATH, dlatego uruchamianie przez `python -m streamlit`.

  ![Dashboard streamlit](wazuh_img/dashboard.png)

---

## Umiejętności / Kompetencje
* **SIEM & Log Management:** Wazuh, OpenSearch Dashboards, analiza surowych logów.
* **Detection Engineering:** reguły XML, Regex, korelacja zdarzeń, mapowanie MITRE ATT&CK.
* **Web Security:** OWASP Top 10 (SQLi, XSS, Path Traversal, Brute-Force).
* **Endpoint Security:** Sysmon, LSASS, Atomic Red Team.
* **AI-assisted triage:** Python, Ollama (gemma3:4b, lokalnie na CPU), ewaluacja precision/recall, bramka AI do Active Response.
* **Infrastruktura:** Linux, Docker, VMware Workstation, SSH, testowanie reguł przez CLI i UI.
