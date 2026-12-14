# Home SOC Lab: Telemetry Analysis and Detection Engineering in Wazuh SIEM

![SIEM](https://img.shields.io/badge/SIEM-Wazuh-blue?style=for-the-badge)
![Environment](https://img.shields.io/badge/Lab-VMware%20%7C%20Docker-informational?style=for-the-badge)
![OS](https://img.shields.io/badge/OS-Ubuntu%20%7C%20Kali%20Linux-blueviolet?style=for-the-badge)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-T1190%20%7C%20T1083%20%7C%20T1059-red?style=for-the-badge)

Polish version: [README.md](README.md)

## 1. Project Objective
The objective of this project was to design, deploy, and test a **Security Operations Center (SOC)** environment in a laboratory setting. The project reflects the full workflow of a Tier 1 SOC Analyst and a Detection Engineer:
1. Building a log collection architecture from a vulnerable web application (**OWASP Juice Shop**) running in a Docker container.
2. Conducting controlled web attack simulations (**SQL Injection**, **Directory Brute-Force**, **Path Traversal**, **XSS**) from an attacker machine (Kali Linux).
3. Analyzing raw telemetry and identifying Indicators of Compromise (IoCs).
4. Developing custom detection and time-correlation rules in XML for the **Wazuh SIEM** engine, mapped to the **MITRE ATT&CK** framework.
5. AI-assisted alert triage and safe, AI-gated automated response (sections 11–12).

---

## 2. Lab Architecture

The environment was virtualized using the **VMware Workstation** hypervisor and divided into two main segments:

| Component | System / Technology | Role in the environment |
| :--- | :--- | :--- |
| **Wazuh Server (SIEM)** | Ubuntu Server (Docker Compose) | Central log manager (`wazuh-manager`), analytical engine, indexing, and visualization in OpenSearch Dashboards. |
| **Monitored Host & Target** | Kali Linux (`kali-endpoint`) | Host with the Wazuh agent installed, running the attack target – the **OWASP Juice Shop** application (Node.js / SQLite). |

### Telemetry flow:
```text
[Attack from Kali Linux] ──> [Docker Container: OWASP Juice Shop]
                              │
                              ▼ (Apache access log file)
                  [/home/kali/juice-shop/logs/access.log.*]
                              │
                              ▼ (Wazuh Agent: localfile apache)
                  [Wazuh Manager: XML Analysis and Correlation]
                              │
                              ▼ (Wazuh Indexer / OpenSearch)
                  [Alert in SOC Dashboard + MITRE Mapping]
```

---

## 3. Log Pipeline Configuration

Current pipeline, since 12.12.2026. The Juice Shop container was recreated with its log directory mounted, and the Wazuh agent on Kali reads the Apache access log files directly:

```bash
# On Kali, Juice Shop container with mounted logs
# ~/juice-shop/logs on the host -> /juice-shop/logs in the container
# The host directory needs chmod 777, the container writes as uid 65532
chmod 777 ~/juice-shop/logs
```

The Wazuh agent on Kali monitors:
```xml
<localfile>
  <location>/home/kali/juice-shop/logs/access.log.*</location>
  <log_format>apache</log_format>
</localfile>
```

Note: the old pipeline `docker logs -f juiceshop >> /var/log/juiceshop/access.log` with format `syslog` is outdated. `/var/log/juiceshop/access.log` is stale and does not contain real Apache entries with a source IP. Real SQLi/XSS/traversal entries, with `src_ip ::ffff:172.17.0.1`, come from `~/juice-shop/logs/access.log.*` in apache format.

---

## 4. Attack Simulation and IoC Analysis

### Attack vector:
An attempt was made to manipulate the database query in the product search endpoint using a SQL Injection payload:

```bash
curl -s "http://localhost:3000/rest/products/search?q='''%20OR%201=1--" > /dev/null
```

### Raw log analysis (IoC):
The lack of query parameterization on the application side triggered an execution error in the SQLite database engine, which was recorded in the log stream:
```text
Error: SQLITE_ERROR: incomplete input
```

* **Attacker's perspective view (Kali Linux):**
  
  ![Terminal Kali - Ataki](wazuh_img/kali_attacks.png)

---

## 5. Detection Engineering

Current rules, file `juiceshop_rules.xml`, updated 12.12.2026 to IDs **100020–100025**. The old IDs 100010–100015 were removed, because they never fired: `local_rules.xml` already defines 100010 as the LSASS Sysmon rule and 100002 as the SQLITE_ERROR SQLi rule, and the old patterns targeted the old error log instead of the decoded `url` field.

Web rules are children of 31100 and 31108, and pcre2 patterns match the `url` field extracted by the decoder, not the whole log:

| Rule | Level | Description | MITRE |
| :--- | :--- | :--- | :--- |
| 100020 | 7 | Juice Shop: single SQL Injection in URL | T1190 |
| 100021 | 12 | Multiple SQLi attacks, frequency 5 in 60 s, child of 100020 | T1190 |
| 100022 | 3 | Resource not found, HTTP 404 | — |
| 100023 | 10 | Automated directory scanning, 404 series, frequency 8 in 30 s | T1083 |
| 100024 | 11 | Path Traversal, including `/etc/passwd` | T1083 |
| 100025 | 10 | Cross-Site Scripting (XSS) | T1059.007 |

Note: rule 100022 for 404 does not fire in this lab, because Juice Shop is an SPA and returns HTTP 200 for nonexistent paths.

Example, rule 100024:
```xml
<rule id="100024" level="11">
  <if_sid>31100,31108</if_sid>
  <url type="pcre2">(?i)(\.\./|%2e%2e|%252e|/etc/passwd|/etc/shadow)</url>
  <description>Juice Shop: Directory / Path Traversal attack attempt detected</description>
  <mitre>
    <id>T1083</id>
  </mitre>
</rule>
```

* **Rules view in Wazuh Dashboard:**
  ![Niestandardowe reguły Wazuh](wazuh_img/custom_rules.png)

* **Validation in the Ruleset Test module:**
  ![Test reguł](wazuh_img/rules_test.png)

---

## 6. LSASS Credential Dumping (Endpoint Security)

In addition to web attacks, the laboratory was expanded to include attack simulations on Windows endpoints (Windows 10). The focus was on detecting credential dumping from the LSASS (Local Security Authority Subsystem Service) process memory, mapping to the **MITRE ATT&CK T1003.001** technique.
Tests were conducted using the **Atomic Red Team** framework, and events were monitored using **Sysmon**.

### Conducted attacks:
During the tests, LSASS process memory dump simulations were executed using various tools (LoLBins and external tools):

*   **Memory dump using ProcDump (T1003.001-1):**
    ![Zrzut ProcDump](wazuh_img/lsass_dump.png)
*   **Memory dump using the comsvcs.dll library (T1003.001-2):**
    ![Zrzut comsvcs.dll](wazuh_img/lsass_dump2.png)
*   **Memory dump using direct system calls and API unhooking (T1003.001-3):**
    ![Zrzut syscalls](wazuh_img/lsass_dump3.png)

### Visualization in Wazuh Dashboard:
The Wazuh system, relying on Sysmon logs (Event ID 10 - ProcessAccess), successfully identified and categorized the memory dump attempts, specifically when using external tools like ProcDump. The built-in rule with ID `92900`, assigned a critical level of 12, was triggered.

*   **LSASS memory dump detection in the Threat Hunting panel:**
    ![Detekcja LSASS w Wazuh](wazuh_img/attacks_lsass.png)

---

## 7. Visualization and Triage in the Dashboard (Threat Hunting)

Events streaming from the agent are continuously correlated and presented in the Wazuh system's *Threat Hunting* module.

* **Registered alerts in the Discover panel:**
  ![Alerty Wazuh](wazuh_img/wazuh_logs.png)
  ![Alerty Wazuh2](wazuh_img/wazuh_logs2.png)

* **Analytical summary:**
  * The engine successfully detected SQL injection attempts, classifying them under the **MITRE ATT&CK T1190** (*Exploit Public-Facing Application*) technique.
  * Applying correlation rules based on a time window (`timeframe` and `frequency`) effectively increases the event priority when automated scanning is detected.

---

## 8. Remediation Recommendations
1. **AppSec:** Implement parameterized queries (*Prepared Statements*) to completely eliminate the SQL Injection vulnerability within the application.
2. **Network/WAF:** Configure a Web Application Firewall (WAF) at the network edge to block character strings characteristic of XSS and Path Traversal attacks.
3. **SIEM / SOAR:** Implement automated *Active Response* rules in Wazuh to block IP addresses generating a series of high-severity incidents.
4. **Endpoint Security (Windows):** Enable the **Credential Guard** feature in Windows, restrict account privileges to standard user levels, and deploy ASR (Attack Surface Reduction) policies blocking access to the LSASS process.

---

## 9. Encountered Issues and Troubleshooting (Conclusions)

During the laboratory deployment and configuration, the following technical challenges were encountered and resolved:

1. **Rule Conflicts (Overly broad Juice Shop detection scope):**
   * *Symptom:* The custom Path Traversal rule (`100014`), not narrowed down to a specific source channel, analyzed every incoming log. When a Windows system log (e.g., from Sysmon) containing a file path (backslashes `\`) appeared, the Wazuh engine interpreted it as a directory attack on the web application, overriding the original notification.
   * *Solution:* The rule was updated and fenced with a condition enforcing matches only in logs containing classic protocol keywords (GET, POST, HTTP), isolating its execution to web traffic.

2. **Silent Blocking of Endpoint Attacks (EDR/Defender):**
   * *Observation:* LoLBin-based attacks (e.g., memory dumping using the built-in `comsvcs.dll` library or direct system calls – T1003.001-2 and T1003.001-3) did not generate the corresponding ProcessAccess logs in Sysmon.
   * *Conclusion:* Modern EDR mechanisms and antivirus software (e.g., Windows Defender running in the background) frequently analyze calls at the OS foundation and terminate the memory dumping process before Sysmon can record the event. The absence of a log does not signify a SIEM error, but rather confirms that Endpoint Protection mechanisms effectively intervened at the source.

3. **XML parser validation errors in Wazuh Dashboard (Error `1113` / `invalid token`):**
   * *Symptom:* The web-based rule editor reported a syntax error when special entities (e.g., `&lt;script`) were used inside `<regex>` tags.
   * *Solution:* Regular expressions were adjusted (replacing less-than signs with universal ending patterns, e.g., `script>`), allowing successful API validation and saving of rules without disrupting the XML tree structure.

4. **Issue with Docker log streaming (background `docker logs`):**
   * *Symptom:* The process launched with the `&` operator and `sudo` hung with a `suspended (tty input)` status because the shell attempted to prompt for a password in the background.
   * *Solution:* Launching a privileged session (`sudo su -`) before initiating the log pipeline eliminated the interactive password prompt issue, allowing stable stream redirection to the `/var/log/juiceshop/access.log` file.

5. **Active Response failed, then the manager stopped reading its configuration (13.12.2026):**
   * *Symptom:* The Wazuh API rejected `firewall-drop3600` with error 1652, “The command used is not defined in the configuration.”
   * *Cause 1:* `ossec.conf` contained only a commented-out `<active-response>` placeholder, with no real block. Fix: add a block with `<command>firewall-drop</command>`, `<location>local</location>`, `<rules_id>100024,100025</rules_id>` and `<timeout>3600</timeout>`.
   * *Cause 2:* copying the file with `docker cp` changed its owner to `root:root`, while Wazuh processes run as user `wazuh` and could no longer read it. `wazuh-db` failed with error 1226, and `modulesd`, `analysisd`, `execd`, `db` and `remoted` did not start. Fix: `chown root:wazuh` and `chmod 640` on `/var/ossec/etc/ossec.conf` inside the container, then restart only the Wazuh services with `wazuh-control restart`, not the whole container, because a container restart can regenerate the old configuration.
   * *Lesson:* when editing configuration inside a container, edit the file in place, check its owner, mode and content inside the container before restarting, and keep a backup.

---
## Utilized Skills/Competencies
* **SIEM & Log Management:** Wazuh, OpenSearch Dashboards, raw log analysis.
* **Detection Engineering:** Writing XML rules, handling regular expressions (Regex), event correlation, MITRE ATT&CK mapping.
* **Web Security:** Understanding OWASP Top 10 vectors (SQLi, XSS, Path Traversal, Brute-Force).
* **Endpoint Security:** Windows OS mechanics fundamentals (Sysmon, LSASS, Atomic Red Team).
* **AI-assisted triage:** Python, Ollama (gemma3:4b, local on CPU), precision/recall evaluation, AI-gated Active Response.
* **Infrastructure:** Linux, Docker, VMware Workstation, SSH, rule testing via CLI and UI.

---

## 10. Automated Blocking of Suspicious IPs (Python)

The `wazuh_auto_block.py` script was added to the repository. It performs the following:
1. Logs into the Wazuh API.
2. Retrieves alerts from the Indexer (port 9200, `wazuh-alerts-*`), because the Manager API has no `/alerts` endpoint.
3. Filters them by `rule.id`, `rule.level`, and time window.
4. Extracts source IP addresses, stripping the `::ffff:` prefix.
5. Triggers an **Active Response** to block the IP (or runs in dry-run mode).

No passwords or IPs are hardcoded in the code. Everything comes from the local `.env` file, template: `.env.example`. The real `.env` is never committed.

Blockable rules: `100002, 100011, 100013, 100014, 100015, 100020, 100021, 100023, 100024, 100025`, by default level >= 7 and at least 3 alerts from one IP in the time window. Default agent is `005`, default lookback is 30 minutes, default block time is 3600 s.

### Quick Start

```bash
cp .env.example .env   # and fill in the password
# Dry-run mode (preview only)
python3 wazuh_auto_block.py --no-verify-ssl

# Actual IP blocking, only with the AI gate (section 11)
python3 wazuh_auto_block.py --no-verify-ssl --triage-file data/triage/triage_2026-12-13_1528.csv --ai-approved --ai-model gemma3:4b --lookback-minutes 120 --limit 200 --execute-block
```

### AI gate and safeguards
AI blocking only happens when all of these hold: verdict TP, confidence >= 0.90, rule.level >= 10, at least 3 TP alerts from the same IP. TP verdicts with confidence 0.60–0.89 go to a human queue, `data/queue/human_review.csv`, and are not blocked. Allowlisted IPs, including `127.0.0.1` and the manager host, are never blocked. Every decision is logged to `blocked_ips.log` and SQLite `data/blocks.db`. A failed API call is logged as `FAILED`, not `BLOCKED`. The block is timed, by default `firewall-drop3600`, 3600 s, after which Wazuh sends `delete` itself. `--unblock` does not send a command through the API, because stock Wazuh does not support it, it only prints manual removal commands for Kali.

---

## 11. AI-Assisted Alert Triage (Python)

An extension of the lab: semi-automated triage of Wazuh alerts, measured against manually labelled data. It is a tool that assists an analyst, not “AI that decides on its own”, with evaluation against ground truth.

### Pipeline

1. **Collection** — `collect_alerts.py` fetches alerts from the Wazuh Indexer (port 9200, indices `wazuh-alerts-*`) in read-only mode; credentials come only from the local `.env` (template: `.env.example`).
2. **Labelling** — `label_alerts.py` plus manual verification in `data/labels.csv` (TP / FP / benign). As of 13.12.2026: **156 labelled alerts, 0 empty**.
3. **Triage** — `ai_triage.py` sends alerts to a language model and enforces a strict JSON answer: verdict TP/FP/benign, with reasoning and confidence. Results go to `data/triage/`. It works in two modes: cloud (`z-ai/glm-5.3-flash`, API key only from the local `.env`) and fully local via Ollama (`gemma3:4b` on CPU, no logs leave the lab; about 1–2 min/alert). The script is read-only — it blocks nothing.
4. **Evaluation** — `evaluate_triage.py` compares AI verdicts with manual labels and computes accuracy and precision/recall for the TP class.
5. **AI-gated blocking** — `wazuh_auto_block.py`, section 10.

### Results (12–13.12.2026)

Four measurements on alerts from live attack simulations (SQLi 100020/100021, XSS 100025, path traversal 100024):

| Measurement | Model | Alerts | Accuracy | Precision (TP) | Recall (TP) | Missed TP | False alarms |
|---|---|---|---|---|---|---|---|
| 1 | cloud | 18 (10 TP, 8 non-TP) | 100% | 100% | 100% | 0 | 0 |
| 2 | cloud | 8 (7 TP, 1 non-TP) | 100% | 100% | 100% | 0 | 0 |
| 3 | local, gemma3:4b | 8 (7 TP, 1 non-TP) | 100% | 100% | 100% | 0 | 0 |
| 4 | local, gemma3:4b | 10 (6 TP, 4 non-TP) | 90% | 85.71% | 100% | 0 | 1 |

On 13.12.2026 the whole chain worked end-to-end live: fresh XSS/path traversal attacks on Juice Shop → alerts 100024/100025 → local triage `gemma3:4b` (TP, confidence 0.9–0.95) → AI gate → a real block of `172.17.0.1` on the Kali agent through the Wazuh API (`total_affected_items: 1`), confirmed by a DROP rule in `iptables` and a `firewall-drop add` entry in `active-responses.log`. The block expired automatically after 3600 s, confirmed by a `firewall-drop delete` entry and no rule left in `iptables`.

### Limitations (honest)

- Small evaluation sample (44 alerts in total) and alerts from my own lab — the result shows the pipeline works end-to-end, not that the model is infallible in production. Local `gemma3:4b` returned flat confidence 0.9 for all alerts, so the gate threshold relies on poorly calibrated confidence.
- In measurement 4 the model mistook rule 510, rootcheck, for malware. In this lab all earlier 510 alerts were benign system events. This shows the AI is too aggressive on system events, and confidence alone does not separate TP from FP.
- `qwen3:4b` in Ollama 0.40.22 could not be switched to no-thinking mode, `--think=false` and `/no_think` did not disable Thinking, and triage timed out. That is why `gemma3:4b`, which does not think, is used locally.
- Rule 404 (100022) does not fire in this lab: Juice Shop is an SPA and returns HTTP 200 for nonexistent paths.
- Next steps: a larger, more diverse labelled set (including FP and benign from normal traffic), confidence calibration, and a report/dashboard of blocks and verdicts.

---

## 12. IR Report and Dashboard (Phase 6)

- Example report from a real incident: `docs/example-report-xss-traversal-2026-12-13.md`, the XSS and Path Traversal attack of 13.12.2026, with timeline, IoCs, MITRE mapping, AI triage, blocking and auto-unblocking.
- A simple read-only dashboard, `dashboard.py` (Streamlit + pandas). It reads `data/labels.csv` and `data/triage/triage_*.csv`, shows metrics, an alert queue with filters, and alert details with the AI explanation in Polish. It blocks nothing.
```bash
pip install streamlit pandas
python -m streamlit run dashboard.py
# http://localhost:8501
```
Note: on Windows with a user installation, `streamlit` may not be on PATH, so run it with `python -m streamlit`.

![Dashboard streamlit](wazuh_img/dashboard.png)
