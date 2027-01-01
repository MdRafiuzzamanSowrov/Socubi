# PROHORI AI — Demo Script + LinkedIn Post Draft

## Aaj raate 10 minute e run koro
1. Zip unzip koro
2. Windows hole `run.bat` double-click, Linux/Mac hole terminal e `bash run.sh`
3. Browser e http://127.0.0.1:8000 khulo
4. **Seed demo data** button e click koro
5. Ei 5 ta screenshot nao: Overview, Entity Graph, AI Investigation (citation shoho), SOAR plan, MITRE heatmap
6. Screenshot gula Muse ke pathao — README te bosiye GitHub-ready kore dibo

Error hole puro error lekha ta copy kore pathao, step number shoho.

## 2-minute demo video script (Banglish e bollei hobe)
- **0:00** "Eta PROHORI AI — local-first, evidence-grounded AI SOC platform. Prohori mane guard."
- **0:20** Seed demo data click → Overview: "22 ta demo event theke 25 ta alert, 2 ta incident, 16 ta rule er moddhe 13 ta fire koreche."
- **0:50** Entity Graph: "Sudhu alert list na — IP theke host, user, C2 porjonto puro attack story graph e dekha jay."
- **1:20** AI Investigate: "AI prottek claim er pashe raw event ID citation dey. Evaluation e 32/32 citation valid chilo, ar log er bhitore prompt injection thakle setao dhore."
- **1:45** SOAR plan: "Response action human approval chara hobe na — dry-run, blast-radius ar rollback plan agei dekha jay."
- **2:00** "Eta v1 — real Wazuh lab integration next phase. Feedback welcome."

## LinkedIn post draft (screenshot/GitHub link bosiye post koro)

Introducing PROHORI AI — a local-first, evidence-grounded AI SOC platform I built from the ground up. 🛡️

Prohori (প্রহরী) means "guard" — and the goal was simple: help analysts investigate faster without hallucinating evidence, leaking telemetry, or taking unsafe autonomous actions.

What makes it different:
• Entity-graph attack story — IP → host → user → C2 chain, not just an alert list
• Detection-as-code: 16 rules with purple-team validation (SSH intrusion, ransomware, credential theft — 3/3 detected in my benchmark)
• UEBA baselines for odd-hour logins, host spread and exfiltration anomalies
• Evidence-grounded AI analyst — every claim cites a raw event ID; 32/32 citations validated, prompt-injection in logs detected 7/7 in my test set
• Guarded SOAR — dry-run, blast-radius check, human approval and rollback plan before any action
• MITRE ATT&CK heatmap, honeypot alerts, hash-chained audit ledger, RBAC
• Zero cloud dependency — runs locally with Python alone; 25/25 tests passing

Honest limitation: this is v1. Live Wazuh/Suricata/Sysmon lab integration is the next phase, and response actions stay approval-gated by design. These are controlled-benchmark results, not claims of universal detection.

GitHub: [tomar repo link ekhane]
Demo: [video link ekhane]

Feedback from SOC / Blue Team / AI engineering folks is very welcome.

#CyberSecurity #SOC #BlueTeam #MITREATTACK #AI #Python #Bangladesh
