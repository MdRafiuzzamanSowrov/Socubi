## v4.2.0 — Final
- 24 detection rules (was 16): event log tampering, LOLBin proxy execution,
  WMIC remote execution, process injection, credential dumping tools,
  PowerShell defense bypass, account creation, service persistence.
- Policy-gated automatic response (dry-run default, human approval for
  high blast-radius actions).
- Real attack dataset importer (OTRF Security-Datasets).
- Verified: 41/41 tests; OTRF real dataset 65/66 files detected (98.5%,
  370,310 records); live Wazuh SSH brute force detection on vici (v4.0.4).

# Changelog
## v4.0.3
- Fix: Wazuh alerts are now read from the Wazuh indexer (`wazuh-alerts-*`, port 9200) via `WAZUH_INDEXER_URL/USER/PASSWORD`; the manager API (55000) does not serve alerts, so the old connector could never return live alerts
- Manager-only setups now fail honestly, naming the missing indexer settings, instead of returning zero alerts
- Synced events keep Wazuh rule id, level and MITRE ids beside PROHORI's own detection
## v3.0.0
- Wazuh manager API connector (env-configured, honest when unconfigured)
- Optional VirusTotal / AbuseIPDB / AlienVault OTX threat-intel lookups
- Login with hashed session tokens, RBAC enforcement, brute-force lockout
- Analyst notes + incident timeline API
- 26-case prompt-injection benchmark, GitHub Actions CI, frontend smoke test
- Demo data clear endpoint; version stamped in /api/health
## v2.0.0
- Engine Proof panel, hybrid RAG, AI second-pass review, labeled dataset
## v1.0.0
- Core SOC: ingestion, detection, entity graph, UEBA, guarded SOAR, dashboard
## v4.0.0
- Sigma rule import + match, UEBA peer baselines with z-scores
- Per-rule backtesting on labeled dataset, MITRE gap recommender
- SLA priority queue, signed evidence bundles, honeytokens, case management
