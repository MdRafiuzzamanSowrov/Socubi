# SOCUBI: An AI-Powered Security Operations Center Platform with Verifiable Investigation and Guarded Automated Response

**Project Report**
**Version:** 4.3.0
**Date:** 1 January 2027
**Platform:** Linux (Kali), live Wazuh SIEM integration

---

## Abstract

SOCUBI (SOCUBI, meaning "guard") is an AI-powered Security Operations Center (SOC) platform that combines live SIEM telemetry, detection-as-code, entity-graph attack reconstruction, user and entity behaviour analytics (UEBA), hybrid retrieval-augmented generation (RAG), verifiable AI investigation, threat-intelligence enrichment, and policy-guarded automated response (SOAR) in a single deployable system.

The platform ingests real alerts from a live Wazuh SIEM deployment, normalizes multi-source telemetry, applies 25 detection rules mapped to MITRE ATT&CK, correlates alerts into incidents, and produces explainable 0–100 risk scores. Its AI analyst separates observed evidence, interpretation, uncertainty, and human-reviewed next steps, with every evidence claim carrying server-side-validated citations to the underlying telemetry. Automated response is tiered by blast radius: low-risk reversible actions may execute automatically, while high-blast-radius actions require human approval. Real firewall execution via iptables, with automatic rollback and hard guardrails that never block private or Tailscale addresses, has been demonstrated live.

SOCUBI was evaluated through unit tests (43/43 passing), a real attack-simulation dataset (OTRF Security-Datasets: 370,310 records across 66 files, with detection in 66/66 files after iterative rule refinement), fresh live SSH brute-force attacks against the host system (detected as MITRE T1110, risk 62), a prompt-injection benchmark (26/26 malicious cases detected, 0 false positives), purple-team scenarios (3/3 detected), and citation-grounding validation (32/32 citations valid). Known limitations, including an over-firing LSASS credential-access rule on the dataset (8,554 alerts), are reported honestly.

**Keywords:** SOC, SIEM, Wazuh, MITRE ATT&CK, detection-as-code, UEBA, entity graph, RAG, SOAR, threat intelligence, explainable AI

---

## 1. Problem Statement

Modern SOC teams face several persistent problems:

1. **Alert overload and fragmentation.** Telemetry arrives from multiple sources (SIEM, IDS, endpoint agents, authentication logs) in inconsistent formats. Analysts spend much of their time normalizing and correlating rather than investigating.
2. **Detection without context.** Individual alerts rarely tell the full attack story. Without entity relationships (which user, host, and IP were involved, and in what sequence), triage is slow and error-prone.
3. **Unexplainable automation and AI.** AI-generated incident summaries can hallucinate evidence. If an analyst cannot trace a claim back to raw telemetry, the summary cannot be trusted for response decisions.
4. **Unsafe automated response.** Fully autonomous containment (isolating hosts, disabling users, blocking IPs) carries blast-radius risk: a wrong action can cause an outage. Simulation-only response, on the other hand, leaves the response gap unfilled during real incidents.
5. **Heavyweight deployment.** Many SOC stacks require complex infrastructure, making them hard to run, evaluate, and reproduce in a lab or small-team setting.

SOCUBI addresses these problems with a system designed around three principles: **every layer must be verifiable on real data**, **AI output must be grounded in cited evidence**, and **automated response must be guarded by explicit policy, blast-radius tiers, and rollback**.

---

## 2. System Architecture

SOCUBI runs in two cooperating stacks over the same detection core:

- A **dependency-free Python standard-library core** (SQLite storage, `http.server` API, vanilla JS/CSS dashboard with no CDN dependencies) that runs anywhere and serves as the proven, live-verified dashboard.
- A **production stack** (FastAPI + PostgreSQL via SQLAlchemy + React/TypeScript/Vite frontend) that wraps the same core, with authentication/RBAC, for conventional production deployment.

Both stacks were verified live simultaneously on the host system.

### 2.1 Telemetry Ingestion and Normalization

- **Live Wazuh SIEM integration:** alerts are fetched from the Wazuh indexer (`wazuh-alerts-*`, port 9200) — the correct source for Wazuh alerts, rather than the manager API. Synced events carry the Wazuh rule ID, level, and MITRE technique where present.
- **Multi-source parsers:** Wazuh, Suricata, Sysmon, Linux `auth.log`, and generic JSON events are normalized into a common event schema.
- **Deduplication:** events are deduplicated using SHA-256 hashing.
- **Wazuh description mapping:** free-text Wazuh descriptions (e.g., "sshd: Attempt to login using a non-existent user", "Multiple authentication failures") are mapped to normalized actions such as `auth_failure` with service `ssh`, enabling detection rules to fire on real SIEM telemetry. This mapping was added after a live test showed real attack events being ingested without triggering detection.

### 2.2 Detection-as-Code

- **25 detection rules** defined as code, each mapped to a MITRE ATT&CK technique, covering areas including SSH brute force (T1110), credential access (including LSASS), encoded PowerShell, LOLBin proxy execution, process injection, event-log tampering, WMIC remote execution, new account creation, service-creation persistence, PowerShell defense bypass, and PowerShell HTTP listener C2.
- **Threshold and sequence correlation:** burst detection uses a sliding window that can emit multiple alerts for repeated bursts over time, rather than only the first burst.
- **Incident correlation:** related alerts are grouped into incidents with timelines and analyst notes.
- **Explainable risk scoring:** each alert/incident receives a 0–100 risk score with human-readable reasons.
- **Rule backtesting:** each rule can be backtested against a labeled dataset to measure per-rule precision/recall before deployment.
- **Sigma rule import:** a practical subset of Sigma YAML (title, level, tags, keywords) can be imported and matched against events.
- **MITRE coverage and gap recommendation:** the platform reports technique coverage and recommends next rules for uncovered techniques.

### 2.3 Entity Graph and Attack Story

Events and alerts are projected into an entity graph of users, hosts, IPs, and processes. Breadth-first traversal reconstructs the attack path, letting an analyst see the story of an intrusion — initial access, credential access, lateral movement — rather than isolated alerts. The dashboard renders this graph interactively.

### 2.4 UEBA (User and Entity Behaviour Analytics)

Per-user baselines are computed over event volume, hosts, source IPs, and active hours. Peer-group comparison with z-score flagging surfaces behaviour that deviates from both the user's own history and their peers, complementing signature/rule-based detection.

### 2.5 Verifiable AI Investigation

The AI analyst produces an investigation report with four explicitly separated sections:

1. **Observed evidence** — claims, each carrying citations to specific event IDs.
2. **Interpretation** — what the evidence likely means, including MITRE tactic mapping.
3. **Uncertainty** — what is not established (e.g., attribution is not established from telemetry alone).
4. **Human-reviewed next steps** — recommended actions that require analyst approval.

Key safeguards:

- **Server-side citation validation:** every cited event ID and MITRE technique ID is validated on the server; invalid citations are rejected rather than displayed.
- **Prompt-injection scanning:** log content is scanned for injection attempts before it reaches the model, since attacker-controlled strings in logs are a direct injection vector.
- **Second-pass review:** automated checks verify evidence presence, citation grounding, stated uncertainty, and the human-approval requirement, with an optional LLM critique.
- **Local model:** investigation uses a local Ollama model (Qwen2.5:3b), so telemetry does not leave the host. A deterministic evidence engine provides an honestly-labeled fallback when the model is unavailable.

### 2.6 Hybrid RAG over SOC Runbooks

Retrieval over SOC response runbooks combines:

- **Vector search** using local Ollama embeddings (`nomic-embed-text`), persisted in SQLite (8 runbook vectors indexed and verified live).
- **TF-IDF search** as a complementary lexical signal.
- **Reciprocal-rank fusion** to merge both rankings.

The engine label is reported honestly: results state whether they came from hybrid vector+TF-IDF or TF-IDF-only fallback (when embeddings are unavailable).

### 2.7 Threat Intelligence Enrichment

Indicator lookup checks a local IOC database first, then optionally enriches from three external providers when API keys are configured:

- **VirusTotal**
- **AbuseIPDB**
- **AlienVault OTX**

Keys are stored only in a permission-600 environment file on the host, never hard-coded, logged, or returned by status endpoints. Provider calls use retry with extended timeout after a live OTX timeout was observed and fixed.

### 2.8 Guarded SOAR: Policy-Tiered Automated Response

Automated response is governed by an explicit policy that tiers actions by blast radius:

| Tier | Actions | Condition |
|---|---|---|
| Automatic | Notify analyst, create case, disable honeytoken | Low risk / reversible / zero blast radius |
| Automatic with rollback | Temporary IP block | Risk ≥ 70, automatic unblock after TTL (default 1 hour) |
| Human approval required | Isolate host, disable user, kill process | High blast radius (risk ≥ 80–90) |

Execution safeguards:

- **Allowlist only:** only approved action types can execute; anything else is refused.
- **Never-block guardrail:** private, loopback, and Tailscale addresses (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, ::1, fc00::/7, fe80::/10) can never be blocked, preventing self-lockout.
- **Real firewall execution:** IP blocking executes a real `iptables` DROP rule via a narrowly-scoped sudoers rule (NOPASSWD for `/usr/sbin/iptables` only), with a scheduled rollback that removes the rule after the TTL.
- **Dry-run by default:** plans are shown without execution unless auto-response is explicitly enabled.
- **Audit:** every execution is written to the hash-chained audit ledger.

### 2.9 Security and Platform Features

- **Authentication and RBAC:** PBKDF2 password hashing, SHA-256-hashed session tokens, brute-force login lockout (5 failures → 300s lockout), and role-based permission checks (e.g., viewer role receives HTTP 403 on admin endpoints).
- **Hash-chained audit/evidence ledger:** tamper-evident audit log; chain validity is reported in the overview API.
- **Signed evidence bundles:** SHA-256-signed exportable evidence packages.
- **Honeytokens:** canary credentials/accounts (e.g., `svc_backup_admin`) whose use triggers detection.
- **Case management:** incident lifecycle states (new → triaging → contained → eradicated → closed) with assignees and an SLA priority queue.
- **Operational readiness:** systemd auto-start service, daily database backup, and a health endpoint reporting version, storage backend, coverage, and audit validity.

---

## 3. Methodology

The project was built iteratively under a **verifiable-builds methodology**: no capability is claimed until it is demonstrated on the live host system with real data. Each layer — database, RAG, AI review, dataset evaluation, live Wazuh sync, real-attack detection, real firewall execution — has a visible check in the application or API, and degraded modes (e.g., TF-IDF-only RAG, dry-run SOAR, unconfigured threat-intel providers) are labeled honestly rather than hidden.

Development proceeded in stages:

1. **Core engine:** ingestion, normalization, deduplication, detection rules, correlation, risk scoring, entity graph, UEBA, dashboard.
2. **Real layers:** persistent SQLite (WAL) storage, hybrid RAG with local embeddings, AI second-pass review, labeled dataset evaluation, Engine Proof panel exposing database/RAG/AI/dataset status in the UI.
3. **Live SIEM integration:** Wazuh indexer connector, description-to-action mapping fixes driven by live attack tests, and a sliding-window burst-detection fix after a repeated-burst alert failure was reproduced live.
4. **Guarded response:** policy tiers, dry-run plans, then real iptables execution with guardrails and rollback, verified by creating and removing real firewall rules.
5. **Production stack:** FastAPI/PostgreSQL/React migration alongside the proven core, data migration from SQLite to PostgreSQL, auth/RBAC in the production API, systemd auto-start, and scheduled backups.
6. **Continuous evaluation:** unit tests, dataset evaluation, purple-team scenarios, injection benchmark, and fresh live attack tests after each significant change.

Authorized testing was performed only on the owner's own system: SSH brute-force simulations against localhost, service scans of the host's own addresses, and dataset evaluation using public attack-simulation logs.

---

## 4. Evaluation Results

All numbers below are from checks actually run against the system; caveats are stated where they apply.

### 4.1 Unit and Integration Tests

- **43/43 tests passing**, covering ingestion, detection, correlation, risk scoring, entity graph, UEBA, RAG, AI investigation validation, auth/RBAC, SOAR guardrails, Wazuh mapping, repeated-burst detection, and the production API.
- Production API verified with a test client: all endpoints return 200; auth flow verified end-to-end (register, wrong-password 401, login token, admin endpoint 200 for admin and **403 for viewer**, 401 without token).

### 4.2 Real Attack-Simulation Dataset (OTRF Security-Datasets)

Evaluation over the OTRF Security-Datasets atomic Windows subsets (credential access, execution, defense evasion):

- **370,310 records** across **66 dataset files**.
- Detection in **66/66 files (100%)** after iterative rule refinement. The final previously-missed file (PowerShell HTTP listener) was detected after inspecting its actual signal — an audit-log-cleared event (EventID 1102) — and adding that pattern to the event-log-tampering rule.
- Detections included LOLBin proxy execution, process injection, event-log tampering, PowerShell defense bypass, credential-dumping tools, WMIC remote execution, and new account creation.
- **Honest limitation:** the LSASS credential-access rule over-fires on this dataset, producing **8,554 alerts**. Tightening it further risks missing real credential dumping, so the current threshold is a deliberate trade-off; per-file detection rate is the meaningful metric here, while raw alert count shows tuning is still needed. These are attack-simulation logs with little benign baseline, so field false-positive rate cannot be derived from this dataset alone.

### 4.3 Fresh Live Attack Tests

Repeated authorized SSH brute-force tests (8 failed logins against the host) were run through the full live pipeline: host → Wazuh agent → manager → indexer → SOCUBI sync → detection.

- Each fresh attack produced a **new alert: SSH brute force, MITRE T1110, risk 62**, on the real host.
- Events grew across tests (e.g., 349 → 371 → 423) with alerts accumulating correctly, proving repeated bursts alert again after the sliding-window fix.
- As incident risk crossed the block threshold (reaching 71), the SOAR plan correctly added `block_ip_temporary` to the automatic actions.

### 4.4 Threat Intelligence (Live)

Lookup of a known-bad indicator returned, live from the configured providers:

- Local IOC score **95** (known C2).
- **VirusTotal: 14 malicious** detections.
- **AbuseIPDB: abuse confidence 100** (Tor exit node).
- **AlienVault OTX: pulse count 50** (after the retry/timeout fix; one earlier lookup timed out).

### 4.5 AI Investigation and RAG

- **Citation grounding: 32/32 citations valid**, 0 invalid MITRE IDs, grounded = true.
- **Hybrid RAG verified live:** 8 runbook vectors indexed with `nomic-embed-text`; queries (e.g., SSH brute-force response, ransomware shadow-copy deletion) returned the correct runbook with both vector and TF-IDF methods contributing.
- AI investigation over live incidents produced evidence claims citing real Wazuh event IDs, with uncertainty explicitly stated.

### 4.6 Prompt-Injection Benchmark

- **26/26 malicious cases detected, 0 false positives** on 6 benign cases. This is a fixed local benchmark, not a universal detection claim.

### 4.7 Purple-Team Scenarios

- **3/3 scenarios detected:** SSH intrusion, ransomware, and credential theft.

### 4.8 Guarded SOAR Execution

- Guardrail verified: attempts to block loopback and Tailscale addresses were **refused** with an explicit never-block error; high-blast-radius actions (e.g., isolate host) are refused without approval.
- Real execution verified: a test IP block created an actual `iptables` DROP rule on the host, confirmed by listing the chain, and the rollback path removed it.
- Both stacks (proven dashboard and FastAPI/PostgreSQL) were live simultaneously, with MITRE coverage reported at 80%, overall risk tracking the maximum incident risk, and the audit chain valid.

---

## 5. Limitations

1. **LSASS rule precision.** The credential-access rule over-fires on the OTRF dataset (8,554 alerts). Per-file detection is strong, but alert-level precision for this rule needs further tuning and deduplication.
2. **Dataset representativeness.** OTRF logs are attack simulations with little benign baseline. Detection rate on this dataset does not establish a field false-positive rate; evaluation on real benign production logs is still needed.
3. **Single-host live deployment.** Live verification was performed on one host with one Wazuh agent. Multi-host, multi-agent, and high-volume performance characteristics are untested.
4. **Rule-based detection core.** Detection is primarily rule/threshold/sequence based, complemented by UEBA z-score baselines. It does not yet include trained ML classifiers, and rule coverage, while mapped to MITRE ATT&CK, is not exhaustive.
5. **Local model scale.** The local Qwen2.5:3b model is chosen for privacy and deployability; investigation quality is bounded by small-model capability, mitigated by deterministic evidence grounding and citation validation.
6. **Threat-intel dependence.** External enrichment depends on third-party API availability and rate limits; one OTX timeout was observed live before retry logic was added.
7. **Stack duality.** The proven stdlib core and the production FastAPI/PostgreSQL/React stack coexist; some dashboard panels and RAG vectors still live in the core store, and the two stores require migration/sync to stay aligned.
8. **Response scope.** Real execution is currently limited to IP blocking via iptables on Linux. Host isolation, user disablement, and process termination remain approval-gated plans rather than executed actions.

---

## 6. Future Work

- **False-positive measurement** on real benign logs, and per-rule precision tuning (starting with LSASS) using backtesting.
- **Baseline comparison** against Wazuh-native alerting and Sigma rule sets on the same datasets, with latency measurement.
- **Expanded detection content:** more Sigma imports, Atomic Red Team / Caldera authorized lab scenarios, and additional MITRE technique coverage driven by the gap recommender.
- **Asset and vulnerability context:** CVE/asset criticality enrichment in risk scoring; MISP/STIX threat-intel sharing.
- **ML-assisted detection:** anomaly models beyond z-score UEBA, evaluated with proper train/test separation; fine-tuning (e.g., LoRA) only once sufficient quality training data exists.
- **Response expansion:** approval-gated execution for host isolation and account disablement with the same blast-radius and rollback discipline.
- **Production hardening:** full panel migration to the React frontend, Alembic migrations, HTTPS, centralized logging/monitoring of the platform itself, and multi-agent scale testing.
- **Larger AI evaluation:** bigger injection and grounding benchmarks, including adversarial log content, with statistical reporting.

---

## 7. Conclusion

SOCUBI demonstrates that a SOC platform can combine live SIEM telemetry, detection-as-code, entity-graph attack reconstruction, UEBA, hybrid RAG, verifiable AI investigation, threat-intelligence enrichment, and guarded real automated response in a system that runs on a single host and proves each layer on real data. Its defining choices — server-side-validated evidence citations, explicit uncertainty, blast-radius-tiered response with rollback and never-block guardrails, and honest labeling of degraded modes — are aimed at the trust problems that limit AI and automation in security operations.

Evaluation shows strong detection on a real attack-simulation dataset (66/66 files), reliable detection of fresh live attacks through the full Wazuh pipeline, grounded AI output (32/32 valid citations), and safe real firewall execution. The limitations are equally clear: LSASS alert precision, unmeasured field false-positive rate, and single-host scale. Those gaps define the next phase of work rather than being hidden by the current results.
