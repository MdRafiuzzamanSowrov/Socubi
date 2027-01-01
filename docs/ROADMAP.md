# PROHORI AI — Roadmap

This roadmap is deliberately honest: v1 is a complete, runnable pipeline with clearly stated limits, and every later phase has acceptance criteria so "done" means something verifiable.

**Guiding rules for every phase**

- No autonomous response. Ever. Approval gates are architecture, not settings.
- No fabricated metrics. Benchmarks state their dataset, size, and limits.
- Synthetic/demo data is always origin-tagged and never counted as real detection performance.
- Each phase ships with tests. A feature without a test is a demo, not a feature.

---

## v1 — Runnable local-first SOC (current)

**Goal:** clone → run with zero installs → full pipeline works end to end.

- [x] Ingestion & normalization: Wazuh, Suricata EVE JSON, Sysmon, Linux auth.log, honeypot
- [x] SHA-256 deduplication, real vs. synthetic origin tagging
- [x] Detection-as-code rules with MITRE ATT&CK mapping
- [x] UEBA per-user/host baselines with anomaly scoring
- [x] Explainable 0–100 risk scoring with factor breakdown
- [x] Entity graph + attack-story reconstruction
- [x] Incident management: correlation, timeline, analyst notes
- [x] Evidence-grounded AI analyst (deterministic mode + optional local Ollama)
- [x] Local RAG retrieval over security knowledge base
- [x] Guarded SOAR: dry-run → blast radius → approval → execute (simulated) → rollback
- [x] Purple-team scenarios with ATT&CK detected/missed coverage
- [x] RBAC auth, hash-chained audit/evidence ledger
- [x] Vanilla JS dashboard, Python stdlib-only backend, SQLite storage
- [x] `unittest` test suite

**Acceptance criteria**

- `python3 -m backend.prohori.server --port 8000` starts with no pip installs on Python 3.11+.
- `python3 -m unittest discover -s tests -v` passes.
- A seeded attack scenario produces alerts, an incident, a graph story, a cited AI summary, and a ledger trail — without any API key or external service.

**Known v1 limitations**

- SQLite + `http.server`: correct and portable, not high-throughput.
- SOAR execution is simulation/recording-first; no real containment yet.
- Small local LLM: constrained, citation-validated output only.
- Single-node, single-tenant; no SSO/MFA/TLS hardening yet.
- Rule set and knowledge base are starter-sized; depth grows in later phases.

---

## v1.1 — Polish & publishability

**Goal:** make the project presentable and reproducible for outside reviewers.

- [ ] Screenshots and a short demo walkthrough in the README
- [ ] Seeded demo dataset with a one-command demo scenario
- [ ] Rule pack expansion (more ATT&CK techniques, each with fixture tests)
- [ ] Knowledge-base starter pack (playbooks, ATT&CK notes) with provenance
- [ ] CI workflow running the test suite on every push
- [ ] License file, contributing guide, security policy
- [ ] Evaluation report: fixed benchmark, dataset size and limits stated

**Acceptance criteria**

- A fresh clone reproduces the demo from the README alone.
- CI is green; evaluation numbers in docs match the committed benchmark output.

---

## v2 — Real lab integration

**Goal:** connect to a real (isolated) lab instead of only seeded data.

- [ ] Wazuh lab VM guide + live alert ingestion from a real Wazuh manager
- [ ] Suricata on a lab network segment; Sysmon on a Windows lab VM
- [ ] Atomic Red Team / Caldera execution in the isolated lab, results fed into purple-team coverage
- [ ] Sigma rule import into the detection-as-code format
- [ ] Asset inventory with criticality feeding risk scoring; CVE/KEV/EPSS context for prioritization
- [ ] MISP / STIX-TAXII threat-intel feed ingestion with IOC lifecycle (expiry, confidence)

**Acceptance criteria**

- A lab-executed ATT&CK technique is detected (or honestly reported missed) end to end: telemetry → alert → incident → graph → coverage update.
- Lab network is isolated by design; no attack tooling runs outside it.

---

## v3 — Guarded real response & stronger AI

**Goal:** real containment in the lab, and measurably better AI assistance.

- [ ] Real SOAR actions in lab only: Wazuh active response IP block, host isolation, account disable — behind existing dry-run/blast-radius/approval/rollback gates
- [ ] Policy checks (e.g., OPA-style rules) on proposed actions: protected assets, business hours, max blast radius
- [ ] Larger AI evaluation: 200+ cases, model comparison (1.5B vs 3B vs 7B), citation accuracy and hallucination rate reported with dataset details
- [ ] LoRA/QLoRA fine-tuning **only if** a sufficient, properly split labeled dataset exists — otherwise explicitly deferred again with reasons
- [ ] Analyst feedback loop: confirm/dismiss on alerts tunes UEBA thresholds and rule confidence
- [ ] Adversarial test suite: prompt injection inside logs, poisoned knowledge-base documents, malformed telemetry

**Acceptance criteria**

- A real lab containment action executes only after approval, and rollback restores the prior state; both are ledger-recorded.
- AI evaluation report is reproducible from committed scripts and data splits.

---

## v4 — Scale & hardening

**Goal:** from portfolio-grade to deployable for a small team/SME.

- [ ] PostgreSQL (+ pgvector) migration path from SQLite
- [ ] Streaming ingestion (Redpanda/Kafka) and event store (ClickHouse/OpenSearch) behind existing module boundaries
- [ ] TLS deployment, `HttpOnly; Secure; SameSite=Strict` cookies, CSRF protection
- [ ] SSO/MFA, multi-tenancy with tenant-isolated data and ledger chains
- [ ] SOC metrics: MTTD/MTTR, alert SLA tracking, analyst workload views
- [ ] Backup/restore drills with ledger verification

**Acceptance criteria**

- Sustained ingestion load test with stated events/sec and hardware.
- Security review checklist completed; known gaps documented, not hidden.

---

## Explicitly out of scope

- Autonomous (unapproved) response actions — permanently.
- Cloud LLM dependency for core analysis — local-first is the point.
- Offensive tooling outside an isolated lab.
- Claims of "hallucination-free AI" or universal detection — benchmarks are reported with their limits, always.

## How to read this roadmap

Phases are sequential in dependency, not in calendar time. v1.1 makes v1 presentable; v2 makes it real; v3 makes it act (safely) and think (measurably); v4 makes it scale. Skipping ahead — e.g., real containment before approval/rollback are proven — is how SOC tools become incidents themselves.
