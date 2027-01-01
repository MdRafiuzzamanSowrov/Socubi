# PROHORI AI — Advanced AI-Powered SOC Platform

> **Prohori** (প্রহরী) means *sentinel / guard* in Bangla. PROHORI AI is a local-first, evidence-grounded Security Operations Center (SOC) platform that combines telemetry ingestion, detection engineering, entity-graph investigation, UEBA, and a guarded AI analyst — with human oversight at every step.

PROHORI AI is built around one principle: **an AI in a SOC must prove what it says, and must never act without a human.** Every AI claim is tied to raw event IDs, every response action is dry-run first and approval-gated, and every decision is written to a hash-chained audit ledger.

---

## Why PROHORI AI is different

Most portfolio SOC projects stop at "dashboard + alerts + chatbot." PROHORI AI goes further in five specific ways:

1. **Entity graph attack story** — alerts are not a flat list. Users, hosts, IPs, processes, and files become graph nodes, so an analyst sees the whole attack chain (initial access → lateral movement → exfiltration) as one connected story.
2. **Detection-as-code with purple-team validation** — rules are versioned, testable code, and built-in attack scenarios measure which MITRE ATT&CK techniques are actually detected vs. missed.
3. **UEBA baselines** — per-user and per-host normal behavior is learned first; anomalies are scored against that baseline, not just static thresholds.
4. **Guarded SOAR** — response actions support dry-run, blast-radius estimation, human approval, execution, and rollback. Autonomous response is off by design.
5. **Evidence-grounded AI analyst** — the AI distinguishes *observed evidence*, *interpretation*, and *uncertainty*, cites event IDs for every claim, and runs fully locally (optional Ollama) so telemetry never leaves the machine.

## Features (v1)

### Telemetry ingestion
- Parsers/normalizers for **Wazuh** alerts, **Suricata** EVE JSON, Windows **Sysmon**, and Linux **auth.log**
- Common normalized event schema, SHA-256 deduplication, real vs. synthetic origin tagging
- **Honeypot** alert ingestion for high-confidence signals

### Detection & risk
- **Detection-as-code** rules with MITRE ATT&CK mapping
- **UEBA** baselining per user/host with anomaly scoring
- **Explainable 0–100 risk scoring** — every score shows exactly which factors contributed and by how much
- Alert correlation into incidents with investigation timelines and analyst notes

### Investigation
- **Entity graph** (user / host / IP / process / file) with attack-story reconstruction
- **Evidence-grounded AI analyst** with optional local **Ollama** model; works in a deterministic fallback mode without any model or API key
- **Local RAG retrieval** over a security knowledge base — no cloud calls, no telemetry exfiltration
- Prompt-injection defenses for hostile text inside logs

### Response (guarded SOAR)
- Playbook actions with **dry-run → blast-radius check → human approval → execute → rollback**
- Simulation-first: v1 actions are recorded and reversible; real containment is a lab-only roadmap item

### Platform & security
- **RBAC** authentication with role separation (admin / analyst / viewer style roles)
- **Hash-chained audit & evidence ledger** — tamper-evident record of analyst and AI actions
- Vanilla JS dashboard served by the backend — no build step, no `node_modules`
- **Python standard library only** in v1: `sqlite3` storage, `http.server` HTTP layer, zero pip installs to run

## Quick start

Requirements: **Python 3.11+**. Nothing else — no pip packages, no Docker, no API keys.

```bash
# 1. Go to the project folder
cd prohori-ai

# 2. (Optional) run the test suite
python3 -m unittest discover -s tests -v

# 3. Start the server
python3 -m backend.prohori.server --port 8000

# 4. Open the dashboard
#    http://127.0.0.1:8000
```

### Optional: local AI model

The AI analyst works without a model (deterministic, evidence-only mode). For natural-language analysis, install [Ollama](https://ollama.com) locally and pull a small model, for example:

```bash
ollama pull qwen2.5:3b   # or qwen2.5:1.5b on low-RAM machines
```

PROHORI AI talks to Ollama on localhost only. No cloud API key is required, and no telemetry is sent anywhere.

### Optional: threat-intelligence enrichment

VirusTotal / AbuseIPDB / AlienVault OTX enrichment is optional and off unless you provide your own API keys via environment variables. Never commit keys to git.

## Project structure

```
prohori-ai/
├── backend/        # Python stdlib-only backend (ingestion, detection, UEBA,
│                   # entity graph, risk scoring, AI analyst, RAG, SOAR, auth)
├── frontend/       # Vanilla JS dashboard (no build step)
├── tests/          # unittest test suite
├── scripts/        # Helper / demo / seed scripts
├── data/           # Local runtime data (SQLite DB, knowledge base)
└── docs/
    ├── ARCHITECTURE.md   # System design, data flow, security model
    ├── ROADMAP.md        # v1 scope, limitations, and what comes next
    └── USER_TASKS.md     # Step-by-step owner checklist (Banglish)
```

## How it compares

| Capability | Typical SOC portfolio project | PROHORI AI v1 |
|---|---|---|
| Telemetry sources | 1 log type, often static sample data | Wazuh, Suricata, Sysmon, auth.log, honeypot — normalized + deduplicated |
| Detection | Hard-coded if/else checks | Detection-as-code rules, MITRE ATT&CK mapped, testable |
| Alert view | Flat alert table | Entity graph + attack-story reconstruction |
| Behavior analytics | None | UEBA per-user/host baselines with anomaly scoring |
| Risk score | Severity label from the source | Explainable 0–100 score with factor breakdown |
| AI assistant | Cloud chatbot, unverifiable answers | Local, evidence-grounded, cites event IDs, separates fact vs. interpretation |
| Response | None, or unsafe one-click actions | Guarded SOAR: dry-run, blast-radius, approval, rollback |
| Detection validation | "Trust me, it works" | Purple-team scenarios with ATT&CK coverage measurement |
| Auditability | Plain logs (editable) | Hash-chained, tamper-evident audit/evidence ledger |
| Setup friction | Docker + many dependencies | `python3 -m backend.prohori.server` — stdlib only |

## Honest scope: what v1 is and is not

**v1 is** a runnable, testable, local-first SOC platform demonstrating the full pipeline: ingest → normalize → detect → correlate → score → investigate (graph + AI) → respond (guarded) → audit.

**v1 is not** a production SIEM replacement. Known limitations, stated plainly:

- SQLite + `http.server` are chosen for zero-dependency portability, not throughput. Streaming ingestion (Kafka/Redpanda) and a columnar store (ClickHouse/OpenSearch) are roadmap items.
- SOAR actions in v1 are simulation/recording-first. Real containment (firewall block, host isolation) belongs in an isolated lab and is gated behind approval + rollback in the roadmap.
- The local LLM is small by design (privacy + hardware). Its output is therefore constrained: evidence-cited, uncertainty-labelled, and validated server-side — never treated as ground truth.
- Single-node, single-tenant. SSO/MFA, multi-tenancy, and TLS-hardened deployment are future work.
- Evaluation numbers, when published, come from controlled benchmarks in this repo — they are not claims of universal detection or hallucination-free AI.

See [docs/ROADMAP.md](docs/ROADMAP.md) for the full plan and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design details.

## Security principles

- **Human in the loop, always.** No autonomous response. Approval is a hard gate, not a setting someone can silently flip.
- **Evidence over eloquence.** AI output without citations is rejected or downgraded, not displayed as fact.
- **Local-first.** Telemetry stays on the machine. External enrichment is opt-in, key-gated, and outbound-only for indicators you choose to check.
- **Tamper-evident records.** Audit and evidence entries are hash-chained; editing history breaks the chain visibly.
- **Least privilege.** RBAC separates who can view, who can investigate, and who can approve actions.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — modules, data flow, data model, security boundaries
- [Roadmap](docs/ROADMAP.md) — phases, milestones, and acceptance criteria
- [User tasks](docs/USER_TASKS.md) — owner's step-by-step checklist (romanized Bangla)

## License

Add your chosen license here before publishing (MIT is a common choice for portfolio projects). Until a license file is added, all rights are reserved by the author.
