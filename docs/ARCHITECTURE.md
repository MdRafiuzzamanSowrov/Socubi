# PROHORI AI — Architecture

This document describes how PROHORI AI v1 is built, how data flows through it, where the security boundaries are, and how the design scales beyond v1.

**Design constraints for v1**

1. **Zero-dependency runtime** — Python 3.11+ standard library only (`sqlite3`, `http.server`). Anyone can clone and run it; there is no build step and no `pip install`.
2. **Local-first** — telemetry, the knowledge base, and the optional LLM all stay on the operator's machine.
3. **Evidence-grounded AI** — the AI analyst may only assert what it can cite.
4. **Human-gated response** — no action executes without dry-run, blast-radius estimation, and explicit approval.
5. **Tamper-evident records** — audit and evidence history is hash-chained.

---

## System overview

```mermaid
flowchart LR
    subgraph Sources["Telemetry sources"]
        W[Wazuh SIEM]
        S[Suricata IDS]
        SY[Windows Sysmon]
        A[Linux auth.log]
        H[Honeypot]
    end

    subgraph Core["PROHORI AI backend (Python stdlib)"]
        ING[Ingestion & normalization]
        DET[Detection-as-code rules]
        UEBA[UEBA baselines]
        RISK[Explainable risk scoring]
        GRAPH[Entity graph / attack story]
        AI[AI analyst + local RAG]
        SOAR[Guarded SOAR]
        AUTH[RBAC auth]
        LEDGER[Hash-chained audit ledger]
    end

    DB[(SQLite)]
    UI[Vanilla JS dashboard]
    OLLAMA[Optional local Ollama]

    W --> ING
    S --> ING
    SY --> ING
    A --> ING
    H --> ING
    ING --> DET
    ING --> UEBA
    DET --> RISK
    UEBA --> RISK
    RISK --> GRAPH
    GRAPH --> AI
    AI -. localhost only .-> OLLAMA
    AI --> SOAR
    Core --> DB
    UI --> AUTH
    AUTH --> Core
    Core --> LEDGER
```

---

## Modules

### 1. Ingestion & normalization
- One parser per source: Wazuh alerts, Suricata EVE JSON, Sysmon events, Linux `auth.log`, honeypot hits.
- Every source is mapped into a **single normalized event schema** (timestamp, source, host, user, src/dst IP, process, action, raw payload reference, origin tag).
- **SHA-256 deduplication** on the normalized payload prevents the same event arriving via two paths from double-counting.
- **Origin tagging** (`real` vs `synthetic`/demo) is preserved end-to-end; synthetic data is never silently mixed into real metrics.

### 2. Detection-as-code
- Rules are declarative, versioned definitions (conditions over normalized fields, severity, MITRE ATT&CK technique mapping), not scattered `if` statements.
- Each rule is unit-testable: feed it fixture events, assert which alerts fire.
- Rule changes are reviewable diffs, and coverage is measurable (see Purple team below).

### 3. UEBA baselines
- Per-user and per-host behavioral baselines: typical login hours, source IPs, hosts touched, process patterns, event volumes.
- New activity is scored as deviation from the entity's own baseline (e.g., first-seen host, odd-hour login, volume spike), producing an anomaly signal that feeds risk scoring.
- Baselines are explainable: the UI can show "why this is unusual for this user," not just a number.

### 4. Explainable risk scoring
- Each alert/incident gets a **0–100 score** composed of named factors (rule severity, UEBA deviation, asset criticality, threat-intel hit, honeypot confidence, ATT&CK tactic weight, …).
- The factor breakdown is stored and displayed with the score. A score without its explanation is treated as a bug.

### 5. Entity graph & attack story
- Entities (user, host, IP, process, file, domain) are nodes; observed relationships (logged into, connected to, spawned, wrote) are timestamped edges.
- Correlated alerts are assembled into an **attack story**: the connected subgraph around an incident, ordered in time, mapped to ATT&CK tactics.
- This is what turns "47 alerts" into "one intrusion, here is the path it took."

### 6. AI analyst + local RAG
- Retrieval over a local security knowledge base (playbooks, ATT&CK descriptions, past incident notes) grounds answers in curated material.
- Optional local **Ollama** model (e.g., `qwen2.5:1.5b` / `qwen2.5:3b`) for natural-language analysis. Without Ollama, a deterministic evidence-only mode still answers from structured data.
- Output contract — every response separates:
  - **Observed evidence** (with event ID citations),
  - **Interpretation** (clearly labelled as inference),
  - **Uncertainty / confidence**,
  - **Recommended next steps** (human-reviewed, never auto-executed).
- Server-side validation checks that cited event IDs exist and that ATT&CK technique IDs are real before anything is shown.
- **Prompt-injection defense:** log content is treated as untrusted data, never as instructions. Hostile strings inside telemetry are flagged, not followed.

### 7. Guarded SOAR
Response actions follow a fixed pipeline; no step can be skipped:

```mermaid
flowchart LR
    P[Propose action] --> D[Dry-run]
    D --> B[Blast-radius estimate]
    B --> AP{Human approval}
    AP -- rejected --> R[Record rejection in ledger]
    AP -- approved --> E[Execute]
    E --> RB[Rollback available]
    E --> L[Write to audit ledger]
```

- **Dry-run** shows exactly what would change.
- **Blast-radius estimation** states what else could be affected (e.g., other users on a host, shared IPs).
- **Approval** requires an authorized role; the approver is recorded.
- **Rollback** is defined before execution, not improvised after.
- v1 executes in simulation/recording mode. Real containment is a lab-only roadmap item behind the same gates.

### 8. Purple-team scenario coverage
- Built-in attack scenarios (mapped to ATT&CK techniques) generate controlled synthetic telemetry.
- The platform reports **detected / missed** per technique, producing a coverage view that shows detection gaps honestly.
- Scenario data is origin-tagged `synthetic` and excluded from real-world metrics.

### 9. RBAC auth
- Role-based access control separates viewing, investigating, and approving actions.
- Passwords are hashed; sessions are opaque tokens. (Exact parameters live in the auth module and its tests.)
- Every privileged action checks role server-side; the frontend merely hides what a role cannot do.

### 10. Hash-chained audit & evidence ledger
- Audit entries (logins, approvals, action executions, AI recommendations, incident changes) are appended with a hash of the previous entry.
- Modifying or deleting history breaks the chain and is detectable on verification.
- Evidence attached to incidents is hashed on ingest so later tampering is visible.

### 11. Dashboard (frontend)
- Vanilla JS + HTML/CSS served by the backend. No framework, no bundler, no build step.
- Views: SOC overview, events explorer, alerts/incidents, entity graph / attack story, AI analyst, SOAR approvals, purple-team coverage, audit ledger.

---

## Data model (conceptual)

| Entity | Purpose |
|---|---|
| `events` | Normalized telemetry, deduplicated, origin-tagged |
| `alerts` | Rule/UEBA/honeypot firings with risk score + factor breakdown |
| `incidents` | Correlated alerts, timeline, status, analyst notes |
| `entities` / `edges` | Entity graph nodes and timestamped relationships |
| `baselines` | Per-user/host UEBA profile statistics |
| `rules` | Detection-as-code definitions + ATT&CK mapping |
| `actions` | SOAR proposals: dry-run result, blast radius, approval, execution, rollback |
| `users` / `roles` | RBAC accounts and permissions |
| `ledger` | Hash-chained audit & evidence entries |
| `knowledge` | Local RAG documents/chunks |

SQLite is the v1 store. The schema is deliberately boring and portable so a later move to PostgreSQL is a migration, not a rewrite.

---

## Request / data flow

1. **Ingest** — source payload → parser → normalized event → dedup check → stored.
2. **Detect** — rules + UEBA evaluate the event → alerts with ATT&CK mapping.
3. **Score** — risk engine combines factors → 0–100 score with explanation.
4. **Correlate** — alerts sharing entities/time merge into incidents; entity graph edges are updated.
5. **Investigate** — analyst opens the attack story; AI analyst answers questions with cited evidence via local RAG (+ optional Ollama).
6. **Respond** — analyst proposes a SOAR action → dry-run → blast radius → approval → execute/simulate → rollback path recorded.
7. **Audit** — every step above writes to the hash-chained ledger.

---

## Security boundaries

| Boundary | Rule |
|---|---|
| Telemetry → AI | Log content is untrusted data. It is quoted as evidence, never executed as instructions. |
| AI → actions | The AI may *recommend*. Only a human role may *approve*. The AI has no execution path. |
| Machine → internet | Nothing leaves by default. Optional threat-intel lookups are opt-in, key-gated, indicator-only. Ollama is localhost-only. |
| Roles | View / investigate / approve are separate permissions, enforced server-side. |
| History | Ledger is append-only and hash-chained; tampering is detectable. |
| Secrets | API keys come from environment variables, never from committed files. |

---

## Scaling path (beyond v1)

The v1 choices optimize for *runnability and correctness*, not volume. The intended evolution, in order:

1. **PostgreSQL + pgvector** — replace SQLite/Chroma-style storage when concurrency or vector scale demands it.
2. **Streaming ingestion** — Redpanda/Kafka in front of parsers for sustained event rates.
3. **Columnar/event store** — ClickHouse or OpenSearch for high-volume event search.
4. **Sigma rule import** — consume the community detection corpus through the existing detection-as-code format.
5. **Real lab containment** — Wazuh active response / firewall actions in an isolated lab, behind the same SOAR gates.
6. **Hardened deployment** — TLS, `HttpOnly; Secure; SameSite=Strict` cookies, CSRF protection, SSO/MFA, multi-tenancy.

Each step keeps the same module boundaries; only the implementation behind a boundary changes. See [ROADMAP.md](ROADMAP.md) for sequencing and acceptance criteria.
