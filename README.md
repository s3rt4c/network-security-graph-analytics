# Network Security Graph Analytics

[![CI](https://github.com/s3rt4c/network-security-graph-analytics/actions/workflows/ci.yml/badge.svg)](https://github.com/s3rt4c/network-security-graph-analytics/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688.svg?logo=fastapi&logoColor=white)
![Neo4j 5.x](https://img.shields.io/badge/Neo4j-5.x-008CC1.svg?logo=neo4j&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-61DAFB.svg?logo=react&logoColor=black)
![TypeScript 6.x](https://img.shields.io/badge/TypeScript-6.x-3178C6.svg?logo=typescript&logoColor=white)

**Graph-based network telemetry investigation platform correlating Suricata EVE alerts with Zeek `conn.log` flow observations in Neo4j 5.x, with a read-only FastAPI and React + Cytoscape.js investigation interface.**

![V2 Bounded Alert-Centered Investigation Graph](docs/images/v2/v2-investigation-graph.png)

Security analysts often inspect IDS alerts and flow logs in separate tools without knowing whether a link is unique, ambiguous across concurrent sessions, or missing due to incomplete lookup bounds. This platform ingests Zeek `conn.log` JSONL and Suricata EVE JSONL into domain-scoped Neo4j entities, evaluates candidate matches through a conservative seven-gate correlation engine, persists audit-ready `CORRELATED_WITH` evidence with verification freshness states, and lets analysts inspect linked and unlinked alerts through bounded subgraphs and forensic panels.

---

## What the Platform Does

- **Streaming Telemetry Ingestion (V2):** Parses Zeek `conn.log` JSONL (`FlowObservation`) and Suricata EVE JSONL `alert` events (`AlertEvent`, `AlertDefinition`) in bounded memory (`O(1)` parser, `O(batch_size)` database writes), rejecting conflicting re-submissions by immutable SHA-256 identity.
- **Domain-Scoped Graph Modeling in Neo4j:** Models `RoutingDomain`-scoped `IPAddress` nodes (`{domain}#{canonical_ip}`), discrete `FlowObservation` records, `AlertEvent` occurrences, and static `AlertDefinition` rules as typed graph relationships so multi-flow, overlapping RFC 1918, and alert-to-flow links remain separable without losing directionality or evidence fields.
- **Conservative Alert–Flow Correlation & Lifecycle Tracking:** Evaluates `(AlertEvent, FlowObservation)` candidates through seven deterministic gates (`G1`–`G7`), persists `CORRELATED_WITH` edges only for complete unique `STRONG` matches, flags prior edges `unverified_incomplete` when reevaluation cannot establish candidate completeness, and reconciles stale edges when complete reevaluation no longer supports them.
- **Read-Only Analyst Investigation UI:** Provides an Overview V2 telemetry summary, independent Suricata `AlertEvent` and Zeek `FlowObservation` triage (covering both correlated and uncorrelated records), persisted `Alert–Flow Correlations` filtering (`verified` only by default), forensic `AlertEvent` and `FlowObservation` inspectors, a factual Suricata-to-Zeek flow pivot, and a strictly bounded alert-centered Cytoscape.js investigation graph.
- **Read-Only Prequential Anomaly Analytics (Phase 6 / 6B):** Runs strictly label-free, zero-lookahead anomaly detectors (`D1` new connections, `D2` rare connections, `D3` node degree spikes) and causal `B0` static baselines over offline Zeek replays or read-only Neo4j `:FlowObservation` streams (`Neo4jFlowObservationReader`), with FPR-budgeted validation calibration, true generator anomalous-only streaming (`AnomalyDetectionPipeline.stream()`), and immutable Phase 7-ready finding contracts (`anomaly.finding.v1`).

---

## Key Technical Capabilities

| Capability | Engineering Mechanism | Why It Matters |
|---|---|---|
| **Streaming JSONL Parsers** | Line-by-line generators (`zeek_conn_parser.py`, `suricata_eve_parser.py`) with capped warning logs | Processes large Zeek and Suricata logs in `O(1)` parser memory without loading entire files into RAM. |
| **Immutable Observation Identities** | Deterministic SHA-256 `observation_id`, `event_id`, `alert_definition_id`, and `payload_digest` conflict checks | Re-imports are idempotent without inflating packet/byte counts, while conflicting edits fail closed (`ObservationConflictError`, `AlertEventConflictError`). |
| **Domain-Scoped IP Isolation** | `{routing_domain_id}#{canonical_ip}` `scoped_id` on `:IPAddress` linked via `[:IN_DOMAIN]` | Keeps overlapping private ranges (e.g., `10.0.0.0/24` across `corp` and `branch`) isolated without cross-domain correlation leaks. |
| **Community ID v1 Support** | Standard Core Community ID (`communityid`, `seed=0`) computed when omitted and verified on `G6` | Aligns symmetric 5-tuple hashing across Zeek and Suricata telemetry without fabricating IDs for incomplete tuples. |
| **Exact `Decimal` Time & `uint64` Safety** | Context-independent `Decimal.as_tuple()` math, lossless `*_epoch_decimal` strings, `str(flow_id)`, and `SafeCount` above `2^53 - 1` | Preserves sub-nanosecond timestamps, post-2262 dates, and unsigned 64-bit counters without IEEE-754 float truncation or JavaScript precision loss. |
| **Dual-Path Candidate Retrieval** | Path A (`community_id` index) + always-executed Path B (scoped bidirectional `HAS_ORIGINATOR` / `HAS_RESPONDER` union) | Prevents missing-CID Zeek flows on the same endpoints from being silently skipped and creating false unique `STRONG` matches. |
| **Conservative 7-Gate Correlation** | `G1` domain, `G2` sensor policy, `G3` bidirectional endpoints, `G4` protocol, `G5` transport tuple, `G6` Community ID, `G7` exact `Decimal` window | Avoids heuristic guessing; concurrent or unresolved rival flows classify `AMBIGUOUS` or `INSUFFICIENT` and never auto-persist edges. |
| **Deterministic Policy & Evidence Digests** | Canonical SHA-256 `policy_fingerprint` and `evidence_digest` persisted on `[:CORRELATED_WITH]` | Every persisted link records the exact policy rules and factual match attributes that produced it (never an opaque confidence score). |
| **Verification Lifecycle & Reconciliation** | `verified` vs `unverified_incomplete` preservation on `TRUNCATED` / `RETRIEVAL_ERROR`, stale deletion on complete reevaluation | Avoids hiding prior evidence during transient truncation while clearly warning analysts when a link's current validity is unverified. |
| **Bounded Graph & Fail-Closed Reads** | Single-`execute_read` traversal capped by `max_correlations`; strict Pydantic `ConfigDict(strict=True)` validation | Prevents shared-IP graph explosion and returns `HTTP 500` rather than silently coercing corrupt or contradictory database state. |
| **Read-Only V2 Investigation API & UI** | `GET`-only V2 endpoints + accessible React 19 / Cytoscape.js views with non-color-only badges and focus management | Separates analyst inspection cleanly from CLI/service mutations; viewing never triggers correlation runs or mutates Neo4j. |
| **Prequential Anomaly Analytics & Streaming** | Pure-Python `src/anomaly/` (`D1`/`D2`/`D3`/`B0`), FPR-budgeted calibration, `O(K)` bounded evidence, generator streaming, frozen `finding_id` contracts | Detects novel/rare edges and degree spikes without lookahead leakage or graph writes, reducing pipeline peak RAM by `93%–99.98%` under anomalous-only streaming. |
| **Real Neo4j + Chromium Verification** | GitHub Actions CI (6 job definitions, 8 jobs with matrices) testing Python 3.10/3.14, frontend quality on Node 24.15.0, live Neo4j 5.26.29, real Playwright Chromium on the newest Node 24.x, and the optional MCP adapter (Python 3.11/3.14 with live Neo4j, Windows Python 3.14 without) | Exercises real database constraints, exact queries, and real browser rendering on every change. |

---

## V2 Architecture Overview

```mermaid
flowchart TD
    subgraph Ingestion["1. Streaming Telemetry Ingestion (CLI / Services)"]
        ZLog["Zeek conn.log JSONL"] --> ZParse["Streaming Zeek Parser (O(1) RAM)"]
        SLog["Suricata EVE JSONL"] --> SParse["Streaming Suricata Parser (O(1) RAM)"]
        ZParse --> ZWrite["FlowObservation Persistence (Batched UNWIND)"]
        SParse --> SWrite["AlertEvent & AlertDefinition Persistence (Batched UNWIND)"]
    end

    ZWrite --> Neo4j[("Neo4j 5.x Graph Database")]
    SWrite --> Neo4j

    subgraph Correlation["2. Conservative Correlation & Reconciliation (CLI / Service)"]
        Cand["Dual-Path Candidate Retrieval (CID + Scoped Endpoints)"] --> Engine["Conservative 7-Gate Correlation Engine (G1-G7)"]
        Engine --> Persist["Persist AlertEvent-CORRELATED_WITH-FlowObservation & Reconcile Verification"]
    end

    Neo4j --> Cand
    Persist --> Neo4j

    subgraph Investigation["3. Read-Only Investigation Stack (HTTP GET Only)"]
        API["Read-Only FastAPI V2 API (session.execute_read)"] --> UI["React 19 + TypeScript Investigation UI"]
        UI --> Triage["Suricata Events & Zeek Flows Triage"]
        UI --> Evidence["Persisted Correlation Evidence"]
        UI --> Graph["Bounded Cytoscape Investigation Graph"]
        UI --> Details["Forensic AlertEvent & FlowObservation Panels"]
    end

    Neo4j --> API

    subgraph Anomaly["4. Read-Only Prequential Anomaly Analytics (CLI / Library)"]
        Reader["Neo4jFlowObservationReader (execute_read) / OfflineReplayAdapter"] --> Stream["AnomalyDetectionPipeline.stream() (D1, D2, D3, B0)"]
        Stream --> Contract["Immutable AnomalyFinding (anomaly.finding.v1) + StreamingRunStats"]
    end

    Neo4j --> Reader
```

> **Architectural Boundaries:**
> - The React browser interface issues strictly read-only `GET` requests for all V2 views (`Overview`, `Suricata Events`, `Zeek Flows`, `Alert–Flow Correlations`, `Investigation Graph`, and forensic detail panels). It **never** executes the correlation engine or mutates V2 Neo4j records.
> - V2 Zeek/Suricata ingestion and Phase 4B correlation reconciliation run explicitly via Python services or the Phase 5A demo CLI (`scripts/v2_demo.py`).
> - Phase 6/6B anomaly analytics (`src/anomaly/`) operate strictly read-only over `:FlowObservation` nodes or offline Zeek streams without mutating Neo4j, exposing anomaly UI views, or running LLM/MCP agents.
> - Legacy V1 TSV / Snort alert ingestion and browser workspace replacement are kept separate from V2 telemetry views.

See [Architecture & System Design](docs/ARCHITECTURE.md) for the complete component diagram, module layout, and Neo4j schema constraints/indexes.

---

## Investigation Workflow Example

The synthetic V2 fixture bundle in [`tests/fixtures/demo_v2/`](tests/fixtures/demo_v2/) uses RFC 5737 documentation-safe addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and omits hardcoded `community_id` values so the Zeek and Suricata parsers derive Community ID v1 (`seed=0`) independently.

### Scenario A — Verified `STRONG` Match (`SID 9100001` / `CDemoCorpStrong01`)

1. **Suricata `AlertEvent` ingested:** `corp_eve.jsonl` line 1 (`SID 9100001`, `SYNTHETIC Demo Strong Match TLS Observation`, `192.0.2.10:54321 -> 198.51.100.20:443` TCP, `flow_id="8810001"`, `timestamp_source="2026-11-23T10:00:02.123456789123+0000"`) persists as an immutable `:AlertEvent` in `demo-v2-corp`. Because the sub-nanosecond fractional timestamp cannot be represented losslessly as a 64-bit integer nanosecond index, `timestamp_epoch_ns` is stored as `null` while the exact `Decimal` string (`1795428002.123456789123`) is preserved verbatim.
2. **Zeek `FlowObservation` ingested:** `corp_conn.log.jsonl` (`zeek_uid="CDemoCorpStrong01"`, `192.0.2.10:54321 -> 198.51.100.20:443` TCP, `start_ts="1795428000.123456789"`, `duration_decimal="10"`, derived `end_ts="1795428010.123456789"`, `service="ssl"`, `conn_state="SF"`) persists with `[:HAS_ORIGINATOR]` and `[:HAS_RESPONDER]` links to `demo-v2-corp`-scoped `:IPAddress` nodes.
3. **Correlation engine evaluates factual evidence:** Dual-path candidate retrieval yields `COMPLETE` candidates (`1` matching flow). Gates `G1`–`G7` confirm identical `demo-v2-corp` domain, allowed sensor pairing, `FORWARD` 5-tuple alignment, `TCP` match, `MATCH` Community ID (`1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=`), and `WITHIN_INTERVAL` using exact `Decimal` fallback (`temporal_delta_decimal="0"`, `used_decimal_fallback=true`).
4. **Verified relationship persisted:** Phase 4B writes `(:AlertEvent)-[:CORRELATED_WITH {verification_status: "verified", ...}]->(:FlowObservation)` with deterministic `policy_fingerprint` and `evidence_digest`.
5. **Analyst opens Suricata Events:** From **Overview** (`Open Suricata Events`) or **Alert Explorer → Suricata Events**, the analyst sees all 7 ingested `AlertEvent` rows, with `SID 9100001` marked `Persisted link present`.
6. **Analyst inspects the `AlertEvent`:** Clicking **Inspect** opens `Suricata AlertEvent Forensic Detail` (`GET /api/v1/alert-events/{event_id}?routing_domain_id=demo-v2-corp`), showing rule metadata, lossless `flow_id` (`8810001`), observed packet direction, and exact `timestamp_epoch_decimal`.
7. **Analyst opens Investigation Graph:** Clicking **Investigate Graph** loads `GET /api/v1/graph/v2/alert-events/{event_id}?routing_domain_id=demo-v2-corp`, rendering the bounded subgraph around `SID 9100001` (`AlertEvent`, both `IPAddress` nodes, `AlertDefinition`, and the `verified` `CORRELATED_WITH` link to `CDemoCorpStrong01`).
8. **Analyst selects the Zeek node:** Selecting `Zeek FlowObservation` triggers a read-only detail fetch (`GET /api/v1/flow-observations/{observation_id}?routing_domain_id=demo-v2-corp`), displaying `CDemoCorpStrong01`, `SF`, `ssl`, payload bytes (`640` orig / `2400` resp) separately from IP bytes (`928` orig / `2736` resp), and packet counts (`7` / `8`).
9. **Analyst reads stored evidence:** Selecting the green `CORRELATED_WITH` edge (or opening **Alert–Flow Correlations → Inspect**) displays the exact stored `policy_fingerprint`, `evidence_digest`, `temporal_delta_decimal`, `used_decimal_fallback`, and `sensor_context` from the last persisted Phase 4B evaluation.

### Scenario B — No Persisted Link (`SID 9100002`, `demo-v2-corp`)

When two overlapping Zeek flows (`CDemoCorpAmbig01` and `CDemoCorpAmbig02`) share `192.0.2.30:55000 -> 198.51.100.40:8080` across the alert timestamp, Phase 4A classifies `SID 9100002` as `AMBIGUOUS` and persists no `:CORRELATED_WITH` edge. In **Suricata Events** and **Investigate Graph**, the alert appears neutrally as `No persisted link recorded` / `No persisted correlation link is recorded.`

> **Missing-Edge Semantics:** Because Neo4j stores persisted edges rather than full decision-rejection histories, the absence of a `:CORRELATED_WITH` relationship in the API or UI does **not** by itself prove benign traffic, `REJECTED`, `AMBIGUOUS`, `INSUFFICIENT`, or lack of evaluation.

### Persisted Verification States (`verified` vs `unverified_incomplete`)

- **`verified`**: A complete Phase 4B evaluation selected this unique flow under the recorded `policy_fingerprint`. Shown by default (`include_unverified=false`).
- **`unverified_incomplete`**: A prior verified correlation edge was preserved when a subsequent reevaluation could not establish candidate completeness (for example, Scenario E `SID 9100005` / `CDemoCorpLifecycle01` evaluated with `--candidate-cap 1` after rival flow `CDemoCorpLifecycleRival02` arrived, recording `last_incomplete_reason="CANDIDATE_SET_TRUNCATED"`). Excluded by default and surfaced only when the analyst checks **Include unverified correlations** (`include_unverified=true`).
- Both labels reflect the **last stored Phase 4B evaluation**, not real-time recalculation on HTTP `GET`.

---

## Quick Start — Interactive V2 Demo

`scripts/v2_demo.py` provides **one-command V2 dataset seeding** (`seed`, `status`, `cleanup`) against a disposable local Neo4j container using the real Zeek, Suricata, and Phase 4B services. Starting Neo4j, FastAPI, and the React frontend remain separate commands.

### Prerequisites

- Python `3.10+` with backend dependencies installed (`pip install -r requirements.txt`)
- Node.js `^24.15.0` (24.15.0 or a newer 24.x) with frontend dependencies installed (`npm --prefix frontend ci`)
- Docker Engine + Docker Compose (or another dedicated disposable local Neo4j 5.x instance on loopback)
- Available local ports `17474`, `17687`, `8000`, and `5173` (see note below if `8000` is unavailable)

### 1. Start Disposable Neo4j

```bash
docker compose up -d neo4j-test
```

The demo publishes HTTP and Bolt only on `127.0.0.1` (ports `17474` and `17687`). Wait until `neo4j-test` reports `healthy`. Credentials in [compose.yaml](compose.yaml) (`neo4j` / `phase6-test-password`) are **strictly test-only defaults for disposable local containers** — never use them in shared or production environments.

### 2. Configure Session Environment & Disposable Target Confirmation

Mutating demo commands (`seed`, `cleanup`) reject non-loopback Neo4j URIs, reject non-`neo4j` database names, and require explicit disposable confirmation (`V2_DEMO_ALLOW_DISPOSABLE_DB=1` or `--confirm-disposable-target`).

**Bash / macOS / Linux:**

```bash
export NEO4J_URI="bolt://localhost:17687"
export NEO4J_USERNAME="neo4j"
export NEO4J_PASSWORD="phase6-test-password"
export V2_DEMO_ALLOW_DISPOSABLE_DB="1"
export DATA_IMPORT_ENABLED="false"
```

**Windows PowerShell:**

```powershell
$env:NEO4J_URI = "bolt://localhost:17687"
$env:NEO4J_USERNAME = "neo4j"
$env:NEO4J_PASSWORD = "phase6-test-password"
$env:V2_DEMO_ALLOW_DISPOSABLE_DB = "1"
$env:DATA_IMPORT_ENABLED = "false"
```

### 3. Seed the V2 Dataset & Verify Read-Only Status

Run in the same configured shell:

```bash
# Seed full demo dataset (9 FlowObservations, 7 AlertEvents, 6 AlertDefinitions,
# 3 verified + 1 unverified_incomplete link with CANDIDATE_SET_TRUNCATED):
python scripts/v2_demo.py seed --include-unverified

# Or seed baseline only (8 FlowObservations, 7 AlertEvents, 6 AlertDefinitions, 4 verified links):
# python scripts/v2_demo.py seed

# Inspect state read-only (zero writes, zero schema DDL):
python scripts/v2_demo.py status
```

### 4. Start FastAPI Backend & React Frontend

Start the backend in Terminal 1 (with the same `NEO4J_*` environment variables set) and the frontend in Terminal 2:

**Terminal 1 — FastAPI (Bash / macOS / Linux & Windows PowerShell):**

```bash
uvicorn src.api.app:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — React + Vite:**

*Bash / macOS / Linux:*
```bash
cd frontend && npm run dev
```

*Windows PowerShell:*
```powershell
npm --prefix frontend run dev
```

Open `http://localhost:5173` in your browser (use `python -m uvicorn src.api.app:app --host 127.0.0.1 --port 8000` if `uvicorn` is not on `PATH`). If local port `8000` is occupied or reserved (for example by Windows WinNAT/Hyper-V port exclusions), run Uvicorn on a free loopback port (such as `18000`) with `CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173` and start Vite with `VITE_API_BASE_URL=http://127.0.0.1:18000`.

### 5. Cleanup (Owned Demo Entities Only)

In a shell with the same `NEO4J_*` and `V2_DEMO_ALLOW_DISPOSABLE_DB=1` variables (cleanup requires confirmed disposable target ownership and verifies `.v2_demo_manifest.json` against the Neo4j URI, `neo4j` database name, live database UUID, and parser-computed fixture digests before deleting only demo-owned entities):

```bash
python scripts/v2_demo.py cleanup
docker compose down
```

Never run `cleanup` or manual Cypher deletes against an unverified or shared Neo4j instance. For full manual service commands, Scenario E/F lifecycle steps, and troubleshooting, see [V2 End-to-End Demo & Validation Guide](docs/V2_END_TO_END_DEMO.md).

---

## Screenshots and Visual Walkthrough

All screenshots below were captured in headless Chromium against a live Neo4j 5.26.29 + FastAPI + React 19 stack seeded with `python scripts/v2_demo.py seed --include-unverified`.

### 1. Overview — V2 Telemetry Summary & Direct Entrypoints
Displays read-only V2 counts (`7` Suricata `AlertEvent`s, `3` verified persisted correlations, `1` unverified incomplete persisted link hidden by default) alongside one-click **Open Suricata Events** and **Open Alert–Flow Correlations** actions while keeping legacy V1 KPIs below.

![V2 Overview Summary](docs/images/v2/v2-overview.png)

### 2. Suricata Events — Independent V2 Triage
Lists all persisted Suricata `AlertEvent` records (`linked` and `unlinked`) with server-side `RoutingDomain`, integer `Severity`, `SID`, `Sensor ID`, and BigInt UTC nanosecond range filters, plus neutral `Persisted link present` / `No persisted link recorded` status tags.

![V2 Suricata Events Triage](docs/images/v2/v2-suricata-triage.png)

### 3. Alert–Flow Correlations — Verification Lifecycle Filtering
Exposes persisted `(:AlertEvent)-[:CORRELATED_WITH]->(:FlowObservation)` edges, defaulting to `verified` only and surfacing `Previously Verified — Current Check Incomplete` (`unverified_incomplete`) rows with a warning banner when **Include unverified correlations** is enabled.

![V2 Alert–Flow Correlations Explorer](docs/images/v2/v2-alert-flow-correlations.png)

### 4. Correlation Evidence Inspector
Shows the full persisted Phase 4B match record for Scenario A (`CDemoCorpStrong01`), including copyable 64-character SHA-256 IDs, `policy_fingerprint`, `evidence_digest` (explicitly labeled as an integrity artifact, not a confidence score), `temporal_delta_decimal`, and `used_decimal_fallback`.

![V2 Correlation Evidence Inspector](docs/images/v2/v2-correlation-evidence.png)

### 5. Zeek FlowObservation Forensic Detail Panel
Lazily retrieves `GET /api/v1/flow-observations/{observation_id}` on tab switch, keeping Zeek payload bytes (`orig_bytes=640`, `resp_bytes=2400`) distinct from IP-layer bytes (`928` / `2736`), preserving exact `Decimal` epoch strings, and marking `end_ts` as derived rather than confirmed TCP closure.

![V2 Zeek FlowObservation Detail](docs/images/v2/v2-zeek-flow-detail.png)

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Backend & Correlation** | Python 3.10+, FastAPI, Uvicorn, Pydantic v2 (`strict=True` V2 schemas), `communityid`, `python-dotenv` |
| **Graph Database** | Neo4j 5.x (Cypher batched `UNWIND`, uniqueness constraints, RANGE indexes, managed `execute_read` / `execute_write` transactions) |
| **Frontend** | React 19, TypeScript 6.x, Cytoscape.js 3.34+, Vite 8, `lucide-react` |
| **Legacy V1 Ingestion** | Python stdlib (`csv`, `json`), dual-mode tshark/basic TSV parser, Snort JSON alert parser |
| **Testing & CI** | `pytest`, Vitest, Testing Library, `oxlint`, Docker Compose, Playwright Chromium, GitHub Actions |

---

## Data Model and Correlation Semantics

### V2 Graph Entities and Relationships

- `(:RoutingDomain {domain_id})` — Isolates L3 address namespaces (`demo-v2-corp`, `demo-v2-branch`, `default`).
- `(:IPAddress {scoped_id, address, routing_domain_id})` — Canonical IPv4/IPv6 endpoint scoped as `{domain}#{canonical_ip}` and linked via `[:IN_DOMAIN]`.
- `(:FlowObservation {observation_id, zeek_uid, flow_key, community_id, ...})` — Immutable discrete Zeek connection record linked via `[:HAS_ORIGINATOR]` and `[:HAS_RESPONDER]`.
- `(:AlertEvent {event_id, sid, severity, flow_key, community_id, ...})` — Immutable discrete Suricata alert occurrence linked via `[:HAS_SOURCE]`, `[:HAS_DESTINATION]`, and `[:TRIGGERED_RULE]`.
- `(:AlertDefinition {definition_id, engine, ruleset_namespace, gid, sid})` — Static rule identity metadata (`gid` absence encoded explicitly as `none`, revision stored per-event).
- `(:AlertEvent)-[:CORRELATED_WITH]->(:FlowObservation)` — Persisted conservative observational association carrying `correlation_method`, `policy_fingerprint`, `evidence_digest`, `tuple_orientation`, `community_id_agreement`, `temporal_relation`, `temporal_delta_decimal`, `used_decimal_fallback`, `sensor_context`, and `verification_status`.

### Seven-Gate Decision Model (`G1`–`G7`)

1. **G1 — RoutingDomain Equality:** Requires exact `routing_domain_id` match (`allow_default_domain=False` classifies `"default"` as `INSUFFICIENT`).
2. **G2 — Sensor Compatibility:** Enforces `ANY_IN_DOMAIN` (default), `SAME_SENSOR_ID`, or `EXPLICIT_PAIRS` with optional exact `Decimal` clock offsets.
3. **G3 — Bidirectional Endpoints:** Matches `FORWARD`, `REVERSE`, or `SYMMETRIC` alignment within matching IPv4/IPv6 families.
4. **G4 — Protocol Compatibility:** Canonical comparison including IPv6 ICMP aliases (`ICMP` ↔ `IPv6-ICMP` / `ICMPV6`).
5. **G5 — Transport Tuple Completeness:** Requires all 4 ports for `TCP`/`UDP`/`SCTP`; requires Community ID corroboration for `ICMP`/`ICMP6`.
6. **G6 — Community ID Consistency:** Validates `MATCH` or verified seed-offset hashes (`VERIFY_SEED_PAIR`); rejects mismatches (`CONFLICT`).
7. **G7 — Exact `Decimal` Temporal Window:** Evaluates `[start_epoch, end_epoch]` (and explicit tolerances / missing-end policies) directly from `Decimal` epochs without float coercion.

`correlate_alert_to_flows()` classifies each evaluation into **`STRONG`** (explicitly `COMPLETE` candidate set + exactly 1 `STRONG` candidate + 0 `INSUFFICIENT` rivals), **`AMBIGUOUS`**, **`INSUFFICIENT`**, or **`REJECTED`**. For full specifications, see [Zeek Ingestion](docs/ZEEK_INGESTION.md), [Suricata Ingestion](docs/SURICATA_INGESTION.md), and [Correlation Model](docs/CORRELATION_MODEL.md).

---

## Testing and CI Evidence

Every pull request and push to `main` runs a [GitHub Actions CI workflow](.github/workflows/ci.yml). Five baseline jobs:

| CI Job | Environment | Scope & Verified Baseline |
|---|---|---|
| **Backend Unit Tests (Python 3.10)** | Ubuntu, Python 3.10 | `1,820` unit, API, anomaly, investigation & agent tests in the configured CI matrix (`pytest -m "not integration"`) + `pip check` + `compileall` |
| **Backend Unit Tests (Python 3.14)** | Ubuntu, Python 3.14 | Same `1,820` unit, API, anomaly, investigation & agent tests in the configured CI matrix (`pytest -m "not integration"`) + `pip check` + `compileall` |
| **Frontend Quality & Build (Node 24)** | Ubuntu, Node 24.15.0 (declared minimum) | `193` Vitest tests (`18` test files), `tsc -b && vite build`, `oxlint` (`0` errors), `npm audit --omit=dev` (`0` vulnerabilities) |
| **Live Neo4j Integration Tests** | `neo4j:5.26.29-community` | `116` live Neo4j integration tests (`pytest -m integration`) covering constraints, migrations, ingestion, reconciliation, V2 APIs, read-only anomaly streaming parity, Phase 7A investigation core, and Phase 7C agent runtime |
| **V2 Browser E2E Smoke** | `neo4j:5.26.29-community` + Chromium, floating Node 24 | `scripts/v2_browser_smoke.py`: real seeding, `uvicorn`, Vite, Playwright Chromium interactions, read-only DB invariant check, and owned cleanup |

Additional jobs test the optional MCP server on Ubuntu (Python 3.11 and 3.14, with live Neo4j) and Windows (Python 3.14, without Neo4j).

> Note: Backend unit tests run against both Python 3.10 and Python 3.14 for compatibility; the unique automated test count is **`2,181`** (`1,820` backend non-integration tests + `116` live Neo4j integration tests + `42` MCP protocol tests + `10` MCP live tests + `193` frontend Vitest tests), plus the real-stack Playwright Chromium V2 E2E smoke test.

### Disposable integration runs

The live pytest suite, browser smoke and MCP synthetic helper require exclusive ownership.
For an authorized local run, use a trusted local Docker daemon with
`neo4j:5.26.29-community` already available and an unused loopback port.
The runner creates a new container with temporary storage and stops only its recorded ID.
It cannot reuse Compose, a manually supplied database or a remote Docker context.
Use a fresh shell and supply a new test-only password of at least eight characters as
`NEO4J_TEST_PASSWORD`. Keep it out of files and command arguments.

```bash
export RUN_NEO4J_INTEGRATION=1 NEO4J_TEST_MANAGED=1
export NEO4J_TEST_URI=bolt://127.0.0.1:27687 NEO4J_TEST_USERNAME=neo4j
python -m pytest -m integration -v
```

Run serially, without other writers. Only database `neo4j` is supported.
CI supplies the job service ID instead of the local managed flag.
Each run checks container identity and port, compares the in-container database ID to
the Bolt connection, and requires an empty graph with only default lookup indexes.
The exclusive container is the trust boundary. Structural inventories compare
element IDs, labels and directed relationships with acknowledged state and transaction
creation/deletion counters. These checks cannot detect property-only edits, identical
ID reuse or prove authorship against another writer. Never share this database.
Missing evidence, unexplained structural changes or an uncertain commit invalidate
the run and block graph cleanup. A commit already sent cannot be recalled. Discard
the disposable run even if another worker subsequently reports success.
If interrupted, inspect the reported failure and verify ownership before disposing of
any residual resources. Never retry cleanup against a replacement database.
See [browser smoke](docs/V2_END_TO_END_DEMO.md#9-react-frontend--automated-browser-smoke-steps)
and [MCP synthetic data](docs/MCP_SERVER.md#synthetic-demonstration-data).

---

## Security Boundaries and Limitations

- **Evaluation & Investigation Scope:** This is an engineering and portfolio platform — **not** a production SOC platform, enterprise SIEM, real-time autonomous detection engine, or threat attribution system.
- **No Built-In User Authentication or RBAC:** All API endpoints assume a trusted local or isolated evaluation deployment. `routing_domain_id` is a namespace isolation filter, **not** an access-control boundary, and `CORS_ORIGINS` is **not** authentication.
- **Observational Correlation & Investigative Anomaly Scope Only:** A `CORRELATED_WITH` edge documents that a single Zeek `FlowObservation` satisfied gates `G1`–`G7` under a specific `CorrelationPolicy`, and an `AnomalyFinding` (`finding_classification="INVESTIGATIVE_FINDING"`) documents statistical deviation from prior partition history. Neither proves maliciousness, compromise, causation, or attacker vs. victim roles.
- **Offline Calibration vs. Live Streaming Thresholds & Exploratory Benchmarks:** Offline `evaluate_capture()` validation-tuned thresholds (bounded by an in-sample `max_validation_fpr` budget, never a test/production FPR guarantee) are separate from live `AnomalyDetectionPipeline.stream()` execution, which uses configured `AnalyticsConfig` thresholds unless explicitly calibrated. Published `CTU-IDSEVAL-6` results in [Anomaly Detection MVP & Phase 6B Hardening](docs/ANOMALY_DETECTION_MVP.md) are **exploratory/development benchmarks**, not independent unseen-test proof.
- **No Real-Time Revalidation on `GET`:** `verification_status` and `has_persisted_correlation` reflect the last persisted Phase 4B run rather than live reevaluation against newly ingested flows.
- **Read Committed Isolation:** Multi-query API reads and bounded keyset pagination execute within `session.execute_read()` under Neo4j Read Committed isolation; schedule ingestion and correlation reconciliation sequentially for deterministic sweeps.
- **Bounded V2 Graph Traversal:** `GET /api/v1/graph/v2/alert-events/{event_id}` caps returned `CORRELATED_WITH` edges (`1..50`, default `25`) and intentionally never expands outward through shared `IPAddress` nodes into unrelated alerts.
- **Gated Legacy Workspace Replacement Warning:** Browser **Import Data** (`DATA_IMPORT_ENABLED=true`, disabled by default) replaces the active workspace across **both** V1 and V2 Neo4j labels. Keep `DATA_IMPORT_ENABLED=false` during V2 workflows.
- **Demo Lifecycle Lock & Ownership Scope:** `scripts/v2_demo.py` uses an OS-level advisory lock to prevent concurrent demo CLI runs on the same host, but external Neo4j writers remain outside CLI lock scope. Demo `cleanup` requires explicit disposable-target confirmation and only deletes entities verified against the local ownership manifest (`.v2_demo_manifest.json`, bound to the Neo4j URI, `neo4j` database name, live database UUID, and parser-computed fixture digests).
- **Optional local MCP server & Phase 7C loopback adapter:** The optional stdio MCP server exposes four read-only tools (Python 3.11+, synthetic datasets only; results are never verified by the server). The Phase 7C opt-in loopback chat adapter (`src/agent/loopback.py`) is tested against an isolated mock server only, remains unselectable from the CLI, and downloads no real model. Neither a local stdio transport nor a loopback TCP address proves local inference. See [MCP Server](docs/MCP_SERVER.md) and [Bounded Investigation Runtime](docs/AGENT_RUNTIME.md).
- **Synthetic Test Data Only:** All bundled datasets (`tests/fixtures/demo_v2/` and `data/samples/`) are 100% synthetic RFC 5737 / RFC 1918 / RFC 3849 fixtures. See [Import & Security Model](docs/IMPORT_SECURITY.md).

---

## Legacy V1 Capabilities

The original V1 pipeline remains intact and separated from V2 views:

- **Traffic & Alert Formats:** Ingests basic 7-column TSVs (`data/samples/sample_traffic.tsv`), 14-column enriched `tshark` TSVs (`data/samples/sample_traffic_enriched.tsv`), and Snort/IDS JSON alert arrays (`data/samples/sample_alerts.json`) via `python -m src.main` or gated browser **Import Data** (`DATA_IMPORT_ENABLED=true`).
- **V1 Graph & Views:** Aggregates directional 5-tuple `COMMUNICATED_TO` edges, Layer 2 `:Layer2Identifier` associations, `:AlertFact` nodes, **Network Explorer** neighborhood graphs, **Path Finder** shortest directional paths, **Legacy Alert Facts**, and **Legacy Correlations** host-pair co-occurrence views.
- **V1 vs V2 Separation:** V1 browser upload does **not** ingest Zeek `conn.log` or Suricata EVE JSONL, and V1 `AlertFact` / `COMMUNICATED_TO` queries remain separate from V2 `AlertEvent` / `FlowObservation` / `CORRELATED_WITH` routes.

See [Traffic Ingestion & Graph Model](docs/TRAFFIC_MODEL.md) and [Migration Guide](docs/MIGRATION.md) for V1 schemas and v1.1 → v1.2 / V2 migration steps.

---

## Documentation Links

| Document | Description |
|---|---|
| [V2 End-to-End Demo & Validation](docs/V2_END_TO_END_DEMO.md) | Disposable Neo4j workflow, `scripts/v2_demo.py` lifecycle, Scenario A–F details, and browser smoke steps |
| [Architecture & System Design](docs/ARCHITECTURE.md) | System architecture, component responsibilities, V1/V2 repositories, and repository directory layout |
| [Project Status](docs/PROJECT_STATUS.md) | Declared implementation, independent review and owner acceptance per milestone |
| [Bounded Investigation Runtime (Phase 7C)](docs/AGENT_RUNTIME.md) | Bounded synthetic-only investigation runtime, policies, claim checking, gates, and entry gates |
| [MCP Server](docs/MCP_SERVER.md) | Optional local stdio MCP server: setup, tested clients, disclosure profiles and limitations |
| [REST API Reference](docs/API.md) | Complete V1 and V2 endpoint specifications, validation bounds, pagination, and HTTP 409 ambiguity handling |
| [Correlation Model (Phase 4A–4C)](docs/CORRELATION_MODEL.md) | Seven-gate evaluation rules, dual-path retrieval completeness, reconciliation, and persisted evidence contract |
| [Anomaly Detection MVP & Phase 6B Hardening](docs/ANOMALY_DETECTION_MVP.md) | Prequential `D1`/`D2`/`D3`/`B0` algorithms, exploratory `CTU-IDSEVAL-6` evaluations, streaming benchmarks, and Phase 7 contracts |
| [Neo4j Performance & Index Validation](docs/NEO4J_PERFORMANCE.md) | Phase 5D.2 Neo4j 5.26.29 `EXPLAIN`/`PROFILE` query plan and index validation |
| [Neo4j V2 Scale Benchmarks](docs/BENCHMARK_V2.md) | Phase 5D.4 reproducible 10k and 50k live Neo4j V2 ingestion, correlation, and API latency benchmarks |
| [Zeek Ingestion (Phase 3A)](docs/ZEEK_INGESTION.md) | Streaming `conn.log` JSONL parser, exact `Decimal` timestamps, and Neo4j `FlowObservation` persistence |
| [Suricata Ingestion (Phase 3B)](docs/SURICATA_INGESTION.md) | Streaming EVE JSONL parser, `AlertDefinition` vs `AlertEvent` identity model, and `uint64` `flow_id` storage |
| [Traffic Model (Legacy V1)](docs/TRAFFIC_MODEL.md) | V1 TSV formats, `flow_key` aggregation, Layer 2 topology, and metric availability modes |
| [Browser Import & Security](docs/IMPORT_SECURITY.md) | Gated V1 workspace replacement, concurrency locking, and operational trust boundaries |
| [Migration Guide](docs/MIGRATION.md) | Legacy V1 → V2 `RoutingDomain` & scoped IP backfill (`--migrate`) and preflight safety |
| [Frontend Guide](frontend/README.md) | React 19 + Vite + Cytoscape.js setup, V1/V2 view separation, and accessibility controls |

---

## Project Origin and Evolution

This project began during a cybersecurity internship in **September 2024** as a Neo4j prototype for visualizing network traffic exports and IDS alerts. It subsequently evolved into a dual V1 + V2 investigation platform across structured engineering milestones:

*The list below is a historical summary, not current status; see [Project Status](docs/PROJECT_STATUS.md).*

- **V1 Modernization (v1.0–v1.2):** Typed FastAPI REST API, dual-mode tshark TSV ingestion, deterministic SHA-256 `flow_key` aggregates, React + Cytoscape.js explorer, gated browser import, and `RoutingDomain` scoped IP identities.
- **Phases 3A–3B (V2 Telemetry):** `O(1)` streaming Zeek `conn.log` and Suricata EVE JSONL ingestion into immutable `FlowObservation`, `AlertEvent`, and `AlertDefinition` graph nodes with lossless timestamps and Community ID v1 support.
- **Phases 4A–4C (Correlation Core & API):** Pure-Python seven-gate correlation engine, Neo4j dual-path retrieval, idempotent `CORRELATED_WITH` persistence, `verified` / `unverified_incomplete` lifecycle reconciliation, and read-only V2 REST endpoints.
- **Phases 4D–4G.1 (Investigation UI & E2E):** Separated V2 React **Alert–Flow Correlations**, **Suricata Events** triage, lazy forensic `AlertEvent` / `FlowObservation` detail panels, strictly bounded single-alert Cytoscape investigation graphs, and real Neo4j/FastAPI/Chromium smoke verification.
- **Phase 5A (Interactive Demo Lifecycle):** Fail-closed `scripts/v2_demo.py` CLI (`seed`, `status`, `cleanup`), read-only Overview V2 metrics, and direct Overview-to-V2 navigation.
- **Phase 5C (Independent Zeek Flow Triage):** Read-only `GET /api/v1/flow-observations` triage API and React **Zeek Flows** tab supporting directional IP, Community ID, protocol, and BigInt UTC time filtering, independent unlinked `FlowObservation` inspection, and a factual Suricata-to-Zeek search pivot.
- **Phase 5D (Operational Hardening & Scale Validation):** Neo4j 5.26.29 `EXPLAIN`/`PROFILE` index validation, operational timeout/security hardening, frontend dependency hygiene, and reproducible 10k/50k live Neo4j V2 benchmarks (`scripts/benchmark_neo4j_v2.py`).
- **Phase 6 & Phase 6B (Prequential Anomaly Detection Hardening & Streaming Contracts):** Label-free prequential `D1`/`D2`/`D3` + `B0` detectors (`src/anomaly/`), read-only `Neo4jFlowObservationReader`, D3 unified zero-MAD scale floor and minimum-delta guard, D2 FPR-budgeted validation calibration and opt-in non-destructive multicast scope policy, true generator anomalous-only streaming (`93%–99.98%` peak RAM reduction), `O(K)` bounded evidence accumulators, and immutable Phase 7-ready finding contracts (`anomaly.finding.v1`).

---

## License Status

No `LICENSE` file is currently present in this repository (**License TBD** pending explicit selection by the repository owner). Until an open-source license is added, default copyright protections apply and no explicit permission is granted for reuse, redistribution, or derivative works.
