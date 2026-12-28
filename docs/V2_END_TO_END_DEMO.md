[← Back to README](../README.md)

# V2 Zeek–Suricata End-to-End Workflow Validation & Synthetic Demo (Phases 4E–5A)

---

## 1. Purpose and Scope

This guide documents how to reproduce and verify the complete V2 Zeek–Suricata pipeline from a clean repository checkout using **disposable infrastructure and synthetic documentation-safe logs**:

```text
Synthetic Zeek conn.log JSONL + Suricata EVE JSONL (tests/fixtures/demo_v2/)
  └─▶ One-Command V2 Dataset Preparation CLI (scripts/v2_demo.py) -> real V2 services
        └─▶ Neo4j (:FlowObservation), (:AlertEvent), (:AlertDefinition), (:IPAddress), (:RoutingDomain)
              └─▶ Persisted (:AlertEvent)-[:CORRELATED_WITH]->(:FlowObservation) edges
                    └─▶ FastAPI Read-Only V2 Query API (src.api.app:app)
                          └─▶ React V2 Overview Entrypoint, Suricata Triage, Graph & Correlation Explorers
```

> **Scope Clarification:** `scripts/v2_demo.py` provides **one-command V2 dataset preparation** (`seed`, `status`, `cleanup`) against a disposable local Neo4j container using the real ingestion and correlation services. Starting the Neo4j Docker container, the FastAPI backend (`uvicorn`), and the Vite frontend dev server (`npm run dev`) remain separate explicit commands.
>
> **Strict Separation from Legacy V1 Quick Demo:**
> The [Legacy V1 Capabilities](../README.md#legacy-v1-capabilities) workflow uses legacy **V1** traffic TSV (`data/samples/sample_traffic_enriched.tsv`) + Snort alert-fact JSON (`data/samples/sample_alerts.json`) + browser **Import Data**. Browser **Import Data** does **not** ingest V2 Zeek `conn.log` JSONL or Suricata EVE JSONL logs—and running V1 browser workspace replacement deletes all active V1 **and** V2 nodes (`FlowObservation`, `AlertEvent`, `AlertDefinition`, `CORRELATED_WITH`) in Neo4j. Use the V2 demo CLI or V2 CLI services documented below for Zeek and Suricata workflows.

---

## 2. Prerequisites

- Python `3.10+` with project dependencies installed (`pip install -r requirements.txt`)
- Node.js `^24.15.0` (CI checks the frontend on `24.15.0` and runs the browser smoke on the newest `24.x`) with frontend dependencies installed (`cd frontend && npm ci`)
- Docker Desktop / Docker Engine + Docker Compose (to run the disposable `neo4j-test` container from [compose.yaml](../compose.yaml))
- Optional (for automated browser smoke execution `scripts/v2_browser_smoke.py`): `pip install playwright && python -m playwright install chromium`

---

## 3. Quick Start: Disposable Neo4j & One-Command V2 Dataset Preparation

Start the disposable Neo4j 5.26.29 test container defined in [compose.yaml](../compose.yaml):

```bash
docker compose up -d neo4j-test
```

Wait until the container healthcheck reports `healthy` (HTTP `127.0.0.1:17474`, Bolt `127.0.0.1:17687`).

> **Safety Notice:**
> - Credentials in [compose.yaml](../compose.yaml) (`neo4j` / `phase6-test-password`) are **strictly test-only defaults for disposable local containers** and must never be used in production. Never commit live credentials to source.
> - **Never** point `NEO4J_URI` or `NEO4J_TEST_URI` at a remote, shared, or production database, and **never** run unrestricted cleanup commands such as `MATCH (n) DETACH DELETE n`.
> - `scripts/v2_demo.py` enforces loopback-only URI checks (`localhost`, `127.0.0.1`, `::1`, rejecting embedded credentials/paths/queries), rejects non-default `NEO4J_DATABASE` names and verifies the active Neo4j database name via read-only `CALL db.info()`, requires explicit disposable confirmation (`V2_DEMO_ALLOW_DISPOSABLE_DB=1` or `--confirm-disposable-target`) for mutating `seed` and `cleanup` commands, acquires a non-blocking cross-process OS lock during mutations, fails closed on pre-existing ID/digest/external-relationship collisions, and tracks owned entities in a local ownership manifest (`.v2_demo_manifest.json`, gitignored). The manifest uses a canonical SHA-256 integrity checksum (**not** an authenticated cryptographic signature; the manifest is trusted local state) bound to the Neo4j URI, database name, Neo4j database UUID (`neo4j_db_id`), and fixture fingerprint, and `cleanup` additionally cross-checks every target ID and immutable property against the real parser-computed fixtures inside the write transaction before deleting.
> - Both `scripts/v2_browser_smoke.py` and `tests/test_v2_end_to_end_integration.py` enforce fail-closed loopback-only URI checks. In addition, `scripts/v2_browser_smoke.py` refuses to execute against any non-empty database (`MATCH (n) RETURN count(n)` must equal `0`) and refuses to proceed if local ports `127.0.0.1:8000` or `127.0.0.1:5173` are already occupied.

Configure session-local environment variables (do not commit credentials to `.env` if shared):

**Bash / macOS / Linux:**
```bash
export NEO4J_URI="bolt://localhost:17687"
export NEO4J_USERNAME="neo4j"
export NEO4J_PASSWORD="phase6-test-password"
export V2_DEMO_ALLOW_DISPOSABLE_DB="1"
export DATA_IMPORT_ENABLED="false"
```

**PowerShell (Windows):**
```powershell
$env:NEO4J_URI = "bolt://localhost:17687"
$env:NEO4J_USERNAME = "neo4j"
$env:NEO4J_PASSWORD = "phase6-test-password"
$env:V2_DEMO_ALLOW_DISPOSABLE_DB = "1"
$env:DATA_IMPORT_ENABLED = "false"
```

Seed the full V2 demo dataset (including Scenario E's `unverified_incomplete` `CANDIDATE_SET_TRUNCATED` lifecycle) and verify read-only status:

```bash
# Seed all 9 FlowObservations, 7 AlertEvents, 6 AlertDefinitions, 3 verified + 1 unverified_incomplete link:
python scripts/v2_demo.py seed --include-unverified

# Or seed only the baseline dataset (8 FlowObservations, 7 AlertEvents, 6 AlertDefinitions, 4 verified links):
# python scripts/v2_demo.py seed

# Read-only status inspection (zero writes, zero schema DDL):
python scripts/v2_demo.py status
```

Accepted CLI argument ordering supports flags before or after the subcommand (plus `--json` for machine-readable output and `--manifest-path PATH` to override the default `.v2_demo_manifest.json` location):
- `python scripts/v2_demo.py seed [--include-unverified] [--confirm-disposable-target] [--manifest-path PATH] [--json]`
- `python scripts/v2_demo.py status [--manifest-path PATH] [--json]`
- `python scripts/v2_demo.py cleanup [--confirm-disposable-target] [--manifest-path PATH] [--json]`

Next, start the FastAPI backend and React Vite frontend in two separate terminals:

```bash
# Terminal 1 — FastAPI read-oriented backend
uvicorn src.api.app:app --host 127.0.0.1 --port 8000

# Terminal 2 — React + Vite frontend dev server
cd frontend && npm run dev
```

Open `http://localhost:5173`: the **Overview** page shows the **V2 Zeek–Suricata Investigation** summary (`7` Suricata `AlertEvent`s, `3` verified persisted correlations, `1` unverified incomplete link when `--include-unverified` was used) with one-click **Open Suricata Events** and **Open Alert–Flow Correlations** buttons.

When finished, run owned-only cleanup (removes only verified demo-owned entities while preserving any unrelated V1/V2 records):

```bash
python scripts/v2_demo.py cleanup
docker compose down
```

---

## 4. Synthetic Demo Fixture Descriptions

All fixtures reside under [`tests/fixtures/demo_v2/`](../tests/fixtures/demo_v2/) using RFC 5737 documentation-safe IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and omit hardcoded `community_id` so the real Zeek and Suricata parsers derive Community ID v1 (`seed=0`) independently.

### `corp_conn.log.jsonl` (Domain `demo-v2-corp`, 7 Zeek Flows)
| UID | 5-Tuple & Timing | Scenario Purpose |
|---|---|---|
| `CDemoCorpStrong01` | `192.0.2.10:54321 -> 198.51.100.20:443` TCP (`ts=1795428000.123456789`, `duration=10.0`) | **Scenario A:** Unique eligible flow + high-precision decimal timestamp |
| `CDemoCorpAmbig01` | `192.0.2.30:55000 -> 198.51.100.40:8080` TCP (`ts=1795428060.0`, `duration=15.0`) | **Scenario B (candidate 1):** Overlapping flow creating ambiguity |
| `CDemoCorpAmbig02` | `192.0.2.30:55000 -> 198.51.100.40:8080` TCP (`ts=1795428062.0`, `duration=15.0`) | **Scenario B (candidate 2):** Second eligible flow -> `AMBIGUOUS` (no edge persisted) |
| `CDemoCorpIsoFlow01` | `203.0.113.50:56000 -> 203.0.113.60:22` TCP (`ts=1795428120.0`, `duration=20.0`) | **Scenario C1:** Overlapping 5-tuple scoped to `demo-v2-corp` |
| `CDemoCorpOnlyFlow01` | `203.0.113.70:57000 -> 203.0.113.80:8443` TCP (`ts=1795428180.0`, `duration=20.0`) | **Scenario C2:** Corp-only flow; same tuple alert in `demo-v2-branch` must not cross-correlate |
| `CDemoCorpNonMatchFlow` | `192.0.2.90:58000 -> 198.51.100.90:445` TCP (`ts=1795428300.0`, `duration=5.0`) | **Scenario D:** Temporal mismatch (+120s outside window) -> `REJECTED` |
| `CDemoCorpLifecycle01` | `192.0.2.110:59000 -> 198.51.100.110:8443` TCP (`ts=1795428500.0`, `duration=20.0`) | **Scenarios E & F:** Initial unique `STRONG` match prior to rival arrival |

### `corp_eve.jsonl` (Domain `demo-v2-corp`, 6 Raw Lines: 5 Valid Alerts + 1 Ignored `flow`)
1. `sid=9100001`: Sub-nanosecond ISO timestamp (`2026-11-23T10:00:02.123456789123+0000`, `timestamp_epoch_ns=None`, `used_decimal_fallback=True`) -> **Scenario A (`STRONG`)**.
2. `event_type="flow"`: Valid non-alert EVE record counted in `ignored_non_alert_records=1`.
3. `sid=9100002`: Matches both `CDemoCorpAmbig01` and `CDemoCorpAmbig02` -> **Scenario B (`AMBIGUOUS`)**.
4. `sid=9100003`: Matches `CDemoCorpIsoFlow01` strictly within `demo-v2-corp` -> **Scenario C1 (`STRONG`)**.
5. `sid=9100004`: `+120s` past `CDemoCorpNonMatchFlow` end -> **Scenario D (`REJECTED`)**.
6. `sid=9100005`: Initially matches `CDemoCorpLifecycle01` -> **Scenarios E & F (`STRONG` -> `unverified_incomplete` -> stale removed)**.

### `branch_conn.log.jsonl` & `branch_eve.jsonl` (Domain `demo-v2-branch`)
- `CDemoBranchIsoFlow01` (`203.0.113.50:56000 -> 203.0.113.60:22`): identical 5-tuple to `CDemoCorpIsoFlow01` in isolated domain `demo-v2-branch`.
- `branch_eve.jsonl` contains `sid=9100003` (correlates strictly with `CDemoBranchIsoFlow01`) and `sid=9100006` (`203.0.113.70:57000 -> 203.0.113.80:8443`, `REJECTED` because the flow resides in `demo-v2-corp`).

### `corp_stale_rival_conn.log.jsonl` (Domain `demo-v2-corp`)
- `CDemoCorpLifecycleRival02`: Overlapping `192.0.2.110:59000 -> 198.51.100.110:8443` flow used to demonstrate **Scenario E** (`unverified_incomplete` under truncated `--candidate-cap 1`) and **Scenario F** (stale removal on complete reevaluation).

---

## 5. Advanced Reference: Manual Ingestion & Correlation CLI Commands

(When using `python scripts/v2_demo.py seed`, the steps below are already executed automatically via the real services. Retain these manual commands as reference for custom datasets or step-by-step troubleshooting.)

Run each V2 service CLI from the repository root (note: V2 ingestion automatically runs `ensure_schema(driver)` and refuses unmigrated legacy databases with `MigrationRequiredError`; on Windows PowerShell, replace `\` line continuations with PowerShell backticks `` ` `` or run each command on a single line):

```bash
# 1. Ingest Zeek conn.log JSONL into demo-v2-corp and demo-v2-branch
python -m src.services.zeek_ingestion \
  --file tests/fixtures/demo_v2/corp_conn.log.jsonl \
  --sensor-id zeek-demo-01 \
  --routing-domain-id demo-v2-corp \
  --source-provenance phase4e-corp-zeek

python -m src.services.zeek_ingestion \
  --file tests/fixtures/demo_v2/branch_conn.log.jsonl \
  --sensor-id zeek-branch-01 \
  --routing-domain-id demo-v2-branch \
  --source-provenance phase4e-branch-zeek

# 2. Ingest Suricata EVE JSONL into demo-v2-corp and demo-v2-branch
python -m src.services.suricata_ingestion \
  --file tests/fixtures/demo_v2/corp_eve.jsonl \
  --sensor-id suricata-demo-01 \
  --ruleset-namespace demo-v2-rules \
  --log-source-id corp-eve-demo-01 \
  --routing-domain-id demo-v2-corp \
  --source-provenance phase4e-corp-eve

python -m src.services.suricata_ingestion \
  --file tests/fixtures/demo_v2/branch_eve.jsonl \
  --sensor-id suricata-branch-01 \
  --ruleset-namespace demo-v2-rules \
  --log-source-id branch-eve-demo-01 \
  --routing-domain-id demo-v2-branch \
  --source-provenance phase4e-branch-eve

# 3. Preview decisions read-only first (zero graph writes)
python -m src.services.correlation_service --routing-domain-id demo-v2-corp --dry-run

# 4. Run Phase 4B correlation persistence per domain
python -m src.services.correlation_service --routing-domain-id demo-v2-corp
python -m src.services.correlation_service --routing-domain-id demo-v2-branch
```

> **Bounded Pagination & Complete Sweep Guidance:**
> When `--max-alerts` is smaller than the matching `AlertEvent` count, `correlation_service` outputs `"has_more": true` and a `"next_cursor"` token. Re-invoke with `--after-cursor "<next_cursor>"` until `"has_more": false` (default ordering places `timestamp_epoch_ns IS NULL` alerts last so sub-nanosecond/timezone-less alerts are never starved or skipped). Avoid `--only-uncorrelated` for reconciliation sweeps because it skips previously correlated alerts that may have become stale.

---

## 6. Expected Real Outputs

- **`demo-v2-corp` Zeek ingestion:** `parsed 7/7 valid (0 skipped); persisted 7 created, 0 duplicate/matched`
- **`demo-v2-corp` Suricata ingestion:** `total_raw_records: 6`, `valid_records: 5`, `ignored_non_alert_records: 1`, `skipped_records: 0`, `created_count: 5`, `definitions_created_count: 5`
- **`demo-v2-branch` ingestion:** 1 Zeek `FlowObservation`, 2 Suricata `AlertEvent` nodes
- **`demo-v2-corp` correlation summary:** `alerts_evaluated: 5`, `strong: 3`, `ambiguous: 1`, `rejected: 1`, `correlations_created: 3`, `has_more: false`
- **`demo-v2-branch` correlation summary:** `alerts_evaluated: 2`, `strong: 1`, `rejected: 1`, `correlations_created: 1`, `has_more: false`
- **Combined dataset summary:** Baseline = `8` `FlowObservation`s, `7` `AlertEvent`s, `6` `AlertDefinition`s, `4` `verified` `CORRELATED_WITH` edges (`0` `unverified_incomplete`). With `--include-unverified` (Scenario E rival flow + `--candidate-cap 1`) = `9` `FlowObservation`s, `7` `AlertEvent`s, `6` `AlertDefinition`s, `3` `verified` + `1` `unverified_incomplete` (`CANDIDATE_SET_TRUNCATED`).

---

## 7. Graph & Lifecycle Verification (Including Scenarios E & F)

To exercise **Scenario E** (`unverified_incomplete` preservation) and **Scenario F** (stale edge deletion):

> **UI Walkthrough Ordering Note:** If you plan to manually inspect the `Previously Verified — Current Check Incomplete` badge and warning banner in the React UI (Section 9, Step 7), pause after **Scenario E** (`--candidate-cap 1`) to inspect the UI, then return here to execute **Scenario F** (complete reevaluation), which removes the stale edge.

```bash
# Ingest the competing rival flow in demo-v2-corp (1 new FlowObservation)
python -m src.services.zeek_ingestion \
  --file tests/fixtures/demo_v2/corp_stale_rival_conn.log.jsonl \
  --sensor-id zeek-demo-01 \
  --routing-domain-id demo-v2-corp \
  --source-provenance phase4e-corp-rival-zeek

# Obtain <ALERT_EF_EVENT_ID> (the AlertEvent for sid=9100005 / zeek_uid=CDemoCorpLifecycle01)
# via read-only Cypher (`MATCH (ae:AlertEvent {routing_domain_id: 'demo-v2-corp', sid: 9100005}) RETURN ae.event_id`)
# or via `GET /api/v1/correlations/alert-flows?routing_domain_id=demo-v2-corp`.

# Scenario E — run with --candidate-cap 1 to trigger genuine truncated candidate retrieval:
python -m src.services.correlation_service --candidate-cap 1 --event-id "<ALERT_EF_EVENT_ID>"
# Result: incomplete_evaluations=1, candidate_cap_exceeded=1, stale_correlations_removed=0
# Existing edge is preserved with verification_status="unverified_incomplete" and last_incomplete_reason="CANDIDATE_SET_TRUNCATED".

# Scenario F — re-run with complete candidate retrieval (default candidate_cap=200):
python -m src.services.correlation_service --event-id "<ALERT_EF_EVENT_ID>"
# Result: ambiguous=1, stale_correlations_removed=1 (stale edge removed).
```

Verify graph state directly via read-only Cypher in `cypher-shell` / Neo4j Browser (`http://localhost:17474`):

```cypher
MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation)
WHERE ae.routing_domain_id IN ['demo-v2-corp', 'demo-v2-branch']
RETURN ae.routing_domain_id AS domain,
       ae.sid AS sid,
       fo.zeek_uid AS zeek_uid,
       r.verification_status AS status,
       r.temporal_relation AS temporal_relation,
       r.temporal_delta_decimal AS delta,
       r.used_decimal_fallback AS decimal_fallback,
       r.evidence_digest AS digest
ORDER BY domain, sid;
```

---

## 8. FastAPI Backend Verification

Start the read-oriented FastAPI backend:

```bash
uvicorn src.api.app:app --host 127.0.0.1 --port 8000
```

Verify endpoints (strictly `GET` requests):

```bash
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/ready
curl -s "http://127.0.0.1:8000/api/v1/correlations/alert-flows"
curl -s "http://127.0.0.1:8000/api/v1/correlations/alert-flows?routing_domain_id=demo-v2-corp&include_unverified=true"
curl -s "http://127.0.0.1:8000/api/v1/alert-events?routing_domain_id=demo-v2-corp&limit=50&offset=0"
curl -s "http://127.0.0.1:8000/api/v1/flow-observations?routing_domain_id=demo-v2-corp&limit=50&offset=0"
curl -s "http://127.0.0.1:8000/api/v1/alert-events/1b13c85e13fe14e06380701d8abe0dfc466d843d90eef1709d6969f39fea2e8d?routing_domain_id=demo-v2-corp"
curl -s "http://127.0.0.1:8000/api/v1/flow-observations/b0e9ea368ed1cbbab586e61e755a6a3bbf2bfa2403c67b8bc153650c36e3d3b8?routing_domain_id=demo-v2-corp"
curl -s "http://127.0.0.1:8000/api/v1/graph/v2/alert-events/1b13c85e13fe14e06380701d8abe0dfc466d843d90eef1709d6969f39fea2e8d?routing_domain_id=demo-v2-corp"
```

- Verified-only default (`include_unverified` omitted or `false`) returns only `verification_status: "verified"` rows.
- `/api/v1/alert-events` returns all in-scope persisted Suricata `AlertEvent` records regardless of whether a `CORRELATED_WITH` edge exists, ordered by `timestamp_epoch_ns` ascending (`NULLS LAST`) + `event_id`, with factual `has_persisted_correlation`.
- `/api/v1/flow-observations` returns all in-scope persisted Zeek `FlowObservation` (`source_type = 'zeek'`) records regardless of whether a persisted `CORRELATED_WITH` edge exists, ordered by `start_epoch_ns` ascending (`NULLS LAST`) + `observation_id`, supporting exact directional `src_ip`/`dst_ip`, `community_id`, `protocol`, `sensor_id`, `routing_domain_id`, and `start_epoch_ns`–`end_epoch_ns` filtering without executing correlation recalculation.
- `/api/v1/graph/v2/alert-events/{event_id}` returns a strictly bounded, single-alert read-only V2 investigation subgraph containing the centered `AlertEvent`, stored source/destination `IPAddress` nodes, optional `AlertDefinition`, and bounded in-domain `CORRELATED_WITH` edges to Zeek `FlowObservation` nodes (`verified` by default; `unverified_incomplete` only when `include_unverified=true`), never expanding through shared IPs to unrelated alerts.
- `/api/v1/correlations/alert-flows/{event_id}` returns `HTTP 200` with `total: 0` when the `AlertEvent` exists without matching edges, and `HTTP 404` when unknown (or outside filtered `routing_domain_id`).
- `/api/v1/alert-events/{event_id}` and `/api/v1/flow-observations/{observation_id}` enforce `source_type` (`suricata` vs `zeek`), validate `routing_domain_id`, omit internal Neo4j `*_epoch_ns` / `elementId`, preserve exact `Decimal` strings and uint64 `flow_id`, return `HTTP 404` when out-of-domain or absent, and return `HTTP 503` when the database driver is unavailable.

---

## 9. React Frontend & Automated Browser Smoke Steps

Start the Vite dev server (proxies `/api`, `/health`, `/ready` to `http://127.0.0.1:8000`):

```bash
cd frontend && npm run dev
```

Manual walkthrough at `http://localhost:5173`:
1. Confirm header pills display **API Liveness** and **Neo4j Connected**, and confirm the **V2 Zeek–Suricata Investigation** card on **Overview** shows `7` Suricata AlertEvents, `3` verified persisted correlations, and `1` unverified incomplete persisted link (when `--include-unverified` was seeded). You can jump directly to V2 views using **Open Suricata Events** or **Open Alert–Flow Correlations** (while top-bar navigation keeps Legacy V1 tabs as defaults).
2. Click **Correlations** in the top navigation bar; confirm **Legacy Correlations** is selected by default.
3. Click the **Alert–Flow Correlations** tab.
4. Observe persisted `verified` rows (`CDemoCorpStrong01`, `CDemoCorpIsoFlow01`, `CDemoBranchIsoFlow01`); notice `unverified_incomplete` edges remain hidden under the safe default.
5. Click **Inspect** on `CDemoCorpStrong01` to open **Persisted Correlation Evidence Inspector** (**Correlation Evidence** default tab); verify full 64-character `AlertEvent ID`, `FlowObservation ID`, `Policy Fingerprint`, `Evidence Digest`, verbatim `Exact Temporal Delta`, and `Decimal Fallback Used`.
   - Switch to the **Suricata AlertEvent** tab to lazily load `GET /api/v1/alert-events/{event_id}?routing_domain_id=demo-v2-corp` and inspect SID `9100001`, signature `"SYNTHETIC Demo Strong Match TLS Observation"`, `192.0.2.10:54321` → `198.51.100.20:443`, `1795428002.123456789123`, `flow_id` `8810001`, and neutral `Not recorded` handling.
   - Switch to the **Zeek FlowObservation** tab to lazily load `GET /api/v1/flow-observations/{observation_id}?routing_domain_id=demo-v2-corp` and inspect `CDemoCorpStrong01`, `1795428000.123456789`, `duration_decimal` `10`, distinct payload (`640` / `2400`) vs IP bytes (`928` / `2736`), `SF`, `ssl`, and derived `end_ts` notice. (Or click the **Alert** / **Flow** row quick actions to open the corresponding tab directly.)
   - Press `Escape` to close.
6. Filter `RoutingDomain` = `demo-v2-branch` and click **Apply Filters** to verify domain isolation.
7. Click **Reset**, check **Include unverified correlations**, and click **Apply Filters** to inspect any `Previously Verified — Current Check Incomplete` edges and explanatory warning banner.
8. Switch back to **Legacy Correlations** to verify legacy V1 remains functional and unaffected.
9. Click **Alert Explorer** in the top navigation bar; confirm **Legacy Alert Facts** (V1) is selected by default, then click the **Suricata Events** tab.
10. Observe all ingested `AlertEvent` occurrences (linked `Persisted link present` and unlinked `No persisted link recorded`), filter by `RoutingDomain=demo-v2-corp`, `Severity=2`, `SID=9100002`, click **Inspect** on Scenario B (`SYNTHETIC Demo Ambiguous Dual Flow Probe`), verify its forensic detail modal loads independently via `/api/v1/alert-events/{event_id}`, press `Escape`, and return to the full **Suricata Events** table via **Reset**.
11. Click **Investigate Graph** on Scenario A (`SID 9100001`), inspect the bounded Cytoscape subgraph (`AlertEvent`, endpoints, `AlertDefinition`, `FlowObservation`, persisted `CORRELATED_WITH` edge evidence including `evidence_digest` and `temporal_delta_decimal`), select the Zeek `FlowObservation` node to lazily inspect exact Zeek metrics (`CDemoCorpStrong01`, `640`, `2400`, `SF`), close with `Escape`, then open **Investigate Graph** on unlinked Scenario B (`SID 9100002`) to verify `"No persisted correlation link is recorded."` appears with zero fabricated correlations, and switch back to **Legacy Alert Facts**.
12. Click the **Zeek Flows** tab inside **Alert Explorer** (`GET /api/v1/flow-observations`): verify both correlated flows (e.g., `CDemoCorpStrong01`) and unlinked flows (`CDemoCorpOnlyFlow01`) load (`total=9` across `demo-v2-corp` and `demo-v2-branch`), filter `RoutingDomain=demo-v2-corp` (`total=8`), narrow by `Source IP (Originator)=203.0.113.70` to isolate `CDemoCorpOnlyFlow01` (`No persisted link recorded`), click **Inspect** to view full Zeek metrics (`512`, `712`, `ssl`, `SF`) and the neutral `No Persisted Correlation Edge Recorded:` notice, press `Escape`, click **Clear Filters**, then inspect Scenario B (`SID 9100002`) under **Suricata Events** and click **Search Related Zeek Flows** to pivot into **Zeek Flows** showing `CDemoCorpAmbig01` and `CDemoCorpAmbig02` as search candidates before returning to **Legacy Alert Facts**.

For automated verification, use the [managed disposable test setup](../README.md#disposable-integration-runs).
Each command requires a separate fresh container. Leave the interactive demo database alone.
Use a free port and set a fresh, test-only `NEO4J_TEST_PASSWORD` in the session.
Browser smoke also requires Playwright Chromium and unoccupied ports `127.0.0.1:8000` and `127.0.0.1:5173`.

**Bash**

```bash
export RUN_NEO4J_INTEGRATION=1 NEO4J_TEST_MANAGED=1
export NEO4J_TEST_URI=bolt://127.0.0.1:27687 NEO4J_TEST_USERNAME=neo4j
```

**PowerShell**

```powershell
$env:RUN_NEO4J_INTEGRATION = "1"
$env:NEO4J_TEST_MANAGED = "1"
$env:NEO4J_TEST_URI = "bolt://127.0.0.1:27687"
$env:NEO4J_TEST_USERNAME = "neo4j"
```

Run the desired command in the configured shell.

```bash
python scripts/v2_browser_smoke.py
python -m pytest tests/test_v2_end_to_end_integration.py -m integration -v
```

Smoke invokes the CLI entry points in-process so every seed connection shares the
same ownership checks. The API and Vite remain separate processes. Failed smoke runs
leave graph disposal to the container owner. The pytest scenarios also check their
per-run domains and ruleset namespaces before seeding.

---

## 10. Idempotent Rerun Procedure

Re-running any of the Zeek ingestion, Suricata ingestion, or `correlation_service` commands from Section 5 on identical fixtures produces:
- `0` newly created `FlowObservation` or `AlertEvent` nodes (`duplicate_matched_count` increments cleanly)
- `0` newly created or duplicated `:CORRELATED_WITH` edges (`correlations_unchanged` matches existing verified edges)
- Unchanged `evidence_digest` values

---

## 11. Scoped Cleanup Instructions (Disposable Demo Database Only)

> **Warning:** Run these cleanup statements **only against your disposable local demo Neo4j container** (`bolt://localhost:17687`). Never run manual deletion queries against a shared or production database.

Remove **only** synthetic `demo-v2-corp` and `demo-v2-branch` entities while preserving any `IPAddress` or `RoutingDomain` still participating in unrelated V1/V2 relationships:

```cypher
MATCH (ae:AlertEvent) WHERE ae.routing_domain_id IN ['demo-v2-corp', 'demo-v2-branch'] DETACH DELETE ae;
MATCH (fo:FlowObservation) WHERE fo.routing_domain_id IN ['demo-v2-corp', 'demo-v2-branch'] DETACH DELETE fo;
MATCH (ip:IPAddress)
WHERE ip.routing_domain_id IN ['demo-v2-corp', 'demo-v2-branch']
   OR ip.scoped_id STARTS WITH 'demo-v2-corp#'
   OR ip.scoped_id STARTS WITH 'demo-v2-branch#'
OPTIONAL MATCH (ip)-[r]-() WHERE type(r) <> 'IN_DOMAIN'
WITH ip, count(r) AS other_rels
WHERE other_rels = 0
DETACH DELETE ip;
MATCH (ad:AlertDefinition {ruleset_namespace: 'demo-v2-rules'})
OPTIONAL MATCH (ad)-[r]-()
WITH ad, count(r) AS rels
WHERE rels = 0
DELETE ad;
MATCH (rd:RoutingDomain)
WHERE rd.domain_id IN ['demo-v2-corp', 'demo-v2-branch']
OPTIONAL MATCH (rd)-[r]-()
WITH rd, count(r) AS rels
WHERE rels = 0
DELETE rd;
```

Then stop and remove the disposable test container:

```bash
docker compose down
```

---

## 12. Troubleshooting

- **`MigrationRequiredError` on ingestion/correlation:** Pre-existing legacy `:IPAddress` nodes lack `scoped_id`. Follow [MIGRATION.md](MIGRATION.md) (`python -m src.main --migrate`) or start from a clean disposable container.
- **`HTTP 503` / `Neo4j 503` banner:** `NEO4J_URI`, `NEO4J_USERNAME`, or `NEO4J_PASSWORD` are unset/incorrect for the backend process, or `neo4j-test` is still initializing.
- **`HTTP 422` on blank `RoutingDomain` filter:** Intentional fail-closed validation; clear the input completely instead of submitting whitespace or `#`.
- **`RUN_NEO4J_INTEGRATION=1` skipped:** See [disposable integration runs](../README.md#disposable-integration-runs). Missing opt-in skips the live fixtures. Incomplete configuration after opt-in fails setup.

---

## 13. Known Limitations

- **Read-Only V2 UI & CLI-Driven V2 Ingestion:** The V2 browser interface, `/api/v1/correlations/alert-flows*`, `/api/v1/alert-events`, `/api/v1/alert-events/{event_id}`, `/api/v1/flow-observations`, `/api/v1/flow-observations/{observation_id}`, and `/api/v1/graph/v2/alert-events/{event_id}` endpoints are strictly read-only. Zeek and Suricata V2 ingestion and Phase 4B correlation runs remain CLI/service operations; the legacy browser **Import Data** workflow does not ingest V2 logs.
- **Persisted vs Real-Time Verification:** `verification_status` reflects the last stored Phase 4B evaluation, and `has_persisted_correlation` in the triage list only indicates persisted edge presence (never evaluation completeness or a security verdict).
- **Phase 4C–4G.1 Scope:** `/api/v1/correlations/alert-flows*` remains compact correlation edge metadata; `/api/v1/alert-events` enables independent V2 Suricata `AlertEvent` triage; `/api/v1/graph/v2/alert-events/{event_id}` renders a strictly bounded single-alert investigation graph (defaulting to verified `CORRELATED_WITH` links with explicit opt-in `include_unverified=true` and `max_correlations` cap); while forensic modals/inspectors lazily retrieve persisted `AlertEvent`/`AlertDefinition` and `FlowObservation` details via `/api/v1/alert-events/{event_id}` and `/api/v1/flow-observations/{observation_id}` (still omitting unpersisted Phase 4A candidate arrays, raw `*_epoch_ns`, and internal `elementId` values). Unrestricted multi-hop shared-IP expansion remains out of scope for Phase 4G.1.
- **Read Committed Isolation & Multi-Transaction Demo Seeding:** Neo4j Read Committed isolation does not provide cross-query snapshot isolation; concurrent ingestion and multi-query API reads inside `execute_read` can observe committed changes between queries. Likewise, `scripts/v2_demo.py seed` executes multiple real ingestion and correlation transactions (each batch commits atomically, not the whole multi-step seed as one transaction); partial failures leave an incomplete local manifest checkpoint so `seed` can be retried idempotently or `cleanup` can remove owned entities.
- **Demo Manifest Local-State Trust Model:** `.v2_demo_manifest.json` uses an unkeyed canonical SHA-256 integrity checksum to detect accidental corruption/truncation (not a cryptographic signature against a local attacker with filesystem write access). Safety against deleting unrelated graph nodes does not rely solely on the checksum: every manifest ID and digest is cross-checked against the real parser-computed demo fixtures, the live Neo4j database UUID (`neo4j_db_id`), and immutable node properties plus external-relationship checks inside the cleanup write transaction. An OS-level advisory lock prevents concurrent `v2_demo.py` processes on the same host from racing, though external processes modifying Neo4j directly during `seed` remain outside CLI lock scope.
- **Authentication / RBAC:** Multi-user authentication and role-based access control are not implemented in Phases 3A–4G.1; `routing_domain_id` scoping is a data filter, not an authentication boundary. This synthetic demonstration is for engineering evaluation and is not a production-hardened deployment.
- **Small Synthetic Dataset:** Validates semantic correctness and workflow wiring, not production performance or high-volume telemetry throughput.
- **Vite Development Server in Browser Smoke:** `scripts/v2_browser_smoke.py` and the CI `v2-browser-smoke` job exercise the Vite development server proxy against local `uvicorn`, not a hardened production reverse-proxy deployment serving static built assets.

---

## 14. What This Demonstration Does NOT Prove

- Persisted `:CORRELATED_WITH` edges represent **conservative observational associations only** — never proof of maliciousness, compromise, causation, or attacker/victim attribution.
- Absence of a `:CORRELATED_WITH` edge in Neo4j, API responses, or React UI **never proves** an alert was `REJECTED`, `AMBIGUOUS`, `INSUFFICIENT`, benign, or even evaluated.
- Community ID agreement corroborates 5-tuple symmetry under shared seeds but does **not** uniquely identify a session or substitute for endpoint/protocol/temporal gates.
- Passing this synthetic demo does **not** measure or guarantee production performance under high telemetry ingestion rates.
