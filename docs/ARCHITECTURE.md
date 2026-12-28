[← Back to README](../README.md)

# Application Architecture & System Design

This document details the internal architecture, component interactions, data flows, and codebase layout for the **Network Security Graph Analytics** platform (V1 traffic/alert analytics, V2 Zeek–Suricata correlation and investigation, Phase 6/6B read-only prequential anomaly analytics, the Phase 7A/7B read-only deterministic investigation core with its optional local MCP server, and the Phase 7C bounded investigation runtime).

---

## High-Level System Architecture

```
[ Ingestion Entry Points ]
A. CLI Ingestion (python -m src.main)
   Network traffic (TSV)             IDS alerts (JSON)
             │                              │
             ▼                              ▼
   src/ingestion/traffic_parser.py   src/ingestion/alert_parser.py
             │                              │
             ▼                              ▼
     list[TrafficRecord]            list[AlertRecord]
             │                              │
             └──────────────┬───────────────┘
                            │
                            ▼
                src/graph/repository.py
     - Batched UNWIND write persistence (session.execute_write)
     - Scoped IP & RoutingDomain assignment
     - Domain-isolated AlertFact hashing

B. Browser Data Import (React UI -> POST /api/v1/import/validate -> POST /api/v1/import)
   Browser Upload (TSV / JSON) ──▶ src/services/import_service.py (Stateless validation & staging)
                                               │
                                               ▼
                                 src/graph/repository.py
     - Atomic single active workspace replacement & rollback (replace_workspace_data)
     - Recreates default RoutingDomain
C. Streaming Zeek Ingestion (python -m src.services.zeek_ingestion)
   Zeek conn.log (JSONL) ──▶ src/ingestion/zeek_conn_parser.py (O(1) streaming parser)
                                               │
                                               ▼
                                 src/graph/repository.py
     - Bounded per-batch UNWIND persistence (write_zeek_observations)
     - Immutable :FlowObservation nodes with conflict detection & lossless timestamps
     - :HAS_ORIGINATOR / :HAS_RESPONDER links to domain-scoped :IPAddress nodes
                            │
D. Streaming Suricata Ingestion (python -m src.services.suricata_ingestion)
   Suricata EVE (JSONL) ──▶ src/ingestion/suricata_eve_parser.py (O(1) streaming parser)
                                               │
                                               ▼
                                 src/graph/repository.py
     - Bounded per-batch UNWIND persistence (write_suricata_alert_events)
     - Immutable :AlertEvent + static :AlertDefinition (:TRIGGERED_RULE / :HAS_SOURCE / :HAS_DESTINATION)
                            │
E. V2 Correlation & Reconciliation (python -m src.services.correlation_service)
   - Dual-path candidate retrieval (Path A Community ID + Path B scoped bidirectional endpoints)
   - src/correlation/engine.py (pure-Python 7-gate evaluation: G1–G7)
   - src/graph/correlation_repository.py ([:CORRELATED_WITH] persistence, verification_status, stale reconciliation)
                            │
F. Interactive V2 Demo Lifecycle CLI (scripts/v2_demo.py)
   - Orchestrates real V2 ingestion + correlation services (seed / status / cleanup) with loopback,
     disposable-confirmation, OS file-lock, and manifest/fixture cross-check guards
                            │
                            ▼
                   Neo4j Graph Database
       ┌─────────────────────────────────────────┐
       │  (:RoutingDomain)                       │
       │  (:IPAddress)  (:Layer2Identifier)      │
       │  (:AlertFact)  (:FlowObservation)       │
       │  (:AlertDefinition)  (:AlertEvent)      │
       │  [:IN_DOMAIN]                           │
       │  [:COMMUNICATED_TO]                     │
       │  [:L2_COMMUNICATED_TO]                  │
       │  [:OBSERVED_WITH]                       │
       │  [:SOURCE_OF]  [:TARGETS]               │
       │  [:HAS_ORIGINATOR]  [:HAS_RESPONDER]    │
       │  [:TRIGGERED_RULE]                      │
       │  [:HAS_SOURCE]  [:HAS_DESTINATION]      │
       │  [:CORRELATED_WITH]                     │
       └─────────────────────────────────────────┘
                            ▲
                            │ session.execute_read
                            │
       src/graph/read_repository.py & correlation_repository.py
     - Scoped IP resolution, AmbiguousEndpointError, & V2 correlation reads
                            ▲
                            │ dependency injection
                            │
[ FastAPI Backend API — Server: uvicorn src.api.app:app ]
src/api/routes/
  ├── health.py        (GET /health, GET /ready)
  ├── import_data.py   (GET /api/v1/import/status, POST /validate, POST /import)
  ├── network.py       (GET /api/v1/network/*, including /analytics/summary and /analytics/endpoints)
  ├── alerts.py        (GET /api/v1/alerts/* [V1 AlertFact])
  ├── correlations.py  (GET /api/v1/correlations/traffic-alerts [V1], /alert-flows* [V2])
  ├── observations.py  (GET /api/v1/alert-events [V2 triage], /alert-events/{event_id}, /flow-observations [V2 triage], /flow-observations/{observation_id})
  └── graph.py         (GET /api/v1/graph/* [V1 topology], /v2/alert-events/{event_id} [V2 alert-centered graph])
                            ▲
                            │ REST / JSON (Vite Dev Proxy)
                            │
[ Web Dashboard & Visualization — frontend/ (React 19 + Cytoscape.js) ]
frontend/src/
  ├── pages/
  │   ├── OverviewPage.tsx         (Phase 5A read-only V2 counts & direct navigation + V1 metrics, distributions, rankings)
  │   ├── NetworkExplorerPage.tsx  (V1 IP/L2 Cytoscape graph canvas, parallel edge rendering, edge & IP inspectors)
  │   ├── AlertExplorerPage.tsx    (Accessible tabs separating Legacy V1 AlertFacts, V2 Suricata AlertEvents & V2 Zeek Flows)
  │   ├── CorrelationsPage.tsx     (Accessible tabs separating Legacy V1 co-occurrence & V2 alert–flow explorer)
  │   ├── PathFinderPage.tsx       (Directional L3 communication hop chain visualizer)
  │   └── ImportDataPage.tsx       (Browser data import, dual-file validation & workspace replacement)
  └── components/
      ├── alerts/
      │   ├── LegacyAlertFactsView.tsx        (Preserved V1 AlertFact table & fact modal)
      │   ├── SuricataEventsView.tsx          (Read-only V2 AlertEvent triage list, Investigate Graph & Inspect actions)
      │   ├── ZeekFlowsView.tsx               (Read-only V2 Zeek FlowObservation triage list, directional filters & Inspect actions)
      │   ├── AlertEventDetailModal.tsx       (Independent modal reusing AlertEventDetailPanel + factual Suricata-to-Zeek pivot)
      │   ├── FlowObservationDetailModal.tsx  (Independent modal reusing FlowObservationDetailPanel for correlated & unlinked flows)
      │   ├── AlertInvestigationGraphModal.tsx (Phase 4G.1 bounded alert-centered V2 graph workspace & inspector)
      │   └── SuricataSeverityBadge.tsx       (Non-color-only exact recorded Suricata severity badge)
      ├── correlations/
      │   ├── AlertFlowCorrelationsView.tsx (V2 verified-first read-only table, filters, pagination & quick inspect actions)
      │   ├── CorrelationEvidenceModal.tsx  (Accessible lazy three-tab inspector: Evidence / AlertEvent / FlowObservation)
      │   ├── AlertEventDetailPanel.tsx     (Read-only Suricata AlertEvent & AlertDefinition forensic panel)
      │   ├── FlowObservationDetailPanel.tsx (Read-only Zeek FlowObservation metrics & timestamp panel)
      │   ├── EvidenceFieldRow.tsx          (Shared neutral field renderer & retryable error/loading shell)
      │   └── VerificationStatusBadge.tsx   (Non-color-only verified vs unverified_incomplete badge)
      ├── graph/
      │   ├── CytoscapeCanvas.tsx               (V1 IP/L2 topology canvas & selection handlers)
      │   ├── cytoscapeStyle.ts                 (V1 topology stylesheet)
      │   ├── V2InvestigationGraphCanvas.tsx    (Dedicated Phase 4G.1 alert-centered Cytoscape canvas)
      │   ├── transformV2InvestigationGraph.ts  (Lossless V2 node/edge & parallel CORRELATED_WITH mapper)
      │   └── v2InvestigationGraphStyle.ts      (Dedicated V2 node-type & solid/dashed correlation styling)
      └── network/
          ├── CommunicationEdgePanel.tsx (Edge inspector drawer for directional aggregate metrics)
          └── IPDetailPanel.tsx          (IP context drawer with topology and volume metrics)

--------------------------------------------------------------------------------
[ Parallel Decoupled Read-Only Analytics — src/anomaly/ & scripts/run_anomaly_pilot.py ]
(Queries Neo4j directly via session.execute_read OR offline Zeek files; zero FastAPI/UI coupling)
  - Neo4jFlowObservationReader (keyset-paginated V2 :FlowObservation reads; never :COMMUNICATED_TO)
  - OfflineReplayAdapter (adapt() + O(1) iter_ordered_events() fail-closed stream)
  - AnomalyDetectionPipeline (run() + true generator stream(anomalous_only=True))
    ├── D1_NEW_CONNECTION       (unseen directed edges after warm-up)
    ├── D2_RARE_CONNECTION      (Laplace-smoothed surprisal, opt-in EXCESS_SURPRISAL & scope policy)
    ├── D3_NODE_DEGREE          (tumbling-window degree spikes, unified zero-MAD scale floor & min-delta)
    └── B0_STATIC_* baselines   (causal flow-burst, node-degree, flow-rate comparators)
  - Phase 7 Contracts: AnomalyFinding (schema_version="anomaly.finding.v1", frozen historical_reference,
    SHA-256 finding_id, EvidenceCountSemantics) + StreamingRunStats (completion vs coverage flags)

--------------------------------------------------------------------------------
[ Read-Only Investigation — src/investigation/ (not exposed through FastAPI or the frontend) ]
  scripts/run_deterministic_dossier.py          MCP client (local stdio)
    │                                             │
    ▼                                             ▼
  workflow.py + verifier.py                     mcp_server.py + mcp_disclosure.py (optional)
    │                                             │
    └──────────────┬──────────────────────────────┘
                   ▼
  tools.py (four tools) + ledger.py ──▶ ports.py (InvestigationReadPort)
                   ▼
  neo4j_adapter.py (registered queries, session.execute_read) ──▶ Neo4j
```

---

## Component Breakdown

### 1. Ingestion Pipeline & Identity Primitives (`src/ingestion/`)
- **`traffic_parser.py`**: Dual-mode parser supporting basic 7-column TSVs and enriched 14-column tshark TSVs. Performs IP canonicalization (RFC 5952), port validation, packet count and wire frame byte aggregation, timestamp interval tracking, and deterministic SHA-256 `flow_key` calculation.
- **`alert_parser.py`**: Parses Snort/IDS JSON alert arrays, validates required source and destination IP endpoints, normalizes and validates optional numeric rule metadata (signature IDs, generator IDs, revisions, numeric priorities), normalizes protocols, and creates immutable `AlertRecord` instances with bounded diagnostic telemetry.
- **`community_id.py`**: Implementation of the Core Community ID specification (Community ID v1). Generates standard 5-tuple flow hashes compatible with Zeek, Suricata, and network monitoring tools (`1:...`).
- **`v2_models.py`**: Canonical V2 identity primitives:
  - `scoped_ip_id(domain, address)`: Format `{domain}#{canonical_ip}` enabling support for overlapping RFC 1918 private subnets across distinct routing domains.
  - `alert_definition_id(...)`: Stable rule signature identity distinguishing known and unknown generator IDs (`suricata:snort:1:100` vs `suricata:snort:none:100`).
  - `telemetry_event_id(...)`: Unique event identifier for individual packet/flow telemetry events.
- **`zeek_conn_parser.py`**: `O(1)` streaming Zeek `conn.log` JSONL parser (`stream_zeek_conn_file`, `parse_zeek_conn_file`, `iter_zeek_conn_lines`) with exact `Decimal` timestamps, Community ID v1 derivation, and bounded warning accounting.
- **`suricata_eve_parser.py`**: `O(1)` streaming Suricata EVE JSONL `event_type="alert"` parser (`stream_suricata_eve_alerts`, `parse_suricata_eve_alert_file`) with RFC 8259 canonical record fingerprinting (`event_id`) and static `alert_definition_id`.
- **`models.py`**: Immutable domain dataclasses (`TrafficRecord`, `AlertRecord`, `IngestionSummary`, `L2Pair`).

### 2. Graph Persistence Layer (`src/graph/`)
- **`schema.py`**: Declares and ensures Neo4j 5.x uniqueness constraints and indexes:
  - `routing_domain_unique`: UNIQUE `RoutingDomain.domain_id`
  - `ip_scoped_unique`: UNIQUE `IPAddress.scoped_id`
  - `layer2_identifier_unique`: UNIQUE `Layer2Identifier.identifier`
  - `alert_fact_unique`: UNIQUE `AlertFact.fact_key`
  - `ip_address_index`: RANGE INDEX on `IPAddress.address`
  - `alert_fact_priority_index`: RANGE INDEX on `AlertFact.priority`
  - `alert_fact_sid_index`: RANGE INDEX on `AlertFact.sid`
  - `flow_observation_unique`: UNIQUE `FlowObservation.observation_id`
  - `flow_observation_community_id_index`: RANGE INDEX on `FlowObservation.community_id`
  - `flow_observation_sensor_id_index`: RANGE INDEX on `FlowObservation.sensor_id`
  - `flow_observation_routing_domain_index`: RANGE INDEX on `FlowObservation.routing_domain_id`
  - `flow_observation_start_epoch_ns_index`: RANGE INDEX on `FlowObservation.start_epoch_ns`
  - `flow_observation_domain_start_epoch_ns_index`, `flow_observation_src_ip_index`, `flow_observation_dst_ip_index`: Phase 5D.2 validated RANGE INDEXes on `:FlowObservation` for bounded temporal triage and endpoint pivots
  - `alert_definition_unique`: UNIQUE `AlertDefinition.definition_id`
  - `alert_event_unique`: UNIQUE `AlertEvent.event_id`
  - `alert_event_flow_key_index`, `alert_event_community_id_index`, `alert_event_flow_id_index`, `alert_event_sensor_id_index`, `alert_event_routing_domain_index`, `alert_event_timestamp_epoch_ns_index`, `alert_event_sid_index`, `alert_event_severity_index`, `alert_event_domain_timestamp_index`: RANGE INDEXes on `:AlertEvent` (single-property `routing_domain_id` indexes are preserved alongside composite temporal indexes so NULL-timestamp records remain visible; see [NEO4J_PERFORMANCE.md](NEO4J_PERFORMANCE.md))
  - **Preflight Safety**: `ensure_schema(driver)` refuses and raises `MigrationRequiredError` if unmigrated legacy nodes exist (`scoped_id IS NULL`), preventing premature removal of the legacy constraint.
  - `migrate_ip_identity_to_scoped()`: Automated preflight migration backfilling legacy IP nodes to the `default` routing domain and backfilling historical `AlertFact` nodes.
- **`repository.py`**: Executes batched Cypher writes using parameterized `UNWIND` blocks inside managed write transactions (`session.execute_write`).
  - Merges `(:RoutingDomain {domain_id: $domain})`.
  - Merges `(:IPAddress {scoped_id: $scoped_id})` and links with `[:IN_DOMAIN]` to `(:RoutingDomain)`.
  - **Domain-Isolated Alert Facts**: Generates domain-aware `fact_key` hashes via `compute_alert_fact_key(alert, domain_id)`, preventing cross-domain alert collisions.
  - **Discrete Zeek Flow Observations**: `write_zeek_observations()` streams bounded batches into immutable `(:FlowObservation)` nodes with exact lossless decimal timestamp strings, optional exact 64-bit nanosecond indexes, separate directional payload/IP metrics, conflict rejection (`ObservationConflictError`), and `[:HAS_ORIGINATOR]`/`[:HAS_RESPONDER]` links.
  - **Discrete Suricata Alert Events & Definitions**: `write_suricata_alert_events()` streams bounded batches into immutable `(:AlertEvent)` nodes and static identity-only `(:AlertDefinition)` nodes with conflict rejection (`AlertEventConflictError`), lossless uint64 `flow_id` decimal strings, exact decimal/nanosecond timestamps, and `[:TRIGGERED_RULE]`/`[:HAS_SOURCE]`/`[:HAS_DESTINATION]` links.
  - Contains `replace_workspace_data` for atomic workspace clearing (including `:FlowObservation`, `:AlertEvent`, `:AlertDefinition`) and re-ingestion with rollback protection, recreating the target routing domain.
- **`correlation_repository.py`**: Implements bounded dual-path candidate retrieval, Phase 4A correlation edge reconciliation (`[:CORRELATED_WITH]`), verification lifecycle tracking (`verified` vs `unverified_incomplete`), and read-only paginated queries (`list_alert_flow_correlations()`, `get_alert_event_correlations()`) for V2 API exposure.

### 3. Read Query Layer (`src/graph/read_repository.py`)
- Executes optimized Cypher read queries using managed read transactions (`session.execute_read`).
- **Endpoint Resolution & Ambiguity Safety**:
  - Implements `_resolve_endpoint(address, domain=None, scoped_id=None)`:
    - If `scoped_id` is supplied, matches exact scoped identity.
    - If `domain` and `address` are supplied, resolves deterministically via `scoped_ip_id(domain, address)`.
    - If only `address` is supplied and exactly one IP node exists across all domains, returns it seamlessly (preserving 100% single-domain backwards compatibility).
    - If only `address` is supplied and multiple IP nodes exist with that address across different routing domains, raises `AmbiguousEndpointError`.
- Provides aggregated analytics summaries, paginated endpoint volume rankings, filtered communication queries, bounded graph neighborhood traversals, directional shortest-path computations, discrete `FlowObservation` lookup/paginated reads (`get_flow_observation`, `list_flow_observations`), discrete `AlertEvent` lookup/paginated reads (`get_alert_event`, `list_alert_events`, `list_alert_events_for_triage`), and strictly bounded Phase 4G.1 alert-centered investigation subgraphs (`get_alert_event_investigation_graph`).
- **Phase 4G.1 Alert-Centered V2 Graph Boundary & Consistency:**
  - `get_alert_event_investigation_graph()` traverses strictly inside one `session.execute_read()` transaction starting from one Suricata `AlertEvent` (`source_type = 'suricata'`) along persisted outgoing structural edges (`(:AlertEvent)-[:HAS_SOURCE|HAS_DESTINATION]->(:IPAddress)`, optional `(:AlertEvent)-[:TRIGGERED_RULE]->(:AlertDefinition)`) and bounded same-domain `(:AlertEvent)-[:CORRELATED_WITH]->(:FlowObservation)` edges (`source_type = 'zeek'`) plus their persisted `HAS_ORIGINATOR` / `HAS_RESPONDER` endpoints.
  - Shared `IPAddress` nodes are **never** expanded back outward into unrelated alerts or uncorrelated flows, preventing multi-hop graph explosion and cross-domain contamination.
  - Only persisted relationships are returned (`verified` by default; `unverified_incomplete` only when `include_unverified=True`), both labeled as last stored evaluation states rather than real-time revalidation; unlinked `AlertEvent` nodes render neutrally without fabricated edges or negative verdicts (`REJECTED`, `AMBIGUOUS`, `INSUFFICIENT`, `UNEVALUATED`, `BENIGN`).
  - Under Neo4j Read Committed isolation, separate count and bounded row queries within the single `execute_read` transaction agree on an unchanged dataset (`total_matching_correlations` is exact); under concurrent mutations between statements, non-truncated fetches (`len <= max_correlations`) report exact `returned_correlations` with `has_more_correlations=false`, while truncated fetches report `total_matching_correlations >= returned_correlations + 1` as a consistent lower bound. `routing_domain_id` scoping is a data isolation filter, not authentication or RBAC.

### 4. REST API Backend (`src/api/`)
- Built with **FastAPI** and **Pydantic v2**.
- Structured into modular routers: `health.py`, `import_data.py`, `network.py`, `alerts.py`, `correlations.py`, `observations.py`, and `graph.py`.
- Employs lifespan events for database connectivity lifecycle and FastAPI dependency injection for repository access.
- Maintains strict V1/V2 route separation: V1 `AlertFact` routes (`/api/v1/alerts*`) and V1 `COMMUNICATED_TO` routes remain completely independent from V2 Suricata `AlertEvent` triage (`/api/v1/alert-events`), forensic `AlertEvent` detail (`/api/v1/alert-events/{event_id}`), Zeek `FlowObservation` triage (`/api/v1/flow-observations`), and forensic `FlowObservation` (`/api/v1/flow-observations/{observation_id}`) routes. All V2 queries execute read-only `session.execute_read()` transactions, enforce `routing_domain_id` and `source_type`, validate strict `Decimal` and JS safe-integer boundaries without exposing raw `*_epoch_ns`, and propagate Neo4j unavailability as `HTTP 503` (never masking missing drivers as `404`).
- Global exception handling maps `AmbiguousEndpointError` to machine-readable **HTTP 409 Conflict**:
  ```json
  {
    "detail": {
      "code": "AMBIGUOUS_ENDPOINT",
      "message": "Multiple IP endpoints match '10.0.0.5' across domains: 'branch', 'corp'. Specify 'domain' or query by scoped_id.",
      "address": "10.0.0.5",
      "matching_domains": ["branch", "corp"]
    }
  }
  ```

### 5. Web Frontend (`frontend/`)
- Single-page application built with **React 19**, **TypeScript 6.x**, and **Vite 8**.
- **Graph Engine:** Cytoscape.js with a light analytical workspace canvas, dark application header bar, bezier curve multi-edge routing for parallel flows, and node/edge interaction handlers.
- **Slide Drawers:** Contextual V1 inspectors (`CommunicationEdgePanel`, `IPDetailPanel`, `Layer2DetailPanel`) for deep entity analysis without navigating away from the canvas.
- **V2 Overview Entrypoint (`OverviewPage`):** Displays read-only persisted V2 telemetry counts (`Total Suricata AlertEvents`, `Verified Persisted Correlations`, `Unverified Incomplete Persisted Links`) independently of legacy V1 metrics, with direct **Open Suricata Events** and **Open Alert–Flow Correlations** buttons while top-bar navigation keeps Legacy V1 tabs as defaults.
- **V2 Alert–Flow Correlations Explorer (`CorrelationsPage`, `AlertFlowCorrelationsView`):** Accessible sub-tabbed view preserving the default **Legacy Correlations** (V1 endpoint co-occurrence) tab separately from read-only persisted **Alert–Flow Correlations** (`GET /api/v1/correlations/alert-flows` and `/alert-flows/{event_id}`), with safe `include_unverified=false` default, fail-closed `RoutingDomain`/SHA-256 validation (`utils/correlationHelpers.ts`), server pagination, row quick-inspect actions (**Alert** / **Flow**), and a single accessible three-tab `CorrelationEvidenceModal` (**Correlation Evidence** default | **Suricata AlertEvent** | **Zeek FlowObservation**) that lazily fetches `GET /api/v1/alert-events/{event_id}` and `GET /api/v1/flow-observations/{observation_id}` scoped to the row's `routing_domain_id` with `AbortController` race guards, exact `Decimal` strings, and neutral `Not recorded` fields without triggering live correlation runs or cross-linking into V1 pages.
- **V2 Suricata Triage, Zeek Flow Triage & Alert-Centered Investigation Graph (`AlertExplorerPage`, `SuricataEventsView`, `ZeekFlowsView`, `FlowObservationDetailModal`, `AlertInvestigationGraphModal`, `V2InvestigationGraphCanvas`):** Completely separated from V1 `NetworkExplorerPage` / `CytoscapeCanvas` and V1 `LegacyAlertFactsView`; lets analysts independently filter and inspect discrete Suricata `AlertEvent` and Zeek `FlowObservation` records (including unlinked observations), optionally prefill a factual **Search Related Zeek Flows** pivot (`RoutingDomain` + `Community ID` if present, otherwise `RoutingDomain` + directional `src_ip`/`dst_ip`), and launch a read-only single-alert V2 investigation graph (`GET /api/v1/graph/v2/alert-events/{event_id}`) with distinct solid (`verified`) vs dashed (`unverified_incomplete`) correlation edges, keyboard-accessible node/edge selection lists, zoom/fit/reset controls, neutral unlinked banners, and a visible inspector reusing `AlertEventDetailPanel` and `FlowObservationDetailPanel` with `AbortController` + request-ID race protection.

### 6. Conservative Correlation Engine (`src/correlation/`) & Demo Scripts (`scripts/`)
- **`src/correlation/models.py` & `engine.py`:** Pure-Python, Neo4j-independent seven-gate correlation model (`G1`–`G7`) evaluating `AlertSnapshot` against candidate `FlowSnapshot` records using `CorrelationPolicy` (`policy_fingerprint`), `SensorPairingPolicy`, `CandidateCompleteness`, and context-independent exact `Decimal` time windows (`STRONG`, `AMBIGUOUS`, `INSUFFICIENT`, `REJECTED`).
- **`src/services/correlation_service.py`:** Keyset-paginated (`(timestamp_epoch_ns IS NULL ASC, timestamp_epoch_ns ASC, event_id ASC)`), dry-run capable correlation orchestration CLI invoking `Neo4jCorrelationRepository`.
- **`scripts/v2_demo.py` & `src/services/v2_demo_helpers.py`:** Phase 5A interactive V2 demo lifecycle CLI (`seed`, `status`, `cleanup`) enforcing loopback-only URI checks, default `neo4j` database checks (`db.info()`), disposable confirmation, OS advisory locking, fixture-bundle verification, and owned-only cleanup.
- **`scripts/v2_browser_smoke.py`:** Fail-closed real-stack E2E smoke test exercising Neo4j + FastAPI + React + headless Playwright Chromium against an empty disposable database.

### 7. Read-Only Prequential Anomaly Analytics (`src/anomaly/`)
- **Strict Read-Only & Label-Free Boundaries:** Every detector operates purely in Python on label-free `TemporalFlowEvent` records ordered by `(availability_time, event_time, observation_id)` with partition isolation per `(routing_domain_id, sensor_id)` (or `(routing_domain_id, "*")` when `per_sensor_isolation=False`). No detector mutates Neo4j, inspects ground-truth labels, or reads V1 `:COMMUNICATED_TO` aggregates.
- **`src/anomaly/models.py`:** Immutable `TemporalFlowEvent`, fingerprintable `AnalyticsConfig`, `AddressScopePolicy` (`INCLUDE_ALL` default + opt-in multicast/link-local policies), `D2ScoreMode` (`RAW_SURPRISAL` default + `EXCESS_SURPRISAL`), `EvidenceCountSemantics` (`EXACT_UNIQUE` vs `UPPER_BOUND_TRUNCATED`), `AnomalyFinding` (`schema_version="anomaly.finding.v1"`, recursively frozen `historical_reference` bound into deterministic SHA-256 `finding_id`), `IngestionQualityReport`, and `StreamingRunStats` (separating pipeline `completed` from `upstream_truncated` / `is_complete_coverage`).
- **`src/anomaly/temporal.py`:** Exact `Decimal` availability-time extraction (`END_TIME_WITH_START_FALLBACK` / `END_TIME_REQUIRED`), context-independent tumbling window bounds, ephemeral-port-free directed edge identity, and RFC IPv4/IPv6 address-scope classification (including `::ffff:0:0/96` IPv4-mapped IPv6 unwrapping and RFC 4291 transient link-local multicast scope).
- **`src/anomaly/dataset.py`:** Integrity-verified `CTU-IDSEVAL-6` provenance specs, bounded `safe_extract_zip()`, and `O(1)` streaming Zeek ASCII TSV/JSONL parser (`stream_zeek_labeled_conn_file`) stripping `label`/`detailedlabel` before observation construction.
- **`src/anomaly/replay_adapter.py` & `neo4j_adapter.py`:** `OfflineReplayAdapter` (`adapt()` for unsorted batches and `O(1)` `iter_ordered_events()` fail-closed generator for pre-ordered streams) and strictly read-only `Neo4jFlowObservationReader` (`session.execute_read`, keyset pagination on `observation_id`, mandatory `routing_domain_id` filter).
- **`src/anomaly/detectors.py`:** Prequential `NewConnectionDetector` (`D1`), `RareConnectionDetector` (`D2`), `NodeDegreeAnomalyDetector` (`D3` with unified zero-MAD scale floor `max(custom_floor, min_delta / z_thresh)` and hard `DEGREE_BELOW_MIN_DELTA_FLOOR` guard), `StaticFlowRateBaseline` / `StaticNodeDegreeBaseline` (`B0`), `O(K)` `_BoundedEvidenceAccumulator`, and `AnomalyDetectionPipeline` (`run(..., anomalous_only=False)` + true generator `stream(..., anomalous_only=True)`).
- **`src/anomaly/evaluation.py` & `scripts/run_anomaly_pilot.py`:** Fail-closed per-capture duplicate `observation_id` rejection in offline capture loading and `evaluate_capture()` before ground-truth mapping, split planning, modelling, or scoring; window-aligned zero-leakage chronological splitting (`CHRONOLOGICAL_SPLIT`, `ACTIVE_PHASE_PLUS_BENIGN_TAIL`, 2-way/3-way `BENIGN_ONLY_FPR`, `SINGLE_CLASS_STRESS_PROBE`), in-sample FPR-budgeted validation threshold selection (`max_validation_fpr=0.01`, tie-safe quantile fallback, strictly positive fallback thresholds), lossless post-hoc window ground-truth aggregation, and reproducible CLI modes (`--mode fixtures|ctu-idseval-6|benchmark-streaming|all`). Note that offline validation-tuned thresholds are distinct from live streaming `AnalyticsConfig` thresholds. See [ANOMALY_DETECTION_MVP.md](ANOMALY_DETECTION_MVP.md).

### 8. Read-Only Investigation Core & MCP Server (`src/investigation/`)
- **Four tools (`tools.py`):** `get_alert_centered_graph`, `diagnose_alert_correlation`, `get_flow_observation_detail`, and `list_host_flows_window`, each bound to one validated routing-domain session (`session.py`) and recorded in an in-memory append-only ledger (`ledger.py`).
- **Read boundary (`ports.py`, `neo4j_adapter.py`):** Tools depend on the narrow `InvestigationReadPort`. The single adapter runs only queries from a fixed registry inside `session.execute_read`; an import guard is tested in `tests/test_investigation_security_ast.py`.
- **Dossier and verification (`workflow.py`, `verifier.py`, `models.py`):** A deterministic, LLM-free workflow builds a dossier for one Suricata `event_id` and checks its structured citations against the ledger, producing a separate verification report. CLI: `python -m scripts.run_deterministic_dossier --routing-domain-id <domain> --event-id <id>`.
- **Optional MCP server (`mcp_server.py`, `mcp_contracts.py`, `mcp_disclosure.py`):** A local stdio server exposing the same four tools. It needs Python 3.11+ and `requirements-agent.lock`, and starts only for datasets the operator declares `SYNTHETIC` (a declaration it cannot verify). Its results are not passed through the verifier (`verification: "NOT_PERFORMED"`). See [MCP_SERVER.md](MCP_SERVER.md).

### 9. Bounded Investigation Runtime — Phase 7C (`src/agent/`)
- **Strict read-only boundary:** `src/agent/` never imports Neo4j, Cypher, filesystem, or subprocess modules; it reaches telemetry exclusively through `DisclosureGateway` (`src/investigation/mcp_disclosure.py`) and is audited symbol-by-symbol by `tests/test_agent_security_ast.py` (with a single file-scoped `http.client` `HTTPConnection`/`HTTPException` allowlist for `src/agent/loopback.py` only).
- **State machine, policies, claim checking, and gates (`runtime.py`, `policies.py`, `claims.py`, `gates.py`, `brief.py`, `budget.py`, `context.py`, `contracts.py`, `observations.py`, `models_mock.py`):** Runs one bounded investigation over a dataset declared `SYNTHETIC` (refusing `RESTRICTED` and `PUBLIC`), checks every structured claim against disclosed tool views, and sets the final advisory disposition in code.
- **Opt-in local loopback adapter (`loopback.py`, mock-server-tested only):** Connects only to literal `127.0.0.1` or `::1` when `RunConfig.allow_loopback_model=True` (fail-closed default `False`; `"REMOTE"` always refused), with no proxies, no redirects, bounded sizes/deadlines, and optional `/tokenize` counting. Unselectable from the CLI (`scripts/run_agent_investigation.py`), with no real model downloaded (`LOW_PRIORITY_REVIEW` remains disabled in the CLI). Loopback transport does not prove local inference. See [AGENT_RUNTIME.md](AGENT_RUNTIME.md).

---

## Codebase Directory Layout

```
network-security-graph-analytics/
├── .github/
│   └── workflows/
│       ├── ci.yml                 # CI: 6 job definitions, 8 jobs with matrices (unit, frontend, live Neo4j, Chromium E2E, MCP)
│       └── benchmark-v2.yml       # Manually dispatched V2 Neo4j benchmark
├── data/
│   └── samples/
│       ├── sample_traffic.tsv     # Basic synthetic RFC 1918 traffic export (V1)
│       ├── sample_traffic_enriched.tsv # Enriched synthetic tshark profile export (V1)
│       └── sample_alerts.json     # Synthetic IDS alert array (V1)
├── docs/
│   ├── ARCHITECTURE.md            # System architecture & component design (this file)
│   ├── ANOMALY_DETECTION_MVP.md   # Phase 6/6B prequential anomaly evaluation, streaming benchmarks & Phase 7 contracts
│   ├── V2_END_TO_END_DEMO.md      # Disposable Zeek–Suricata V2 workflow, CLI & browser smoke guide
│   ├── CORRELATION_MODEL.md       # Phase 4A–4C 7-gate engine, reconciliation & API contracts
│   ├── ZEEK_INGESTION.md          # Phase 3A streaming Zeek conn.log ingestion & Neo4j storage
│   ├── SURICATA_INGESTION.md      # Phase 3B streaming Suricata EVE ingestion & identity model
│   ├── TRAFFIC_MODEL.md           # Legacy V1 traffic formats, flow aggregation & graph schema
│   ├── API.md                     # REST API endpoints & query behavior (V1 + V2)
│   ├── IMPORT_SECURITY.md         # Browser import model & security boundaries
│   ├── MIGRATION.md               # v1.1 -> v1.2 & V2 graph migration guidance
│   ├── NEO4J_PERFORMANCE.md       # Phase 5D.2 Neo4j 5.26.29 EXPLAIN/PROFILE index validation
│   ├── BENCHMARK_V2.md            # Phase 5D.4 10k & 50k Neo4j 5.26.29 benchmark measurements
│   ├── MCP_SERVER.md              # Optional local stdio MCP server setup, disclosure profiles & limits
│   ├── AGENT_RUNTIME.md           # Phase 7C bounded investigation runtime, policies, gates & entry gates
│   ├── PROJECT_STATUS.md          # Declared implementation, review & owner acceptance per milestone
│   └── images/                    # UI visuals (legacy V1 + v2/ real-stack screenshots)
├── scripts/
│   ├── benchmark_neo4j_v2.py      # Phase 5D.4 reproducible 10k/50k/100k Neo4j V2 benchmark harness
│   ├── profile_neo4j_queries.py   # Phase 5D.2 Neo4j EXPLAIN/PROFILE index validation profiler
│   ├── run_agent_investigation.py # Phase 7C bounded synthetic-only investigation runtime CLI (no real model)
│   ├── run_anomaly_pilot.py       # Phase 6/6B reproducible pilot evaluation & streaming benchmark CLI
│   ├── run_deterministic_dossier.py # Phase 7A read-only deterministic dossier CLI
│   ├── v2_demo.py                 # Phase 5A safe interactive V2 demo lifecycle CLI (seed/status/cleanup)
│   └── v2_browser_smoke.py        # Real Neo4j + FastAPI + React + Chromium E2E smoke script
├── frontend/                      # React 19 + TypeScript + Cytoscape.js SPA
│   ├── src/
│   │   ├── api/                   # Typed API client modules
│   │   ├── components/            # Graph canvases (V1 + V2), inspectors, alerts, correlations, UI widgets
│   │   ├── pages/                 # Overview, Network, Alerts, Correlations, Path, Import
│   │   ├── utils/                 # Formatting, correlation, alert triage & Zeek flow triage helpers
│   │   └── styles/                # CSS variables & dark/light cybersecurity styling
│   ├── package.json
│   └── vite.config.ts
├── requirements.txt               # Core Python dependencies
├── requirements-agent.txt         # Optional MCP server dependencies (Python 3.11+)
├── requirements-agent.lock        # Hashed lock for requirements-agent.txt
├── src/
│   ├── config.py                  # Environment-based configuration with lazy loading
│   ├── main.py                    # Legacy V1 CLI entry point (--migrate support)
│   ├── agent/                     # Phase 7C bounded read-only investigation runtime (no real model downloaded)
│   │   ├── brief.py               # Advisory brief, narrative checks & claimcheck report
│   │   ├── budget.py              # Validated call, turn, token, context & wall-clock budgets
│   │   ├── claims.py              # Structured claim checker against disclosed views
│   │   ├── context.py             # Bounded view compaction & prompt rendering
│   │   ├── contracts.py           # Strict action, hypothesis & claim parsers
│   │   ├── gates.py               # Disposition gates & coverage checks
│   │   ├── loopback.py            # Opt-in literal loopback HTTP chat adapter (mock-server-tested only; CLI-disabled)
│   │   ├── models_mock.py         # Model adapter contract & in-process scripted stand-in
│   │   ├── observations.py        # Disclosed observation store & ledger integrity checks
│   │   ├── policies.py            # Scripted, rule, trivial & stand-in model policies
│   │   └── runtime.py             # Bounded investigation state machine via DisclosureGateway
│   ├── anomaly/                   # Phase 6/6B strictly read-only prequential anomaly analytics
│   │   ├── __init__.py            # Public package exports
│   │   ├── models.py              # AnalyticsConfig, AnomalyFinding (anomaly.finding.v1), StreamingRunStats
│   │   ├── temporal.py            # Decimal availability-time, windowing, edge IDs & IP address-scope policy
│   │   ├── dataset.py             # CTU-IDSEVAL-6 checksums, safe ZIP extraction & label-stripped TSV/JSONL parser
│   │   ├── replay_adapter.py      # OfflineReplayAdapter (adapt() + O(1) iter_ordered_events())
│   │   ├── neo4j_adapter.py       # Read-only keyset-paginated Neo4jFlowObservationReader
│   │   ├── detectors.py           # D1/D2/D3/B0 detectors, O(K) bounded evidence & streaming pipeline
│   │   └── evaluation.py          # Zero-leakage chronological splits, FPR-budgeted calibration & metrics
│   ├── api/                       # FastAPI REST API backend
│   │   ├── app.py                 # FastAPI application factory and error handlers
│   │   ├── dependencies.py        # Lifespan driver lifecycle, validators & DI providers
│   │   ├── models.py              # Pydantic v2 API response models (strict V2 schemas)
│   │   └── routes/                # Modular route endpoints (health, network, alerts, correlations, observations, graph, import)
│   ├── correlation/               # Phase 4A Neo4j-independent Zeek–Suricata correlation engine
│   │   ├── engine.py              # G1–G7 candidate evaluation and decision classifier
│   │   └── models.py              # Policies, snapshots, completeness, and evidence contracts
│   ├── investigation/             # Phase 7A/7B read-only deterministic investigation & optional MCP server
│   │   ├── errors.py              # Fixed error codes & sanitized exceptions
│   │   ├── models.py              # Strict dossier, verification & record contracts
│   │   ├── session.py             # Immutable trusted-caller session context
│   │   ├── ports.py               # InvestigationReadPort protocol
│   │   ├── neo4j_adapter.py       # Registered read-only queries & port factory
│   │   ├── tools.py               # Four investigation tools
│   │   ├── ledger.py              # In-memory append-only ledger
│   │   ├── workflow.py            # Deterministic dossier workflow
│   │   ├── verifier.py            # Deterministic citation verifier
│   │   ├── mcp_contracts.py       # MCP tool definitions & argument validation
│   │   ├── mcp_disclosure.py      # Disclosure gate, handles, projection & result budgets
│   │   └── mcp_server.py          # Local stdio MCP server (only MCP SDK importer)
│   ├── services/                  # Business logic & orchestration CLIs
│   │   ├── zeek_ingestion.py      # Streaming Zeek conn.log -> Neo4j CLI & service
│   │   ├── suricata_ingestion.py  # Streaming Suricata EVE -> Neo4j CLI & service
│   │   ├── correlation_service.py # Bounded Phase 4B correlation orchestration service & CLI
│   │   ├── import_service.py      # Stateless V1 upload validation & staging
│   │   ├── import_models.py       # Import result schemas, re-exported by src.api.models
│   │   └── v2_demo_helpers.py     # Fail-closed V2 demo guards, manifest & owned-cleanup helpers
│   ├── graph/                     # Graph persistence, schema & read repositories
│   │   ├── schema.py              # V2 schema constraints, indexes & safe migration
│   │   ├── repository.py          # Neo4j write repository & atomic workspace replacement
│   │   ├── correlation_repository.py # Bounded Phase 4B reconciliation & Phase 4C correlation reads
│   │   └── read_repository.py     # Neo4j read repository, triage, graph & ambiguity-safe queries
│   └── ingestion/                 # Parsers, V2 identity models & Community ID
│       ├── community_id.py        # Core Community ID v1 hash implementation
│       ├── v2_models.py           # Scoped IP, alert definition, observation & lossless Decimal helpers
│       ├── zeek_conn_parser.py    # Streaming O(1) Zeek conn.log JSONL parser
│       ├── suricata_eve_parser.py # Streaming O(1) Suricata EVE alert JSONL parser
│       ├── models.py              # V1 TrafficRecord, AlertRecord, L2Pair domain models
│       ├── traffic_parser.py      # V1 dual-mode traffic TSV parser
│       └── alert_parser.py        # V1 Snort/IDS JSON alert parser
└── tests/
    ├── fixtures/
    │   └── demo_v2/               # Deterministic RFC 5737 synthetic Zeek & Suricata demo fixtures
    ├── conftest.py                # Pytest fixtures and mock factories
    ├── loopback_mock_server.py    # Isolated stdlib loopback HTTP mock server for Phase 7C M5a tests
    ├── test_agent_*.py            # Phase 7C runtime, loopback, policies, claims, gates, CLI, hostile & AST security tests
    ├── test_alert_parser.py       # V1 alert parsing tests
    ├── test_anomaly_*.py          # Phase 6/6B temporal, detector, evaluation & live Neo4j streaming parity tests
    ├── test_api_*.py              # API endpoint unit & live Neo4j tests
    ├── test_benchmark_v2.py       # Phase 5D.4 Neo4j benchmark harness unit tests
    ├── test_community_id.py       # Community ID adapter unit tests
    ├── test_correlation_*.py      # Phase 4A–4C correlation engine & Neo4j tests
    ├── test_graph_*.py            # Graph schema, repository, and migration unit tests
    ├── test_investigation_*.py    # Investigation contracts, tools, verifier, import-guard & live Neo4j tests
    ├── test_mcp_*.py              # MCP contract, disclosure, protocol & live Neo4j tests
    ├── mcp_*.py                   # MCP test helpers & synthetic data seeding
    ├── test_neo4j_integration.py  # Live Neo4j integration tests
    ├── test_operational_hardening.py # Phase 5D operational timeout, security & API hardening tests
    ├── test_read_ambiguity.py     # Ambiguity handling and 409 Conflict tests
    ├── test_schema_performance.py # Phase 5D.2 schema index & query plan contract tests
    ├── test_suricata_*.py         # Suricata EVE parser & Neo4j persistence tests
    ├── test_traffic_parser.py     # Traffic TSV parsing unit tests
    ├── test_v2_*.py               # V2 identities, demo CLI & E2E safety integration tests
    └── test_zeek_*.py             # Zeek conn.log parser & Neo4j persistence tests
```
