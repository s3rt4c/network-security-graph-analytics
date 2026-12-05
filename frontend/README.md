# Security Investigation Dashboard (Frontend)

React 19 + TypeScript 6.x + Cytoscape.js web application for investigating V2 Suricata `AlertEvent` triage, persisted Zeek–Suricata alert–flow correlations, forensic observation details, and bounded alert-centered investigation graphs alongside legacy V1 network traffic topology, communication aggregates, Layer 2 associations, normalized alert facts, and communication paths. Powered by the read-oriented FastAPI backend with explicitly gated legacy V1 browser data-import mutation endpoints.

## Getting Started

### 1. Install Dependencies

```bash
npm install
```

### 2. Development Server

```bash
npm run dev
```

By default, Vite runs at `http://localhost:5173`.

### 3. API Proxy, Base URL & Request Timeout Configuration

- **Development Proxy:** The Vite dev server automatically proxies `/api`, `/health`, and `/ready` requests to the local FastAPI backend running at `http://127.0.0.1:8000`.
- **API Base URL Override:** The environment variable `VITE_API_BASE_URL` can optionally be set to override the target API root. When unset, requests default to same-origin / proxy paths.
- **Client-Side Request Deadlines (Phase 5D.1B):**
  - `VITE_API_TIMEOUT_MS` (default: `30000` ms): client-side waiting budget for standard interactive API reads (including `/health`, `/ready`, `/api/v1/import/status`, and all V1/V2 read views).
  - `VITE_IMPORT_TIMEOUT_MS` (default: `120000` ms): distinct client-side waiting budget for multipart file upload endpoints (`POST /api/v1/import/validate` and `POST /api/v1/import`).
  - **Grammar, Range & Fail-Fast Validation:** Both variables accept strict base-10 positive integers (`^[1-9]\d*$`) within `[100, 3600000]` milliseconds (100 ms to 1 hour, strictly below browser 32-bit timer overflow `2,147,483,647` ms). When unset, defaults apply. Empty strings, whitespace, zero, negative values, decimals, scientific notation, `NaN`, `Infinity`, and out-of-range/overflow values throw `ApiConfigError` fail-fast on browser module initialization (`src/api/client.ts`) rather than silently disabling timeouts.
  - **Build-Time Inlining vs. Browser Validation & Secret Hygiene:** Vite statically inlines `VITE_*` variables into the frontend bundle at build time (or Vite dev-server startup) without running build-time validation; changing them requires restarting Vite dev or rebuilding (`npm run build`), and invalid values fail at browser module load before React mounts. Never place backend credentials or secrets in `VITE_*` variables.
  - **Deadline & Cancellation Semantics:** Deadlines cover waiting for HTTP response headers **and** reading the response body (note that synchronous `JSON.parse()` of an already-buffered payload cannot be preempted mid-call by a JS timer). Internal timeouts abort only the client's internal `AbortController` without mutating caller-provided `AbortSignal`s; caller cancellation (filter change, tab switch, modal close, unmount) suppresses expected `ABORTED` errors cleanly. **Client-side timeout or abort stops browser waiting only and does NOT guarantee cancellation or rollback of an in-flight synchronous backend or Neo4j transaction.**
  - **Read Retry Policy & HTTP 503/504 Handling:** The frontend does **not** perform automatic HTTP retries by default (avoiding load amplification alongside Neo4j's managed transaction retries). Operators retry idempotent reads explicitly via Retry/Refresh controls, periodic `/health`+`/ready` checks never overlap while in flight, and `HTTP 503` distinguishes `Database authentication failure` from backend database unavailability and generic upstream proxy `503` responses rather than claiming every `503` is transient. `HTTP 504` distinguishes reported backend database timeouts from upstream gateway timeouts, and HTTP error details use status-aware allowlisting plus defense-in-depth sanitization so proxy HTML, stack traces, internal URLs/URIs, Cypher statements, filesystem paths, credentials, and raw authorization headers are never exposed.
  - **Uncertain Destructive Import Outcomes:** For `POST /api/v1/import`, post-dispatch client timeout, network/body interruption, caller cancellation/navigation away, HTTP `503`/`504`/other `5xx`, unrecognized/non-contract `4xx` upstream responses, or malformed HTTP `200` payloads enter an explicit **"Import outcome unknown."** state (never auto-retried, no one-click destructive retry, application-level duplicate-submission lock across view navigation). Operators can inspect current workspace counts using existing read-only `GET` endpoints (which does **not** prove commit or rollback status), and must wait for any still-pending client request in the tab to settle, explicitly acknowledge verification, and freshly re-check the destructive confirmation checkbox before any subsequent import. Uncertain state persists across in-app navigation and same-tab page reloads via a minimal, strictly validated `sessionStorage` marker (`nsga.uncertainImport.v1`) containing only schema version, enum state/error kind, status code, ISO timestamp, and boolean dataset flags (zero file contents, filenames, credentials, telemetry, or raw error text); it degrades safely when storage is unavailable, does **not** persist across separate tabs or browser sessions, does **not** provide a distributed import lock, and absence of a marker never proves server-side completion.

## Available Scripts

- `npm run dev`: Starts the Vite development server with Hot Module Replacement (HMR).
- `npm run build`: Type-checks with TypeScript compiler (`tsc -b`) and produces a static production bundle in `dist/`.
- `npm run test`: Runs the Vitest test suite in interactive watch mode.
- `npm run test:run`: Runs the Vitest test suite once with `@testing-library/react` and `jsdom`.
- `npm run lint`: Runs `oxlint` for fast static code analysis.

## Architecture

- **`src/api/`**: Typed native-fetch API client matching FastAPI Pydantic response models with explicit nullability.
- **`src/components/graph/`**: Cytoscape.js canvas integration for both legacy V1 topology (`CytoscapeCanvas`) and Phase 4G.1 bounded alert-centered V2 graphs (`V2InvestigationGraphCanvas`, `transformV2InvestigationGraph.ts`, `v2InvestigationGraphStyle.ts`).
- **`src/components/layout/`**: Header with live backend health/readiness pills and contextual slide drawers.
- **`src/pages/`**: Single-page application views:
  - `OverviewPage`: Phase 5A read-only V2 telemetry counts (`Total Suricata AlertEvents`, `Verified Persisted Correlations`, `Unverified Incomplete Persisted Links`) with direct **Open Suricata Events** / **Open Alert–Flow Correlations** buttons, plus legacy V1 volume metrics, metric completeness mode, and endpoint rankings.
  - `NetworkExplorerPage`: Center-rooted neighborhood graph, parallel flow rendering, and inspection drawers.
  - `AlertExplorerPage`: Accessible sub-tabbed view separating Legacy V1 normalized alert facts (`Legacy Alert Facts`, default), V2 discrete Suricata triage (`Suricata Events`), and V2 discrete Zeek flow triage (`Zeek Flows`).
  - `CorrelationsPage`: Accessible sub-tabbed view separating Legacy V1 endpoint co-occurrence (`Legacy Correlations`, default) from V2 persisted Zeek–Suricata correlations (`Alert–Flow Correlations`).
  - `PathFinderPage`: Observed directional communication hop chain visualizer.
  - `ImportDataPage`: Browser data import, dual-file validation, and workspace replacement.
- **`src/components/alerts/`**: Modular V1/V2 Alert Explorer views (`LegacyAlertFactsView`, `SuricataEventsView`, `ZeekFlowsView`, `AlertEventDetailModal`, `FlowObservationDetailModal`, `AlertInvestigationGraphModal`, `SuricataSeverityBadge`).
- **`src/components/correlations/`**: Modular V2 correlation explorer UI (`AlertFlowCorrelationsView`, `CorrelationEvidenceModal`, `AlertEventDetailPanel`, `FlowObservationDetailPanel`, `EvidenceFieldRow`, `VerificationStatusBadge`).
- **`src/utils/correlationHelpers.ts`, `src/utils/alertTriageHelpers.ts` & `src/utils/flowTriageHelpers.ts`**: Fail-closed filter validators (including strict IPv4/IPv6 & Community ID checks), lossless BigInt UTC nanosecond converter, deterministic row-key builder, verbatim value formatter, and structured API error translators.

## V2 Alert–Flow Correlations Explorer (Phase 4D)

### Opening V2 Correlations & Legacy V1 Separation
- Navigate to **Correlations** in the top bar and switch between the two accessible sub-tabs:
  - **Legacy Correlations (Default):** Preserves the legacy V1 endpoint co-occurrence table (`GET /api/v1/correlations/traffic-alerts`) pairing aggregate Layer 3 flows with `:AlertFact` records sharing endpoints.
  - **Alert–Flow Correlations (V2):** Exposes persisted Phase 4B `:AlertEvent-[:CORRELATED_WITH]->:FlowObservation` edges via `GET /api/v1/correlations/alert-flows` and `GET /api/v1/correlations/alert-flows/{event_id}`.
- V1 and V2 are intentionally kept separate so legacy host-pair co-occurrence is never presented as equivalent to V2 observation-level evidence.

### Safe Default, Verification Statuses & Evidence Inspector
- **Verified-Only Safe Default:** V2 queries send `include_unverified=false` by default so only edges marked `verified` (`Verified`) appear initially.
- **Unverified Incomplete Records:** Enabling **Include unverified correlations** or selecting `Unverified incomplete only` exposes `unverified_incomplete` edges (`Previously Verified — Current Check Incomplete`). Their prior evidence was preserved when the latest reevaluation could not establish completeness (e.g., candidate truncation or retrieval error), which does not prove the original correlation remains valid. Persisted verification status reflects the last stored Phase 4B run, not real-time revalidation.
- **Filtering & Pagination:** Filter server-side by `RoutingDomain`, `AlertEvent ID` (64-char lowercase hex SHA-256), `FlowObservation ID` (64-char lowercase hex SHA-256), `Verification Status`, and `Include unverified correlations`. Submitting blank whitespace or `#` in `RoutingDomain` fails closed inline. Any filter change or reset returns `offset` to `0`, using bounded server pagination (`limit=50`).
- **Evidence Inspector:** Click **Inspect** on any row to view all persisted Phase 4C evidence fields in a modal with full copyable IDs, neutral `Not recorded` placeholders for `null` fields, verbatim arbitrary-precision `temporal_delta_decimal` strings, and an explicit note that `evidence_digest` is an integrity/identity artifact rather than a confidence score.

### Empty Results, Errors, Read-Only Semantics & Limitations
- **Missing Correlation Semantics:** A `404` on `/alert-flows/{event_id}` indicates the requested Suricata `AlertEvent` does not exist (or not in the filtered `RoutingDomain`), whereas `HTTP 200` with `0` rows indicates the `AlertEvent` exists with no matching persisted edges under the current filters. An empty result never proves an alert was `REJECTED`, `AMBIGUOUS`, `INSUFFICIENT`, or benign — it may mean no Phase 4B run completed, no edge met persistence criteria, or verified-only/other filters excluded it.
- **Backend Dependency & No Live Recalculation:** The V2 explorer is strictly read-only (`GET` requests only). It never executes live correlation runs or writes Neo4j state; persisted edges must first be produced by ingestion + the Phase 4B correlation service.
- **Current Payload Scope:** The **Correlation Evidence** tab displays persisted correlation IDs, verification metadata, and factual Phase 4C match evidence, while the **Suricata AlertEvent** and **Zeek FlowObservation** tabs lazily fetch stored Phase 4F.1 telemetry via `/api/v1/alert-events/{event_id}` and `/api/v1/flow-observations/{observation_id}` scoped to the row's `routing_domain_id`. Neither view fabricates attacker/victim attribution, causation verdicts, confidence scores, raw `*_epoch_ns` values, or unpersisted Phase 4A candidate reason arrays.

## V2 Suricata AlertEvent Triage Explorer (Phase 4F.2)

- Navigate to **Alert Explorer** in the top bar: **Legacy Alert Facts** (V1 `GET /api/v1/alerts`) remains the default tab, while **Suricata Events** (V2 `GET /api/v1/alert-events`) lists ingested Suricata `AlertEvent` occurrences regardless of whether a `CORRELATED_WITH` edge exists.
- Filter server-side by `RoutingDomain`, `Severity`, `SID`, `Sensor ID`, and UTC ISO-8601 time bounds (converted via `BigInt` nanoseconds without unsafe JS `Number` coercion; active time bounds exclude null `timestamp_epoch_ns` records).
- **Neutral Persisted-Link Wording:** `Persisted link present` vs `No persisted link recorded`. The absence of a persisted relationship does not establish `REJECTED`, `AMBIGUOUS`, `INSUFFICIENT`, or benign traffic.
- Click **Inspect** on any linked or unlinked row to open the independent **Suricata AlertEvent Forensic Detail** modal reusing `AlertEventDetailPanel` (`GET /api/v1/alert-events/{event_id}`) with no `observation_id` required.

## V2 Alert-Centered Investigation Graph (Phase 4G.1)

- From **Suricata Events**, click **Investigate Graph** on any row to open `AlertInvestigationGraphModal` backed by `GET /api/v1/graph/v2/alert-events/{event_id}` (strictly read-only, bounded by `max_correlations`, defaulting to `include_unverified=false`).
- Renders the centered `AlertEvent`, persisted `HAS_SOURCE`/`HAS_DESTINATION` `IPAddress` endpoints, optional `TRIGGERED_RULE` `AlertDefinition`, and bounded within-domain `CORRELATED_WITH` edges to Zeek `FlowObservation` nodes (`solid` for `verified`, `dashed` for `unverified_incomplete` when explicitly enabled). Never expands outward through shared `IPAddress` nodes into unrelated alerts.
- Supports `Breadthfirst`, `COSE`, and `Concentric` layouts, zoom/fit/reset controls, a keyboard-accessible node/edge selection list alongside canvas clicks, and a visible inspector lazily loading `AlertEventDetailPanel` and `FlowObservationDetailPanel` with `AbortController` + request-ID race protection. Unlinked alerts render neutrally (`No persisted correlation link is recorded.`) with zero fabricated edges.

## V2 Zeek FlowObservation Triage Explorer (Phase 5C)

- Navigate to **Alert Explorer** -> **Zeek Flows** (`GET /api/v1/flow-observations`) to search persisted discrete Zeek `FlowObservation` records independently, including uncorrelated observations without any persisted Suricata `AlertEvent` link.
- Filter server-side by `RoutingDomain`, `Sensor ID`, case-sensitive `Community ID`, strictly directional `Source IP (Originator)`, strictly directional `Destination IP (Responder)`, uppercase `Protocol`, and exact BigInt UTC nanosecond bounds (`Start Time (UTC)` / `End Time (UTC)`), or click **Clear Filters** to reset and reload unfiltered flows cleanly.
- Click **Inspect** on any linked or unlinked row to open `FlowObservationDetailModal` reusing `FlowObservationDetailPanel` (`GET /api/v1/flow-observations/{observation_id}`) with `No persisted link recorded` / `No Persisted Correlation Edge Recorded:` neutral banners, full forensic payload/IP byte metrics, derived `end_ts` notices, and `Escape` focus restoration.
- From any inspected `AlertEvent` in `AlertEventDetailModal`, click **Search Related Zeek Flows** to open a factual search pivot into **Zeek Flows** prefilled from the alert's recorded `RoutingDomain` + `Community ID` (when present) or `RoutingDomain` + directional `src_ip`/`dst_ip` (when `Community ID` is absent); returned flows remain candidate search results only, never proved correlations.

## V2 Overview Summary & Direct Navigation (Phase 5A)

- `OverviewPage` includes a dedicated **V2 Zeek–Suricata Investigation** panel showing read-only persisted counts (`Total Suricata AlertEvents`, `Verified Persisted Correlations`, `Unverified Incomplete Persisted Links`) fetched via `Promise.allSettled` independently of legacy V1 KPIs.
- **Open Suricata Events** and **Open Alert–Flow Correlations** navigate directly to the V2 sub-tabs, while top-level header navigation preserves the Legacy V1 default tabs (`Legacy Alert Facts`, `Legacy Correlations`).
