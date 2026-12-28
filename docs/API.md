[← Back to README](../README.md)

# REST API Reference

The **Network Security Graph Analytics** backend is built with FastAPI and Pydantic v2. It provides a strictly read-oriented API for legacy V1 traffic/alert exploration and V2 Zeek–Suricata triage, forensic observation lookups, persisted alert–flow correlations, and bounded alert-centered investigation graphs, alongside explicitly gated endpoints for legacy V1 browser data import.

---

## Interactive Documentation

When the API server is running (`uvicorn src.api.app:app --port 8000`), interactive API documentation is available at:
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **ReDoc:** `http://127.0.0.1:8000/redoc`

---

## Endpoint Reference Table

| Group | Method | Endpoint | Description | Parameters |
|---|---|---|---|---|
| **System** | `GET` | `/health` | Application liveness check (0 database calls) | None |
| **System** | `GET` | `/ready` | Database connectivity readiness check | None |
| **Import** | `GET` | `/api/v1/import/status` | Check if browser import is enabled and view upload size limit | None |
| **Import** | `POST` | `/api/v1/import/validate` | Statelessly validate uploaded traffic TSV / alerts JSON without database mutation | `traffic_file`, `alerts_file` [`multipart/form-data`] |
| **Import** | `POST` | `/api/v1/import` | Atomically replace the single active workspace with validated uploaded data | `traffic_file`, `alerts_file` [`multipart/form-data`] |
| **Analytics** | `GET` | `/api/v1/network/analytics/summary` | Global traffic metrics, metric mode, protocol & destination port distributions, top fan-out / fan-in | None |
| **Analytics** | `GET` | `/api/v1/network/analytics/endpoints` | Paginated endpoint ranking by distinct peers, packet volume, or byte volume | `sort_by`, `limit`, `offset` |
| **Network** | `GET` | `/api/v1/network/ips` | Paginated list of observed IP addresses with domain context | `domain`, `limit`, `offset` |
| **Network** | `GET` | `/api/v1/network/ips/{address}` | IP context, L2 associations, peer counts, and enriched packet/byte volumes | `address` (path), `domain` (query) |
| **Network** | `GET` | `/api/v1/network/ips/{address}/peers` | Communicating peers and observed protocols | `address` (path), `domain`, `direction`, `limit`, `offset` |
| **Network** | `GET` | `/api/v1/network/ips/{address}/layer2` | Paginated Layer 2 associations for an IP | `address` (path), `domain`, `limit`, `offset` |
| **Network** | `GET` | `/api/v1/network/layer2` | Paginated list of Layer 2 identifiers | `limit`, `offset` |
| **Network** | `GET` | `/api/v1/network/communications` | Filterable and sortable Layer 3 communication aggregates | `source_ip`, `target_ip`, `protocol`, `src_port`, `dst_port`, `sort_by`, `limit`, `offset` |
| **Alerts** | `GET` | `/api/v1/alerts` | Filterable legacy V1 normalized security alert facts (`AlertFact`) | `source_ip`, `target_ip`, `priority`, `sid`, `protocol`, `limit`, `offset` |
| **Alerts** | `GET` | `/api/v1/alerts/{fact_key}` | Retrieve single legacy V1 alert fact (`AlertFact`) by SHA-256 key | `fact_key` (path) |
| **Observations (V2)** | `GET` | `/api/v1/alert-events` | Read-only paginated triage listing of persisted V2 Suricata `AlertEvent` occurrences (linked & unlinked) | `routing_domain_id`, `severity`, `sid`, `sensor_id`, `start_epoch_ns`, `end_epoch_ns`, `limit`, `offset` |
| **Observations (V2)** | `GET` | `/api/v1/alert-events/{event_id}` | Read-only forensic detail lookup for a V2 Suricata `AlertEvent` and linked `AlertDefinition` | `event_id` (path), `routing_domain_id` (optional query) |
| **Observations (V2)** | `GET` | `/api/v1/flow-observations` | Read-only paginated triage listing of persisted V2 Zeek `FlowObservation` records (correlated & uncorrelated) | `routing_domain_id`, `sensor_id`, `community_id`, `src_ip`, `dst_ip`, `protocol`, `start_epoch_ns`, `end_epoch_ns`, `limit`, `offset` |
| **Observations (V2)** | `GET` | `/api/v1/flow-observations/{observation_id}` | Read-only forensic detail lookup for a V2 Zeek `FlowObservation` | `observation_id` (path), `routing_domain_id` (optional query) |
| **Correlations** | `GET` | `/api/v1/correlations/traffic-alerts` | Legacy V1 communicating IP pairs with matching `AlertFact` records (with flow keys and transport ports) | `limit`, `offset` |
| **Correlations (V2)** | `GET` | `/api/v1/correlations/alert-flows` | Read-only paginated list of persisted V2 Suricata `AlertEvent` → Zeek `FlowObservation` correlations | `routing_domain_id`, `event_id`, `observation_id`, `include_unverified`, `verification_status`, `limit`, `offset` |
| **Correlations (V2)** | `GET` | `/api/v1/correlations/alert-flows/{event_id}` | Read-only persisted V2 correlations for a specific Suricata `AlertEvent` | `event_id` (path), `routing_domain_id`, `include_unverified`, `verification_status`, `limit`, `offset` |
| **Graph** | `GET` | `/api/v1/graph/neighborhood/{address}` | Bounded subgraph around an IP (preserves parallel edges with distinct `flow_key`) | `address` (path), `domain`, `depth`, `max_nodes` |
| **Graph** | `GET` | `/api/v1/graph/path` | Shortest Layer 3 path between two IPs | `source`, `target`, `source_domain`, `target_domain`, `max_hops` |
| **Graph (V2)** | `GET` | `/api/v1/graph/v2/alert-events/{event_id}` | Read-only strictly bounded investigation subgraph centered on one persisted Suricata `AlertEvent` | `event_id` (path), `routing_domain_id`, `include_unverified`, `max_correlations` |

---

## Detailed Endpoint Notes

### 1. `GET /api/v1/network/analytics/summary`
Returns global workspace metrics including:
- `traffic_metrics_mode`: `"none" | "basic" | "enriched" | "mixed"`
- `total_communication_aggregates`, `enriched_communication_aggregates`, `basic_communication_aggregates`
- `total_observed_packets`, `total_observed_bytes`
- `first_observed`, `last_observed`
- `protocol_distribution`, `destination_port_distribution`
- `top_fan_out` (highest outbound peer count), `top_fan_in` (highest inbound peer count)

### 2. `GET /api/v1/network/analytics/endpoints`
Supports sorting endpoint rankings by `sort_by`:
- `fan_out` (default): outbound peer count
- `fan_in`: inbound peer count
- `observed_bytes_sent`, `observed_bytes_received`
- `observed_packets_sent`, `observed_packets_received`

Each endpoint record includes `scoped_id` (e.g. `default#10.0.0.5`) and `routing_domain_id`.

### 3. `GET /api/v1/network/communications`
Allows multi-attribute filtering by `source_ip`, `target_ip`, `protocol`, `src_port`, and `dst_port`. Supports sorting via `sort_by` (`"identity"` [default], `"observed_bytes"`, `"observed_packets"`, `"first_seen"`).

### 4. `GET /api/v1/graph/neighborhood/{address}`
Extracts a bounded subgraph (up to depth 2) around an IP. Relationships preserve composite element IDs (`${flow_key}`) to allow Cytoscape.js to render distinct parallel edges between the same node pair.
Supports optional `domain` query parameter for multi-domain networks.

`center_id` is the node ID of the center within `nodes`. When `max_nodes` (default `50`, `1..100`) is too small, nodes are kept by shortest hop distance from the center (ties keep the `(type, value, id)` order), so every returned node reaches the center through returned edges and the center is always kept. `has_more_nodes` is then `true` and `omitted_node_count` gives the number of nodes within `depth` hops that were left out; otherwise they are `false` and `0`.

### 5. `GET /api/v1/graph/path`
Finds the shortest Layer 3 communication path between `source` and `target`. When operating across multi-tenant or segmented networks, callers can disambiguate endpoints using `source_domain` and `target_domain`.

### 6. V2 Zeek–Suricata Alert-Flow Correlations (`GET /api/v1/correlations/alert-flows` & `/alert-flows/{event_id}`)

#### Separation from Legacy V1 Correlations
- **`GET /api/v1/correlations/traffic-alerts` (Legacy V1):** Unchanged. Queries legacy `(:IPAddress)-[:COMMUNICATED_TO]->(:IPAddress)` + `:AlertFact` co-occurrences via `Neo4jReadRepository.list_traffic_alert_correlations()`.
- **`GET /api/v1/correlations/alert-flows` & `GET /api/v1/correlations/alert-flows/{event_id}` (V2 Phase 4C):** Strictly **read-only** endpoints exposing persisted `(:AlertEvent {source_type: 'suricata'})-[:CORRELATED_WITH]->(:FlowObservation {source_type: 'zeek'})` edges via `Neo4jCorrelationRepository` inside `session.execute_read()` transactions. They never invoke correlation writes, reconciliation, or schema DDL, and never mix V1 `AlertFact` records with V2 `AlertEvent` correlations.
- **Epistemic Boundary:** A `CORRELATED_WITH` edge records a conservative observational association from a prior correlation run. It does **not** prove maliciousness, compromise, causation, or attacker/victim attribution.

#### Query Parameters & Pagination
Both V2 endpoints return `PaginatedResponse[AlertFlowCorrelationResponse]` (`items`, `total`, `limit`, `offset`) deterministically ordered by `(event_id ASC, observation_id ASC, coalesce(evidence_digest, '') ASC, coalesce(decided_at_utc, '') ASC)` with an internal non-exposed relationship tie-breaker so even duplicate parallel edges page deterministically without leaking Neo4j `elementId`:
- `routing_domain_id` *(optional string)*: Normalized (trimmed lowercase); empty/whitespace values or values containing `#` return **HTTP 422** (failing closed rather than dropping the domain filter). Prevents cross-domain leakage on both list and detail queries (a cross-domain detail request returns **404**).
- `event_id` *(list query filter or detail path param)*: 64-character lowercase hex SHA-256 `AlertEvent.event_id` (invalid format returns **HTTP 422**).
- `observation_id` *(list query filter only)*: 64-character lowercase hex SHA-256 `FlowObservation.observation_id` (invalid format returns **HTTP 422**).
- `include_unverified` *(optional boolean, safe default `false`)*: By default (`false` or omitted), edges marked `unverified_incomplete` are excluded. Set `include_unverified=true` to inspect both `verified` and `unverified_incomplete` edges.
- `verification_status` *(optional `"verified" | "unverified_incomplete"`)*: Exact filter on persisted verification status. Combining `include_unverified=false` with `verification_status=unverified_incomplete` returns **HTTP 422**; combining `include_unverified=true` with `verification_status=verified` narrows results to `"verified"`.
- `limit` *(int, default `50`, `1..200`)* & `offset` *(int, default `0`, `0..9223372036854775807`, Neo4j signed 64-bit integer ceiling; values `>= 2^63` return **HTTP 422**, and offsets at or beyond `total` return **HTTP 200** with an empty `items` list)*.
- **Concurrent Pagination Consistency (Read Committed):** Count and page queries (and the AlertEvent existence check on the detail endpoint) execute sequentially within one `session.execute_read()` transaction. On an unchanged dataset, `total` and `items` agree exactly with zero duplicate or skipped rows across pages. Under Neo4j Read Committed isolation, however, repeatable-read/snapshot consistency is **not** guaranteed if another transaction concurrently creates, deletes, or re-marks `:CORRELATED_WITH` edges between those statements.

#### Verification Status Semantics & Persisted Truth vs. Real-Time State
- **`verified`**: A prior complete Phase 4B evaluation selected this flow uniquely under the recorded `policy_fingerprint`.
- **`unverified_incomplete`**: An earlier correlation edge preserved across a later incomplete/truncated evaluation (`last_incomplete_reason` and `last_incomplete_at_utc` populated). Never promoted silently to `verified`.
- **Legacy compatibility:** Any legacy `:CORRELATED_WITH` edge missing a `verification_status` property (`NULL`) is coalesced to `"verified"` by the read repository (this reflects legacy compatibility, not a fresh revalidation).
- **Unknown / Corrupted Persisted Statuses:** Non-null unrecognized `verification_status` values are never promoted to `"verified"` (excluded by default and by exact status filters), and strict Pydantic serialization (`ConfigDict(strict=True)`) fails closed with a sanitized **HTTP 500** rather than silently coercing malformed database properties into misleading HTTP 200 responses.
- **No Live Recalculation on GET:** Persisted verification status reflects the **last persisted correlation evaluation**, not a real-time re-check against newly arrived Zeek flows. Under Neo4j Read Committed isolation, flows ingested after the last correlation run are not evaluated on HTTP `GET`.

#### Missing-Correlation Semantics (Detail Endpoint)
The absence of a `:CORRELATED_WITH` edge does **not** prove a `REJECTED` decision (the alert may never have been evaluated, or may have been `AMBIGUOUS`, `INSUFFICIENT`, `REJECTED`, or had a stale link removed):
- **Suricata `AlertEvent` does not exist** (or is not in the requested `routing_domain_id`): returns **HTTP 404**.
- **Suricata `AlertEvent` exists with zero matching edges** (including when its only edge is `unverified_incomplete` under default `include_unverified=false`): returns **HTTP 200** with `{"items": [], "total": 0, "limit": ..., "offset": ...}`.

#### Exact Decimal Timestamps & Evidence Scope
- `temporal_delta_decimal` is serialized strictly as an exact canonical `Decimal` string (never coerced to IEEE-754 `float`).
- Only factual properties persisted on the `:CORRELATED_WITH` edge and endpoints are exposed (`event_id`, `observation_id`, `zeek_uid`, `routing_domain_id`, `correlation_method`, `evidence_version`, `policy_fingerprint`, `evidence_digest`, `tuple_orientation`, `community_id_agreement`, `temporal_relation`, `temporal_delta_decimal`, `used_decimal_fallback`, `sensor_context`, `verification_status`, `last_incomplete_reason`, `last_incomplete_at_utc`, `decided_at_utc`). Internal Neo4j `elementId` values, invented confidence scores, and unpersisted Phase 4A candidate reason arrays are never fabricated or exposed.

#### Example Responses

Verified correlation (`GET /api/v1/correlations/alert-flows/{event_id}`):
```json
{
  "items": [
    {
      "event_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "observation_id": "1111111111111111111111111111111111111111111111111111111111111111",
      "zeek_uid": "CZ4C_f1",
      "routing_domain_id": "corp",
      "correlation_method": "cid_verified_5tuple_temporal",
      "evidence_version": "v1",
      "policy_fingerprint": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "evidence_digest": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
      "tuple_orientation": "FORWARD",
      "community_id_agreement": "MATCH",
      "temporal_relation": "WITHIN_PRE_TOLERANCE",
      "temporal_delta_decimal": "-0.000000000123",
      "used_decimal_fallback": true,
      "sensor_context": "ALLOWED_ANY_IN_DOMAIN:suricata-4c->zeek-4c",
      "verification_status": "verified",
      "last_incomplete_reason": null,
      "last_incomplete_at_utc": null,
      "decided_at_utc": "2026-11-22T12:00:00Z"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

Preserved unverified correlation (`GET /api/v1/correlations/alert-flows?include_unverified=true`):
```json
{
  "items": [
    {
      "event_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "observation_id": "2222222222222222222222222222222222222222222222222222222222222222",
      "zeek_uid": "CZ4C_unv",
      "routing_domain_id": "corp",
      "correlation_method": "cid_verified_5tuple_temporal",
      "evidence_version": "v1",
      "policy_fingerprint": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "evidence_digest": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "tuple_orientation": "FORWARD",
      "community_id_agreement": "MATCH",
      "temporal_relation": "WITHIN_INTERVAL",
      "temporal_delta_decimal": "0",
      "used_decimal_fallback": false,
      "sensor_context": "ALLOWED_ANY_IN_DOMAIN:suricata-4c->zeek-4c",
      "verification_status": "unverified_incomplete",
      "last_incomplete_reason": "CANDIDATE_SET_TRUNCATED",
      "last_incomplete_at_utc": "2026-11-22T15:30:00Z",
      "decided_at_utc": "2026-11-22T12:00:00Z"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

#### HTTP Status Codes & Security Scope
- **200 OK:** Paginated result set (including empty collection when an existing `AlertEvent` has zero matching edges).
- **404 Not Found:** Referenced Suricata `AlertEvent` does not exist (or does not belong to the requested `routing_domain_id`).
- **422 Unprocessable Content:** Invalid `event_id`/`observation_id` format, `routing_domain_id` containing `#`, out-of-range `limit`/`offset`, invalid `verification_status`, or conflicting `include_unverified=false` + `verification_status=unverified_incomplete`.
- **503 Service Unavailable:** Neo4j driver unavailable, `ServiceUnavailable`, or `AuthError` (sanitized error message, never confused with `404`).
- **500 Internal Server Error:** Sanitized unexpected server error without leaking connection strings or stack traces.
- **Deployment Authentication Note:** These routes inherit the application's existing read-oriented CORS/trust boundary; multi-user authentication/RBAC for external multi-tenant deployments is a separate deployment concern.

---

### 7. V2 Forensic Observation Detail Endpoints (`GET /api/v1/alert-events/{event_id}` & `/api/v1/flow-observations/{observation_id}`)

#### V1 / V2 Separation & Read-Only Scope
- **`/api/v1/alerts` & `/api/v1/alerts/{fact_key}`** remain exclusively for legacy **V1 `AlertFact`** nodes and are unchanged.
- **`GET /api/v1/alert-events/{event_id}`** retrieves a single persisted V2 **Suricata `AlertEvent`** (`source_type = 'suricata'`) and its factual linked `(:AlertEvent)-[:TRIGGERED_RULE]->(:AlertDefinition)` engine metadata.
- **`GET /api/v1/flow-observations/{observation_id}`** retrieves a single persisted V2 **Zeek `FlowObservation`** (`source_type = 'zeek'`).
- Both endpoints execute strictly inside `session.execute_read()` managed read transactions on the shared Neo4j driver, use existing unique constraints (`AlertEvent.event_id`, `FlowObservation.observation_id`), perform zero graph writes/schema DDL/correlation runs, and never expose internal Neo4j `elementId` values.

#### Path, RoutingDomain, Source-Type & Precision Contracts
- **Path ID (`event_id` / `observation_id`):** Must match `^[0-9a-f]{64}$` (invalid values return **HTTP 422**).
- **`routing_domain_id` *(optional query string)*:** When specified, trimmed lowercase normalization applies; blank/whitespace values or values containing `#` return **HTTP 422**. Mismatched domain returns **HTTP 404**. Persisted nodes with missing/malformed `routing_domain_id` fail closed.
- **`source_type` Enforcement:** `AlertEvent` lookups enforce `source_type = 'suricata'` (`Literal["suricata"]`), and `FlowObservation` lookups enforce `source_type = 'zeek'` (`Literal["zeek"]`). Wrong-source nodes never leak across endpoints.
- **Missing or Contradictory Graph Links:** When `:TRIGGERED_RULE` is absent, `engine` is returned as `null` without fabricating rule-definition metadata. Multiple/duplicate `:TRIGGERED_RULE` edges, missing/contradictory `AlertDefinition` properties, or multiple/duplicate/cross-domain/contradictory endpoint links (`:HAS_SOURCE`, `:HAS_DESTINATION`, `:HAS_ORIGINATOR`, `:HAS_RESPONDER`) fail closed with sanitized **HTTP 500**.
- **Exact Decimal & Numeric Safety:**
  - `timestamp_epoch_decimal`, `start_epoch_decimal`, `end_epoch_decimal`, and `duration_decimal` are serialized verbatim as canonical `Decimal` strings (never converted to float).
  - Raw Neo4j nanosecond index integers (`timestamp_epoch_ns`, `start_epoch_ns`, `end_epoch_ns`) are **never** serialized to JSON.
  - `flow_id` is serialized as a canonical unsigned 64-bit decimal string (or `null`).
  - Integer counters (`gid`, `sid`, `rev`, `severity`, `tx_id`, `pcap_cnt`, `orig_bytes`, `resp_bytes`, `orig_ip_bytes`, `resp_ip_bytes`, `orig_pkts`, `resp_pkts`, `missed_bytes`) remain exact JSON integers when `0 <= n <= 9007199254740991` (`2^53 - 1`, JavaScript `Number.MAX_SAFE_INTEGER`) and serialize losslessly as decimal strings when larger.
- **Null Neutrality:** Missing persisted optional fields remain `null` (rendered as `Not recorded` in the UI).
- **Epistemic Boundary & Caveats:**
  - Suricata `src_ip`/`dst_ip` and Zeek `orig`/`resp` endpoints reflect observed packet/flow direction, **not** proof of attacker or victim roles.
  - Suricata `action` records rule/alert metadata only and does **not** prove end-to-end network enforcement.
  - Zeek `end_ts` is a derived last-observed timestamp (`start_epoch + duration`), **not** confirmed TCP session closure.
  - Zeek `conn_state = "SF"` does **not** universally prove benign traffic or successful application activity.
- **HTTP Status Semantics:** `200` (valid matching record), `404` (unknown entity, wrong `routing_domain_id`, or non-matching `source_type`), `422` (invalid SHA-256 ID or blank/`#` `routing_domain_id`), `503` (missing Neo4j driver, `ServiceUnavailable`, or `AuthError` — never masked as `404`), `500` (sanitized internal error or corrupt/contradictory persisted record rejected by strict Pydantic `ConfigDict(strict=True)` validation).
- **Authentication Limitation:** Like the rest of the Phase 4 API, these endpoints trust the local deployment boundary; multi-user authentication/RBAC is out of scope for Phase 4F.1 and required before multi-tenant or untrusted exposure. `routing_domain_id` is a namespace scope filter, not an authentication mechanism.

#### Example Scenario A Requests & Responses (Synthetic `demo_v2` Fixtures)

Suricata `AlertEvent` detail (`GET /api/v1/alert-events/1b13c85e13fe14e06380701d8abe0dfc466d843d90eef1709d6969f39fea2e8d?routing_domain_id=demo-v2-corp`):
```json
{
  "event_id": "1b13c85e13fe14e06380701d8abe0dfc466d843d90eef1709d6969f39fea2e8d",
  "alert_definition_id": "suricata:demo-v2-rules:1:9100001",
  "source_record_id": "corp-eve-demo-01:line:1:7b33a1892796e5e55f3fd79497e3b2e603c06cc778b01ed2f6bdb54a19019e4a",
  "log_source_id": "corp-eve-demo-01",
  "sensor_id": "suricata-demo-01",
  "ruleset_namespace": "demo-v2-rules",
  "routing_domain_id": "demo-v2-corp",
  "source_type": "suricata",
  "source_provenance": "phase4e-corp-eve",
  "engine": "suricata",
  "gid": 1,
  "sid": 9100001,
  "rev": 1,
  "signature": "SYNTHETIC Demo Strong Match TLS Observation",
  "category": "Not Suspicious Traffic",
  "severity": 3,
  "action": "allowed",
  "app_proto": "tls",
  "direction": "to_server",
  "tx_id": 0,
  "pcap_cnt": 11,
  "flow_id": "8810001",
  "src_ip": "192.0.2.10",
  "dst_ip": "198.51.100.20",
  "src_scoped_id": "demo-v2-corp#192.0.2.10",
  "dst_scoped_id": "demo-v2-corp#198.51.100.20",
  "protocol": "TCP",
  "src_port": 54321,
  "dst_port": 443,
  "flow_key": "40e772cb8ffeb90d27357c81784f78cba88b2410e431be11029f30be6e0c16a6",
  "community_id": "1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=",
  "timestamp_source": "2026-11-23T10:00:02.123456789123+0000",
  "timestamp_epoch_decimal": "1795428002.123456789123"
}
```

Zeek `FlowObservation` detail (`GET /api/v1/flow-observations/b0e9ea368ed1cbbab586e61e755a6a3bbf2bfa2403c67b8bc153650c36e3d3b8?routing_domain_id=demo-v2-corp`):
```json
{
  "observation_id": "b0e9ea368ed1cbbab586e61e755a6a3bbf2bfa2403c67b8bc153650c36e3d3b8",
  "flow_key": "40e772cb8ffeb90d27357c81784f78cba88b2410e431be11029f30be6e0c16a6",
  "zeek_uid": "CDemoCorpStrong01",
  "routing_domain_id": "demo-v2-corp",
  "sensor_id": "zeek-demo-01",
  "source_type": "zeek",
  "source_provenance": "phase4e-corp-zeek",
  "community_id": "1:g8RTrAfW0W5D3mT1i4M4X+Atwmw=",
  "src_ip": "192.0.2.10",
  "dst_ip": "198.51.100.20",
  "src_scoped_id": "demo-v2-corp#192.0.2.10",
  "dst_scoped_id": "demo-v2-corp#198.51.100.20",
  "protocol": "TCP",
  "src_port": 54321,
  "dst_port": 443,
  "start_ts": "1795428000.123456789",
  "end_ts": "1795428010.123456789",
  "start_epoch_decimal": "1795428000.123456789",
  "end_epoch_decimal": "1795428010.123456789",
  "duration_decimal": "10",
  "orig_bytes": 640,
  "resp_bytes": 2400,
  "orig_ip_bytes": 928,
  "resp_ip_bytes": 2736,
  "orig_pkts": 7,
  "resp_pkts": 8,
  "missed_bytes": 0,
  "service": "ssl",
  "conn_state": "SF",
  "history": "ShADadFf",
  "local_orig": true,
  "local_resp": false
}
```

---

### 8. V2 Suricata AlertEvent Triage Listing (`GET /api/v1/alert-events`)

#### V1 / V2 Separation & Independent Investigation Scope
- **`GET /api/v1/alerts`** remains exclusively for legacy **V1 `AlertFact`** nodes and is unchanged.
- **`GET /api/v1/alert-events`** lists persisted discrete **V2 Suricata `AlertEvent`** (`source_type = 'suricata'`) occurrences regardless of whether a persisted `(:AlertEvent)-[:CORRELATED_WITH]->(:FlowObservation)` relationship exists.
- Static route `/api/v1/alert-events` is registered before dynamic `/api/v1/alert-events/{event_id}`.
- Executes strictly inside `session.execute_read()` on the shared Neo4j driver with zero graph writes, zero correlation recalculation, no raw event payloads, and no Neo4j `elementId` or `timestamp_epoch_ns` JSON exposure.

#### Query Parameters & Validation
- `routing_domain_id` *(optional string)*: Trimmed lowercase normalization; explicit blank/whitespace strings or `#` return **HTTP 422**. Omitted returns across configured domains inside the trusted/local boundary (`routing_domain_id` is not an authentication mechanism).
- `severity` *(optional int `0..9223372036854775807`)*: Exact recorded Suricata severity integer (not a universal risk score). Invalid/negative/overflow values return **HTTP 422**.
- `sid` *(optional int `0..9223372036854775807`)*: Exact Suricata signature ID match. Invalid values return **HTTP 422**.
- `sensor_id` *(optional string)*: Exact match after trimmed lowercase normalization; explicit blank/whitespace returns **HTTP 422**.
- `start_epoch_ns`, `end_epoch_ns` *(optional signed int64 `[-9223372036854775808, 9223372036854775807]`)*: Inclusive bounds on `ae.timestamp_epoch_ns`. When neither is supplied, `AlertEvent` records with `timestamp_epoch_ns IS NULL` (e.g., timezone-naive timestamps) **are included**. When either time bound is active, events with `timestamp_epoch_ns IS NULL` **are excluded**. Reversed bounds (`start_epoch_ns > end_epoch_ns`) or out-of-range values return **HTTP 422**.
- `limit` *(int `1..200`, default `50`)* and `offset` *(int `0..9223372036854775807`, default `0`)*: Bounded server-side pagination with int64 overflow short-circuiting.

#### Ordering, Precision, Integrity & Persisted-Link Semantics
- **Deterministic Ordering:** `timestamp_epoch_ns` ascending with `NULL` values ordered last (`NULLS LAST`), breaking ties deterministically by `event_id` ascending.
- **Response Envelope (`SafePaginatedResponse[AlertEventTriageItemResponse]`):** `items`, `total`, `limit`, `offset`. Counts (`total`, `offset`, `sid`, `severity`) preserve exact JSON numbers up to `9007199254740991` (`2^53 - 1`) and lossless decimal strings above that threshold. `timestamp_epoch_decimal` preserves exact fixed-point strings verbatim (`null` when timezone-naive).
- **Compact Projection Integrity:** Each returned page row verifies zero-traversal `AlertEvent` property self-consistency (valid `routing_domain_id`, matching IPv4/IPv6 address family, consistent `src_scoped_id`/`dst_scoped_id`, `timestamp_epoch_ns` agreement with `timestamp_epoch_decimal`, and unique `event_id` on page) and fails closed with sanitized **HTTP 500** on contradictory persisted node properties. Full graph-link integrity checks on `:HAS_SOURCE`, `:HAS_DESTINATION`, and `:TRIGGERED_RULE` remain enforced on `GET /api/v1/alert-events/{event_id}` to avoid per-row link traversals on paginated triage listings.
- **`has_persisted_correlation` *(boolean)*:** Computed per page row (after `SKIP`/`LIMIT`) via domain-scoped `EXISTS { MATCH (ae)-[r:CORRELATED_WITH]->(fo:FlowObservation) WHERE fo.source_type = 'zeek' AND fo.routing_domain_id = ae.routing_domain_id AND (r.routing_domain_id IS NULL OR r.routing_domain_id = ae.routing_domain_id) }` without multiplying result rows or leaking cross-domain edges.
  - `true` means at least one in-domain persisted `CORRELATED_WITH` relationship to a Zeek `FlowObservation` exists in Neo4j (including `verified`, `unverified_incomplete`, or potentially stale edges — it is **not** proof of a currently verified match; inspect `GET /api/v1/correlations/alert-flows/{event_id}` for `verification_status`).
  - `false` means **only** that no matching in-domain persisted relationship is recorded — it does **not** prove `REJECTED`, `AMBIGUOUS`, `INSUFFICIENT`, benign traffic, or lack of evaluation.
- **HTTP Status Semantics:** `200` (including empty filtered sets `items: [], total: 0` — never `404` for empty lists), `405` (unsupported mutation methods), `422` (invalid query filters/bounds/pagination), `503` (unavailable Neo4j driver/database), `500` (sanitized internal error or corrupt/contradictory persisted node properties rejected by repository checks or strict Pydantic `ConfigDict(strict=True, extra="forbid")` validation).
- **Concurrency & Auth Limitations:** Count and page queries execute inside one `execute_read` transaction under Neo4j Read Committed isolation, which does not guarantee multi-query snapshot consistency under concurrent ingestion writes. Multi-user authentication/RBAC remain out of scope; this API is intended for trusted local/engineering evaluation deployments and is not production-hardened.

#### Example Triage Listing Response (`GET /api/v1/alert-events?routing_domain_id=demo-v2-corp&severity=2&sid=9100002`)
```json
{
  "items": [
    {
      "event_id": "449acc546fc3ac23895d9886b046cde921411f02fdef3db57fc27d404b06eec4",
      "routing_domain_id": "demo-v2-corp",
      "source_type": "suricata",
      "sensor_id": "suricata-demo-01",
      "sid": 9100002,
      "signature": "SYNTHETIC Demo Ambiguous Dual Flow Probe",
      "severity": 2,
      "category": "Potentially Bad Traffic",
      "src_ip": "192.0.2.30",
      "dst_ip": "198.51.100.40",
      "src_port": 55000,
      "dst_port": 8080,
      "protocol": "TCP",
      "timestamp_source": "2026-11-23T10:01:05.000000+0000",
      "timestamp_epoch_decimal": "1795428065",
      "has_persisted_correlation": false
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

---

### 9. V2 Zeek FlowObservation Triage Listing (`GET /api/v1/flow-observations`)

#### V1 / V2 Separation & Independent Flow Investigation Scope
- **`GET /api/v1/network/communications`** remains exclusively for legacy **V1 `COMMUNICATED_TO`** aggregated host-pair edges and is unchanged.
- **`GET /api/v1/flow-observations`** lists persisted discrete **V2 Zeek `FlowObservation`** (`source_type = 'zeek'`) records regardless of whether a persisted `(:AlertEvent)-[:CORRELATED_WITH]->(:FlowObservation)` relationship exists.
- Static route `/api/v1/flow-observations` is registered before dynamic `/api/v1/flow-observations/{observation_id}`.
- Executes strictly inside `session.execute_read()` on the shared Neo4j driver with zero graph writes, zero schema migrations, zero correlation recalculation, no raw Zeek payload blobs, and no Neo4j `elementId`, `start_epoch_ns`, `end_epoch_ns`, or `timestamp_epoch_ns` JSON exposure.

#### Query Parameters & Validation
- `routing_domain_id` *(optional string)*: Trimmed lowercase normalization; explicit blank/whitespace strings or `#` return **HTTP 422**. Omitted returns across configured domains inside the trusted/local boundary (`routing_domain_id` is not an authentication mechanism).
- `sensor_id` *(optional string)*: Exact match after trimmed lowercase normalization; explicit blank/whitespace returns **HTTP 422**.
- `community_id` *(optional string)*: Trimmed, case-sensitive exact match on persisted `fo.community_id`; explicit blank/whitespace strings return **HTTP 422**.
- `src_ip` *(optional string)*: Trimmed canonical IPv4/IPv6 filter on Zeek **originator** (`src_ip`) **strictly directional** (does **not** perform bidirectional matching). Invalid, blank, or IPv6 zone/scope-identifier (`%`) literals return **HTTP 422**.
- `dst_ip` *(optional string)*: Trimmed canonical IPv4/IPv6 filter on Zeek **responder** (`dst_ip`) **strictly directional** (does **not** perform bidirectional matching). Invalid, blank, or IPv6 zone/scope-identifier (`%`) literals return **HTTP 422**.
- `protocol` *(optional string)*: Exact transport protocol filter normalized to trimmed uppercase (`fo.protocol = $protocol`); explicit blank/whitespace strings return **HTTP 422**.
- `start_epoch_ns`, `end_epoch_ns` *(optional signed int64 `[-9223372036854775808, 9223372036854775807]`)*: Inclusive bounds on `fo.start_epoch_ns`. When neither is supplied, `FlowObservation` records with `start_epoch_ns IS NULL` **are included**. When either time bound is active, observations with `start_epoch_ns IS NULL` **are excluded**. Reversed bounds (`start_epoch_ns > end_epoch_ns`) or out-of-range values return **HTTP 422**.
- `limit` *(int `1..200`, default `50`)* and `offset` *(int `0..9223372036854775807`, default `0`)*: Bounded server-side pagination with int64 overflow short-circuiting.

#### Ordering, Precision, Integrity & Persisted-Link Semantics
- **Deterministic Ordering:** `start_epoch_ns` ascending with `NULL` values ordered last (`NULLS LAST`), breaking ties deterministically by `observation_id` ascending.
- **Response Envelope (`SafePaginatedResponse[FlowObservationTriageItemResponse]`):** `items`, `total`, `limit`, `offset`. Counts (`total`, `offset`) preserve exact JSON numbers up to `9007199254740991` (`2^53 - 1`) and lossless decimal strings above that threshold. `start_epoch_decimal` and `duration_decimal` preserve exact fixed-point decimal strings verbatim.
- **Fail-Closed Integrity Checks:** Each returned page row validates `source_type == 'zeek'`, strict `['FlowObservation']` / `['IPAddress']` node labels, canonical IPv4/IPv6 matching family consistency (rejecting `%` scope IDs), consistent `src_scoped_id` / `dst_scoped_id`, required post-pagination `HAS_ORIGINATOR` / `HAS_RESPONDER` `IPAddress` endpoint existence and directionality, `start_epoch_ns` / `start_epoch_decimal` & `end_epoch_ns` / `end_epoch_decimal` consistency (`end_epoch_decimal >= start_epoch_decimal`), trimmed `end_ts` / `source_provenance` metadata, absence of reversed / non-`AlertEvent` / contradictory-domain / corrupt-status `CORRELATED_WITH` edges, and global `observation_id` uniqueness — failing closed with sanitized **HTTP 500** on corrupt or contradictory persisted graph state. Full volume metrics (`orig_bytes`, `resp_bytes`, `orig_ip_bytes`, `resp_ip_bytes`, `history`, etc.) remain on `GET /api/v1/flow-observations/{observation_id}`.
- **`has_persisted_correlation` *(boolean)*:** Computed post-pagination (`SKIP`/`LIMIT`) via domain-scoped `EXISTS { MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo) WHERE ae.source_type = 'suricata' AND ae.routing_domain_id = fo.routing_domain_id AND (r.routing_domain_id IS NULL OR r.routing_domain_id = fo.routing_domain_id) AND (r.verification_status IS NULL OR r.verification_status IN ['verified', 'unverified_incomplete']) }` without inflating page row counts or leaking cross-domain edges.
  - `true` means at least one in-domain persisted `CORRELATED_WITH` relationship from a Suricata `AlertEvent` exists in Neo4j (including `verified` and `unverified_incomplete` links — not proof of a currently verified match; inspect `GET /api/v1/correlations/alert-flows?observation_id={observation_id}` for link details).
  - `false` means **only** that no matching in-domain persisted relationship is recorded — it does **not** prove `REJECTED`, `AMBIGUOUS`, `INSUFFICIENT`, benign traffic, or lack of evaluation.
- **HTTP Status Semantics:** `200` (including empty filtered sets `items: [], total: 0`), `405` (non-GET methods), `422` (invalid query parameters), `503` (unavailable Neo4j driver/database), `500` (sanitized internal error or strict Pydantic/repository integrity violation). Note: count and page queries execute inside one `execute_read` transaction under Neo4j Read Committed isolation.

#### Example Triage Listing Response (`GET /api/v1/flow-observations?routing_domain_id=demo-v2-corp&src_ip=203.0.113.70`)
```json
{
  "items": [
    {
      "observation_id": "2c8d...",
      "routing_domain_id": "demo-v2-corp",
      "source_type": "zeek",
      "sensor_id": "zeek-demo-01",
      "zeek_uid": "CDemoCorpOnlyFlow01",
      "community_id": "1:...",
      "src_ip": "203.0.113.70",
      "dst_ip": "203.0.113.80",
      "src_port": 57000,
      "dst_port": 8443,
      "protocol": "TCP",
      "start_ts": "1795428180",
      "start_epoch_decimal": "1795428180",
      "duration_decimal": "20",
      "service": "ssl",
      "conn_state": "SF",
      "has_persisted_correlation": false
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

---

### 10. V2 Alert-Centered Investigation Graph (`GET /api/v1/graph/v2/alert-events/{event_id}`)

#### V1 / V2 Separation & Strictly Bounded Graph Scope
- **V1 graph endpoints** (`GET /api/v1/graph/neighborhood/{address}` and `/api/v1/graph/path`) remain strictly unchanged for legacy **V1 `IPAddress` / `Layer2Identifier` / `COMMUNICATED_TO`** graphs.
- **`GET /api/v1/graph/v2/alert-events/{event_id}`** returns a strictly bounded, read-only investigation subgraph centered on a single persisted **Suricata `AlertEvent`** (`source_type = 'suricata'`).
- **Included Elements Only:**
  - Centered `AlertEvent` (`id: "alert:{event_id}"`, `is_center: true`)
  - Its persisted `HAS_SOURCE` and `HAS_DESTINATION` `IPAddress` endpoints (`id: "ip:{scoped_id}"`)
  - Optional persisted `TRIGGERED_RULE` `AlertDefinition` context (`id: "rule:{definition_id}"`) when stored
  - Bounded within-domain persisted `CORRELATED_WITH` edges to Zeek `FlowObservation` nodes (`id: "flow:{observation_id}"`, `source_type = 'zeek'`) and those flows' persisted `HAS_ORIGINATOR` / `HAS_RESPONDER` `IPAddress` endpoints
- **Non-Expansion Boundary:** Does **not** traverse outward through shared `IPAddress` nodes to unrelated alerts or uncorrelated flows, and never invents correlations from Community ID equality, matching IP addresses, shared ports, or temporal proximity.
- **Read-Only Guarantees:** Executes inside one `session.execute_read()` managed read transaction with parameterized Cypher only; performs zero Neo4j writes, zero schema migrations, zero correlation recalculations, and never exposes internal Neo4j `elementId` or raw `*_epoch_ns` properties.

#### Path, Query Parameters & Truncation Semantics
- **`event_id` *(path, required)*:** Must match `^[0-9a-f]{64}$` (invalid values return **HTTP 422**).
- **`routing_domain_id` *(query, optional)*:** Trimmed lowercase normalization; explicit blank/whitespace strings or `#` return **HTTP 422**. Mismatched domain returns **HTTP 404**. `routing_domain_id` is a namespace scope filter, **not** authentication or multi-tenant RBAC.
- **`include_unverified` *(query boolean, default `false`)*:**
  - Default `false` returns only `verification_status = "verified"` persisted `CORRELATED_WITH` edges (legacy edges lacking `verification_status` coalesce to `"verified"`).
  - Explicit `include_unverified=true` also includes persisted `"unverified_incomplete"` relationships labeled truthfully.
  - `hidden_unverified_correlations` reports the exact count of in-domain persisted `unverified_incomplete` edges omitted when `include_unverified=false` (always `0` when `include_unverified=true`).
- **`max_correlations` *(query int `1..50`, default `25`)*:** Upper bound on returned `CORRELATED_WITH` relationships. Fetches `max_correlations + 1` rows deterministically across all persisted correlation properties so `has_more_correlations`, `returned_correlations`, and `total_matching_correlations` signal truncation truthfully whenever additional persisted edges exist. On an unchanged dataset, `total_matching_correlations` is the exact database count; under concurrent Neo4j Read Committed writes between count and fetch statements, when `fetch_limit` is not reached `total_matching_correlations` equals `returned_correlations` (`has_more_correlations: false`, preventing false truncation under concurrent deletions), and when `fetch_limit` detects additional rows `total_matching_correlations` is at least `returned_correlations + 1` (`has_more_correlations: true`, acting as a consistent count/lower bound under concurrent insertions).

#### Response Schema (`V2AlertInvestigationGraphResponse`), Integrity & Precision
- **Envelope:** `center_event_id`, `center_node_id`, `routing_domain_id`, `include_unverified`, `max_correlations`, `returned_correlations`, `total_matching_correlations`, `hidden_unverified_correlations`, `has_more_correlations`, `nodes`, `edges`.
- **Stable Application IDs & Parallel Edges:** Node IDs (`alert:{event_id}`, `flow:{observation_id}`, `ip:{scoped_id}`, `rule:{definition_id}`) deduplicate safely; structural edges use deterministic role IDs (`has_source:...`, `has_destination:...`, `triggered_rule:...`, `has_originator:...`, `has_responder:...`) strictly validated for source/target node types, directions, and endpoint/SID agreement with zero orphan nodes; `CORRELATED_WITH` edges use occurrence-indexed IDs (`corr:{event_id}|{observation_id}|{digest}|{idx}`) so duplicate parallel edges are never collapsed and Neo4j `elementId` is never leaked.
- **Unlinked AlertEvent Behavior:** When no in-domain persisted `CORRELATED_WITH` edge matches (e.g., Scenario B or hidden unverified links), returns **HTTP 200** with `returned_correlations: 0`, zero `FlowObservation` nodes, zero invented edges, and actual stored endpoint/`AlertDefinition` context.
- **Stored Verification & Fail-Closed Integrity:** Duplicate `AlertEvent` identities, contradictory duplicate `observation_id`/`IPAddress` nodes, unknown/corrupt `verification_status` values, cross-domain/duplicate/contradictory structural endpoints, contradictory `AlertDefinition` links, float/non-finite `temporal_delta_decimal`, or inconsistent `*_epoch_ns` vs `*_epoch_decimal` fail closed with sanitized **HTTP 500**. `verified` and `unverified_incomplete` represent the last stored evaluation state only—never live real-time validation or confidence scores.
- **Lossless Numerics & Decimals:** Exact Decimal strings (`timestamp_epoch_decimal`, `start_epoch_decimal`, `duration_decimal`, `temporal_delta_decimal`) are preserved verbatim; integers (`sid`, `severity`, `gid`, correlation counts) serialize losslessly as strings above `2^53 - 1`.
- **HTTP Status Codes:** `200`, `404` (AlertEvent absent or outside `routing_domain_id`), `405` (non-GET methods), `422` (validation failure), `503` (Neo4j unavailable/auth error), `500` (sanitized internal/integrity error). Note: under Neo4j Read Committed isolation, concurrent writes between statements inside `execute_read` can observe Read Committed skew.

---

## Ambiguity Resolution & Error Handling (HTTP 409 Conflict)

In multi-tenant or segmented environments, multiple endpoints may share the same IP address across different routing domains (e.g., `corp#10.0.0.5` vs `branch#10.0.0.5`).

The query resolution engine follows four deterministic rules:
1. **Explicit Scoped ID:** If `scoped_id` is supplied, matches exact scoped identity.
2. **Explicit Domain + Address:** If `domain` and `address` are supplied, resolves deterministically to `{domain}#{canonical_address}`.
3. **Single Unambiguous Match:** If only `address` is supplied and exactly one IP node exists across all routing domains, it is returned seamlessly (100% backward compatible for single-domain setups).
4. **Multiple Matches Across Domains:** If only `address` is supplied and matching nodes exist in multiple domains, the API aborts the query and responds with **HTTP 409 Conflict**:

```json
{
  "detail": {
    "code": "AMBIGUOUS_ENDPOINT",
    "message": "Multiple IP endpoints match '10.0.0.5' across domains: 'branch', 'corp'. Specify 'domain' or query by scoped_id.",
    "address": "10.0.0.5",
    "matching_domains": [
      "branch",
      "corp"
    ]
  }
}
```
To resolve this error, client applications or API callers must append `?domain=<target_domain>` to the request URL.

---

## CORS Configuration & Origin Validation (Phase 5D.1A)

Cross-Origin Resource Sharing (CORS) is **disabled by default** when `CORS_ORIGINS` is unset or whitespace-only, preserving Vite dev-proxy and same-origin deployments without mounting `CORSMiddleware`.

### Environment Variables

| Variable | Default | Accepted Values | Notes |
|---|---|---|---|
| `CORS_ORIGINS` | *(empty / disabled)* | Comma-separated explicit `http://` or `https://` origins (`scheme://host[:port]`) | Normalized to browser `Origin` serialization (lowercase scheme/host, canonical RFC 5952 IPv6, default ports `:80`/`:443` stripped, order-preserving deduplication). |
| `CORS_ALLOW_CREDENTIALS` | `false` | Strict case-insensitive boolean: `true`, `1`, `yes`, `false`, `0`, `no` (or unset/blank -> `false`) | Requires a non-empty validated `CORS_ORIGINS` allowlist; enabling credentials with empty `CORS_ORIGINS` fails startup closed. |
| `DATA_IMPORT_TRUSTED_ORIGINS` | *(empty)* | Comma-separated explicit `http://` or `https://` origins (same strict validation as `CORS_ORIGINS`) | Optional allowlist for same-origin reverse-proxy deployments (e.g. TLS-terminating nginx/Caddy) authorizing `POST /api/v1/import` and `POST /api/v1/import/validate` without mounting `CORSMiddleware` and without trusting arbitrary `Host` or `X-Forwarded-*` headers. |

### Strict Validation & Fail-Closed Startup Rules
- **Rejected inputs** (fail startup with `EnvironmentError`, without echoing secrets or raw userinfo):
  - Wildcards (`*`, mixed `*` with explicit origins, subdomain wildcards like `https://*.example.com`)
  - Literal `"null"` origin
  - Empty comma-separated elements (leading, trailing, or consecutive commas)
  - Embedded credentials/userinfo (`user:pass@host`)
  - Paths (including trailing `/`), query strings (`?`), fragments (`#`), backslashes (`\`), percent-encoding (`%`), or IPv6 zone/scope identifiers (`%eth0`)
  - Missing/malformed hostnames, malformed/out-of-range/leading-zero ports, malformed IPv6 literals, or ambiguous numeric/hex/octal IPv4 shorthands (`127.1`, `2130706433`, `0x`, `127.0x`, `0x7f000001`, `0177.0.0.1`)
  - Control characters or embedded whitespace inside origins
  - Raw non-ASCII Unicode hostnames (operators must configure canonical lowercase NFC ASCII punycode `xn--...` labels validated via IDNA 2008 / UTS #46-compatible punycode round-trip; invalid, uppercase-decoded, or non-canonical punycode labels are rejected)
- **Defense in Depth:** `create_app()` re-validates the resolved origin lists at the application boundary and refuses wildcard origins even if configuration helpers are mocked or bypassed.
- **Security Boundary Honesty:** CORS controls browser cross-origin response visibility only. It is **not** authentication, RBAC, authorization, or full CSRF protection. `POST /api/v1/import` and `POST /api/v1/import/validate` additionally enforce server-side browser-origin and Fetch Metadata validation (see [IMPORT_SECURITY.md](IMPORT_SECURITY.md)).

---

## Neo4j Timeouts, Retries & Error Mapping (Phase 5D.1A)

### Timeout & Retry Configuration

All timeout environment variables accept strict unsigned finite decimals (`^[0-9]+(?:\.[0-9]+)?$`) within `[0.001, 86400]` seconds (1 ms to 24 hours). Invalid values—including empty strings, `0`, negative numbers, `NaN`, `Infinity`, scientific notation, underscores, sub-millisecond values `< 0.001` (which could round to `0 ms` and disable Neo4j server-side timeouts), and `NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC < NEO4J_CONNECTION_TIMEOUT_SEC`—fail closed at startup without silent clamping.

| Variable | API Profile Default | CLI / Batch Profile Default | Scope |
|---|---|---|---|
| `NEO4J_CONNECTION_TIMEOUT_SEC` | `5` | `5` | Driver TCP/Bolt connection establishment (`connection_timeout`) |
| `NEO4J_CONNECTION_ACQUISITION_TIMEOUT_SEC` | `10` | `10` | Driver pool connection acquisition (`connection_acquisition_timeout`) |
| `NEO4J_READ_QUERY_TIMEOUT_SEC` | `15` | `15` | Managed read transactions (`unit_of_work(timeout=...)`) across V1/V2 read repositories, dry-run correlation, and read-only schema preflight |
| `NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC` | `60` | `60` | Managed write transactions (`unit_of_work(timeout=...)`) across ingestion batches, correlation reconciliation writes, and single-transaction atomic workspace replacement |
| `NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC` | `10` | `30` | Bounded driver managed-transaction retry window (`max_transaction_retry_time`); explicit env var overrides profile default |

- **Scope Boundary & Timing Semantics:**
  - Interactive transaction timeouts (`unit_of_work(timeout=...)`) are server-side Neo4j per-transaction execution limits, **not** hard end-to-end HTTP request deadlines.
  - `NEO4J_MAX_TRANSACTION_RETRY_TIME_SEC` is checked by the Neo4j Python driver *between* retryable failure attempts (such as `TransientError`, `ServiceUnavailable`, or `SessionExpired`), **not** as a preemptive wall-clock interrupt of an already-running attempt. `TransactionTimedOut*` (`ClientError`) and `IncompleteCommit` are **not** retryable by the driver.
  - Client HTTP disconnection does not necessarily cancel an in-flight synchronous Neo4j query in the FastAPI worker thread.
  - Interactive transaction timeouts are intentionally **not** applied to schema DDL or migration maintenance operations (`ensure_schema`, `migrate_ip_identity_to_scoped`), which are governed by driver connection/acquisition timeouts and Neo4j server settings. Readiness connectivity probes (`driver.verify_connectivity()`) are governed by driver connection and acquisition timeouts.
- **Public Config Contract Preserved:** `get_neo4j_config()` and `get_optional_neo4j_config()` preserve their exact 3-key dictionary (`uri`, `username`, `password`). Timeout settings are exposed via `get_neo4j_timeout_config(profile="api"|"cli")` and `get_neo4j_driver_kwargs(...)`.

### Sanitized Neo4j 5.x HTTP Error Semantics

| HTTP Status | Response `detail` | Trigger Conditions |
|---|---|---|
| `504 Gateway Timeout` | `"Database query timed out"` | Neo4j 5.x `ClientError` with code `Neo.ClientError.Transaction.TransactionTimedOut` or `Neo.ClientError.Transaction.TransactionTimedOutClientConfiguration`. |
| `503 Service Unavailable` | `"Database service temporarily busy or unavailable"` | `TransientError`, `SessionExpired`, `Neo.ClientError.Transaction.LockClientStopped` (driver-rewritten when a lock-waiting transaction is terminated by timeout or shutdown), or Neo4j 5.x pool acquisition timeout (bare `ClientError` with `code=None`, `classification=None`, matching the exact driver pool acquisition timeout message). |
| `503 Service Unavailable` | `"Database authentication failure"` | `AuthError`. |
| `503 Service Unavailable` | `"Database service unavailable"` | `ConnectionError`, `ServiceUnavailable`, or `IncompleteCommit` (note: on `IncompleteCommit`, the server logs commit uncertainty without claiming rollback or commit; verify database state before retrying destructive imports). |
| `500 Internal Server Error` | `"Internal server error"` | Unrelated `ClientError` (e.g. Cypher syntax/constraint errors — never misclassified as `504` or `503`), `DatabaseError`, and unhandled exceptions. No raw Cypher, Bolt URIs, credentials, or stack traces are exposed. |

---

## Frontend Request Deadlines & Error Handling (Phase 5D.1B)

- **Build-Time Frontend Timeout Variables:**
  - `VITE_API_TIMEOUT_MS` (default: `30000` ms) governs standard interactive reads (`GET` endpoints including `/health`, `/ready`, and `/api/v1/import/status`).
  - `VITE_IMPORT_TIMEOUT_MS` (default: `120000` ms) governs multipart upload endpoints (`POST /api/v1/import/validate` and `POST /api/v1/import`).
  - Accepted format: strict base-10 positive integer milliseconds in `[100, 3600000]`. Vite statically inlines `VITE_*` values at build/dev startup without build-time validation; invalid, empty, zero, negative, float, scientific-notation, or overflow values throw `ApiConfigError` fail-fast at browser module initialization (`frontend/src/api/client.ts`) rather than silently disabling deadlines. Never store backend secrets in `VITE_*` variables.
- **Client vs. Server Timeout Boundaries:** Client deadlines cover waiting for response headers and reading response bodies (synchronous `JSON.parse()` cannot be preempted by a JS timer). A client timeout or `AbortController` cancellation stops browser waiting only and does **not** guarantee cancellation or rollback of a synchronous FastAPI/Neo4j transaction, nor does a proxy `HTTP 504` or generic `HTTP 503` prove rollback of a destructive import.
- **No Automatic Frontend Retries:** Interactive read views rely on explicit user-triggered Retry/Refresh actions (no automatic HTTP retry storms), periodic health checks do not overlap while in flight, and destructive `POST /api/v1/import` calls are never auto-retried and enforce explicit uncertain-outcome verification before resubmission (see [IMPORT_SECURITY.md](IMPORT_SECURITY.md) and [frontend/README.md](../frontend/README.md)).
