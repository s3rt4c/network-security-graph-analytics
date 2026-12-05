[← Back to README](../README.md)

# Browser Data Import & Security Model

This document outlines the browser data import workflow, architecture, security boundaries, and operational safeguards implemented in the application.

---

## Operational Model

The browser data import workflow enables users to upload custom network traffic TSVs and Snort/IDS alert JSON files directly through the web UI to populate the active Neo4j analysis workspace.

### Key Operational Characteristics:
- **Single Active Workspace:** The application operates on a single active analysis workspace. Importing a new dataset atomically replaces the current graph data across **both** legacy V1 and V2 entities (`:IPAddress`, `:Layer2Identifier`, `:AlertFact`, `:RoutingDomain`, `:FlowObservation`, `:AlertEvent`, `:AlertDefinition`, and `:CORRELATED_WITH` relationships).
- **Disabled by Default:** Browser mutation endpoints are disabled by default (`DATA_IMPORT_ENABLED=false`). They must be explicitly enabled via environment configuration.
- **Stateless Validation Pre-Flight:** Uploads can be pre-validated (`POST /api/v1/import/validate`) to inspect diagnostics, format detection, and parse statistics before executing database mutations.
- **Atomic Replacement & Rollback:** Graph data replacement (`POST /api/v1/import`) runs inside a single managed write transaction (`session.execute_write` bounded by `NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC`). If ingestion fails or exceeds the server-side transaction timeout before commit, Neo4j rolls back the transaction, preserving previous graph state, and releases `_IMPORT_MUTATION_LOCK`.
- **Commit-Uncertainty Caveat (`IncompleteCommit`) & Frontend Uncertainty Handling:** If the Bolt connection drops *after* commit submission and the Neo4j driver raises `IncompleteCommit`, the commit may have succeeded or rolled back on the server. The driver does **not** retry `IncompleteCommit`, and the API logs commit uncertainty server-side and returns HTTP `503` (`"Database service unavailable"`) without claiming either definite rollback or definite commit. Likewise, a browser-side import timeout (`VITE_IMPORT_TIMEOUT_MS`, default `120000` ms), network/body disconnect, navigation away during an in-flight import, upstream proxy `HTTP 504`, unexpected `5xx`, unrecognized/non-contract `4xx` proxy responses, or malformed `200` response cannot prove whether Neo4j committed or rolled back. **Never blindly auto-retry destructive imports:** application-level import operation ownership (`App.tsx` + `ImportDataPage.tsx`) blocks concurrent submissions while a browser import request remains in flight across view navigation, enters an explicit `"Import outcome unknown."` state, disables automatic and one-click retries, provides read-only workspace inspection (`GET /api/v1/network/analytics/summary`, `GET /api/v1/alerts`, `GET /api/v1/alert-events`, `GET /api/v1/flow-observations` — noting that a read snapshot does **not** prove commit/rollback status), and requires explicit operator acknowledgement (only after any observable client request settles) plus fresh destructive confirmation before another import attempt. Uncertainty visibility persists across in-app view navigation and accidental same-tab page reloads via a minimal, strictly validated `sessionStorage` marker (`nsga.uncertainImport.v1`) storing only schema version, enum status/error kind, integer HTTP status, ISO timestamp, and boolean dataset flags (never uploaded files, filenames, credentials, telemetry, graph data, or raw exception strings); it degrades safely when storage is unavailable, does **not** persist across multiple tabs, new windows, or browser sessions, does **not** act as a distributed server-side import lock, and absence of a marker never proves server-side completion.
- **UI Confirmation Is Client-Side Only:** The destructive replacement acknowledgement checkbox in the React UI (`ImportDataPage.tsx`) is an operator UX safeguard only and is **not** enforced as a server-side security control.
- **Concurrency Locking:** An in-process `threading.Lock` ensures that only one import request can execute at a time per FastAPI worker process (returning `409 Conflict` on concurrent attempts).
- **Immediate File Cleanup:** Uploaded temporary files on disk are unlinked in `finally` blocks immediately after validation or ingestion.

---

## Security Boundaries & Considerations

### 1. Trusted / Local Environment Use Only
The browser data import endpoints do **not** implement user authentication, access control lists, or session management. Browser data import is designed strictly for local development, demo environments, or trusted internal network deployments.

### 2. Server-Side Browser Origin Validation & Residual Limitations
Configured `CORS_ORIGINS` and `CORS_ALLOW_CREDENTIALS` in `.env` govern browser cross-origin response visibility only. Because `POST /api/v1/import` and `POST /api/v1/import/validate` accept `multipart/form-data` (a CORS-safelisted simple request that browsers send without a preflight `OPTIONS` request), CORS headers alone cannot stop untrusted cross-origin browser pages from reaching the route handler.

To prevent untrusted browser origins from triggering workspace replacement or upload parsing when `DATA_IMPORT_ENABLED=true`, both `POST /api/v1/import` and `POST /api/v1/import/validate` enforce a narrow server-side origin and Fetch Metadata guard (`require_import_enabled_and_trusted_origin`) **before** repository acquisition, file spooling, parsing, lock acquisition, or Neo4j writes:

- **Rejected with HTTP `403` (zero repository writes, zero temp-file spooling):**
  - Any request when `DATA_IMPORT_ENABLED=false` (default).
  - Any disallowed browser `Origin` (including `multipart/form-data` simple requests from untrusted sites).
  - Literal `Origin: null` (sandboxed iframes, `data:`, `file://`, cross-origin redirects), malformed `Origin` values, and duplicate `Origin`/`Host`/`Sec-Fetch-Site`/`Referer` headers.
  - Spoofed `Host` headers (verified against the ASGI server binding rather than trusting arbitrary `Host` or `X-Forwarded-*` headers).
  - Contradictory metadata (for example `Origin` mismatched with `Referer`, `Sec-Fetch-Site: cross-site`/`same-site` on a same-origin or `DATA_IMPORT_TRUSTED_ORIGINS` request, `Sec-Fetch-Site: none`, or missing `Origin` paired with hostile/incomplete `Sec-Fetch-*` or untrusted `Referer`).
- **Allowed browser origins when `DATA_IMPORT_ENABLED=true`:**
  1. **Direct verified same-origin requests** matching the backend ASGI server binding and verified `Host` header (with absent or `same-origin` `Sec-Fetch-Site`).
  2. **Explicitly configured `CORS_ORIGINS`** (validated at startup; supports cross-origin browser clients such as separate-port Vite deployments).
  3. **Explicitly configured `DATA_IMPORT_TRUSTED_ORIGINS`** (validated at startup with the same strict parser as `CORS_ORIGINS`; supports same-origin reverse-proxy deployments such as TLS-terminating nginx/Caddy without mounting `CORSMiddleware` and without trusting `X-Forwarded-*`, requiring absent or `same-origin` `Sec-Fetch-Site`).
  4. **Default local Vite dev proxy (`http://localhost:5173`, `http://127.0.0.1:5173`, `http://[::1]:5173`)** strictly when the backend runs on HTTP loopback/wildcard with a verified `Host`, `Sec-Fetch-Site: same-origin` is present, and neither `CORS_ORIGINS` nor `DATA_IMPORT_TRUSTED_ORIGINS` is explicitly configured.
- **Non-browser CLI / API clients & residual limitations:**
  - Requests that omit all browser origin/Fetch Metadata/`Referer` headers (such as `curl`, Python scripts, or automated tests) remain permitted when `DATA_IMPORT_ENABLED=true` to preserve existing non-browser API contracts.
  - Because non-browser clients can omit or forge HTTP headers freely, `Origin` and `Sec-Fetch-Site` checks defend specifically against **untrusted cross-origin browser requests** (cross-origin simple-request CSRF), **not** unauthorized direct network callers. Do not expose `DATA_IMPORT_ENABLED=true` on untrusted networks without network-layer access controls or a full authentication + anti-CSRF framework.

### 3. Upload File Size Limits
File uploads are restricted by `DATA_IMPORT_MAX_FILE_SIZE_MB` (default: 10 MiB per file). Requests exceeding this limit are rejected immediately with HTTP `413 Content Too Large`.

### 4. Dedicated Neo4j Instance Recommendation
Because workspace replacement executes destructive clearing of all application-owned V1 and V2 nodes (`:IPAddress`, `:Layer2Identifier`, `:AlertFact`, `:RoutingDomain`, `:FlowObservation`, `:AlertEvent`, and `:AlertDefinition` along with their relationships including `:CORRELATED_WITH`), it is strongly recommended to run the platform against a dedicated Neo4j database or disposable Docker container (`compose.yaml`). Do not run legacy V1 browser workspace replacement if you intend to keep existing V2 Zeek/Suricata telemetry and persisted correlations in the same database.

### 5. Historical Credentials Warning
> **Warning:** Commits from the original prototype contained hardcoded credentials. Those historical credentials must be considered **compromised** and must never be reused in any environment. Active application configuration is loaded exclusively from environment variables via `.env`.
