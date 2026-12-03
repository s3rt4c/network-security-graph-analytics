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
- **Atomic Replacement & Rollback:** Graph data replacement (`POST /api/v1/import`) runs inside a single managed write transaction (`session.execute_write` bounded by `NEO4J_WRITE_TRANSACTION_TIMEOUT_SEC`). If ingestion fails or times out before commit, Neo4j rolls back the transaction, preserving previous graph state. **Commit-uncertainty caveat (`IncompleteCommit`):** if the Bolt connection drops after commit submission and the driver raises `IncompleteCommit`, the commit outcome is uncertain; the API logs a server-side warning and returns HTTP `503` (`"Database service unavailable"`) without claiming either rollback or commit — operators must inspect workspace state before retrying.
- **Concurrency Locking:** An in-process `threading.Lock` ensures that only one import request can execute at a time per FastAPI worker process (returning `409 Conflict` on concurrent attempts).
- **Immediate File Cleanup:** Uploaded temporary files on disk are unlinked in `finally` blocks immediately after validation or ingestion.

---

## Security Boundaries & Considerations

### 1. Trusted / Local Environment Use Only
The browser data import endpoints do **not** implement user authentication, access control lists, or session management. Browser data import is designed strictly for local development, demo environments, or trusted internal network deployments.

### 2. CORS Policy is Not Authentication or CSRF Protection
Configured `CORS_ORIGINS` and `CORS_ALLOW_CREDENTIALS` in `.env` govern browser cross-origin resource sharing policies only. CORS restrictions do **not** authenticate users, prevent direct API calls from non-browser scripts, act as an access control boundary, or fully prevent Cross-Site Request Forgery (CSRF).

**Residual CSRF Risk on `POST /api/v1/import` when `DATA_IMPORT_ENABLED=true`:**
- `POST /api/v1/import` accepts `multipart/form-data`, which is a **CORS-safelisted simple request** content type. Browsers transmit a cross-origin `POST` with `multipart/form-data` (for example via an HTML `<form method="POST" enctype="multipart/form-data">` or `fetch(..., { method: "POST", body: formData })`) **without** sending a CORS `OPTIONS` preflight request.
- Starlette's `CORSMiddleware` executes the downstream FastAPI route handler *before* evaluating the `Origin` header on simple requests. Consequently, even when `CORS_ORIGINS` is empty (CORS disabled) or configured with a strict allowlist that excludes the attacker's origin, omitting `Access-Control-Allow-Origin` only prevents the hostile page from reading the HTTP response—it does **not** prevent `replace_workspace_data` from executing when `DATA_IMPORT_ENABLED=true`.
- **Reproduction conditions:** (1) `DATA_IMPORT_ENABLED=true`, (2) the operator's browser has network reachability to the backend API (including `http://127.0.0.1:8000` / `localhost:8000`), and (3) the operator visits an untrusted web page that submits a cross-origin `multipart/form-data` form containing valid traffic TSV or alert JSON payload data to `/api/v1/import`.
- **Current safeguards:** `DATA_IMPORT_ENABLED` defaults to `false` (blocking all import mutations with HTTP `403`), file validation and per-file size limits still reject malformed or oversized payloads before touching Neo4j, and `CORS_ALLOW_CREDENTIALS` defaults to `false`.
- **Proposed narrow future mitigation (out of scope for Phase 5D.1A):** Before enabling `DATA_IMPORT_ENABLED=true` in any environment where operators also browse untrusted origins, add a narrow server-side mutation guard on `POST /api/v1/import` and `POST /api/v1/import/validate` that requires either (a) a custom non-safelisted header (e.g. `X-Requested-With` / `X-Workspace-Import: 1`, which forces a browser CORS preflight) combined with strict `Origin` / `Sec-Fetch-Site` (`same-origin`) enforcement, or (b) full authenticated session + anti-CSRF token protection.

### 3. Upload File Size Limits
File uploads are restricted by `DATA_IMPORT_MAX_FILE_SIZE_MB` (default: 10 MiB per file). Requests exceeding this limit are rejected immediately with HTTP `413 Content Too Large`.

### 4. Dedicated Neo4j Instance Recommendation
Because workspace replacement executes destructive clearing of all application-owned V1 and V2 nodes (`:IPAddress`, `:Layer2Identifier`, `:AlertFact`, `:RoutingDomain`, `:FlowObservation`, `:AlertEvent`, and `:AlertDefinition` along with their relationships including `:CORRELATED_WITH`), it is strongly recommended to run the platform against a dedicated Neo4j database or disposable Docker container (`compose.yaml`). Do not run legacy V1 browser workspace replacement if you intend to keep existing V2 Zeek/Suricata telemetry and persisted correlations in the same database.

### 5. Historical Credentials Warning
> **Warning:** Commits from the original prototype contained hardcoded credentials. Those historical credentials must be considered **compromised** and must never be reused in any environment. Active application configuration is loaded exclusively from environment variables via `.env`.
