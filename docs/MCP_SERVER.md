# Local MCP Server (Phase 7B)

A local **stdio** MCP server that exposes the four read-only Phase 7A investigation tools to an MCP client.
It adds no query, no correlation logic and no write path.

> **Synthetic data only.** The server starts only when the operator declares the dataset `SYNTHETIC`.
> A local stdio transport does **not** mean local inference: your client may send every result to a
> cloud model provider. No use of real telemetry is authorized.
>
> The classification is an **operator declaration, not independently verified data provenance**. The server
> does not inspect stored data to decide whether it is synthetic, so this restriction is **not** a
> data-loss prevention mechanism on its own.

## What a result does and does not mean

Every result carries `verification: "NOT_PERFORMED"`. A successful call means only that the tool ran.
It is **not** a verified investigation: nothing a client's model writes from these results is checked by
`DeterministicEvidenceVerifier`. The edge field `ingestion_verification_status` is state stored at
ingestion time. Results are advisory; a human analyst decides. Telemetry strings are untrusted input and
may contain text written to steer a model.

## Install (optional, Python 3.11+)

The core application keeps its Python 3.10 support and does not need these packages.

```bash
python -m venv .venv-agent
.venv-agent/Scripts/python -m pip install --require-hashes -r requirements-agent.lock   # Linux: .venv-agent/bin/python
```

## Run

The server reads `NEO4J_URI`, `NEO4J_USERNAME` and `NEO4J_PASSWORD` (the repository `.env` is loaded and
does not override variables already set). Use a disposable database.

```bash
python -m src.investigation.mcp_server --routing-domain-id <domain> --dataset-classification SYNTHETIC
```

| Argument | Default | Meaning |
|---|---|---|
| `--routing-domain-id` | required | The only domain this process can read. Must exist. |
| `--dataset-classification` | `RESTRICTED` | Only `SYNTHETIC` starts. `PUBLIC` and `RESTRICTED` are refused. |
| `--disclosure-profile` | `metadata` | `metadata`, `network` or `full` |
| `--max-wall-clock-sec` | `15` | Per call, 1 to 60 |
| `--max-calls` | `100` | Per process, 1 to 1000 |

No tool argument can change any of these.

### Synthetic demonstration data

Use the [managed disposable test setup](../README.md#disposable-integration-runs).
Run `python -m tests.mcp_synthetic_data` in that shell. It prints synthetic seed IDs
for `mcp7b-corp` and holds the exclusive run open. Point the read-only server at
the corresponding test URI, username and password using its `NEO4J_*` settings.

Stop the client and server first. Press Ctrl+C in the seeding terminal or run the
printed `python -m tests.mcp_synthetic_data --clean <run-id>` command from a second
shell with the same test settings. The command requests cleanup from the live owner.
Check that terminal for completion. A bare `--clean` cannot establish ownership.
A failed or terminated run cannot be adopted by another process.

## Client setup: Claude Code

```bash
claude mcp add --transport stdio eggia --env PYTHONPATH=<repo> -- \
  <agent-venv-python> -m src.investigation.mcp_server \
  --routing-domain-id mcp7b-corp --dataset-classification SYNTHETIC
```

Do not put the Neo4j password in a shared client configuration. `.mcp.json` is git-ignored.

### Tested clients

| Client | Tested | Scope |
|---|---|---|
| Claude Code 2.1.345 (Windows 11), model `claude-sonnet-5-6` | Manual, synthetic data | `metadata` profile only: `tools/call` for all four tools, one `NOT_FOUND`, one refused argument |
| Official Python SDK client (`mcp` 2.4.1) | Automated | All four tools, both protocol eras |
| Raw JSON-RPC over stdio | Automated | Protocol, errors, limits, cancellation, shutdown |

Other clients (Claude Desktop, IDE clients, other vendors) are **untested**.

## Tools

| Tool | Arguments |
|---|---|
| `get_alert_centered_graph` | `event_ref`, `max_correlations` (1–25, default 10) |
| `diagnose_alert_correlation` | `event_ref` |
| `get_flow_observation_detail` | `observation_ref`, `max_alert_links` (1–25, default 10) |
| `list_host_flows_window` | `host_ref`; `start_epoch_ns` + `end_epoch_ns`, or `around_ref` + `half_width_sec` (1–43200); `direction`; `limit` (1–50, default 20) |

A `*_ref` is either a handle returned earlier by this process (`alert-…`, `flow-…`, `host-…`) or a real
event or observation ID. Handles expire with the process (`UNKNOWN_HANDLE`). `around_ref` must be an alert
or flow already returned, with a stored timestamp. In `metadata`, `list_host_flows_window` accepts only a
host handle and the `around_ref` form.

## Disclosure profiles

| Profile | Adds |
|---|---|
| `metadata` (default) | Handles, severity, protocol, connection state, byte and packet counts, relative times, closed-vocabulary correlation fields |
| `network` | Real 64-hex IDs, Community ID, IP addresses, ports, rule `gid`/`sid`/`rev`, absolute times |
| `full` | Sensor strings (signatures, sensor IDs, digests and similar) under `untrusted_telemetry`, with control, bidirectional and invisible characters removed and lengths capped (512 characters; 128 encoded bytes on correlation edges; digests only as 64-hex) |

The routing domain name, internal scoped IDs and the default-domain reason codes are never emitted as fields.

### Residual inference risks

- `full` telemetry strings are sensor data and may themselves name the domain or a site.
- `full` digests and fingerprints, and in some cases `network` IDs, are hashes over inputs that include the
  domain, so a guessed name may be confirmable.
- `NOT_FOUND` versus `OK` shows which seed IDs exist in the configured domain.
- A client with file or process access can read the domain and credentials from its own MCP configuration.
- Handles and relative times reduce exposure; they are **not** anonymization, and pseudonymized telemetry
  is not safe to disclose for that reason alone.
- `--dataset-classification` is an operator declaration, not verified data provenance. The server cannot
  check it, and a false declaration (including real telemetry loaded into the selected domain) defeats the
  restriction. The startup gate, disclosure profiles and size limits reduce exposure; together they are not a
  complete data-loss prevention mechanism.
- Support for real or `PUBLIC` data is disabled. It is to be reconsidered in later architecture planning and
  would need its own authorization and controls.

## Limits

One call executes at a time and four may queue (`BUSY` beyond that). A request frame over 65,536 bytes
ends the process. A result over 24,000 bytes, or over 49,000 bytes as sent on the wire, returns `RESULT_TOO_LARGE` and no
data; request a smaller page. Large pages can be refused: 50 fully populated flows do not fit.
A process stops answering after its call budget or 1 MiB of results (`BUDGET_EXHAUSTED`). A cancelled call
receives no response, and its bounded read still runs to completion before the next one starts.

## Other limitations

- Neo4j Community Edition offers no database-level read-only role. Read-only behaviour rests on the fixed
  query registry, the import guard and read transactions, not on database authorization.
- Routing domains are a namespace filter, not an access-control boundary against someone who can start the server.
- The handle map, budgets and audit ledger are in memory and lost on exit.
- In `list_host_flows_window`, a flow with a NULL routing domain and no start time is neither probed nor counted.
- stderr carries one line at startup and one per call (tool, status, code, latency, size, profile); no
  arguments, identifiers, domain names or tracebacks.
