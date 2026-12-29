# Bounded investigation runtime (Phase 7C)

A single runtime that investigates one Suricata alert over the four read-only tools and returns an
**advisory** brief. A model may suggest; code decides what runs, checks every structured claim and
sets the final disposition. **No real model is included, downloaded, or selectable from the CLI.**
An opt-in local loopback adapter (`src/agent/loopback.py`, Phase 7C M5a) exists for isolated
mock-server testing only.

## Running it

Synthetic data only. `NEO4J_URI`, `NEO4J_USERNAME` and `NEO4J_PASSWORD` as for the other tools.

```
python -m scripts.run_agent_investigation --routing-domain-id <domain> --event-id <id> \
    --dataset-classification SYNTHETIC [--policy scripted] [--disclosure-profile metadata] \
    [--rendering graph] [--trace-dir <dir>] [--handle-map-file <file>]
```

The default classification is `RESTRICTED`, which is refused, as is `PUBLIC`. The classification is
the operator's declaration; nothing verifies it. Exit status: `0` completed, `1` the run aborted
(the brief says why), `2` refused or failed.

`--trace-dir` and `--handle-map-file` are opt-in, must be outside the repository and never overwrite a
file. A trace holds digests and counters and is as sensitive as its profile. The handle map reverses
the pseudonyms and is **more sensitive than any profile**.

## Policies

| Policy | What chooses the steps | Model |
|---|---|---|
| `scripted` | The deterministic workflow order | none |
| `rule` | Same calls, then fixed triage rules (a placeholder) | none |
| `always-escalate`, `always-abstain` | Ignore the evidence | none |
| `one-shot` | Same calls, then one submission | stand-in |
| `tool-using` | The model, after the seed call | stand-in |

All share the tools, disclosure, budgets, ledger, claim checker and gates, so that later comparisons
are fair. In the command line the stand-in only abstains. Results from it say nothing about any model.

## Dispositions and claims

`ESCALATE_HIGH_PRIORITY`, `INVESTIGATE_FURTHER`, `INSUFFICIENT_EVIDENCE`, `LOW_PRIORITY_REVIEW`.

Gates act only on a proposed `LOW_PRIORITY_REVIEW` and on runs without a usable submission.
`LOW_PRIORITY_REVIEW` is **disabled** in the command line until a review variant has been validated.

Claim types are a field value, a stored link, a returned count and "no record observed".
`CONFIRMED_IN_VIEW` means only that the claim matches what a tool returned. It does not mean the
telemetry is true, the record relevant, the list complete or the conclusion justified. There is no
causal, intent, attribution or benignness claim. The narrative is always `UNVERIFIED_NARRATIVE`.

## Limits

Budgets cover tool calls, model turns, tokens, context size and wall-clock time, with one turn
reserved for submitting. A page that is too large may be retried smaller, at most twice per run,
without being charged; only the page size may differ.

`context_bytes` bounds the total canonical UTF-8 JSON size of the selected `DATA` views shown to
the model (including `omitted_for_context` inside partially compacted views). It does not include
prompt framing or `CALL` headers. When the alert-only last resort reduces the seed view to
`{"alert": ...}`, the view stays within `context_bytes` and omitted counts for known seed list
fields (`correlations`, `flows`, `hosts`) are placed in the seed `CALL` header's
`omitted_for_context` field (integer counts only, no telemetry text), which is counted in the
prompt's token budget.

Token and context limits are checked before each model call (from counted or estimated input tokens
plus the turn's output reserve) and again after each model response is recorded, before the reply
is parsed, accepted as a submission, executed as a tool call, or repaired. Usage accounting is
performed in one place at the runtime boundary (`src/agent/runtime.py`); adapters only forward
validated raw counts (`input_tokens`, `output_tokens`, `reasoning_tokens`, `text_tokens`,
`total_tokens`). When `total_tokens` is reported it is authoritative: when `input_tokens` and
`output_tokens` are both reported, `input_tokens + output_tokens` must equal `total_tokens` and
reported detail parts (`reasoning_tokens` + `text_tokens`) must not exceed `output_tokens`; when
one of `input_tokens` or `output_tokens` is missing, it is derived only when exact and consistent
with known detail parts; contradictory or unattributable totals abort as `MODEL_BAD_RESPONSE`
before any action is parsed or any tool runs. When `total_tokens` is absent, each known component
uses its reported value and unknown components fall back to estimates; output is at least the sum
of known parts (`text_tokens` + `reasoning_tokens`, without double-counting reasoning) and takes
the larger of known parts and the fallback estimate when completion is missing (or the larger of
`output_tokens` and known parts when completion is reported). Post-response checks enforce `total_tokens`, `input_context_tokens`, and the adapter's
declared `context_tokens`, aborting immediately via the safe `INSUFFICIENT_EVIDENCE` path
(`TOKEN_BUDGET_EXHAUSTED` or `CONTEXT_TOO_SMALL`). After those checks, truncation
(`finish_reason != "stop"`, `OUTPUT_TRUNCATED`) is checked first, and a reported output bound
above the turn's output limit keeps its existing repair path (`OUTPUT_TOO_LARGE`, aborting to
`INSUFFICIENT_EVIDENCE` once repairs are exhausted; estimates alone do not trigger
`OUTPUT_TOO_LARGE`). A post-response check cannot undo tokens already consumed by the model
server, and runs with missing usage rely on estimates; the trace keeps per-turn counts and
per-field reported/estimated flags while the brief keeps the recorded total and run-level
`tokens_estimated` flag.

Every policy reads under the same limits: 10 correlations, 10 alert links, 20 host flows and a
300-second half-width around a returned record. A model that asks for more, or for an absolute time
window, is refused before any query.

## What this does not claim

- No authentication, RBAC or multi-user isolation. Routing domains are namespace scoping, not access control.
- Digests are integrity checks, not tamper-proofing.
- Neither pseudonymous handles nor loopback transport makes data safe to disclose.
- Neo4j Community Edition gives no database-level read-only role; reads are enforced by the code.
- Structural tests with scripted models say nothing about investigation quality or how often a real
  model can be steered. In the `full` profile, telemetry text can still mislead a model's judgment
  within the allowed reads.
- Missing records are not proof that nothing happened.
- Views are read in separate transactions, not from one snapshot.

## Local loopback adapter (M5a, opt-in)

`src/agent/loopback.py` provides a minimal, provider-neutral OpenAI-compatible HTTP chat adapter
(`LoopbackChatAdapter`, `LoopbackConfig`) verified exclusively against an isolated stdlib mock
HTTP server (`tests/loopback_mock_server.py`).

- **Explicit opt-in locality (`LOOPBACK`):** `LoopbackChatAdapter.describe()` declares
  `locality="LOOPBACK"` (never `"IN_PROCESS"`). `RunConfig.allow_loopback_model` defaults to
  `False` and fails closed with `RuntimeRefused` before any network I/O. `"REMOTE"` and any other
  locality are always refused even when `allow_loopback_model=True`. The command line
  (`scripts/run_agent_investigation.py`) has **no** option to enable loopback or select a real model.
- **Transport restrictions:** Connects only to exact literal `"127.0.0.1"` or `"::1"` via
  `http.client.HTTPConnection` (the single file-scoped networking import in `src/agent/`). Zero DNS
  resolution (`localhost`, `0.0.0.0`, remote IPs, and zone IDs are rejected), no proxies
  (`HTTP_PROXY`/`HTTPS_PROXY` ignored), no redirects (`3xx` rejected), fixed headers only (no
  `Authorization` or `Cookie`), and no retries inside the adapter.
- **Bounds & error containment:** Enforces strict `max_request_bytes`, `max_response_bytes` (on
  both `Content-Length` and streaming chunked reads), and connect + read + total per-turn
  deadlines. Server status text, headers, host, port, URLs, and response bodies are never included
  in `ModelError`, briefs, traces, or claimcheck reports.
- **Token guard & structured output:** Supports optional `/tokenize` counting (`tokenize_path`)
  under the same transport/deadline limits, falling back to a conservative 2 chars/token estimate
  for `LOOPBACK` locality when `/tokenize` is absent or returns `404`/`405`/`501`. When
  `structured_output=True`, the runtime supplies a fixed action JSON schema while still validating
  every reply through `parse_action`. `disable_reasoning=True` sends
  `chat_template_kwargs: {"enable_thinking": false}` and validates and forwards raw `usage`
  fields (`prompt_tokens`, `completion_tokens`, `total_tokens`, and
  `completion_tokens_details.reasoning_tokens` / `text_tokens`) to the runtime's single-point
  usage accounting (rejecting malformed or out-of-range fields as `BAD_RESPONSE`).
- **Not proof of local inference:** A loopback TCP address does **not** prove local inference. A
  local server could proxy or forward requests remotely; the operator attests to the server.

## Entry gates before any real model

Gates 1–3 were closed in H1 (`PR #49`, merge commit `9240b165013e86529892d8f67ecd1f94e826f668`,
owner accepted `2026-12-25` for H1 only), unblocking M5a mock-server adapter work. Gate 4 is split
with owner approval: Gate 4a (paper assessment) is complete and precedes any model download; Gate
4b (measured evaluation / M5b) is deferred and requires separate explicit owner authorization
before any model download or use beyond the assessment itself.

1. **Returned window, host, direction, and payload identity checks (closed in H1, PR #49).**
   `InvestigationToolset` verifies returned payload type, identifier, routing domain, and (for
   `list_host_flows_window`) `host_ip`, `host_endpoint.address`, `direction`, `window_start_epoch_ns`,
   and `window_end_epoch_ns`, failing closed with `INTEGRITY_ERROR` on mismatch. `DisclosureGateway`
   re-checks the same Tool 4 payload invariants as defense in depth without disclosing absolute
   timestamps in `metadata`. A faulty port answering for another window, host, or direction aborts
   to `INSUFFICIENT_EVIDENCE` and cannot reach `LOW_PRIORITY_REVIEW` even when
   `low_priority_permitted=True` (the command line still cannot set that option).
2. **Verifier and runtime wrong-alert checks (closed in H1, PR #49).**
   - The 7A verifier (`DeterministicEvidenceVerifier` / `_follows_workflow_sequence`) checks Tool 2
     alert identity (argument and OK payload), Tool 1 and Tool 3 payload identity/domain, and Tool 4
     host list (missing, extra, duplicate, wrong, or reordered hosts), direction, window bounds, returned
     payload identity, calls after a Tool 4 halt, and zero Tool 4 calls when the seed timestamp is `None`.
     The runtime does not use the 7A verifier.
   - In the runtime (`src/agent/policies.py`), `evidence_claims` filters out `diagnose_alert_correlation`
     and `get_alert_centered_graph` views whose alert handle does not match `state.seed_alert_ref`, as
     well as edges carrying a foreign `alert_ref`. Combined with `InvestigationToolset` identity checks,
     a faulty port returning another alert's diagnosis cannot raise `INSUFFICIENT_EVIDENCE` to
     `INVESTIGATE_FURTHER` under the placeholder `rule` policy.
3. **Faulty adapter validation and containment (closed in H1, PR #49).**
   `_describe` and `_model_turn` in `src/agent/runtime.py` and `parse_action` in `src/agent/contracts.py`
   validate exact types (`ModelInfo`, `ModelResponse`, `str`, `int`, `bool`), reject hostile subclasses,
   control characters, surrogates, and non-positive context limits, and contain malformed `ModelError`
   subclasses or raising properties so faulty adapters fail closed (`RuntimeRefused` at start or
   `MODEL_BAD_RESPONSE` / `INSUFFICIENT_EVIDENCE` mid-run) with no leaked adapter text.
4. **Local-model hardware assessment (split into 4a and 4b with owner approval):**
   - **4a (Stage A — paper-based hardware & model compatibility assessment, complete in H1):**
     Precedes any model download. All memory, quantization, and context figures in Stage A are
     unvalidated hypotheses, not measured benchmarks.
   - **4b (Stage B — measured hardware evaluation, deferred):** Requires separate explicit owner
     authorization with a controlled synthetic workload before any model download or use beyond the
     assessment itself.

## Open items

- An MCP protocol test has failed intermittently. The root cause is unresolved and it has not been
  reproduced. A longer read timeout is not a fix.
- The one-shot policy may not see the whole evidence bundle within its context budget. This must be
  settled before the Phase 7D comparison.
- M5b / Stage B real-model evaluation, review variants (M4), the public dataset study (DS), and the
  Phase 7D study are not authorized. The dataset compatibility study blocks prompt tuning and 7D.
