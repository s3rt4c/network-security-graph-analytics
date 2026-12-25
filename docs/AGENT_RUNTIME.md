# Bounded investigation runtime (Phase 7C)

A single runtime that investigates one Suricata alert over the four read-only tools and returns an
**advisory** brief. A model may suggest; code decides what runs, checks every structured claim and
sets the final disposition. **No real model is included or supported.**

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

## Entry gates before any real model

Gates 1–3 must be closed and independently reviewed before a real model adapter is added against a
fake local server. Gate 4 is split with owner approval: Gate 4a (paper assessment) precedes any model
download, and Gate 4b (measured evaluation) precedes any use beyond the assessment itself. Each model
download and subsequent phase remains subject to separate explicit owner authorization.

1. **Returned window, host, direction, and payload identity checks (addressed in H1, pending independent H1 review and merge).**
   `InvestigationToolset` now verifies returned payload type, identifier, routing domain, and (for
   `list_host_flows_window`) `host_ip`, `host_endpoint.address`, `direction`, `window_start_epoch_ns`,
   and `window_end_epoch_ns`, failing closed with `INTEGRITY_ERROR` on mismatch. `DisclosureGateway`
   re-checks the same Tool 4 payload invariants as defense in depth without disclosing absolute
   timestamps in `metadata`. A faulty port answering for another window, host, or direction now aborts
   to `INSUFFICIENT_EVIDENCE` and cannot reach `LOW_PRIORITY_REVIEW` even when
   `low_priority_permitted=True` (the command line still cannot set that option).
2. **Verifier and runtime wrong-alert checks (addressed in H1, pending independent H1 review and merge).**
   - The 7A verifier (`DeterministicEvidenceVerifier` / `_follows_workflow_sequence`) now checks Tool 2
     alert identity (argument and OK payload), Tool 1 and Tool 3 payload identity/domain, and Tool 4
     host list (missing, extra, duplicate, wrong, or reordered hosts), direction, window bounds, returned
     payload identity, calls after a Tool 4 halt, and zero Tool 4 calls when the seed timestamp is `None`.
     The runtime does not use the 7A verifier.
   - In the runtime (`src/agent/policies.py`), `evidence_claims` now filters out `diagnose_alert_correlation`
     and `get_alert_centered_graph` views whose alert handle does not match `state.seed_alert_ref`, as
     well as edges carrying a foreign `alert_ref`. Combined with `InvestigationToolset` identity checks,
     a faulty port returning another alert's diagnosis cannot raise `INSUFFICIENT_EVIDENCE` to
     `INVESTIGATE_FURTHER` under the placeholder `rule` policy.
3. **Faulty adapter validation and containment (addressed in H1, pending independent H1 review and merge).**
   `_describe` and `_model_turn` in `src/agent/runtime.py` and `parse_action` in `src/agent/contracts.py`
   now validate exact types (`ModelInfo`, `ModelResponse`, `str`, `int`), reject hostile subclasses,
   control characters, surrogates, and non-positive context limits, and contain malformed `ModelError`
   subclasses or raising properties so faulty adapters fail closed (`RuntimeRefused` at start or
   `MODEL_BAD_RESPONSE` / `INSUFFICIENT_EVIDENCE` mid-run) with no leaked adapter text.
4. **Local-model hardware assessment (split into 4a and 4b with owner approval):**
   - **4a (Stage A — paper-based hardware & model compatibility assessment):** Required before any
     model download. All memory, quantization, and context figures in Stage A are unvalidated
     hypotheses, not measured benchmarks.
   - **4b (Stage B — measured hardware evaluation):** Required with an explicitly owner-authorized
     local model and controlled synthetic workload before any use beyond the assessment itself.

## Open items

- An MCP protocol test has failed intermittently. The root cause is unresolved and it has not been
  reproduced. A longer read timeout is not a fix.
- The one-shot policy may not see the whole evidence bundle within its context budget. This must be
  settled before the Phase 7D comparison.
- Review variants (M4), real-model adapters (M5a/M5b), the public dataset study (DS), and the
  Phase 7D study are not authorized. The dataset compatibility study blocks prompt tuning and 7D.
