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

## Open items

- The 7A verifier does not check which alert Tool 2 was called for, nor the hosts or halts of Tool 4.
- Coverage takes the window's seed and half-width from the stored call arguments, because the returned
  data does not name them.
- An MCP protocol test has failed intermittently. The root cause is unresolved and it has not been
  reproduced. A longer read timeout is not a fix.
- Review variants, real-model adapters and the Phase 7D study are not authorized. A local-model
  assessment is required before any real model is used; the dataset study (F-07) blocks prompt tuning
  and 7D.
