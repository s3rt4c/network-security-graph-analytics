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

Each must be closed, and independently reviewed, before a real model adapter is added.

1. **Coverage does not check the time window that was returned.** It takes the window's seed record
   and half-width from the arguments of the call. A faulty database port that answered for another
   window would still count, so with `low_priority_permitted=True` such a run can reach
   `LOW_PRIORITY_REVIEW`. The command line cannot set that option. The same check is required before
   low priority is enabled anywhere.
2. **Some returned data is not checked against what was asked.**
   - The 7A verifier does not check which alert Tool 2 was called for. For Tool 4 it checks the window
     arguments of each call and that each expected host was queried, but not the window or host in the
     returned data, extra or wrong hosts, or calls made after a halt. The runtime does not use it.
   - In the runtime, a diagnosis of another alert does not count for coverage, but its stored links
     are still collected as claims. With the placeholder `rule` policy a faulty port can therefore
     raise `INSUFFICIENT_EVIDENCE` to `INVESTIGATE_FURTHER`. Close this before the 7D rule is defined.
3. **A faulty adapter can still crash a run instead of aborting it:** a malformed `ModelInfo`, a
   `ModelError` subclass without a code, or a reply text type that raises. Model text cannot do this.
4. A local-model hardware assessment, before any model is downloaded or used.

## Open items

- An MCP protocol test has failed intermittently. The root cause is unresolved and it has not been
  reproduced. A longer read timeout is not a fix.
- The one-shot policy may not see the whole evidence bundle within its context budget. This must be
  settled before the Phase 7D comparison.
- Review variants, real-model adapters and the Phase 7D study are not authorized. The dataset
  compatibility study blocks prompt tuning and 7D.
