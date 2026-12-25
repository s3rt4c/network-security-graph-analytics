[← Back to README](../README.md)

# Project Status

This file records declared implementation, independent review and owner acceptance for milestones. It is not merge evidence: read what was merged from Git and the pull requests.

This record relies only on public repository and pull request information.

This record does not authorize new work. Ask the project owner before starting any.

Earlier milestones are summarised historically in the [README](../README.md#project-origin-and-evolution) and are not recorded here.

## Record

```json
{
  "schema": 1,
  "milestones": [
    {
      "id": "v2-7A",
      "implementation": "COMPLETE",
      "prs": [44],
      "reviews": [
        {"pr": 44, "verdict": "FAIL", "scope": "UNSPECIFIED", "revision_state": "NOT_RECORDED", "revision": null},
        {"pr": 44, "verdict": "CONDITIONAL_PASS", "scope": "UNSPECIFIED", "revision_state": "NOT_RECORDED", "revision": null},
        {"pr": 44, "verdict": "PASS", "scope": "UNSPECIFIED", "revision_state": "COMMITTED", "revision": "438965a6e781bb2c79922ab49bcf387e7296fd06"}
      ],
      "owner_acceptance": {"state": "PENDING"}
    },
    {
      "id": "v2-7B",
      "implementation": "COMPLETE",
      "prs": [45],
      "reviews": [
        {"pr": 45, "verdict": "CONDITIONAL_PASS", "scope": "UNSPECIFIED", "revision_state": "NOT_RECORDED", "revision": null},
        {"pr": 45, "verdict": "PASS", "scope": "DELTA", "revision_state": "NOT_RECORDED", "revision": null}
      ],
      "owner_acceptance": {"state": "PENDING"}
    },
    {
      "id": "v2-7C-M0-M3",
      "implementation": "COMPLETE",
      "prs": [48],
      "reviews": [
        {"pr": 48, "verdict": "CONDITIONAL_PASS", "scope": "DELTA", "revision_state": "COMMITTED", "revision": "6696ac6fead8a1ae4900557cb3e10047caafdfd9", "base_revision": "1c30eaeb893e1640a02ca8807217e344025fe62a"},
        {"pr": 48, "verdict": "PASS", "scope": "DELTA", "revision_state": "COMMITTED", "revision": "949bb690e11dbb2d55f5afdb0464a29a70340e22", "base_revision": "6696ac6fead8a1ae4900557cb3e10047caafdfd9"},
        {"pr": 48, "verdict": "CONDITIONAL_PASS", "scope": "DELTA", "revision_state": "COMMITTED", "revision": "2ca179819f65774fd29923f2035bd92e9270fbbe", "base_revision": "949bb690e11dbb2d55f5afdb0464a29a70340e22"},
        {"pr": 48, "verdict": "FAIL", "scope": "DELTA", "revision_state": "COMMITTED", "revision": "83d064f003016e6fa71af4d05371047a45fa40c0", "base_revision": "2ca179819f65774fd29923f2035bd92e9270fbbe"},
        {"pr": 48, "verdict": "CONDITIONAL_PASS", "scope": "DELTA", "revision_state": "COMMITTED", "revision": "3d1870b71c2e6b2fb5ec420fa25ac977dd50c987", "base_revision": "83d064f003016e6fa71af4d05371047a45fa40c0"},
        {"pr": 48, "verdict": "CONDITIONAL_PASS", "scope": "UNSPECIFIED", "revision_state": "COMMITTED", "revision": "e9592644cad67418d3128d0e2e82825578780edb"},
        {"pr": 48, "verdict": "PASS", "scope": "DELTA", "revision_state": "COMMITTED", "revision": "1b43b3814eef166927e726db5ddc6b908419ccab", "base_revision": "e9592644cad67418d3128d0e2e82825578780edb"},
        {"pr": 48, "verdict": "PASS", "scope": "DELTA", "revision_state": "COMMITTED", "revision": "d2db40f8b07475551db65eae6390a7eefffc6d7b", "base_revision": "1b43b3814eef166927e726db5ddc6b908419ccab"}
      ],
      "owner_acceptance": {
        "state": "ACCEPTED",
        "date": "2026-12-25",
        "scope": "Phase 7C M0-M3 only (PR #48, merge commit 646da4c6093521bcda0a5c8b2ea2ae37261b99c4): bounded read-only runtime, scripted/rule/trivial/stand-in policies, claim checker, gates, and CLI over synthetic data with no real model.",
        "evidence": "Explicit project owner acceptance recorded on 2026-12-25 for Phase 7C M0-M3 only; real-model integration (M5a/M5b), review variants (M4), public dataset study (DS), and Phase 7D remain unaccepted and unauthorized."
      }
    },
    {
      "id": "v2-7C-H1",
      "implementation": "COMPLETE",
      "prs": [49],
      "reviews": [
        {"pr": 49, "verdict": "PASS", "scope": "UNSPECIFIED", "revision_state": "COMMITTED", "revision": "91bab8e544468640e9f145cd4b4aa21b05aff527"}
      ],
      "owner_acceptance": {
        "state": "ACCEPTED",
        "date": "2026-12-25",
        "scope": "Phase 7C H1 only (PR #49, merge commit 9240b165013e86529892d8f67ecd1f94e826f668): entry gates 1-3 hardening and gate 4a paper-based hardware assessment.",
        "evidence": "Explicit project owner acceptance recorded on 2026-12-25 for Phase 7C H1 only; M5a is in progress against an isolated mock server only, and M5b/Stage B, review variants (M4), public dataset study (DS), and Phase 7D remain unaccepted and unauthorized."
      }
    },
    {
      "id": "v2-7C",
      "implementation": "IN_PROGRESS",
      "open_scope": "M5a local loopback adapter in progress against an isolated mock server only (unselectable from CLI; no real model downloaded). M5b/Stage B, review variants (M4), public dataset study (DS) and Phase 7D are not authorized or started.",
      "prs": [],
      "reviews": [],
      "owner_acceptance": {"state": "PENDING"}
    }
  ]
}
```

## Notes on the Record

### v2-7A

The deterministic investigation core. See [PR #44](https://github.com/s3rt4c/network-security-graph-analytics/pull/44) and [ARCHITECTURE.md](ARCHITECTURE.md).

### v2-7B

The local stdio MCP server. See [PR #45](https://github.com/s3rt4c/network-security-graph-analytics/pull/45) and [MCP_SERVER.md](MCP_SERVER.md).

According to PR #45, the first source review returned CONDITIONAL PASS and a targeted re-review returned PASS. The PR also states that four minor findings from the re-review were then fixed and mutation-checked, without a third review. The recorded PASS therefore does not cover those later fixes.

### v2-7C-M0-M3

A bounded investigation runtime over the four read-only tools, with code-checked claims and code-set
dispositions. Only scripted stand-in models exist and only datasets declared synthetic are served. See
[PR #48](https://github.com/s3rt4c/network-security-graph-analytics/pull/48) (merge commit
`646da4c6093521bcda0a5c8b2ea2ae37261b99c4`) and [AGENT_RUNTIME.md](AGENT_RUNTIME.md).

Reviews were made per milestone, and their results are listed in PR #48. The review of `1b43b38`
passed the acceptance conditions and M0 to M3 overall, reading the changes since the previous one; for
unchanged modules it relied on the earlier reviews. The last listed review covers only the merge of
`main` and the documentation up to its revision. It reported four low documentation findings, fixed
afterwards without a further review. A structural review with scripted models says nothing about investigation quality or
a real model's resistance to manipulation. One review was stopped before it reported and is not listed.
Explicit owner acceptance on `2026-12-25` covers M0–M3 (`PR #48`) only.

### v2-7C-H1

Phase 7C H1 hardening closing entry gates 1–3 (returned window, host, direction, and payload
identity checks in `InvestigationToolset` and `DisclosureGateway`; 7A verifier and runtime
wrong-alert checks; faulty adapter validation and containment) and completing the gate 4a
paper-based hardware assessment. See
[PR #49](https://github.com/s3rt4c/network-security-graph-analytics/pull/49) (merge commit
`9240b165013e86529892d8f67ecd1f94e826f668`) and [AGENT_RUNTIME.md](AGENT_RUNTIME.md). Explicit
owner acceptance on `2026-12-25` covers H1 (`PR #49`) only.

### v2-7C

Remaining Phase 7C work beyond M0–M3 and H1. M5a (local loopback model adapter, tested against an
isolated stdlib mock HTTP server only, unselectable from the CLI, with no real model downloaded) is
in progress; see [AGENT_RUNTIME.md](AGENT_RUNTIME.md). All unresolved limitations and deferred
gates remain in effect: the intermittent MCP protocol test failure has no resolved root cause (a
longer timeout is not a fix), `LOW_PRIORITY_REVIEW` remains disabled in the CLI, only synthetic
datasets are served, one-shot context eviction must be settled before Phase 7D, and real-model
Stage B evaluation (M5b / Gate 4b), review variants (M4), the public dataset study (DS), and
Phase 7D are not authorized or started.

## Field Vocabulary

| Field | Values and meaning |
|---|---|
| `implementation` | `NOT_STARTED`, `IN_PROGRESS`, `COMPLETE` |
| `open_scope` | Optional short text. Required when the listed PRs are merged but the milestone continues. |
| `prs` | Pull request numbers. A PR belongs to one milestone only. |
| `reviews` | Listed oldest to newest within a PR. |
| `verdict` | `PASS`, `CONDITIONAL_PASS`, `FAIL`, `PENDING`, `NOT_RUN` |
| `scope` | `FULL`: the reviewer declared that the whole PR diff was reviewed at that revision. `DELTA`: only `base_revision..revision` was reviewed; `base_revision` is optional and omitted when unknown. `UNSPECIFIED`: not publicly documented. |
| `revision_state` | `COMMITTED`: `revision` is a required 40-hex SHA. `UNCOMMITTED`: reviewed without a commit. `NOT_RECORDED`: revision unknown. `revision` is `null` for the last two. |
| `owner_acceptance` | `PENDING`, `ACCEPTED`, `REJECTED`. The last two require a date, a scope and explicit evidence. |

Owner acceptance is never inferred from a merge or a PASS.

Short identifiers in source comments (such as ADR-001 or C-13) may refer to unpublished records.
