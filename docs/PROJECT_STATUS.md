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
