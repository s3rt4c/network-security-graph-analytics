# Agent and Contributor Guide

Entry point for coding agents and new contributors. This file holds no status facts.

<!-- BEGIN:context-standard v1 -->
## Context rules

- Verify live repository state before relying on records.
- Start with a Quick bootstrap: the owner's central core instructions when this session has access to them, these instructions, current status, live Git and what the task needs. Go Deep for new accounts or tools, consequential architecture, independent review, major milestones, unresolved conflicts, missing evidence, and work on security, data, acceptance or publication.
- In every mode, inspect any existing handoff for active work, holds, restrictions and pending owner decisions. If it is long, list its headings first, read every active or unclear part and skip clearly closed history; if the headings do not show what is active, read all of it. A closed heading is not proof: before skipping history, search it for holds, restrictions, pending or unfinished work and for the names of the files the task will change, and read every hit. Check it against live Git: a hold or restriction not shown ended stays until the owner clears it.
- Load README, architecture and background documents only when the task or project instructions require them. Check document sizes before opening and never print them in bulk. Read required documents in full at any size, except clearly closed handoff history, not just headings or search hits, and report any partial read and only the sizes actually loaded.
- Aim for about 10 KB of project entry documents (instructions, status, handoff and any background document) before task files. Report overruns and their cause.
- A reading budget never overrides instructions, evidence, authorization or approval gates.
- Implementation, review, owner approval, acceptance and merge are separate facts. A PASS or a merge is not owner acceptance.
- Bind evidence to an exact commit.
- Unknown stays unknown.
- Preserve unrelated and uncommitted work.
- Before any push of a context update (status, handoff or instruction records), get explicit owner approval of the exact candidate. Other standing Git authorization does not cover it.
- Keep secrets, local paths and private records out of tracked files.
- Explicit owner instructions and project policy win, including stricter or more specific project rules below. They never loosen an approval gate silently. Take any conflict to the owner.
<!-- END:context-standard -->

## Reading Order

- **Always (Quick Bootstrap):**
  1. `AGENTS.md` (this file)
  2. [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) (read `Current` and `Record`, verify live Git state, and inspect any active handoff for holds and restrictions)
- **When the task needs it (and during Deep Bootstrap for consequential architectural, security, research, or acceptance decisions):**
  3. [README.md](README.md)
  4. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
  5. The topic document in `docs/` for the area you are changing (for example, [docs/AGENT_RUNTIME.md](docs/AGENT_RUNTIME.md) or [docs/MCP_SERVER.md](docs/MCP_SERVER.md))

## Which Source Is Authoritative

| Question | Source |
|---|---|
| What has been merged | Git history and the pull request record |
| Declared implementation, review and owner acceptance | [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) |
| Active milestone, holds, open limitations and pending decisions | `Current` in [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) (and any active handoff) |
| Architecture and use | The topic documents in `docs/` |

## Checks

These mirror [.github/workflows/ci.yml](.github/workflows/ci.yml), [.github/workflows/context-check.yml](.github/workflows/context-check.yml), and [frontend/package.json](frontend/package.json).

```bash
# Backend
pip install -r requirements.txt
python -m pip check
python -m pytest -m "not integration" -v
python -m compileall src tests

# Frontend (run inside frontend/)
npm ci
npm run test:run
npm run build
npm run lint
npm audit --omit=dev

# Context checker (Python 3.11+, standard library only)
python -B tools/context/test_check_context.py
python tools/context/check_context.py

# Live integration: disposable Neo4j only, with RUN_NEO4J_INTEGRATION=1,
# NEO4J_TEST_URI, NEO4J_TEST_USERNAME and NEO4J_TEST_PASSWORD set
python -m pytest -m integration -v
```

The optional MCP server needs Python 3.11+ and `pip install --require-hashes -r requirements-agent.lock`. CI sets `REQUIRE_MCP=1` for its MCP jobs; see [docs/MCP_SERVER.md](docs/MCP_SERVER.md).

## Boundaries

- A merge or a review PASS is not owner acceptance.
- Do not start new milestone work, push, or merge without the project owner's explicit approval.
- Keep secrets, local filesystem paths and unpublished records out of tracked files.
- Run integration tests only against a disposable Neo4j database.
- If a fact is not known, label it as unknown instead of guessing.
- Respect read-only investigation, synthetic-data, and model-runtime boundaries: do not download models, install model runtimes, invoke paid model APIs, or start new experiments without explicit owner approval (see [docs/AGENT_RUNTIME.md](docs/AGENT_RUNTIME.md) and [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md)).

## Merge Policy

Default preference: a merge commit, which preserves the reviewed commit and keeps pull request merge evidence visible to the context checker.
