# Agent and Contributor Guide

Entry point for coding agents and new contributors. This file holds no status facts.

## Reading Order

1. [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md)
2. [README.md](README.md)
3. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
4. The topic document in `docs/` for the area you are changing

## Which Source Is Authoritative

| Question | Source |
|---|---|
| What has been merged | Git history and the pull request record |
| Declared implementation, review and owner acceptance | [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) |
| Architecture and use | The topic documents in `docs/` |

## Checks

These mirror [.github/workflows/ci.yml](.github/workflows/ci.yml) and [frontend/package.json](frontend/package.json).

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
