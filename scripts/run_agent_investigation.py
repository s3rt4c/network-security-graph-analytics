"""
Run one bounded Phase 7C investigation over a SYNTHETIC dataset and print the advisory
brief with its claim check.

Invoke as a module from the repository root:
    python -m scripts.run_agent_investigation --routing-domain-id <domain> --event-id <id> \\
        --dataset-classification SYNTHETIC

No real model is called. The model policies (`one-shot`, `tool-using`) use a built-in
stand-in that only abstains. `LOW_PRIORITY_REVIEW` cannot be enabled here (decision D-5).
The database is only read. Files are written only when asked for, only outside the
repository and never over an existing file.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional, Sequence
import warnings

from src.agent.context import RENDERINGS
from src.agent.models_mock import ScriptedModel
from src.agent.policies import POLICY_NAMES, make_policy
from src.agent.runtime import RunConfig, RunResult, run_investigation
from src.investigation.errors import InvestigationError
from src.investigation.mcp_disclosure import PROFILES, DisclosureGateError, check_startup_gate
from src.investigation.neo4j_adapter import open_investigation_read_port

REPO_ROOT = Path(__file__).resolve().parents[1]

_ABSTAIN = json.dumps(
    {"action": "submit", "proposed_disposition": "INSUFFICIENT_EVIDENCE", "confidence": 0}
)


def _silence_libraries() -> None:
    """Driver log records and warnings can carry query text, server text and addresses."""
    warnings.simplefilter("ignore")
    for name in ("", "neo4j"):
        logger = logging.getLogger(name)
        logger.addHandler(logging.NullHandler())
        logger.setLevel(logging.CRITICAL + 1)
    logging.getLogger("neo4j").propagate = False


def _emit(payload: Dict[str, Any]) -> None:
    # ASCII output is safe on any console encoding.
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))


def _refuse(code: str, message: str) -> int:
    _emit({"status": "ERROR", "error_code": code, "error_message": message})
    return 2


def _has_unsafe_path_syntax(raw: str) -> bool:
    """Reject null bytes and colons outside a valid Windows drive prefix (e.g. NTFS streams)."""
    if "\x00" in raw:
        return True
    rest = raw[2:] if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":" else raw
    return ":" in rest


def _inside_repository(path: Path) -> bool:
    """Compare real directories, so case, links and short names cannot hide the repository."""
    resolved = path.resolve()
    # A colon past the drive names an NTFS stream, which can hang off the repository itself.
    if any(":" in part for part in resolved.parts[1:]):
        return True
    return any(p.exists() and os.path.samefile(p, REPO_ROOT) for p in (resolved, *resolved.parents))


def _write_new(path: Path, text: str) -> None:
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _trace_text(result: RunResult) -> str:
    lines = [{"event": "trace", "content_sha256": result.content_sha256}, *result.trace]
    return "".join(json.dumps(line, sort_keys=True, ensure_ascii=True) + "\n" for line in lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run one bounded, read-only investigation over SYNTHETIC data with no real model."
    )
    parser.add_argument("--routing-domain-id", required=True, help="Trusted routing domain.")
    parser.add_argument("--event-id", required=True, help="Seed Suricata AlertEvent event_id.")
    parser.add_argument(
        "--dataset-classification",
        default="RESTRICTED",
        help="Only SYNTHETIC is served; anything else, and the default, is refused.",
    )
    parser.add_argument("--disclosure-profile", choices=PROFILES, default="metadata")
    parser.add_argument("--policy", choices=POLICY_NAMES, default="scripted")
    parser.add_argument("--rendering", choices=RENDERINGS, default="graph")
    parser.add_argument(
        "--trace-dir",
        default=None,
        help="Existing directory outside the repository for the JSONL trace.",
    )
    parser.add_argument(
        "--handle-map-file",
        default=None,
        help="New file outside the repository mapping handles to real identifiers. "
        "More sensitive than any disclosure profile.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    _silence_libraries()

    try:
        check_startup_gate(args.dataset_classification, args.disclosure_profile)
    except DisclosureGateError:
        return _refuse("DATASET_NOT_PERMITTED", "Only a dataset declared SYNTHETIC is served.")

    if args.trace_dir is not None:
        if _has_unsafe_path_syntax(args.trace_dir):
            return _refuse("INVALID_INPUT", "--trace-dir must be an existing directory outside the repository.")
        trace_dir = Path(args.trace_dir)
        try:
            invalid_trace = not trace_dir.is_dir() or _inside_repository(trace_dir)
        except (OSError, ValueError):
            invalid_trace = True
        if invalid_trace:
            return _refuse("INVALID_INPUT", "--trace-dir must be an existing directory outside the repository.")
    else:
        trace_dir = None

    if args.handle_map_file is not None:
        if _has_unsafe_path_syntax(args.handle_map_file):
            return _refuse("INVALID_INPUT", "--handle-map-file must be a new file outside the repository.")
        handle_map = Path(args.handle_map_file)
        try:
            invalid_map = (
                handle_map.exists() or not handle_map.parent.is_dir() or _inside_repository(handle_map)
            )
        except (OSError, ValueError):
            invalid_map = True
        if invalid_map:
            return _refuse("INVALID_INPUT", "--handle-map-file must be a new file outside the repository.")
    else:
        handle_map = None

    policy = make_policy(args.policy)
    config = RunConfig(
        routing_domain_id=args.routing_domain_id,
        seed_event_id=args.event_id,
        dataset_classification=args.dataset_classification,
        profile=args.disclosure_profile,
        rendering=args.rendering,
    )
    try:
        with open_investigation_read_port() as port:
            model = ScriptedModel([_ABSTAIN]) if policy.uses_model else None
            result = run_investigation(port, config, policy, model)
    except InvestigationError as exc:
        return _refuse(exc.code.value, exc.safe_message)
    except Exception:
        # Nothing from an unexpected error is shown: it may quote the driver or the data.
        return _refuse("INTERNAL_ERROR", "The run failed.")

    output: Dict[str, Any] = {
        "brief": result.brief,
        "claimcheck": result.claimcheck,
        "content_sha256": result.content_sha256,
    }
    try:
        if trace_dir is not None:
            path = trace_dir / f"trace-{result.content_sha256}.jsonl"
            # The name is the content digest; an existing file must hold exactly this trace.
            text = _trace_text(result)
            if not path.exists():
                _write_new(path, text)
            elif path.read_text(encoding="utf-8") != text:
                raise OSError()
            output["trace_file"] = path.name
        if handle_map is not None:
            _write_new(handle_map, json.dumps(result.handle_map, indent=2, sort_keys=True) + "\n")
    except (OSError, UnicodeError):
        # The run is finished: keep its brief.
        failed = {"status": "ERROR", "error_code": "OUTPUT_WRITE_FAILED"}
        _emit({**output, **failed, "error_message": "Failed to write an output file."})
        return 2
    _emit(output)
    return 0 if result.abort_reason is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
