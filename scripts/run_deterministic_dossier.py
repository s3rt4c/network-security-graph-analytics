"""
Read-only CLI producing a verified Phase 7A deterministic JSON dossier (`eggia.dossier.v1`)
paired with its separate digest-bound `VerificationReport` (`eggia.verification.v1`).

Invoke as a module from the repository root (`C-11`):
    python -m scripts.run_deterministic_dossier --routing-domain-id <domain> --event-id <id>

Covered by the positive import allowlist (`ADR-001`, `R-01`, `N-06`, `C-03`):
- Never imports `neo4j`, `src.graph`, `src.api`, `src.anomaly`, `src.services`, `fastapi`, or `sys`.
- Imports ONLY `open_investigation_read_port` from `src.investigation.neo4j_adapter`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from src.investigation.errors import InvestigationError
from src.investigation.neo4j_adapter import open_investigation_read_port
from src.investigation.session import create_validated_session
from src.investigation.workflow import run_deterministic_investigation


def _emit_json_stdout(payload: Dict[str, Any]) -> None:
    """Print JSON safely even on non-UTF-8 Windows consoles (`C-11`)."""
    try:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    except UnicodeEncodeError:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the Phase 7A read-only deterministic investigation dossier workflow "
            "for one trusted routing domain and one Suricata event_id."
        )
    )
    parser.add_argument(
        "--routing-domain-id",
        required=True,
        help="Trusted caller routing_domain_id (validated once at session creation).",
    )
    parser.add_argument(
        "--event-id",
        required=True,
        help="Seed Suricata AlertEvent event_id.",
    )
    parser.add_argument(
        "--max-wall-clock-sec",
        type=float,
        default=30.0,
        help="Monotonic session wall-clock deadline in seconds (default: 30.0).",
    )
    parser.add_argument(
        "--window-half-width-sec",
        type=int,
        default=300,
        help="Half-width in seconds around seed alert timestamp for Tool 4 (default: 300).",
    )
    parser.add_argument(
        "--include-ledger",
        action="store_true",
        help="Include full in-memory ledger entries in output JSON for external re-verification.",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Optional output JSON file path (writes UTF-8; refuses overwrite unless --overwrite).",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting an existing --output file.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.output:
        out_path = Path(args.output)
        if out_path.exists() and not args.overwrite:
            _emit_json_stdout(
                {
                    "status": "ERROR",
                    "error_code": "INVALID_INPUT",
                    "error_message": "Output file already exists; pass --overwrite to replace it.",
                }
            )
            return 2

    try:
        with open_investigation_read_port(
            max_wall_clock_sec=args.max_wall_clock_sec
        ) as port:
            session = create_validated_session(
                port=port,
                routing_domain_id=args.routing_domain_id,
                max_wall_clock_sec=args.max_wall_clock_sec,
                default_window_half_width_sec=args.window_half_width_sec,
            )
            bundle = run_deterministic_investigation(
                port=port,
                session=session,
                seed_event_id=args.event_id,
            )
    except InvestigationError as exc:
        _emit_json_stdout(
            {
                "status": "ERROR",
                "error_code": exc.code.value,
                "error_message": exc.safe_message,
            }
        )
        return 2

    output_payload: Dict[str, Any] = {
        "dossier": bundle.dossier.model_dump(mode="json"),
        "verification_report": bundle.verification_report.model_dump(mode="json"),
        "stable_content_sha256": bundle.stable_content_sha256,
    }
    if args.include_ledger:
        output_payload["ledger"] = {
            "routing_domain_id": bundle.ledger.routing_domain_id,
            "ledger_sha256": bundle.ledger.canonical_digest_sha256(),
            "entries": [entry.model_dump(mode="json") for entry in bundle.ledger.entries()],
        }

    serialized = json.dumps(output_payload, indent=2, sort_keys=True, ensure_ascii=False)
    if args.output:
        try:
            Path(args.output).write_text(serialized + "\n", encoding="utf-8")
        except OSError:
            _emit_json_stdout(
                {
                    "status": "ERROR",
                    "error_code": "INVALID_INPUT",
                    "error_message": "Failed to write output file.",
                }
            )
            return 2
    else:
        _emit_json_stdout(output_payload)
    return 0 if bundle.verification_report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
