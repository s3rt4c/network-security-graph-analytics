"""
Bounded Zeek-Suricata Correlation Runner Service (Phase 4B).

Orchestrates bounded selection of Suricata :AlertEvent nodes, Phase 4B Neo4j
candidate retrieval, Phase 4A pure-Python correlation evaluation, and atomic
per-batch edge reconciliation via Neo4jCorrelationRepository.

Transaction & Safety Guarantees:
- Write mode (`dry_run=False`) enforces `ensure_schema(driver)` prior to evaluation
  (`MigrationRequiredError` propagates without automatic legacy V1 mutation).
- Dry-run mode (`dry_run=True`) runs strictly read-only schema verification
  (`verify_schema_read_only(driver)`) and read-only evaluation transactions —
  executing ZERO schema DDL (CREATE/DROP CONSTRAINT or INDEX) and ZERO graph writes.
- Keyset pagination (`after_cursor`, `has_more`, `next_cursor`) prevents bounded-page
  starvation across workspaces exceeding `max_alerts` without claiming complete coverage
  when only a page ran.
- `only_uncorrelated=True` skips alerts that already carry outgoing `:CORRELATED_WITH`
  edges and is therefore unsuitable for stale-edge revalidation; use default
  `only_uncorrelated=False` with keyset continuation for full reconciliation passes.
- Commits each batch independently in one retry-safe managed write transaction.
  Does NOT claim run-wide atomicity across multiple batches: if batch N+1 fails,
  batches 1..N remain committed while batch N+1 rolls back atomically; re-running
  is safe and idempotent.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import json
import logging
import os
import re
import stat
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from neo4j import GraphDatabase

from src.config import get_neo4j_config, get_neo4j_driver_kwargs
from src.correlation import CorrelationPolicy, SensorPairingPolicy, SensorPolicyMode
from src.graph.correlation_repository import (
    AlertSelectionCursor,
    Neo4jCorrelationRepository,
)
from src.graph.repository import chunk_list
from src.graph.schema import (
    MigrationRequiredError,
    SchemaNotReadyError,
    ensure_schema,
    verify_schema_read_only,
)
from src.ingestion.v2_models import format_canonical_decimal

logger = logging.getLogger(__name__)

# Strict unsigned base-10 decimal grammar (no sign, whitespace, underscores, or exponent)
_STRICT_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
MAX_DECIMAL_ARG_LENGTH = 64
MAX_SENSOR_PAIRS_FILE_BYTES = 1024 * 1024  # 1 MiB hard cap for --sensor-pairs-file


@dataclass(frozen=True)
class CorrelationRunSummary:
    """Structured counter summary for one bounded correlation runner execution.

    Counter Semantics:
    - When `dry_run=False`, all mutation counters (`correlations_created`,
      `correlations_unchanged`, `correlations_updated`, `stale_correlations_removed`,
      and `batches_committed`) reflect only actually committed write batches.
    - When `dry_run=True`, zero graph mutations and zero schema DDL statements are
      executed, and all mutation counters plus `batches_committed` remain strictly 0.
    - `incomplete_evaluations` counts alerts whose candidate set was TRUNCATED or
      experienced a RETRIEVAL_ERROR (never promoted to STRONG and never destructively
      deleted; existing edges are flagged `unverified_incomplete` in write mode).
    - `has_more` and `next_cursor` report exact keyset pagination state: when
      `has_more=True`, additional matching AlertEvents remain beyond this page and
      callers should resume with `after_cursor=summary.next_cursor`.
    - `alerts_excluded` and `excluded_event_ids` report existing AlertEvents that
      were excluded by active selection filters (`routing_domain_id`, `sensor_id`,
      or `only_uncorrelated=True`, including alerts correlated concurrently before
      lock acquisition) and were therefore neither evaluated nor written.
    """

    dry_run: bool
    policy_fingerprint: str
    evidence_version: str
    alerts_evaluated: int
    strong: int
    ambiguous: int
    insufficient: int
    rejected: int
    correlations_created: int
    correlations_unchanged: int
    correlations_updated: int
    stale_correlations_removed: int
    candidate_cap_exceeded: int
    retrieval_errors: int
    incomplete_evaluations: int
    batches_committed: int
    has_more: bool = False
    next_cursor: Optional[AlertSelectionCursor] = None
    alerts_excluded: int = 0
    excluded_event_ids: Tuple[str, ...] = ()


def run_alert_flow_correlation(
    *,
    policy: Optional[CorrelationPolicy] = None,
    routing_domain_id: Optional[str] = None,
    sensor_id: Optional[str] = None,
    event_ids: Optional[Iterable[str]] = None,
    only_uncorrelated: bool = False,
    max_alerts: int = 1000,
    batch_size: int = 100,
    after_cursor: Optional[Union[AlertSelectionCursor, str]] = None,
    dry_run: bool = False,
    driver=None,
) -> CorrelationRunSummary:
    """Select bounded Suricata AlertEvents and run Phase 4A + 4B correlation reconciliation.

    Pagination & Coverage Contract:
    - When `event_ids` is omitted, selects up to `max_alerts` Suricata AlertEvents in
      deterministic order `(timestamp_epoch_ns IS NULL ASC, timestamp_epoch_ns ASC, event_id ASC)`
      starting strictly after `after_cursor` (if provided).
    - Returns `has_more=True` and a deterministic `next_cursor` whenever additional
      matching alerts exist beyond the evaluated page; never silently claims full
      workspace coverage on a limited page.
    - Passing `event_ids` with more than `max_alerts` distinct IDs raises `ValueError`
      (explicit selections are never silently truncated).
    - Explicit `event_ids` intersect with every supplied selection filter
      (`routing_domain_id`, `sensor_id`, `only_uncorrelated=True`) in both dry-run and
      write mode. Excluded alerts are not evaluated or written and are reported via
      `alerts_excluded` / `excluded_event_ids` (missing IDs still raise `LookupError`).
    - `only_uncorrelated=True` is intended only for incremental correlation of newly
      ingested unlinked alerts and is unsuitable for stale-edge revalidation. In write
      mode, it is rechecked under the per-AlertEvent node write lock for both explicit
      `event_ids` and paged runs so concurrently linked alerts are not rewritten.

    Multi-batch progress semantics:
    Each batch of up to `batch_size` AlertEvents commits in its own managed Neo4j
    transaction. Multi-batch runs are NOT all-or-nothing across batches; if a failure
    interrupts batch K, batches 1..K-1 remain durably committed, batch K rolls back
    atomically, and re-running converges idempotently.
    """
    active_policy = policy if policy is not None else CorrelationPolicy()
    if not isinstance(active_policy, CorrelationPolicy):
        raise ValueError(f"policy must be a CorrelationPolicy or None, got {policy!r}")
    if not isinstance(only_uncorrelated, bool):
        raise ValueError(f"only_uncorrelated must be a bool, got {only_uncorrelated!r}")
    if not isinstance(dry_run, bool):
        raise ValueError(f"dry_run must be a bool, got {dry_run!r}")
    if isinstance(max_alerts, bool) or not isinstance(max_alerts, int) or max_alerts < 1:
        raise ValueError(f"max_alerts must be a positive integer, got {max_alerts!r}")
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
        raise ValueError(f"batch_size must be a positive integer, got {batch_size!r}")

    parsed_cursor: Optional[AlertSelectionCursor] = None
    if after_cursor is not None:
        if isinstance(after_cursor, AlertSelectionCursor):
            parsed_cursor = after_cursor
        elif isinstance(after_cursor, str):
            parsed_cursor = AlertSelectionCursor.from_token(after_cursor)
        else:
            raise ValueError(
                f"after_cursor must be an AlertSelectionCursor, token str, or None, got {after_cursor!r}"
            )

    norm_domain: Optional[str] = None
    if routing_domain_id is not None:
        if not isinstance(routing_domain_id, str) or not routing_domain_id.strip():
            raise ValueError(
                f"routing_domain_id must be a non-empty string or None, got {routing_domain_id!r}"
            )
        norm_domain = routing_domain_id.strip().lower()
        if "#" in norm_domain:
            raise ValueError(f"routing_domain_id cannot contain '#': {norm_domain!r}")

    norm_sensor: Optional[str] = None
    if sensor_id is not None:
        if not isinstance(sensor_id, str) or not sensor_id.strip():
            raise ValueError(f"sensor_id must be a non-empty string or None, got {sensor_id!r}")
        norm_sensor = sensor_id.strip().lower()

    explicit_ids: Optional[List[str]] = None
    if event_ids is not None:
        if parsed_cursor is not None:
            raise ValueError("after_cursor cannot be combined with explicit event_ids")
        dedup_ids: List[str] = []
        seen = set()
        for raw_id in event_ids:
            if not isinstance(raw_id, str) or not raw_id.strip():
                raise ValueError(f"event_id must be a non-empty string, got {raw_id!r}")
            clean_id = raw_id.strip()
            if clean_id not in seen:
                seen.add(clean_id)
                dedup_ids.append(clean_id)
        if len(dedup_ids) > max_alerts:
            raise ValueError(
                f"Explicit event_ids count ({len(dedup_ids)}) exceeds max_alerts ({max_alerts}). "
                "Increase max_alerts or split event_ids into smaller batches; explicit selections "
                "are never silently truncated."
            )
        explicit_ids = dedup_ids

    owns_driver = driver is None
    active_driver = driver

    alerts_evaluated = 0
    alerts_excluded = 0
    excluded_event_ids: List[str] = []
    strong = 0
    ambiguous = 0
    insufficient = 0
    rejected = 0
    correlations_created = 0
    correlations_unchanged = 0
    correlations_updated = 0
    stale_correlations_removed = 0
    candidate_cap_exceeded = 0
    retrieval_errors = 0
    incomplete_evaluations = 0
    batches_committed = 0
    has_more = False
    next_cursor: Optional[AlertSelectionCursor] = None

    try:
        if owns_driver:
            cfg = get_neo4j_config()
            driver_kwargs = get_neo4j_driver_kwargs(profile="cli")
            active_driver = GraphDatabase.driver(
                cfg["uri"],
                auth=(cfg["username"], cfg["password"]),
                **driver_kwargs,
            )

        active_driver.verify_connectivity()
        if dry_run:
            # Strict read-only preflight: never executes CREATE/DROP CONSTRAINT or INDEX DDL.
            verify_schema_read_only(active_driver)
        else:
            ensure_schema(active_driver)

        repo = Neo4jCorrelationRepository(active_driver)
        if explicit_ids is not None:
            selected_ids = explicit_ids
        else:
            page = repo.list_correlatable_alert_page(
                routing_domain_id=norm_domain,
                sensor_id=norm_sensor,
                only_uncorrelated=only_uncorrelated,
                max_alerts=max_alerts,
                after_cursor=parsed_cursor,
            )
            selected_ids = list(page.event_ids)
            has_more = page.has_more
            next_cursor = page.next_cursor

        for batch_ids in chunk_list(selected_ids, batch_size):
            try:
                batch_res = repo.correlate_alert_batch(
                    batch_ids,
                    policy=active_policy,
                    dry_run=dry_run,
                    routing_domain_id=norm_domain,
                    sensor_id=norm_sensor,
                    only_uncorrelated=only_uncorrelated,
                )
            except Exception as exc:
                logger.error(
                    "Correlation batch failed after %d committed batch(es): %s",
                    batches_committed,
                    exc,
                )
                raise

            alerts_evaluated += batch_res.alerts_evaluated
            alerts_excluded += batch_res.alerts_excluded
            excluded_event_ids.extend(batch_res.excluded_event_ids)
            strong += batch_res.strong
            ambiguous += batch_res.ambiguous
            insufficient += batch_res.insufficient
            rejected += batch_res.rejected
            correlations_created += batch_res.correlations_created
            correlations_unchanged += batch_res.correlations_unchanged
            correlations_updated += batch_res.correlations_updated
            stale_correlations_removed += batch_res.stale_correlations_removed
            candidate_cap_exceeded += batch_res.candidate_cap_exceeded
            retrieval_errors += batch_res.retrieval_errors
            incomplete_evaluations += batch_res.incomplete_evaluations
            if not dry_run and batch_res.alerts_evaluated > 0:
                batches_committed += 1
    finally:
        if owns_driver and active_driver is not None:
            active_driver.close()

    return CorrelationRunSummary(
        dry_run=dry_run,
        policy_fingerprint=active_policy.policy_fingerprint,
        evidence_version=active_policy.evidence_version,
        alerts_evaluated=alerts_evaluated,
        strong=strong,
        ambiguous=ambiguous,
        insufficient=insufficient,
        rejected=rejected,
        correlations_created=correlations_created,
        correlations_unchanged=correlations_unchanged,
        correlations_updated=correlations_updated,
        stale_correlations_removed=stale_correlations_removed,
        candidate_cap_exceeded=candidate_cap_exceeded,
        retrieval_errors=retrieval_errors,
        incomplete_evaluations=incomplete_evaluations,
        batches_committed=batches_committed,
        has_more=has_more,
        next_cursor=next_cursor,
        alerts_excluded=alerts_excluded,
        excluded_event_ids=tuple(sorted(excluded_event_ids)),
    )


def _has_control_chars(value: str) -> bool:
    """Return True if value contains any ASCII C0/DEL or Unicode C1 control character."""
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def parse_non_negative_decimal_arg(
    raw: Optional[str],
    *,
    flag_name: str,
) -> Decimal:
    """Parse a strict unsigned base-10 decimal CLI argument in seconds without float coercion.

    Contract:
    - ``None`` (flag omitted) returns ``Decimal("0")``.
    - Explicit strings must match ``^[0-9]+(?:\\.[0-9]+)?$`` with length <= 64 and ASCII digits only.
    - Rejects empty/whitespace strings, leading/trailing whitespace, control characters, signs
      (``+``/``-``), underscores, scientific notation (``1e-3``), ``NaN``/``Infinity``, leading or
      trailing dots (``.5`` / ``5.``), and non-ASCII digits.
    - Preserves full exact Decimal precision (including sub-nanosecond values) and verifies
      compatibility with ``format_canonical_decimal()``.
    """
    if raw is None:
        return Decimal("0")
    if not isinstance(raw, str):
        raise ValueError(f"Invalid {flag_name}: expected a decimal string, got {type(raw).__name__}.")
    if _has_control_chars(raw):
        raise ValueError(f"Invalid {flag_name}: control characters are not permitted.")
    if not raw:
        raise ValueError(f"Invalid {flag_name}: empty value is not permitted.")
    if len(raw) > MAX_DECIMAL_ARG_LENGTH:
        raise ValueError(
            f"Invalid {flag_name}: value exceeds maximum length of {MAX_DECIMAL_ARG_LENGTH} characters."
        )
    if not raw.isascii() or not _STRICT_NON_NEGATIVE_DECIMAL_RE.fullmatch(raw):
        raise ValueError(
            f"Invalid {flag_name}: expected an unsigned finite base-10 decimal in seconds "
            "(digits with optional fractional part, e.g. '0', '0.5', '1.25')."
        )
    try:
        value = Decimal(raw)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid {flag_name}: could not parse decimal value {raw!r}.") from exc

    if not value.is_finite() or value < 0:
        raise ValueError(f"Invalid {flag_name}: must be a finite non-negative Decimal.")

    format_canonical_decimal(value)
    return value


def _validate_cli_sensor_id(raw: Any, *, label: str) -> str:
    """Validate and canonically normalize a sensor ID provided via CLI flags or JSON."""
    if not isinstance(raw, str):
        raise ValueError(f"Invalid {label}: expected a non-empty string, got {type(raw).__name__}.")
    if _has_control_chars(raw):
        raise ValueError(f"Invalid {label}: control characters are not permitted.")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"Invalid {label}: sensor ID must be non-empty.")
    return cleaned.lower()


def parse_sensor_pair_arg(raw: str) -> Tuple[str, str]:
    """Parse one ``SURICATA_SENSOR=ZEEK_SENSOR`` CLI argument strictly."""
    if not isinstance(raw, str):
        raise ValueError(f"Invalid --sensor-pair: expected a string, got {type(raw).__name__}.")
    if _has_control_chars(raw):
        raise ValueError("Invalid --sensor-pair: control characters are not permitted.")
    if raw.count("=") != 1:
        raise ValueError(
            "Invalid --sensor-pair: expected exactly one '=' separator in 'SURICATA_SENSOR=ZEEK_SENSOR'."
        )
    left, right = raw.split("=", 1)
    suricata_id = _validate_cli_sensor_id(left, label="suricata_sensor_id in --sensor-pair")
    zeek_id = _validate_cli_sensor_id(right, label="zeek_sensor_id in --sensor-pair")
    return suricata_id, zeek_id


def parse_sensor_pair_args(raw_pairs: Sequence[str]) -> Dict[str, List[str]]:
    """Parse repeatable ``--sensor-pair`` values into a deterministic canonical mapping."""
    if isinstance(raw_pairs, (str, bytes)) or not raw_pairs:
        raise ValueError("At least one --sensor-pair entry is required.")
    merged: Dict[str, set[str]] = {}
    for entry in raw_pairs:
        suricata_id, zeek_id = parse_sensor_pair_arg(entry)
        merged.setdefault(suricata_id, set()).add(zeek_id)
    return {s_id: sorted(z_ids) for s_id, z_ids in sorted(merged.items())}


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """JSON object_pairs_hook rejecting duplicate raw or normalized sensor ID keys."""
    result: Dict[str, Any] = {}
    seen_raw: set[str] = set()
    seen_norm: Dict[str, str] = {}
    for key, value in pairs:
        if not isinstance(key, str):
            raise ValueError("Invalid --sensor-pairs-file: JSON object keys must be strings.")
        if _has_control_chars(key):
            raise ValueError(
                "Invalid --sensor-pairs-file: control characters are not permitted in JSON keys."
            )
        norm_key = key.strip().lower()
        if not norm_key:
            raise ValueError("Invalid --sensor-pairs-file: JSON keys must be non-empty sensor IDs.")
        if key in seen_raw:
            raise ValueError(f"Invalid --sensor-pairs-file: duplicate key {key!r}.")
        if norm_key in seen_norm:
            raise ValueError(
                f"Invalid --sensor-pairs-file: duplicate normalized suricata_sensor_id {norm_key!r} "
                f"(conflicts with {seen_norm[norm_key]!r})."
            )
        seen_raw.add(key)
        seen_norm[norm_key] = key
        result[key] = value
    return result


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid --sensor-pairs-file: non-standard JSON constant {token!r} is not permitted.")


def load_sensor_pairs_file(file_path: str) -> Dict[str, List[str]]:
    """Load and strictly validate a UTF-8 JSON explicit sensor-pairs file (max 1 MiB).

    Expected schema:
        ``{ "suricata_sensor_id": ["zeek_sensor_id", ...] }``

    Rejects missing files, directories, non-regular files (FIFOs/devices/sockets),
    files exceeding 1 MiB (via fstat + bounded read), invalid UTF-8, malformed or
    excessively nested JSON, duplicate raw or case/whitespace-normalized keys,
    empty objects/lists, non-list values (including strings-as-iterables, numbers,
    booleans, nulls, nested objects/arrays), and control characters. Clock-offset fields
    are not accepted in this schema.
    """
    if not isinstance(file_path, str) or _has_control_chars(file_path) or not file_path.strip():
        raise ValueError(
            "Invalid --sensor-pairs-file: expected a non-empty file path without control characters."
        )

    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(file_path, open_flags)
    except IsADirectoryError as exc:
        raise ValueError(
            f"Invalid --sensor-pairs-file: path is a directory, not a file: {file_path}"
        ) from exc
    except PermissionError as exc:
        if os.path.isdir(file_path):
            raise ValueError(
                f"Invalid --sensor-pairs-file: path is a directory, not a file: {file_path}"
            ) from exc
        raise
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"--sensor-pairs-file not found: {file_path}") from exc

    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise ValueError(
                f"Invalid --sensor-pairs-file: path is a directory, not a file: {file_path}"
            )
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(
                f"Invalid --sensor-pairs-file: path must be a regular file: {file_path}"
            )
        if st.st_size > MAX_SENSOR_PAIRS_FILE_BYTES:
            raise ValueError(
                f"Invalid --sensor-pairs-file: file exceeds maximum allowed size of "
                f"{MAX_SENSOR_PAIRS_FILE_BYTES} bytes (1 MiB)."
            )
    except Exception:
        os.close(fd)
        raise

    with os.fdopen(fd, "rb") as fh:
        raw_bytes = fh.read(MAX_SENSOR_PAIRS_FILE_BYTES + 1)

    if len(raw_bytes) > MAX_SENSOR_PAIRS_FILE_BYTES:
        raise ValueError(
            f"Invalid --sensor-pairs-file: file exceeds maximum allowed size of "
            f"{MAX_SENSOR_PAIRS_FILE_BYTES} bytes (1 MiB)."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid --sensor-pairs-file: file must be valid UTF-8 ({exc}).") from exc

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(
            f"Invalid --sensor-pairs-file: malformed or excessively nested JSON ({exc})."
        ) from exc

    if not isinstance(parsed, dict) or not parsed:
        raise ValueError(
            "Invalid --sensor-pairs-file: root must be a non-empty JSON object mapping "
            "suricata_sensor_id to a non-empty list of zeek_sensor_id strings."
        )

    normalized: Dict[str, List[str]] = {}
    for raw_suricata, raw_zeek_list in parsed.items():
        s_id = _validate_cli_sensor_id(
            raw_suricata,
            label="suricata_sensor_id key in --sensor-pairs-file",
        )
        if not isinstance(raw_zeek_list, list) or not raw_zeek_list:
            raise ValueError(
                f"Invalid --sensor-pairs-file: value for {raw_suricata!r} must be a non-empty JSON list "
                "of non-empty zeek_sensor_id strings."
            )
        zeek_set: set[str] = set()
        for idx, raw_zeek in enumerate(raw_zeek_list):
            if not isinstance(raw_zeek, str):
                raise ValueError(
                    f"Invalid --sensor-pairs-file: entry #{idx} for {raw_suricata!r} must be a non-empty "
                    f"string, got {type(raw_zeek).__name__}."
                )
            zeek_set.add(
                _validate_cli_sensor_id(
                    raw_zeek,
                    label=f"zeek_sensor_id[{idx}] for {raw_suricata!r} in --sensor-pairs-file",
                )
            )
        normalized[s_id] = sorted(zeek_set)

    return {s_id: normalized[s_id] for s_id in sorted(normalized)}


def build_sensor_pairing_policy(
    *,
    mode: str,
    sensor_pairs: Optional[Sequence[str]] = None,
    sensor_pairs_file: Optional[str] = None,
) -> SensorPairingPolicy:
    """Build a validated SensorPairingPolicy from CLI arguments with strict fail-closed rules."""
    has_cli_pairs = sensor_pairs is not None
    has_pairs_file = sensor_pairs_file is not None

    if has_cli_pairs and has_pairs_file:
        raise ValueError(
            "--sensor-pair and --sensor-pairs-file are mutually exclusive; "
            "specify only one source of explicit sensor pairs."
        )

    try:
        policy_mode = SensorPolicyMode(mode)
    except ValueError as exc:
        raise ValueError(f"Unsupported --sensor-policy-mode: {mode!r}.") from exc

    if policy_mode != SensorPolicyMode.EXPLICIT_PAIRS:
        if has_cli_pairs or has_pairs_file:
            raise ValueError(
                f"--sensor-pair and --sensor-pairs-file require --sensor-policy-mode "
                f"{SensorPolicyMode.EXPLICIT_PAIRS.value} (got {policy_mode.value})."
            )
        if policy_mode == SensorPolicyMode.SAME_SENSOR_ID:
            return SensorPairingPolicy.same_sensor_id()
        return SensorPairingPolicy.any_in_domain()

    if not has_cli_pairs and not has_pairs_file:
        raise ValueError(
            f"--sensor-policy-mode {SensorPolicyMode.EXPLICIT_PAIRS.value} requires either "
            "repeatable --sensor-pair or --sensor-pairs-file."
        )

    if has_cli_pairs:
        pairs_map = parse_sensor_pair_args(sensor_pairs)
    else:
        assert sensor_pairs_file is not None
        pairs_map = load_sensor_pairs_file(sensor_pairs_file)

    return SensorPairingPolicy.from_explicit_pairs(pairs_map)


def build_correlation_policy_from_args(args: argparse.Namespace) -> CorrelationPolicy:
    """Construct a validated CorrelationPolicy from parsed CLI arguments.

    Precedence & Safety:
    - Policy defaults are the base (0s tolerances, allow_tolerance_match=False,
      allow_missing_zeek_end=False, ANY_IN_DOMAIN); explicit CLI flags override defaults.
    - Nonzero temporal tolerances never auto-enable ``allow_tolerance_match`` or
      ``allow_missing_zeek_end``.
    """
    pre_start = parse_non_negative_decimal_arg(
        args.pre_start_tolerance_sec,
        flag_name="--pre-start-tolerance-sec",
    )
    post_end = parse_non_negative_decimal_arg(
        args.post_end_tolerance_sec,
        flag_name="--post-end-tolerance-sec",
    )
    point_post = parse_non_negative_decimal_arg(
        args.point_observation_post_tolerance_sec,
        flag_name="--point-observation-post-tolerance-sec",
    )
    sensor_policy = build_sensor_pairing_policy(
        mode=args.sensor_policy_mode,
        sensor_pairs=args.sensor_pairs,
        sensor_pairs_file=args.sensor_pairs_file,
    )
    if not isinstance(args.disallow_default_domain, bool):
        raise ValueError(
            f"disallow_default_domain must be a bool, got {args.disallow_default_domain!r}"
        )
    return CorrelationPolicy(
        pre_start_tolerance_sec=pre_start,
        post_end_tolerance_sec=post_end,
        point_observation_post_tolerance_sec=point_post,
        allow_tolerance_match=args.allow_tolerance_match,
        allow_missing_zeek_end=args.allow_missing_zeek_end,
        sensor_policy=sensor_policy,
        require_community_id=args.require_community_id,
        allow_default_domain=not args.disallow_default_domain,
        candidate_cap=args.candidate_cap,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run bounded Zeek-Suricata AlertEvent correlation and reconciliation (Phase 4B)."
    )
    parser.add_argument("--routing-domain-id", default=None, help="Filter AlertEvents by RoutingDomain ID.")
    parser.add_argument("--sensor-id", default=None, help="Filter AlertEvents by Suricata sensor ID.")
    parser.add_argument(
        "--event-id",
        action="append",
        dest="event_ids",
        default=None,
        help="Specific AlertEvent event_id to evaluate (repeatable).",
    )
    parser.add_argument(
        "--only-uncorrelated",
        action="store_true",
        help=(
            "Evaluate only AlertEvents currently lacking outgoing CORRELATED_WITH edges "
            "(unsuitable for stale-edge revalidation)."
        ),
    )
    parser.add_argument(
        "--after-cursor",
        default=None,
        help="Serialized JSON keyset continuation cursor token from a prior page's next_cursor.",
    )
    parser.add_argument(
        "--max-alerts",
        type=int,
        default=1000,
        help="Maximum number of AlertEvents to evaluate (default: 1000).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=100,
        help="Maximum AlertEvents per atomic Neo4j transaction batch (default: 100).",
    )
    parser.add_argument(
        "--candidate-cap",
        type=int,
        default=200,
        help="Maximum FlowObservation candidates per AlertEvent before failing closed (default: 200).",
    )
    parser.add_argument(
        "--pre-start-tolerance-sec",
        type=str,
        default=None,
        help=(
            "Optional non-negative base-10 decimal tolerance in seconds before Zeek flow start "
            "(default: 0; does NOT auto-enable --allow-tolerance-match)."
        ),
    )
    parser.add_argument(
        "--post-end-tolerance-sec",
        type=str,
        default=None,
        help=(
            "Optional non-negative base-10 decimal tolerance in seconds after Zeek flow end "
            "(default: 0; does NOT auto-enable --allow-tolerance-match)."
        ),
    )
    parser.add_argument(
        "--point-observation-post-tolerance-sec",
        type=str,
        default=None,
        help=(
            "Optional non-negative base-10 decimal tolerance in seconds after Zeek flow start "
            "for point observations or missing Zeek end (default: 0)."
        ),
    )
    parser.add_argument(
        "--allow-tolerance-match",
        action="store_true",
        help="Explicit opt-in allowing tolerance-window matches to qualify for automatic STRONG correlation.",
    )
    parser.add_argument(
        "--allow-missing-zeek-end",
        action="store_true",
        help="Explicit opt-in allowing NEAR_START_NO_END matches to qualify for automatic STRONG correlation.",
    )
    parser.add_argument(
        "--sensor-policy-mode",
        choices=[
            SensorPolicyMode.ANY_IN_DOMAIN.value,
            SensorPolicyMode.SAME_SENSOR_ID.value,
            SensorPolicyMode.EXPLICIT_PAIRS.value,
        ],
        default=SensorPolicyMode.ANY_IN_DOMAIN.value,
        help="Cross-sensor pairing policy (default: ANY_IN_DOMAIN).",
    )
    parser.add_argument(
        "--sensor-pair",
        action="append",
        dest="sensor_pairs",
        default=None,
        help=(
            "Explicit Suricata-to-Zeek sensor pairing in 'SURICATA_SENSOR=ZEEK_SENSOR' format "
            "(repeatable; requires --sensor-policy-mode EXPLICIT_PAIRS; mutually exclusive with --sensor-pairs-file)."
        ),
    )
    parser.add_argument(
        "--sensor-pairs-file",
        type=str,
        default=None,
        help=(
            "Path to UTF-8 JSON file mapping {\"suricata_sensor_id\": [\"zeek_sensor_id\", ...]} "
            "(max 1 MiB; requires --sensor-policy-mode EXPLICIT_PAIRS; mutually exclusive with --sensor-pair)."
        ),
    )
    parser.add_argument(
        "--require-community-id",
        action="store_true",
        help="Require Community ID corroboration for automatic STRONG matches.",
    )
    parser.add_argument(
        "--disallow-default-domain",
        action="store_true",
        help="Disallow automatic STRONG correlation in the 'default' RoutingDomain.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Evaluate in read-only mode without creating, updating, or deleting edges.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        policy = build_correlation_policy_from_args(args)
        summary = run_alert_flow_correlation(
            policy=policy,
            routing_domain_id=args.routing_domain_id,
            sensor_id=args.sensor_id,
            event_ids=args.event_ids,
            only_uncorrelated=args.only_uncorrelated,
            max_alerts=args.max_alerts,
            batch_size=args.batch_size,
            after_cursor=args.after_cursor,
            dry_run=args.dry_run,
        )
    except (
        ValueError,
        LookupError,
        MigrationRequiredError,
        SchemaNotReadyError,
        EnvironmentError,
        OSError,
    ) as exc:
        logger.error("Correlation runner failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        logger.exception("Unexpected error during correlation run: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    output = {
        "dry_run": summary.dry_run,
        "policy_fingerprint": summary.policy_fingerprint,
        "evidence_version": summary.evidence_version,
        "alerts_evaluated": summary.alerts_evaluated,
        "alerts_excluded": summary.alerts_excluded,
        "excluded_event_ids": list(summary.excluded_event_ids),
        "strong": summary.strong,
        "ambiguous": summary.ambiguous,
        "insufficient": summary.insufficient,
        "rejected": summary.rejected,
        "correlations_created": summary.correlations_created,
        "correlations_unchanged": summary.correlations_unchanged,
        "correlations_updated": summary.correlations_updated,
        "stale_correlations_removed": summary.stale_correlations_removed,
        "candidate_cap_exceeded": summary.candidate_cap_exceeded,
        "retrieval_errors": summary.retrieval_errors,
        "incomplete_evaluations": summary.incomplete_evaluations,
        "batches_committed": summary.batches_committed,
        "has_more": summary.has_more,
        "next_cursor": summary.next_cursor.to_token() if summary.next_cursor is not None else None,
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
