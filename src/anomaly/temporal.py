"""
Temporal semantics, windowing, edge-identity, and partitioning helpers for Phase 6 analytics.

Enforces explicit separation between:
- ``event_time`` (flow ``start_epoch``)
- ``availability_time`` (replay availability approximation via ``end_epoch`` or explicit fallback)

All timestamp arithmetic preserves arbitrary-precision ``Decimal`` semantics without
floating-point conversion or Decimal context rounding.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Optional, Tuple

from src.anomaly.models import (
    DataQualityLimitation,
    EdgeIdentityMode,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
)
from src.ingestion.v2_models import ZeekConnectionObservation


def _is_valid_non_negative_decimal(value: object) -> bool:
    return (
        isinstance(value, Decimal)
        and not isinstance(value, bool)
        and value.is_finite()
        and value >= 0
    )


def extract_temporal_event(
    obs: ZeekConnectionObservation,
    policy: TimestampAvailabilityPolicy = TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK,
) -> Tuple[Optional[TemporalFlowEvent], Optional[str]]:
    """Convert a V2 ``ZeekConnectionObservation`` into a strict label-free ``TemporalFlowEvent``.

    Returns:
        ``(event, None)`` when accepted, or ``(None, exclusion_reason)`` where
        ``exclusion_reason`` is one of:
        - ``"missing_start_ts"``
        - ``"missing_end_ts"``
        - ``"invalid_timestamp"``
    """
    if not isinstance(policy, TimestampAvailabilityPolicy):
        raise ValueError(f"Invalid TimestampAvailabilityPolicy: {policy!r}")

    if obs.start_epoch is None:
        return None, "missing_start_ts"

    if not _is_valid_non_negative_decimal(obs.start_epoch):
        return None, "invalid_timestamp"

    start_epoch = obs.start_epoch

    if obs.duration is not None and not _is_valid_non_negative_decimal(obs.duration):
        return None, "invalid_timestamp"

    end_epoch: Optional[Decimal] = None
    if obs.end_epoch is not None:
        if not _is_valid_non_negative_decimal(obs.end_epoch):
            return None, "invalid_timestamp"
        if obs.end_epoch < start_epoch:
            return None, "invalid_timestamp"
        end_epoch = obs.end_epoch
        availability_time = end_epoch
        availability_time_source = "end_epoch"
        limitations: Tuple[str, ...] = (
            DataQualityLimitation.APPROXIMATE_AVAILABILITY_TIME_END_EPOCH.value,
        )
    else:
        if policy == TimestampAvailabilityPolicy.END_TIME_REQUIRED:
            return None, "missing_end_ts"
        availability_time = start_epoch
        availability_time_source = "start_epoch_fallback"
        limitations = (DataQualityLimitation.MISSING_END_TIME_FALLBACK_START.value,)

    event = TemporalFlowEvent(
        observation_id=obs.observation_id,
        flow_key=obs.flow_key,
        routing_domain_id=obs.routing_domain_id,
        sensor_id=obs.sensor_id,
        src_scoped_id=obs.src_scoped_id,
        dst_scoped_id=obs.dst_scoped_id,
        src_ip=obs.src_ip,
        dst_ip=obs.dst_ip,
        protocol=obs.protocol,
        dst_port=obs.dst_port,
        event_time=start_epoch,
        availability_time=availability_time,
        availability_time_source=availability_time_source,
        end_epoch=end_epoch,
        duration=obs.duration,
        source_provenance=obs.source_provenance,
        limitations=limitations,
    )
    return event, None


def event_sort_key(event: TemporalFlowEvent) -> Tuple[Decimal, Decimal, str]:
    """Deterministic prequential replay ordering key: ``(availability_time, event_time, observation_id)``."""
    return (event.availability_time, event.event_time, event.observation_id)


def compute_window_bounds(ts: Decimal, window_seconds: int) -> Tuple[Decimal, Decimal]:
    """Compute exact half-open tumbling window bounds ``[window_start, window_end)`` for ``ts``.

    Uses exact arbitrary-precision integer floor division on whole seconds so sub-second
    or >28-digit Decimal epochs never suffer Decimal context precision errors.
    """
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds <= 0:
        raise ValueError(f"window_seconds must be a positive integer, got {window_seconds!r}")
    if not _is_valid_non_negative_decimal(ts):
        raise ValueError(f"ts must be a finite non-negative Decimal, got {ts!r}")

    whole_seconds = int(ts)
    window_start_int = (whole_seconds // window_seconds) * window_seconds
    window_end_int = window_start_int + window_seconds
    return Decimal(window_start_int), Decimal(window_end_int)


def build_edge_subject_id(
    event: TemporalFlowEvent,
    mode: EdgeIdentityMode = EdgeIdentityMode.DIRECTED_IP_PAIR,
) -> str:
    """Build deterministic directed edge subject identifier (ephemeral ``src_port`` is NEVER included)."""
    if mode == EdgeIdentityMode.DIRECTED_IP_PAIR:
        return f"{event.src_scoped_id}->{event.dst_scoped_id}"
    if mode == EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT:
        port_part = str(event.dst_port) if event.dst_port is not None else "none"
        return f"{event.src_scoped_id}->{event.dst_scoped_id}|{event.protocol}|{port_part}"
    raise ValueError(f"Unsupported EdgeIdentityMode: {mode!r}")


def partition_key(event: TemporalFlowEvent, per_sensor: bool = True) -> Tuple[str, str]:
    """Return the detector state isolation partition key for ``event``.

    Always isolates by ``routing_domain_id`` and additionally isolates by ``sensor_id``
    by default (``per_sensor=True``).
    """
    if per_sensor:
        return (event.routing_domain_id, event.sensor_id)
    return (event.routing_domain_id, "*")
