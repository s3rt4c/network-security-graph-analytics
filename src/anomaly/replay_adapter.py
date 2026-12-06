"""
Offline replay adapter converting V2 ``ZeekConnectionObservation`` streams into
deterministically ordered ``TemporalFlowEvent`` sequences with quality auditing.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Set, Tuple

from src.anomaly.models import (
    IngestionQualityReport,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
)
from src.anomaly.temporal import event_sort_key, extract_temporal_event
from src.ingestion.v2_models import ZeekConnectionObservation


class OfflineReplayAdapter:
    """Adapts an iterable of ``ZeekConnectionObservation`` records for deterministic replay."""

    def __init__(
        self,
        *,
        policy: TimestampAvailabilityPolicy = TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK,
        max_events: Optional[int] = None,
    ) -> None:
        if not isinstance(policy, TimestampAvailabilityPolicy):
            raise ValueError(f"policy must be TimestampAvailabilityPolicy, got {policy!r}")
        if max_events is not None:
            if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0:
                raise ValueError(f"max_events must be a positive integer or None, got {max_events!r}")
        self.policy = policy
        self.max_events = max_events

    def adapt(
        self,
        observations: Iterable[ZeekConnectionObservation],
    ) -> Tuple[List[TemporalFlowEvent], IngestionQualityReport]:
        """Filter, convert, audit, and deterministically order observations by availability time."""
        events: List[TemporalFlowEvent] = []
        total_input = 0
        excluded_missing_start_ts = 0
        excluded_missing_end_ts = 0
        excluded_invalid_timestamp = 0
        fallback_to_start_ts_count = 0
        routing_domains: Set[str] = set()
        sensor_ids: Set[str] = set()
        truncated = False

        try:
            for obs in observations:
                if self.max_events is not None and len(events) >= self.max_events:
                    truncated = True
                    break

                total_input += 1
                event, exclusion_reason = extract_temporal_event(obs, policy=self.policy)
                if event is None:
                    if exclusion_reason == "missing_start_ts":
                        excluded_missing_start_ts += 1
                    elif exclusion_reason == "missing_end_ts":
                        excluded_missing_end_ts += 1
                    else:
                        excluded_invalid_timestamp += 1
                    continue

                if event.availability_time_source == "start_epoch_fallback":
                    fallback_to_start_ts_count += 1

                routing_domains.add(event.routing_domain_id)
                sensor_ids.add(event.sensor_id)
                events.append(event)
        finally:
            close_fn = getattr(observations, "close", None)
            if callable(close_fn):
                close_fn()

        events.sort(key=event_sort_key)

        report = IngestionQualityReport(
            total_input=total_input,
            accepted=len(events),
            excluded_missing_start_ts=excluded_missing_start_ts,
            excluded_missing_end_ts=excluded_missing_end_ts,
            excluded_invalid_timestamp=excluded_invalid_timestamp,
            fallback_to_start_ts_count=fallback_to_start_ts_count,
            routing_domains=tuple(sorted(routing_domains)),
            sensor_ids=tuple(sorted(sensor_ids)),
            truncated_by_max_events=truncated,
        )
        return events, report
