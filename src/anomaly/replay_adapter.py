"""
Offline replay adapter converting V2 ``ZeekConnectionObservation`` streams into
deterministically ordered ``TemporalFlowEvent`` sequences with quality auditing.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Callable, Iterable, Iterator, List, Optional, Set, Tuple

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
        self.last_quality_report: Optional[IngestionQualityReport] = None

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
        self.last_quality_report = report
        return events, report

    def iter_ordered_events(
        self,
        observations: Iterable[ZeekConnectionObservation],
        *,
        on_quality_report: Optional[Callable[[IngestionQualityReport], None]] = None,
    ) -> Iterator[TemporalFlowEvent]:
        """Stream ``TemporalFlowEvent`` objects in O(1) adapter memory with fail-closed order checks.

        Requires input observations whose derived ``event_sort_key`` values are already
        non-decreasing (for example, pre-ordered replay files or streams). Raises ``ValueError``
        immediately if an out-of-order event is encountered rather than buffering or risking
        lookahead leakage. Always populates ``self.last_quality_report`` (and invokes
        ``on_quality_report`` if provided) in ``finally`` even on early close or error.
        """
        if on_quality_report is not None and not callable(on_quality_report):
            raise ValueError("on_quality_report must be callable or None")

        def _generator() -> Iterator[TemporalFlowEvent]:
            total_input = 0
            accepted = 0
            excluded_missing_start_ts = 0
            excluded_missing_end_ts = 0
            excluded_invalid_timestamp = 0
            fallback_to_start_ts_count = 0
            routing_domains: Set[str] = set()
            sensor_ids: Set[str] = set()
            truncated = False
            last_key: Optional[Tuple[Decimal, Decimal, str]] = None

            try:
                for obs in observations:
                    if self.max_events is not None and accepted >= self.max_events:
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

                    current_key = event_sort_key(event)
                    if last_key is not None and current_key < last_key:
                        raise ValueError(
                            "OfflineReplayAdapter.iter_ordered_events received out-of-order event: "
                            f"{current_key!r} < {last_key!r} (observation_id={event.observation_id!r})"
                        )
                    last_key = current_key

                    if event.availability_time_source == "start_epoch_fallback":
                        fallback_to_start_ts_count += 1

                    routing_domains.add(event.routing_domain_id)
                    sensor_ids.add(event.sensor_id)
                    accepted += 1
                    yield event
            finally:
                try:
                    close_fn = getattr(observations, "close", None)
                    if callable(close_fn):
                        close_fn()
                finally:
                    report = IngestionQualityReport(
                        total_input=total_input,
                        accepted=accepted,
                        excluded_missing_start_ts=excluded_missing_start_ts,
                        excluded_missing_end_ts=excluded_missing_end_ts,
                        excluded_invalid_timestamp=excluded_invalid_timestamp,
                        fallback_to_start_ts_count=fallback_to_start_ts_count,
                        routing_domains=tuple(sorted(routing_domains)),
                        sensor_ids=tuple(sorted(sensor_ids)),
                        truncated_by_max_events=truncated,
                    )
                    self.last_quality_report = report
                    if on_quality_report is not None:
                        on_quality_report(report)

        return _generator()
