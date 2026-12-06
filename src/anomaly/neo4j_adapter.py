"""
Strictly read-only Neo4j adapter for V2 ``:FlowObservation`` analytics reads.

Guarantees:
- Uses ONLY ``session.execute_read`` + ``unit_of_work(timeout=...)`` (zero writes, zero DDL)
- Queries V2 ``:FlowObservation`` nodes ONLY (NEVER V1 ``:COMMUNICATED_TO`` relationships)
- Requires an explicit ``routing_domain_id`` filter to prevent accidental cross-domain leakage
- Uses bounded keyset pagination (``observation_id > $cursor_observation_id``) so both
  nanosecond-indexed and sub-nanosecond (``start_epoch_ns IS NULL``) observations are read
  deterministically without skips or duplicates
- Reconstructs exact ``Decimal`` timestamps from ``start_epoch_decimal``, ``end_epoch_decimal``,
  and ``duration_decimal`` without float coercion
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Iterator, List, Optional, Tuple

from neo4j import unit_of_work

from src.anomaly.models import (
    IngestionQualityReport,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
)
from src.anomaly.replay_adapter import OfflineReplayAdapter
from src.config import get_neo4j_timeout_config, validate_timeout_seconds
from src.ingestion.v2_models import ZeekConnectionObservation

_MAX_BATCH_SIZE = 10_000

_CYPHER_READ_FLOW_OBSERVATIONS_PAGE = """
MATCH (fo:FlowObservation)
WHERE fo.routing_domain_id = $routing_domain_id
  AND ($sensor_id IS NULL OR fo.sensor_id = $sensor_id)
  AND ($start_epoch_ns_min IS NULL OR fo.start_epoch_ns >= $start_epoch_ns_min)
  AND ($start_epoch_ns_max IS NULL OR fo.start_epoch_ns <= $start_epoch_ns_max)
  AND ($cursor_observation_id IS NULL OR fo.observation_id > $cursor_observation_id)
RETURN fo.observation_id AS observation_id,
       fo.flow_key AS flow_key,
       fo.zeek_uid AS zeek_uid,
       fo.routing_domain_id AS routing_domain_id,
       fo.src_scoped_id AS src_scoped_id,
       fo.dst_scoped_id AS dst_scoped_id,
       fo.src_ip AS src_ip,
       fo.dst_ip AS dst_ip,
       fo.protocol AS protocol,
       fo.src_port AS src_port,
       fo.dst_port AS dst_port,
       fo.community_id AS community_id,
       fo.start_ts AS start_ts,
       fo.end_ts AS end_ts,
       fo.start_epoch_decimal AS start_epoch_decimal,
       fo.end_epoch_decimal AS end_epoch_decimal,
       fo.duration_decimal AS duration_decimal,
       fo.orig_bytes AS orig_bytes,
       fo.resp_bytes AS resp_bytes,
       fo.orig_pkts AS orig_pkts,
       fo.resp_pkts AS resp_pkts,
       fo.orig_ip_bytes AS orig_ip_bytes,
       fo.resp_ip_bytes AS resp_ip_bytes,
       fo.missed_bytes AS missed_bytes,
       fo.service AS service,
       fo.conn_state AS conn_state,
       fo.history AS history,
       fo.local_orig AS local_orig,
       fo.local_resp AS local_resp,
       fo.sensor_id AS sensor_id,
       fo.source_type AS source_type,
       fo.source_provenance AS source_provenance
ORDER BY fo.observation_id ASC
LIMIT $batch_size
"""


def _parse_optional_decimal(raw_val: Any, field_name: str, obs_id: str) -> Optional[Decimal]:
    if raw_val is None:
        return None
    if isinstance(raw_val, Decimal):
        return raw_val
    if isinstance(raw_val, str):
        cleaned = raw_val.strip()
        if not cleaned:
            return None
        try:
            return Decimal(cleaned)
        except InvalidOperation as exc:
            raise ValueError(
                f"Corrupt {field_name} decimal string {raw_val!r} on FlowObservation '{obs_id}'"
            ) from exc
    raise ValueError(
        f"Unexpected {field_name} type {type(raw_val).__name__} on FlowObservation '{obs_id}'"
    )


def _normalize_required_domain(routing_domain_id: str) -> str:
    if not isinstance(routing_domain_id, str) or not routing_domain_id.strip():
        raise ValueError("routing_domain_id must be a non-empty string")
    norm = routing_domain_id.strip().lower()
    if "#" in norm:
        raise ValueError(f"routing_domain_id cannot contain delimiter '#': {routing_domain_id!r}")
    return norm


def _normalize_optional_sensor(sensor_id: Optional[str]) -> Optional[str]:
    if sensor_id is None:
        return None
    if not isinstance(sensor_id, str) or not sensor_id.strip():
        raise ValueError("sensor_id must be a non-empty string or None")
    return sensor_id.strip().lower()


def _validate_optional_ns_bound(value: Optional[int], name: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer or None, got {value!r}")
    return value


class Neo4jFlowObservationReader:
    """Strictly read-only keyset-paginated reader for V2 ``:FlowObservation`` nodes."""

    def __init__(
        self,
        driver: Any,
        *,
        read_timeout_sec: Optional[float] = None,
        batch_size: int = 1000,
    ) -> None:
        if driver is None:
            raise ValueError("Neo4j driver cannot be None")
        self.driver = driver
        if read_timeout_sec is None:
            self.read_timeout_sec = get_neo4j_timeout_config()["read_query_timeout_sec"]
        else:
            self.read_timeout_sec = validate_timeout_seconds(
                read_timeout_sec, field_name="read_timeout_sec"
            )
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not (1 <= batch_size <= _MAX_BATCH_SIZE):
            raise ValueError(
                f"batch_size must be an integer in 1..{_MAX_BATCH_SIZE}, got {batch_size!r}"
            )
        self.batch_size = batch_size

    def _execute_read(self, session: Any, work_fn: Any, *args: Any, **kwargs: Any) -> Any:
        wrapped = unit_of_work(timeout=self.read_timeout_sec)(work_fn)
        return session.execute_read(wrapped, *args, **kwargs)

    @staticmethod
    def _record_to_observation(rec: Dict[str, Any]) -> ZeekConnectionObservation:
        obs_id = str(rec["observation_id"])
        return ZeekConnectionObservation(
            observation_id=obs_id,
            flow_key=str(rec["flow_key"]),
            zeek_uid=str(rec["zeek_uid"]),
            routing_domain_id=str(rec["routing_domain_id"]),
            src_scoped_id=str(rec["src_scoped_id"]),
            dst_scoped_id=str(rec["dst_scoped_id"]),
            src_ip=str(rec["src_ip"]),
            dst_ip=str(rec["dst_ip"]),
            protocol=str(rec["protocol"]),
            start_ts=str(rec["start_ts"]),
            src_port=rec.get("src_port"),
            dst_port=rec.get("dst_port"),
            community_id=rec.get("community_id"),
            start_epoch=_parse_optional_decimal(rec.get("start_epoch_decimal"), "start_epoch_decimal", obs_id),
            duration=_parse_optional_decimal(rec.get("duration_decimal"), "duration_decimal", obs_id),
            end_epoch=_parse_optional_decimal(rec.get("end_epoch_decimal"), "end_epoch_decimal", obs_id),
            end_ts=rec.get("end_ts"),
            orig_bytes=rec.get("orig_bytes"),
            resp_bytes=rec.get("resp_bytes"),
            orig_pkts=rec.get("orig_pkts"),
            resp_pkts=rec.get("resp_pkts"),
            orig_ip_bytes=rec.get("orig_ip_bytes"),
            resp_ip_bytes=rec.get("resp_ip_bytes"),
            missed_bytes=rec.get("missed_bytes"),
            service=rec.get("service"),
            conn_state=rec.get("conn_state"),
            history=rec.get("history"),
            local_orig=rec.get("local_orig"),
            local_resp=rec.get("local_resp"),
            sensor_id=str(rec.get("sensor_id") or "default"),
            source_type=str(rec.get("source_type") or "zeek"),
            source_provenance=rec.get("source_provenance"),
        )

    def iter_observations(
        self,
        *,
        routing_domain_id: str,
        sensor_id: Optional[str] = None,
        start_epoch_ns_min: Optional[int] = None,
        start_epoch_ns_max: Optional[int] = None,
        max_events: Optional[int] = None,
    ) -> Iterator[ZeekConnectionObservation]:
        """Stream ``ZeekConnectionObservation`` objects via read-only keyset-paginated batches."""
        norm_domain = _normalize_required_domain(routing_domain_id)
        norm_sensor = _normalize_optional_sensor(sensor_id)
        ns_min = _validate_optional_ns_bound(start_epoch_ns_min, "start_epoch_ns_min")
        ns_max = _validate_optional_ns_bound(start_epoch_ns_max, "start_epoch_ns_max")
        if ns_min is not None and ns_max is not None and ns_min > ns_max:
            raise ValueError(f"start_epoch_ns_min ({ns_min}) cannot exceed start_epoch_ns_max ({ns_max})")

        if max_events is not None:
            if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0:
                raise ValueError(f"max_events must be a positive integer or None, got {max_events!r}")

        yielded = 0
        cursor_obs_id: Optional[str] = None

        with self.driver.session() as session:
            while True:
                if max_events is not None and yielded >= max_events:
                    break
                remaining = (max_events - yielded) if max_events is not None else self.batch_size
                fetch_limit = min(self.batch_size, remaining)

                def _fetch_page(tx: Any, cur_id: Optional[str], lim: int) -> List[Dict[str, Any]]:
                    res = tx.run(
                        _CYPHER_READ_FLOW_OBSERVATIONS_PAGE,
                        routing_domain_id=norm_domain,
                        sensor_id=norm_sensor,
                        start_epoch_ns_min=ns_min,
                        start_epoch_ns_max=ns_max,
                        cursor_observation_id=cur_id,
                        batch_size=lim,
                    )
                    return [dict(record) for record in res]

                rows = self._execute_read(session, _fetch_page, cursor_obs_id, fetch_limit)
                if not rows:
                    break

                for row in rows:
                    cursor_obs_id = str(row["observation_id"])
                    yielded += 1
                    yield self._record_to_observation(row)

                if len(rows) < fetch_limit:
                    break

    def read_temporal_events(
        self,
        *,
        routing_domain_id: str,
        sensor_id: Optional[str] = None,
        start_epoch_ns_min: Optional[int] = None,
        start_epoch_ns_max: Optional[int] = None,
        policy: TimestampAvailabilityPolicy = TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK,
        max_events: Optional[int] = None,
    ) -> Tuple[List[TemporalFlowEvent], IngestionQualityReport]:
        """Read ``:FlowObservation`` records and adapt them into ordered ``TemporalFlowEvent``s."""
        adapter = OfflineReplayAdapter(policy=policy, max_events=max_events)
        return adapter.adapt(
            self.iter_observations(
                routing_domain_id=routing_domain_id,
                sensor_id=sensor_id,
                start_epoch_ns_min=start_epoch_ns_min,
                start_epoch_ns_max=start_epoch_ns_max,
                max_events=None,
            )
        )
