"""
Single allowlisted Neo4j read-only adapter and sole port factory (`ADR-001`, `ADR-002`).

Security & Architecture Invariants:
- Sole module in `src/investigation/` permitted to import `neo4j`, `src.config`, or `src.graph.*`.
- Owns every Cypher query executed in Phase 7A inside `APPROVED_QUERY_REGISTRY` (all Neo4j 5.0+
  compatible with explicit `WITH ... ORDER BY ... LIMIT` and post-`RETURN ORDER BY` per `C-12`).
- `.run` attribute access is permitted ONLY inside `_run_registered_query`, which enforces
  membership in `APPROVED_QUERY_REGISTRY` (`UNREGISTERED_QUERY` on violation) and checks the
  session's monotonic deadline before every query (`C-07`).
- Never directly imports, references, instantiates, or calls `Neo4jRepository`,
  `Neo4jCorrelationRepository`, `Neo4jReadRepository`, `ensure_schema`,
  `correlate_alert_batch`, or `reconcile_alert_in_tx`.
- Two-step anchor match + count-only integrity probe prevents foreign-domain data leakage
  while failing closed with `INTEGRITY_ERROR` on cross-domain/NULL neighbors (`R-02`).
- Tool 2 Path A checks endpoints only for flows already filtered to `$routing_domain_id`,
  so legitimate foreign-domain flows sharing a Community ID are safely ignored (`N-07`).
- Tool 2 Path B matches Phase 4B's scoped_id endpoint pattern without filtering endpoint
  `routing_domain_id` in Cypher so corrupted endpoints fail closed in Python (`C-08`).
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

from neo4j import GraphDatabase, unit_of_work
from neo4j.exceptions import AuthError, ClientError, DriverError, Neo4jError, ServiceUnavailable, TransientError

from src.config import (
    get_neo4j_driver_kwargs,
    get_neo4j_timeout_config,
    get_optional_neo4j_config,
)
from src.correlation import (
    CandidateCompleteness,
    CorrelationStatus,
    alert_to_snapshot,
    correlate_alert_to_flows,
)
from src.graph.correlation_repository import (
    compute_correlation_evidence_digest,
    merge_and_classify_candidates,
    resolve_allowed_zeek_sensors,
)
from src.investigation.errors import (
    InvestigationDatabaseUnavailableError,
    InvestigationDeadlineExceededError,
    InvestigationError,
    InvestigationErrorCode,
    InvestigationIntegrityError,
    InvestigationQueryTimeoutError,
)
from src.investigation.models import (
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    AlertDefinitionRecord,
    AlertEventRecord,
    CorrelationEdgeRecord,
    DriftReasonCode,
    FlowDirection,
    FlowObservationDetailPayload,
    FlowObservationRecord,
    HostFlowsWindowPayload,
    IpEndpointRecord,
    PolicyComparisonStatus,
    format_epoch_ns_str,
    normalize_verification_status,
)
from src.investigation.session import InvestigationSessionContext


# ---------------------------------------------------------------------------
# Approved Static Read-Only Cypher Registry (APPROVED_QUERY_REGISTRY)
# ---------------------------------------------------------------------------

CYPHER_CHECK_ROUTING_DOMAIN_EXISTS = """
MATCH (rd:RoutingDomain {domain_id: $routing_domain_id})
RETURN count(rd) AS domain_count
"""

CYPHER_TOOL1_ANCHOR_ALERT = """
MATCH (ae:AlertEvent {event_id: $event_id, routing_domain_id: $routing_domain_id})
WHERE ae.source_type = 'suricata'
OPTIONAL MATCH (ae)-[:TRIGGERED_RULE]->(ad:AlertDefinition)
RETURN ae.event_id AS event_id,
       ae.routing_domain_id AS routing_domain_id,
       ae.source_type AS source_type,
       ae.sensor_id AS sensor_id,
       ae.alert_definition_id AS alert_definition_id,
       ae.log_source_id AS log_source_id,
       ae.src_scoped_id AS src_scoped_id,
       ae.dst_scoped_id AS dst_scoped_id,
       ae.src_ip AS src_ip,
       ae.dst_ip AS dst_ip,
       ae.protocol AS protocol,
       ae.src_port AS src_port,
       ae.dst_port AS dst_port,
       ae.community_id AS community_id,
       ae.timestamp_source AS timestamp_source,
       ae.timestamp_epoch_decimal AS timestamp_epoch_decimal,
       ae.timestamp_epoch_ns AS timestamp_epoch_ns,
       ae.gid AS gid,
       ae.sid AS sid,
       ae.rev AS rev,
       ae.signature AS signature,
       ae.category AS category,
       ae.severity AS severity,
       ae.action AS action,
       ae.app_proto AS app_proto,
       ae.direction AS direction,
       ad.definition_id AS def_definition_id,
       ad.engine AS def_engine,
       ad.ruleset_namespace AS def_ruleset_namespace,
       ad.gid AS def_gid,
       ad.sid AS def_sid,
       [(ae)-[:HAS_SOURCE]->(sip:IPAddress)
        WHERE sip.routing_domain_id = $routing_domain_id | {
            scoped_id: sip.scoped_id,
            address: sip.address,
            routing_domain_id: sip.routing_domain_id
        }] AS src_endpoints,
       [(ae)-[:HAS_DESTINATION]->(dip:IPAddress)
        WHERE dip.routing_domain_id = $routing_domain_id | {
            scoped_id: dip.scoped_id,
            address: dip.address,
            routing_domain_id: dip.routing_domain_id
        }] AS dst_endpoints
"""

CYPHER_TOOL1_INTEGRITY_PROBE = """
MATCH (ae:AlertEvent {event_id: $event_id, routing_domain_id: $routing_domain_id})
WHERE ae.source_type = 'suricata'
CALL {
    WITH ae
    OPTIONAL MATCH (ae)-[:HAS_SOURCE|HAS_DESTINATION]->(ip:IPAddress)
    WHERE ip.routing_domain_id IS NULL
       OR trim(toString(ip.routing_domain_id)) = ''
       OR ip.routing_domain_id <> $routing_domain_id
    RETURN count(ip) AS bad_alert_ips
}
CALL {
    WITH ae
    OPTIONAL MATCH (ae)-[r:CORRELATED_WITH]->(fo:FlowObservation)
    WHERE r.routing_domain_id IS NULL
       OR trim(toString(r.routing_domain_id)) = ''
       OR r.routing_domain_id <> $routing_domain_id
       OR fo.routing_domain_id IS NULL
       OR trim(toString(fo.routing_domain_id)) = ''
       OR fo.routing_domain_id <> $routing_domain_id
    RETURN count(r) AS bad_corr_or_flows
}
CALL {
    WITH ae
    OPTIONAL MATCH (ae)-[:CORRELATED_WITH]->(fo:FlowObservation)-[:HAS_ORIGINATOR|HAS_RESPONDER]->(fip:IPAddress)
    WHERE fip.routing_domain_id IS NULL
       OR trim(toString(fip.routing_domain_id)) = ''
       OR fip.routing_domain_id <> $routing_domain_id
    RETURN count(fip) AS bad_flow_ips
}
RETURN (bad_alert_ips + bad_corr_or_flows + bad_flow_ips) AS corrupted_neighbor_count
"""

# C-12: Uses standard Cypher 5.x WITH ... ORDER BY ... LIMIT followed by RETURN ... ORDER BY.
CYPHER_TOOL1_CORRELATIONS = """
MATCH (ae:AlertEvent {event_id: $event_id, routing_domain_id: $routing_domain_id})-[r:CORRELATED_WITH]->(fo:FlowObservation)
WHERE ae.source_type = 'suricata'
  AND r.routing_domain_id = $routing_domain_id
  AND fo.routing_domain_id = $routing_domain_id
  AND fo.source_type = 'zeek'
WITH r, fo
ORDER BY CASE
             WHEN r.verification_status = 'verified' THEN 0
             WHEN r.verification_status = 'unverified_incomplete' THEN 1
             ELSE 2
         END ASC,
         CASE WHEN fo.start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
         fo.start_epoch_ns ASC,
         fo.observation_id ASC,
         CASE WHEN r.evidence_digest IS NULL THEN 1 ELSE 0 END ASC,
         r.evidence_digest ASC,
         CASE WHEN r.policy_fingerprint IS NULL THEN 1 ELSE 0 END ASC,
         r.policy_fingerprint ASC
LIMIT $fetch_limit
RETURN fo.observation_id AS observation_id,
       fo.routing_domain_id AS routing_domain_id,
       fo.source_type AS source_type,
       fo.zeek_uid AS zeek_uid,
       fo.sensor_id AS sensor_id,
       fo.src_scoped_id AS src_scoped_id,
       fo.dst_scoped_id AS dst_scoped_id,
       fo.src_ip AS src_ip,
       fo.dst_ip AS dst_ip,
       fo.protocol AS protocol,
       fo.src_port AS src_port,
       fo.dst_port AS dst_port,
       fo.community_id AS community_id,
       fo.service AS service,
       fo.conn_state AS conn_state,
       fo.start_ts AS start_ts,
       fo.end_ts AS end_ts,
       fo.start_epoch_decimal AS start_epoch_decimal,
       fo.end_epoch_decimal AS end_epoch_decimal,
       fo.duration_decimal AS duration_decimal,
       fo.start_epoch_ns AS start_epoch_ns,
       fo.end_epoch_ns AS end_epoch_ns,
       fo.orig_bytes AS orig_bytes,
       fo.resp_bytes AS resp_bytes,
       fo.orig_pkts AS orig_pkts,
       fo.resp_pkts AS resp_pkts,
       [(fo)-[:HAS_ORIGINATOR]->(orig:IPAddress)
        WHERE orig.routing_domain_id = $routing_domain_id | {
            scoped_id: orig.scoped_id,
            address: orig.address,
            routing_domain_id: orig.routing_domain_id
        }] AS orig_endpoints,
       [(fo)-[:HAS_RESPONDER]->(resp:IPAddress)
        WHERE resp.routing_domain_id = $routing_domain_id | {
            scoped_id: resp.scoped_id,
            address: resp.address,
            routing_domain_id: resp.routing_domain_id
        }] AS resp_endpoints,
       r.routing_domain_id AS edge_routing_domain_id,
       r.evidence_digest AS evidence_digest,
       r.policy_fingerprint AS policy_fingerprint,
       r.verification_status AS verification_status,
       r.correlation_method AS correlation_method,
       r.evidence_version AS evidence_version,
       r.tuple_orientation AS tuple_orientation,
       r.community_id_agreement AS community_id_agreement,
       r.temporal_relation AS temporal_relation,
       r.temporal_delta_decimal AS temporal_delta_decimal,
       r.used_decimal_fallback AS used_decimal_fallback,
       r.sensor_context AS sensor_context,
       r.last_incomplete_reason AS last_incomplete_reason,
       r.last_incomplete_at_utc AS last_incomplete_at_utc,
       r.decided_at_utc AS decided_at_utc
ORDER BY CASE
             WHEN verification_status = 'verified' THEN 0
             WHEN verification_status = 'unverified_incomplete' THEN 1
             ELSE 2
         END ASC,
         CASE WHEN start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
         start_epoch_ns ASC,
         observation_id ASC,
         CASE WHEN evidence_digest IS NULL THEN 1 ELSE 0 END ASC,
         evidence_digest ASC,
         CASE WHEN policy_fingerprint IS NULL THEN 1 ELSE 0 END ASC,
         policy_fingerprint ASC
"""

CYPHER_TOOL2_LOAD_ALERT = """
MATCH (ae:AlertEvent {event_id: $event_id, routing_domain_id: $routing_domain_id})
WHERE ae.source_type = 'suricata'
RETURN ae.event_id AS event_id,
       ae.alert_definition_id AS alert_definition_id,
       ae.log_source_id AS log_source_id,
       ae.sensor_id AS sensor_id,
       ae.routing_domain_id AS routing_domain_id,
       ae.src_scoped_id AS src_scoped_id,
       ae.dst_scoped_id AS dst_scoped_id,
       ae.src_ip AS src_ip,
       ae.dst_ip AS dst_ip,
       ae.timestamp_source AS timestamp_source,
       ae.timestamp_epoch_decimal AS timestamp_epoch_decimal,
       ae.timestamp_epoch_ns AS timestamp_epoch_ns,
       ae.protocol AS protocol,
       ae.src_port AS src_port,
       ae.dst_port AS dst_port,
       ae.community_id AS community_id,
       ae.source_type AS source_type,
       ae.source_provenance AS source_provenance
"""

_TOOL2_CANDIDATE_PROJECTION = """
OPTIONAL MATCH (fo)-[:HAS_ORIGINATOR]->(orig:IPAddress)
OPTIONAL MATCH (fo)-[:HAS_RESPONDER]->(resp:IPAddress)
RETURN fo.observation_id AS observation_id,
       fo.zeek_uid AS zeek_uid,
       fo.routing_domain_id AS routing_domain_id,
       coalesce(orig.scoped_id, fo.src_scoped_id) AS src_scoped_id,
       coalesce(resp.scoped_id, fo.dst_scoped_id) AS dst_scoped_id,
       coalesce(orig.address, fo.src_ip) AS src_ip,
       coalesce(resp.address, fo.dst_ip) AS dst_ip,
       orig.routing_domain_id AS orig_routing_domain_id,
       resp.routing_domain_id AS resp_routing_domain_id,
       (orig IS NOT NULL) AS has_orig_node,
       (resp IS NOT NULL) AS has_resp_node,
       fo.protocol AS protocol,
       fo.src_port AS src_port,
       fo.dst_port AS dst_port,
       fo.community_id AS community_id,
       fo.start_ts AS start_ts,
       fo.start_epoch_decimal AS start_epoch_decimal,
       fo.end_epoch_decimal AS end_epoch_decimal,
       fo.duration_decimal AS duration_decimal,
       fo.start_epoch_ns AS start_epoch_ns,
       fo.end_epoch_ns AS end_epoch_ns,
       fo.sensor_id AS sensor_id,
       fo.source_type AS source_type,
       fo.source_provenance AS source_provenance
ORDER BY observation_id ASC
"""

# N-07: Filters fo.routing_domain_id = $routing_domain_id first so foreign-domain flows
# sharing a Community ID are legitimately ignored; endpoints of same-domain flows are checked.
CYPHER_TOOL2_PATH_A_CANDIDATES = (
    """
MATCH (fo:FlowObservation {community_id: $community_id})
WHERE fo.routing_domain_id = $routing_domain_id
  AND fo.source_type = 'zeek'
  AND ($allowed_sensors IS NULL OR toLower(trim(fo.sensor_id)) IN $allowed_sensors)
WITH fo
ORDER BY fo.observation_id ASC
LIMIT $fetch_limit
"""
    + _TOOL2_CANDIDATE_PROJECTION
)

# C-08: Matches Phase 4B's scoped_id endpoint patterns without pre-filtering endpoint domain
# in Cypher so any corrupted endpoint on a matching scoped_id fails closed in Python.
CYPHER_TOOL2_PATH_B_CANDIDATES = (
    """
CALL {
    MATCH (a:IPAddress {scoped_id: $src_scoped_id})<-[:HAS_ORIGINATOR]-(fo:FlowObservation)-[:HAS_RESPONDER]->(b:IPAddress {scoped_id: $dst_scoped_id})
    WHERE fo.routing_domain_id = $routing_domain_id
      AND fo.source_type = 'zeek'
      AND ($allowed_sensors IS NULL OR toLower(trim(fo.sensor_id)) IN $allowed_sensors)
    RETURN fo
    UNION
    MATCH (b:IPAddress {scoped_id: $dst_scoped_id})<-[:HAS_ORIGINATOR]-(fo:FlowObservation)-[:HAS_RESPONDER]->(a:IPAddress {scoped_id: $src_scoped_id})
    WHERE fo.routing_domain_id = $routing_domain_id
      AND fo.source_type = 'zeek'
      AND ($allowed_sensors IS NULL OR toLower(trim(fo.sensor_id)) IN $allowed_sensors)
    RETURN fo
}
WITH fo
ORDER BY fo.observation_id ASC
LIMIT $fetch_limit
"""
    + _TOOL2_CANDIDATE_PROJECTION
)

CYPHER_TOOL2_EXISTING_CORRELATIONS = """
MATCH (ae:AlertEvent {event_id: $event_id, routing_domain_id: $routing_domain_id})-[r:CORRELATED_WITH]->(fo:FlowObservation)
WHERE ae.source_type = 'suricata'
  AND r.routing_domain_id = $routing_domain_id
  AND fo.routing_domain_id = $routing_domain_id
  AND fo.source_type = 'zeek'
WITH r, fo
ORDER BY fo.observation_id ASC,
         CASE WHEN r.evidence_digest IS NULL THEN 1 ELSE 0 END ASC,
         r.evidence_digest ASC,
         CASE WHEN r.policy_fingerprint IS NULL THEN 1 ELSE 0 END ASC,
         r.policy_fingerprint ASC
LIMIT $fetch_limit
RETURN fo.observation_id AS observation_id,
       r.routing_domain_id AS edge_routing_domain_id,
       r.evidence_digest AS evidence_digest,
       r.policy_fingerprint AS policy_fingerprint,
       r.verification_status AS verification_status,
       r.correlation_method AS correlation_method,
       r.evidence_version AS evidence_version,
       r.tuple_orientation AS tuple_orientation,
       r.community_id_agreement AS community_id_agreement,
       r.temporal_relation AS temporal_relation,
       r.temporal_delta_decimal AS temporal_delta_decimal,
       r.used_decimal_fallback AS used_decimal_fallback,
       r.sensor_context AS sensor_context,
       r.last_incomplete_reason AS last_incomplete_reason,
       r.last_incomplete_at_utc AS last_incomplete_at_utc,
       r.decided_at_utc AS decided_at_utc
ORDER BY observation_id ASC,
         CASE WHEN evidence_digest IS NULL THEN 1 ELSE 0 END ASC,
         evidence_digest ASC,
         CASE WHEN policy_fingerprint IS NULL THEN 1 ELSE 0 END ASC,
         policy_fingerprint ASC
"""

CYPHER_TOOL3_ANCHOR_FLOW = """
MATCH (fo:FlowObservation {observation_id: $observation_id, routing_domain_id: $routing_domain_id})
WHERE fo.source_type = 'zeek'
RETURN fo.observation_id AS observation_id,
       fo.routing_domain_id AS routing_domain_id,
       fo.source_type AS source_type,
       fo.zeek_uid AS zeek_uid,
       fo.sensor_id AS sensor_id,
       fo.src_scoped_id AS src_scoped_id,
       fo.dst_scoped_id AS dst_scoped_id,
       fo.src_ip AS src_ip,
       fo.dst_ip AS dst_ip,
       fo.protocol AS protocol,
       fo.src_port AS src_port,
       fo.dst_port AS dst_port,
       fo.community_id AS community_id,
       fo.service AS service,
       fo.conn_state AS conn_state,
       fo.start_ts AS start_ts,
       fo.end_ts AS end_ts,
       fo.start_epoch_decimal AS start_epoch_decimal,
       fo.end_epoch_decimal AS end_epoch_decimal,
       fo.duration_decimal AS duration_decimal,
       fo.start_epoch_ns AS start_epoch_ns,
       fo.end_epoch_ns AS end_epoch_ns,
       fo.orig_bytes AS orig_bytes,
       fo.resp_bytes AS resp_bytes,
       fo.orig_pkts AS orig_pkts,
       fo.resp_pkts AS resp_pkts,
       [(fo)-[:HAS_ORIGINATOR]->(orig:IPAddress)
        WHERE orig.routing_domain_id = $routing_domain_id | {
            scoped_id: orig.scoped_id,
            address: orig.address,
            routing_domain_id: orig.routing_domain_id
        }] AS orig_endpoints,
       [(fo)-[:HAS_RESPONDER]->(resp:IPAddress)
        WHERE resp.routing_domain_id = $routing_domain_id | {
            scoped_id: resp.scoped_id,
            address: resp.address,
            routing_domain_id: resp.routing_domain_id
        }] AS resp_endpoints
"""

CYPHER_TOOL3_INTEGRITY_PROBE = """
MATCH (fo:FlowObservation {observation_id: $observation_id, routing_domain_id: $routing_domain_id})
WHERE fo.source_type = 'zeek'
CALL {
    WITH fo
    OPTIONAL MATCH (fo)-[:HAS_ORIGINATOR|HAS_RESPONDER]->(ip:IPAddress)
    WHERE ip.routing_domain_id IS NULL
       OR trim(toString(ip.routing_domain_id)) = ''
       OR ip.routing_domain_id <> $routing_domain_id
    RETURN count(ip) AS bad_flow_ips
}
CALL {
    WITH fo
    OPTIONAL MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo)
    WHERE r.routing_domain_id IS NULL
       OR trim(toString(r.routing_domain_id)) = ''
       OR r.routing_domain_id <> $routing_domain_id
       OR ae.routing_domain_id IS NULL
       OR trim(toString(ae.routing_domain_id)) = ''
       OR ae.routing_domain_id <> $routing_domain_id
    RETURN count(r) AS bad_corr_or_alerts
}
CALL {
    WITH fo
    OPTIONAL MATCH (ae:AlertEvent)-[:CORRELATED_WITH]->(fo)
    OPTIONAL MATCH (ae)-[:HAS_SOURCE|HAS_DESTINATION]->(aip:IPAddress)
    WHERE aip.routing_domain_id IS NULL
       OR trim(toString(aip.routing_domain_id)) = ''
       OR aip.routing_domain_id <> $routing_domain_id
    RETURN count(aip) AS bad_alert_ips
}
RETURN (bad_flow_ips + bad_corr_or_alerts + bad_alert_ips) AS corrupted_neighbor_count
"""

CYPHER_TOOL3_INBOUND_ALERTS = """
MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation {observation_id: $observation_id, routing_domain_id: $routing_domain_id})
WHERE fo.source_type = 'zeek'
  AND ae.source_type = 'suricata'
  AND ae.routing_domain_id = $routing_domain_id
  AND r.routing_domain_id = $routing_domain_id
WITH ae, r
ORDER BY ae.event_id ASC,
         CASE WHEN r.evidence_digest IS NULL THEN 1 ELSE 0 END ASC,
         r.evidence_digest ASC,
         CASE WHEN r.policy_fingerprint IS NULL THEN 1 ELSE 0 END ASC,
         r.policy_fingerprint ASC
LIMIT $fetch_limit
RETURN ae.event_id AS event_id,
       ae.routing_domain_id AS routing_domain_id,
       ae.source_type AS source_type,
       ae.sensor_id AS sensor_id,
       ae.alert_definition_id AS alert_definition_id,
       ae.log_source_id AS log_source_id,
       ae.src_scoped_id AS src_scoped_id,
       ae.dst_scoped_id AS dst_scoped_id,
       ae.src_ip AS src_ip,
       ae.dst_ip AS dst_ip,
       ae.protocol AS protocol,
       ae.src_port AS src_port,
       ae.dst_port AS dst_port,
       ae.community_id AS community_id,
       ae.timestamp_source AS timestamp_source,
       ae.timestamp_epoch_decimal AS timestamp_epoch_decimal,
       ae.timestamp_epoch_ns AS timestamp_epoch_ns,
       ae.gid AS gid,
       ae.sid AS sid,
       ae.rev AS rev,
       ae.signature AS signature,
       ae.category AS category,
       ae.severity AS severity,
       ae.action AS action,
       ae.app_proto AS app_proto,
       ae.direction AS direction,
       r.routing_domain_id AS edge_routing_domain_id,
       r.evidence_digest AS evidence_digest,
       r.policy_fingerprint AS policy_fingerprint,
       r.verification_status AS verification_status,
       r.correlation_method AS correlation_method,
       r.evidence_version AS evidence_version,
       r.tuple_orientation AS tuple_orientation,
       r.community_id_agreement AS community_id_agreement,
       r.temporal_relation AS temporal_relation,
       r.temporal_delta_decimal AS temporal_delta_decimal,
       r.used_decimal_fallback AS used_decimal_fallback,
       r.sensor_context AS sensor_context,
       r.last_incomplete_reason AS last_incomplete_reason,
       r.last_incomplete_at_utc AS last_incomplete_at_utc,
       r.decided_at_utc AS decided_at_utc
ORDER BY event_id ASC,
         CASE WHEN evidence_digest IS NULL THEN 1 ELSE 0 END ASC,
         evidence_digest ASC,
         CASE WHEN policy_fingerprint IS NULL THEN 1 ELSE 0 END ASC,
         policy_fingerprint ASC
"""

CYPHER_TOOL4_ANCHOR_HOST = """
MATCH (ip:IPAddress {address: $host_ip, routing_domain_id: $routing_domain_id})
RETURN ip.scoped_id AS scoped_id,
       ip.address AS address,
       ip.routing_domain_id AS routing_domain_id
"""


def _build_tool4_integrity_probe(rel_pattern: str) -> str:
    return f"""
MATCH (ip:IPAddress {{address: $host_ip, routing_domain_id: $routing_domain_id}})
CALL {{
    WITH ip
    OPTIONAL MATCH (ip)<-[:{rel_pattern}]-(fo:FlowObservation)
    WHERE fo.start_epoch_ns >= $start_epoch_ns
      AND fo.start_epoch_ns <= $end_epoch_ns
      AND (
          fo.routing_domain_id IS NULL
          OR trim(toString(fo.routing_domain_id)) = ''
          OR fo.routing_domain_id <> $routing_domain_id
      )
    RETURN count(fo) AS bad_flows
}}
CALL {{
    WITH ip
    OPTIONAL MATCH (ip)<-[:{rel_pattern}]-(fo:FlowObservation)-[:HAS_ORIGINATOR|HAS_RESPONDER]->(peer:IPAddress)
    WHERE fo.start_epoch_ns >= $start_epoch_ns
      AND fo.start_epoch_ns <= $end_epoch_ns
      AND (
          peer.routing_domain_id IS NULL
          OR trim(toString(peer.routing_domain_id)) = ''
          OR peer.routing_domain_id <> $routing_domain_id
      )
    RETURN count(peer) AS bad_peers
}}
RETURN (bad_flows + bad_peers) AS corrupted_neighbor_count
"""


def _build_tool4_list_flows(rel_pattern: str) -> str:
    return f"""
MATCH (ip:IPAddress {{address: $host_ip, routing_domain_id: $routing_domain_id}})<-[:{rel_pattern}]-(fo:FlowObservation)
WHERE fo.routing_domain_id = $routing_domain_id
  AND fo.source_type = 'zeek'
  AND fo.start_epoch_ns >= $start_epoch_ns
  AND fo.start_epoch_ns <= $end_epoch_ns
WITH DISTINCT fo
ORDER BY fo.start_epoch_ns ASC, fo.observation_id ASC
LIMIT $fetch_limit
RETURN fo.observation_id AS observation_id,
       fo.routing_domain_id AS routing_domain_id,
       fo.source_type AS source_type,
       fo.zeek_uid AS zeek_uid,
       fo.sensor_id AS sensor_id,
       fo.src_scoped_id AS src_scoped_id,
       fo.dst_scoped_id AS dst_scoped_id,
       fo.src_ip AS src_ip,
       fo.dst_ip AS dst_ip,
       fo.protocol AS protocol,
       fo.src_port AS src_port,
       fo.dst_port AS dst_port,
       fo.community_id AS community_id,
       fo.service AS service,
       fo.conn_state AS conn_state,
       fo.start_ts AS start_ts,
       fo.end_ts AS end_ts,
       fo.start_epoch_decimal AS start_epoch_decimal,
       fo.end_epoch_decimal AS end_epoch_decimal,
       fo.duration_decimal AS duration_decimal,
       fo.start_epoch_ns AS start_epoch_ns,
       fo.end_epoch_ns AS end_epoch_ns,
       fo.orig_bytes AS orig_bytes,
       fo.resp_bytes AS resp_bytes,
       fo.orig_pkts AS orig_pkts,
       fo.resp_pkts AS resp_pkts
ORDER BY start_epoch_ns ASC, observation_id ASC
"""


def _build_tool4_null_counts(rel_pattern: str) -> str:
    return f"""
MATCH (ip:IPAddress {{address: $host_ip, routing_domain_id: $routing_domain_id}})
CALL {{
    WITH ip
    MATCH (ip)<-[:{rel_pattern}]-(fo:FlowObservation)
    WHERE fo.routing_domain_id = $routing_domain_id
      AND fo.source_type = 'zeek'
      AND fo.start_epoch_ns IS NULL
      AND fo.start_epoch_decimal IS NULL
    WITH DISTINCT fo
    LIMIT $null_count_fetch_limit
    RETURN count(fo) AS missing_cnt
}}
CALL {{
    WITH ip
    MATCH (ip)<-[:{rel_pattern}]-(fo:FlowObservation)
    WHERE fo.routing_domain_id = $routing_domain_id
      AND fo.source_type = 'zeek'
      AND fo.start_epoch_ns IS NULL
      AND fo.start_epoch_decimal IS NOT NULL
    WITH DISTINCT fo
    LIMIT $null_count_fetch_limit
    RETURN count(fo) AS non_ns_cnt
}}
RETURN missing_cnt, non_ns_cnt
"""


CYPHER_TOOL4_INTEGRITY_PROBE_BOTH = _build_tool4_integrity_probe("HAS_ORIGINATOR|HAS_RESPONDER")
CYPHER_TOOL4_INTEGRITY_PROBE_OUTBOUND = _build_tool4_integrity_probe("HAS_ORIGINATOR")
CYPHER_TOOL4_INTEGRITY_PROBE_INBOUND = _build_tool4_integrity_probe("HAS_RESPONDER")

CYPHER_TOOL4_LIST_FLOWS_BOTH = _build_tool4_list_flows("HAS_ORIGINATOR|HAS_RESPONDER")
CYPHER_TOOL4_LIST_FLOWS_OUTBOUND = _build_tool4_list_flows("HAS_ORIGINATOR")
CYPHER_TOOL4_LIST_FLOWS_INBOUND = _build_tool4_list_flows("HAS_RESPONDER")

CYPHER_TOOL4_NULL_COUNTS_BOTH = _build_tool4_null_counts("HAS_ORIGINATOR|HAS_RESPONDER")
CYPHER_TOOL4_NULL_COUNTS_OUTBOUND = _build_tool4_null_counts("HAS_ORIGINATOR")
CYPHER_TOOL4_NULL_COUNTS_INBOUND = _build_tool4_null_counts("HAS_RESPONDER")

APPROVED_QUERY_REGISTRY: FrozenSet[str] = frozenset(
    {
        CYPHER_CHECK_ROUTING_DOMAIN_EXISTS,
        CYPHER_TOOL1_ANCHOR_ALERT,
        CYPHER_TOOL1_INTEGRITY_PROBE,
        CYPHER_TOOL1_CORRELATIONS,
        CYPHER_TOOL2_LOAD_ALERT,
        CYPHER_TOOL2_PATH_A_CANDIDATES,
        CYPHER_TOOL2_PATH_B_CANDIDATES,
        CYPHER_TOOL2_EXISTING_CORRELATIONS,
        CYPHER_TOOL3_ANCHOR_FLOW,
        CYPHER_TOOL3_INTEGRITY_PROBE,
        CYPHER_TOOL3_INBOUND_ALERTS,
        CYPHER_TOOL4_ANCHOR_HOST,
        CYPHER_TOOL4_INTEGRITY_PROBE_BOTH,
        CYPHER_TOOL4_INTEGRITY_PROBE_OUTBOUND,
        CYPHER_TOOL4_INTEGRITY_PROBE_INBOUND,
        CYPHER_TOOL4_LIST_FLOWS_BOTH,
        CYPHER_TOOL4_LIST_FLOWS_OUTBOUND,
        CYPHER_TOOL4_LIST_FLOWS_INBOUND,
        CYPHER_TOOL4_NULL_COUNTS_BOTH,
        CYPHER_TOOL4_NULL_COUNTS_OUTBOUND,
        CYPHER_TOOL4_NULL_COUNTS_INBOUND,
    }
)

NAMED_APPROVED_QUERIES: Dict[str, str] = {
    "CYPHER_CHECK_ROUTING_DOMAIN_EXISTS": CYPHER_CHECK_ROUTING_DOMAIN_EXISTS,
    "CYPHER_TOOL1_ANCHOR_ALERT": CYPHER_TOOL1_ANCHOR_ALERT,
    "CYPHER_TOOL1_INTEGRITY_PROBE": CYPHER_TOOL1_INTEGRITY_PROBE,
    "CYPHER_TOOL1_CORRELATIONS": CYPHER_TOOL1_CORRELATIONS,
    "CYPHER_TOOL2_LOAD_ALERT": CYPHER_TOOL2_LOAD_ALERT,
    "CYPHER_TOOL2_PATH_A_CANDIDATES": CYPHER_TOOL2_PATH_A_CANDIDATES,
    "CYPHER_TOOL2_PATH_B_CANDIDATES": CYPHER_TOOL2_PATH_B_CANDIDATES,
    "CYPHER_TOOL2_EXISTING_CORRELATIONS": CYPHER_TOOL2_EXISTING_CORRELATIONS,
    "CYPHER_TOOL3_ANCHOR_FLOW": CYPHER_TOOL3_ANCHOR_FLOW,
    "CYPHER_TOOL3_INTEGRITY_PROBE": CYPHER_TOOL3_INTEGRITY_PROBE,
    "CYPHER_TOOL3_INBOUND_ALERTS": CYPHER_TOOL3_INBOUND_ALERTS,
    "CYPHER_TOOL4_ANCHOR_HOST": CYPHER_TOOL4_ANCHOR_HOST,
    "CYPHER_TOOL4_INTEGRITY_PROBE_BOTH": CYPHER_TOOL4_INTEGRITY_PROBE_BOTH,
    "CYPHER_TOOL4_INTEGRITY_PROBE_OUTBOUND": CYPHER_TOOL4_INTEGRITY_PROBE_OUTBOUND,
    "CYPHER_TOOL4_INTEGRITY_PROBE_INBOUND": CYPHER_TOOL4_INTEGRITY_PROBE_INBOUND,
    "CYPHER_TOOL4_LIST_FLOWS_BOTH": CYPHER_TOOL4_LIST_FLOWS_BOTH,
    "CYPHER_TOOL4_LIST_FLOWS_OUTBOUND": CYPHER_TOOL4_LIST_FLOWS_OUTBOUND,
    "CYPHER_TOOL4_LIST_FLOWS_INBOUND": CYPHER_TOOL4_LIST_FLOWS_INBOUND,
    "CYPHER_TOOL4_NULL_COUNTS_BOTH": CYPHER_TOOL4_NULL_COUNTS_BOTH,
    "CYPHER_TOOL4_NULL_COUNTS_OUTBOUND": CYPHER_TOOL4_NULL_COUNTS_OUTBOUND,
    "CYPHER_TOOL4_NULL_COUNTS_INBOUND": CYPHER_TOOL4_NULL_COUNTS_INBOUND,
}


def _run_registered_query(
    tx: Any,
    query: str,
    *,
    session: Optional[InvestigationSessionContext] = None,
    **params: Any,
) -> List[Dict[str, Any]]:
    """Sole authorized Cypher execution helper; checks registry membership and session deadline."""
    if query not in APPROVED_QUERY_REGISTRY:
        raise InvestigationIntegrityError(InvestigationErrorCode.UNREGISTERED_QUERY)
    if session is not None:
        session.require_remaining_deadline_sec()
    result = tx.run(query, **params)
    return [dict(record) for record in result]


def _assert_domain_match(raw_domain: Any, expected_domain: str) -> str:
    if not isinstance(raw_domain, str) or raw_domain.strip().lower() != expected_domain:
        raise InvestigationIntegrityError()
    return expected_domain


def _parse_endpoints(
    raw_list: Any,
    expected_domain: str,
    seen: Dict[str, IpEndpointRecord],
) -> None:
    if not isinstance(raw_list, list):
        return
    for item in raw_list:
        if not isinstance(item, dict):
            raise InvestigationIntegrityError()
        ep_domain = _assert_domain_match(item.get("routing_domain_id"), expected_domain)
        scoped = item.get("scoped_id")
        addr = item.get("address")
        if not isinstance(scoped, str) or not scoped or not isinstance(addr, str) or not addr:
            raise InvestigationIntegrityError()
        record = IpEndpointRecord(
            scoped_id=scoped,
            address=addr,
            routing_domain_id=ep_domain,
        )
        existing = seen.get(scoped)
        if existing is not None and existing != record:
            raise InvestigationIntegrityError()
        seen[scoped] = record


def _row_to_alert_record(row: Dict[str, Any], expected_domain: str) -> AlertEventRecord:
    dom = _assert_domain_match(row.get("routing_domain_id"), expected_domain)
    return AlertEventRecord(
        event_id=row["event_id"],
        routing_domain_id=dom,
        source_type=row["source_type"],
        sensor_id=row["sensor_id"],
        alert_definition_id=row.get("alert_definition_id"),
        log_source_id=row.get("log_source_id"),
        src_scoped_id=row.get("src_scoped_id"),
        dst_scoped_id=row.get("dst_scoped_id"),
        src_ip=row.get("src_ip"),
        dst_ip=row.get("dst_ip"),
        protocol=row.get("protocol"),
        src_port=row.get("src_port"),
        dst_port=row.get("dst_port"),
        community_id=row.get("community_id"),
        timestamp_source=row.get("timestamp_source"),
        timestamp_epoch_decimal=row.get("timestamp_epoch_decimal"),
        timestamp_epoch_ns=format_epoch_ns_str(row.get("timestamp_epoch_ns")),
        gid=row.get("gid"),
        sid=row.get("sid"),
        rev=row.get("rev"),
        signature=row.get("signature"),
        category=row.get("category"),
        severity=row.get("severity"),
        action=row.get("action"),
        app_proto=row.get("app_proto"),
        direction=row.get("direction"),
    )


def _row_to_flow_record(row: Dict[str, Any], expected_domain: str) -> FlowObservationRecord:
    dom = _assert_domain_match(row.get("routing_domain_id"), expected_domain)
    return FlowObservationRecord(
        observation_id=row["observation_id"],
        routing_domain_id=dom,
        source_type=row["source_type"],
        zeek_uid=row.get("zeek_uid"),
        sensor_id=row.get("sensor_id"),
        src_scoped_id=row.get("src_scoped_id"),
        dst_scoped_id=row.get("dst_scoped_id"),
        src_ip=row.get("src_ip"),
        dst_ip=row.get("dst_ip"),
        protocol=row.get("protocol"),
        src_port=row.get("src_port"),
        dst_port=row.get("dst_port"),
        community_id=row.get("community_id"),
        service=row.get("service"),
        conn_state=row.get("conn_state"),
        start_ts=row.get("start_ts"),
        end_ts=row.get("end_ts"),
        start_epoch_decimal=row.get("start_epoch_decimal"),
        end_epoch_decimal=row.get("end_epoch_decimal"),
        duration_decimal=row.get("duration_decimal"),
        start_epoch_ns=format_epoch_ns_str(row.get("start_epoch_ns")),
        end_epoch_ns=format_epoch_ns_str(row.get("end_epoch_ns")),
        orig_bytes=row.get("orig_bytes"),
        resp_bytes=row.get("resp_bytes"),
        orig_pkts=row.get("orig_pkts"),
        resp_pkts=row.get("resp_pkts"),
    )


def _row_to_edge_record(
    event_id: str,
    observation_id: str,
    row: Dict[str, Any],
    expected_domain: str,
    seen_edge_triples: Set[Tuple[str, str, Optional[str]]],
) -> CorrelationEdgeRecord:
    edge_domain = _assert_domain_match(row.get("edge_routing_domain_id"), expected_domain)
    ev_digest = row.get("evidence_digest")
    if ev_digest is not None and not isinstance(ev_digest, str):
        raise InvestigationIntegrityError()
    triple = (event_id, observation_id, ev_digest)
    if triple in seen_edge_triples:
        raise InvestigationIntegrityError()
    seen_edge_triples.add(triple)

    try:
        status_label, status_note = normalize_verification_status(row.get("verification_status"))
    except ValueError as exc:
        raise InvestigationIntegrityError() from exc

    return CorrelationEdgeRecord(
        event_id=event_id,
        observation_id=observation_id,
        routing_domain_id=edge_domain,
        evidence_digest=ev_digest,
        policy_fingerprint=row.get("policy_fingerprint"),
        verification_status=status_label,
        verification_status_note=status_note,
        correlation_method=row.get("correlation_method"),
        evidence_version=row.get("evidence_version"),
        tuple_orientation=row.get("tuple_orientation"),
        community_id_agreement=row.get("community_id_agreement"),
        temporal_relation=row.get("temporal_relation"),
        temporal_delta_decimal=row.get("temporal_delta_decimal"),
        used_decimal_fallback=row.get("used_decimal_fallback"),
        sensor_context=row.get("sensor_context"),
        last_incomplete_reason=row.get("last_incomplete_reason"),
        last_incomplete_at_utc=row.get("last_incomplete_at_utc"),
        decided_at_utc=row.get("decided_at_utc"),
    )


def _classify_neo4j_error(exc: BaseException) -> InvestigationError:
    """Classify Neo4j driver/database errors without leaking text (`C-07`)."""
    if isinstance(exc, (ServiceUnavailable, AuthError, DriverError)):
        return InvestigationDatabaseUnavailableError()
    code = exc.code if isinstance(exc, Neo4jError) and isinstance(exc.code, str) else ""
    if "TransactionTimedOut" in code or "Timeout" in code:
        return InvestigationQueryTimeoutError()
    if isinstance(exc, TransientError):
        return InvestigationDatabaseUnavailableError()
    if isinstance(exc, ClientError):
        return InvestigationIntegrityError()
    return InvestigationDatabaseUnavailableError()


def _validate_candidate_endpoints(rows: List[Dict[str, Any]], expected_domain: str) -> None:
    """Fail closed if any matched same-domain candidate flow has a NULL/blank/foreign endpoint."""
    for row in rows:
        _assert_domain_match(row.get("routing_domain_id"), expected_domain)
        if row.get("has_orig_node"):
            _assert_domain_match(row.get("orig_routing_domain_id"), expected_domain)
        if row.get("has_resp_node"):
            _assert_domain_match(row.get("resp_routing_domain_id"), expected_domain)


def _evaluate_policy_comparison_and_drift(
    *,
    pinned_policy_fingerprint: str,
    candidate_completeness: CandidateCompleteness,
    live_status: CorrelationStatus,
    live_selected_observation_id: Optional[str],
    live_evidence_digest: Optional[str],
    persisted_edges: Tuple[CorrelationEdgeRecord, ...],
    persisted_has_more: bool,
) -> Tuple[PolicyComparisonStatus, Optional[bool], Tuple[DriftReasonCode, ...]]:
    """Evaluate policy compatibility and exact 3-class drift semantics (`F-15`, `R-08`)."""
    if persisted_has_more:
        return (PolicyComparisonStatus.INCOMPLETE_CANDIDATES_NOT_COMPARABLE, None, ())

    for edge in persisted_edges:
        fp = edge.policy_fingerprint
        if not isinstance(fp, str) or not fp.strip() or fp != pinned_policy_fingerprint:
            return (PolicyComparisonStatus.POLICY_MISMATCH_NOT_COMPARABLE, None, ())

    if candidate_completeness != CandidateCompleteness.COMPLETE:
        return (PolicyComparisonStatus.INCOMPLETE_CANDIDATES_NOT_COMPARABLE, None, ())

    if len(persisted_edges) == 0:
        if live_status == CorrelationStatus.STRONG:
            return (
                PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED,
                True,
                (DriftReasonCode.LIVE_STRONG_WITHOUT_PERSISTED,),
            )
        return (PolicyComparisonStatus.NO_PERSISTED_NO_LIVE_STRONG, False, ())

    if live_status != CorrelationStatus.STRONG:
        return (
            PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED,
            True,
            (DriftReasonCode.PERSISTED_WITHOUT_LIVE_STRONG,),
        )

    reasons: List[DriftReasonCode] = []
    matching_target_edges = [
        edge for edge in persisted_edges if edge.observation_id == live_selected_observation_id
    ]
    if len(matching_target_edges) != len(persisted_edges) or len(matching_target_edges) == 0:
        reasons.append(DriftReasonCode.TARGET_OBSERVATION_MISMATCH)
    if any(edge.evidence_digest != live_evidence_digest for edge in matching_target_edges):
        reasons.append(DriftReasonCode.EVIDENCE_DIGEST_MISMATCH)

    if reasons:
        return (PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED, True, tuple(reasons))
    return (PolicyComparisonStatus.COMPARABLE_NO_DRIFT, False, ())


class Neo4jInvestigationReadAdapter:
    """Single allowlisted read-only Neo4j adapter implementing `InvestigationReadPort`."""

    def __init__(self, driver: Any) -> None:
        if driver is None:
            raise InvestigationDatabaseUnavailableError()
        self._driver = driver

    def _execute_read_tx(
        self,
        session: InvestigationSessionContext,
        work_fn: Callable[[Any], Any],
    ) -> Any:
        """Execute a read transaction bounded by the session's monotonic deadline (`N-04`, `C-04`, `C-07`).

        Note: Neo4j Python driver 5.28 reads `unit_of_work(timeout=...)` once before its
        retry loop, and connection acquisition has its own configured pool timeout. We check
        the monotonic deadline before `execute_read`, inside every retry attempt, before every
        registered query, on any Neo4j error (preferring `SESSION_DEADLINE_EXCEEDED` once past
        deadline), and before returning.
        """
        timeout_sec = session.next_query_timeout_sec()

        @unit_of_work(timeout=timeout_sec)
        def _guarded_work(tx: Any) -> Any:
            session.require_remaining_deadline_sec()
            return work_fn(tx)

        try:
            with self._driver.session() as neo4j_session:
                result = neo4j_session.execute_read(_guarded_work)
            session.require_remaining_deadline_sec()
            return result
        except InvestigationError:
            raise
        except (ValueError, KeyError, TypeError) as exc:
            # C-04: Malformed stored property types / Pydantic ValidationError / correlation parsing -> INTEGRITY_ERROR.
            raise InvestigationIntegrityError() from exc
        except (Neo4jError, DriverError) as exc:
            # C-07: If session deadline has already elapsed, report SESSION_DEADLINE_EXCEEDED first.
            if session.remaining_deadline_sec() <= 0.0:
                raise InvestigationDeadlineExceededError() from exc
            raise _classify_neo4j_error(exc) from exc
        except Exception as exc:
            if session.remaining_deadline_sec() <= 0.0:
                raise InvestigationDeadlineExceededError() from exc
            raise InvestigationDatabaseUnavailableError() from exc

    def domain_exists(
        self,
        routing_domain_id: str,
        session: InvestigationSessionContext,
    ) -> bool:
        def _work(tx: Any) -> bool:
            rows = _run_registered_query(
                tx,
                CYPHER_CHECK_ROUTING_DOMAIN_EXISTS,
                session=session,
                routing_domain_id=routing_domain_id,
            )
            return bool(rows and int(rows[0].get("domain_count", 0)) > 0)

        return bool(self._execute_read_tx(session, _work))

    def get_alert_centered_graph(
        self,
        event_id: str,
        session: InvestigationSessionContext,
        *,
        max_correlations: int = 25,
    ) -> Optional[AlertCenteredGraphPayload]:
        domain = session.routing_domain_id

        def _work(tx: Any) -> Optional[AlertCenteredGraphPayload]:
            anchor_rows = _run_registered_query(
                tx,
                CYPHER_TOOL1_ANCHOR_ALERT,
                session=session,
                event_id=event_id,
                routing_domain_id=domain,
            )
            if not anchor_rows:
                return None
            if len(anchor_rows) > 1:
                raise InvestigationIntegrityError()

            probe_rows = _run_registered_query(
                tx,
                CYPHER_TOOL1_INTEGRITY_PROBE,
                session=session,
                event_id=event_id,
                routing_domain_id=domain,
            )
            if not probe_rows or int(probe_rows[0].get("corrupted_neighbor_count", 0)) > 0:
                raise InvestigationIntegrityError()

            anchor = anchor_rows[0]
            alert_record = _row_to_alert_record(anchor, domain)
            alert_def: Optional[AlertDefinitionRecord] = None
            if anchor.get("def_definition_id"):
                alert_def = AlertDefinitionRecord(
                    definition_id=anchor["def_definition_id"],
                    engine=anchor.get("def_engine"),
                    ruleset_namespace=anchor.get("def_ruleset_namespace"),
                    gid=anchor.get("def_gid"),
                    sid=anchor.get("def_sid"),
                )

            endpoints_by_id: Dict[str, IpEndpointRecord] = {}
            _parse_endpoints(anchor.get("src_endpoints"), domain, endpoints_by_id)
            _parse_endpoints(anchor.get("dst_endpoints"), domain, endpoints_by_id)

            corr_rows = _run_registered_query(
                tx,
                CYPHER_TOOL1_CORRELATIONS,
                session=session,
                event_id=event_id,
                routing_domain_id=domain,
                fetch_limit=max_correlations + 1,
            )
            has_more = len(corr_rows) > max_correlations
            page_rows = corr_rows[:max_correlations]

            seen_edges: Set[Tuple[str, str, Optional[str]]] = set()
            edges: List[CorrelationEdgeRecord] = []
            flows_by_id: Dict[str, FlowObservationRecord] = {}
            for row in page_rows:
                flow_rec = _row_to_flow_record(row, domain)
                existing_flow = flows_by_id.get(flow_rec.observation_id)
                if existing_flow is not None and existing_flow != flow_rec:
                    raise InvestigationIntegrityError()
                flows_by_id[flow_rec.observation_id] = flow_rec
                _parse_endpoints(row.get("orig_endpoints"), domain, endpoints_by_id)
                _parse_endpoints(row.get("resp_endpoints"), domain, endpoints_by_id)
                edges.append(
                    _row_to_edge_record(
                        event_id, flow_rec.observation_id, row, domain, seen_edges
                    )
                )

            ordered_endpoints = tuple(
                endpoints_by_id[k] for k in sorted(endpoints_by_id.keys())
            )
            ordered_flows = tuple(flows_by_id[k] for k in sorted(flows_by_id.keys()))
            return AlertCenteredGraphPayload(
                alert=alert_record,
                alert_definition=alert_def,
                endpoints=ordered_endpoints,
                correlations=tuple(edges),
                flows=ordered_flows,
                max_correlations=max_correlations,
                has_more=has_more,
            )

        return self._execute_read_tx(session, _work)

    def diagnose_alert_correlation(
        self,
        event_id: str,
        session: InvestigationSessionContext,
    ) -> Optional[AlertCorrelationDiagnosticPayload]:
        domain = session.routing_domain_id
        policy = session.pinned_correlation_policy
        pinned_fp = session.pinned_policy_fingerprint
        assert policy.candidate_cap is not None

        def _work(tx: Any) -> Optional[AlertCorrelationDiagnosticPayload]:
            alert_rows = _run_registered_query(
                tx,
                CYPHER_TOOL2_LOAD_ALERT,
                session=session,
                event_id=event_id,
                routing_domain_id=domain,
            )
            if not alert_rows:
                return None
            if len(alert_rows) > 1:
                raise InvestigationIntegrityError()

            probe_rows = _run_registered_query(
                tx,
                CYPHER_TOOL1_INTEGRITY_PROBE,
                session=session,
                event_id=event_id,
                routing_domain_id=domain,
            )
            if not probe_rows or int(probe_rows[0].get("corrupted_neighbor_count", 0)) > 0:
                raise InvestigationIntegrityError()

            alert_snap = alert_to_snapshot(alert_rows[0])
            allowed_sensors = resolve_allowed_zeek_sensors(alert_snap.sensor_id, policy)
            fetch_limit = policy.candidate_cap + 1

            path_a_rows: List[Dict[str, Any]] = []
            if alert_snap.community_id is not None:
                path_a_rows = _run_registered_query(
                    tx,
                    CYPHER_TOOL2_PATH_A_CANDIDATES,
                    session=session,
                    community_id=alert_snap.community_id,
                    routing_domain_id=domain,
                    allowed_sensors=allowed_sensors,
                    fetch_limit=fetch_limit,
                )
                _validate_candidate_endpoints(path_a_rows, domain)

            path_b_rows = _run_registered_query(
                tx,
                CYPHER_TOOL2_PATH_B_CANDIDATES,
                session=session,
                src_scoped_id=alert_snap.src_scoped_id,
                dst_scoped_id=alert_snap.dst_scoped_id,
                routing_domain_id=domain,
                allowed_sensors=allowed_sensors,
                fetch_limit=fetch_limit,
            )
            _validate_candidate_endpoints(path_b_rows, domain)

            retrieval = merge_and_classify_candidates(
                path_a_rows, path_b_rows, policy.candidate_cap
            )

            decision = correlate_alert_to_flows(
                alert_snap,
                retrieval.candidates,
                policy=policy,
                candidate_completeness=retrieval.completeness,
            )

            live_digest: Optional[str] = None
            if (
                decision.status == CorrelationStatus.STRONG
                and decision.selected_evidence is not None
            ):
                live_digest = compute_correlation_evidence_digest(
                    decision, alert_snap, decision.selected_evidence
                )

            existing_rows = _run_registered_query(
                tx,
                CYPHER_TOOL2_EXISTING_CORRELATIONS,
                session=session,
                event_id=event_id,
                routing_domain_id=domain,
                fetch_limit=session.max_persisted_edges + 1,
            )
            persisted_has_more = len(existing_rows) > session.max_persisted_edges
            page_existing = existing_rows[: session.max_persisted_edges]

            seen_edges: Set[Tuple[str, str, Optional[str]]] = set()
            persisted_edges = tuple(
                _row_to_edge_record(
                    event_id, row["observation_id"], row, domain, seen_edges
                )
                for row in page_existing
            )

            comp_status, drift_flag, drift_reasons = _evaluate_policy_comparison_and_drift(
                pinned_policy_fingerprint=pinned_fp,
                candidate_completeness=retrieval.completeness,
                live_status=decision.status,
                live_selected_observation_id=decision.selected_observation_id,
                live_evidence_digest=live_digest,
                persisted_edges=persisted_edges,
                persisted_has_more=persisted_has_more,
            )

            live_reason = "; ".join(decision.decision_reasons) if decision.decision_reasons else None
            return AlertCorrelationDiagnosticPayload(
                event_id=event_id,
                routing_domain_id=domain,
                pinned_policy_fingerprint=pinned_fp,
                candidate_completeness=retrieval.completeness.value,
                path_a_count=retrieval.path_a_count,
                path_b_count=retrieval.path_b_count,
                merged_candidate_count=len(retrieval.candidates),
                live_status=decision.status.value,
                live_selected_observation_id=decision.selected_observation_id,
                live_evidence_digest=live_digest,
                live_reason=live_reason,
                persisted_correlations=persisted_edges,
                max_persisted_edges=session.max_persisted_edges,
                persisted_has_more=persisted_has_more,
                policy_comparison_status=comp_status,
                persisted_vs_live_drift=drift_flag,
                drift_reasons=drift_reasons,
            )

        return self._execute_read_tx(session, _work)

    def get_flow_observation_detail(
        self,
        observation_id: str,
        session: InvestigationSessionContext,
        *,
        max_alert_links: int = 25,
    ) -> Optional[FlowObservationDetailPayload]:
        domain = session.routing_domain_id

        def _work(tx: Any) -> Optional[FlowObservationDetailPayload]:
            anchor_rows = _run_registered_query(
                tx,
                CYPHER_TOOL3_ANCHOR_FLOW,
                session=session,
                observation_id=observation_id,
                routing_domain_id=domain,
            )
            if not anchor_rows:
                return None
            if len(anchor_rows) > 1:
                raise InvestigationIntegrityError()

            probe_rows = _run_registered_query(
                tx,
                CYPHER_TOOL3_INTEGRITY_PROBE,
                session=session,
                observation_id=observation_id,
                routing_domain_id=domain,
            )
            if not probe_rows or int(probe_rows[0].get("corrupted_neighbor_count", 0)) > 0:
                raise InvestigationIntegrityError()

            anchor = anchor_rows[0]
            flow_record = _row_to_flow_record(anchor, domain)
            endpoints_by_id: Dict[str, IpEndpointRecord] = {}
            _parse_endpoints(anchor.get("orig_endpoints"), domain, endpoints_by_id)
            _parse_endpoints(anchor.get("resp_endpoints"), domain, endpoints_by_id)

            inbound_rows = _run_registered_query(
                tx,
                CYPHER_TOOL3_INBOUND_ALERTS,
                session=session,
                observation_id=observation_id,
                routing_domain_id=domain,
                fetch_limit=max_alert_links + 1,
            )
            has_more = len(inbound_rows) > max_alert_links
            page_rows = inbound_rows[:max_alert_links]

            seen_edges: Set[Tuple[str, str, Optional[str]]] = set()
            edges: List[CorrelationEdgeRecord] = []
            alerts_by_id: Dict[str, AlertEventRecord] = {}
            for row in page_rows:
                alert_rec = _row_to_alert_record(row, domain)
                existing_alert = alerts_by_id.get(alert_rec.event_id)
                if existing_alert is not None and existing_alert != alert_rec:
                    raise InvestigationIntegrityError()
                alerts_by_id[alert_rec.event_id] = alert_rec
                edges.append(
                    _row_to_edge_record(
                        alert_rec.event_id, observation_id, row, domain, seen_edges
                    )
                )

            ordered_endpoints = tuple(
                endpoints_by_id[k] for k in sorted(endpoints_by_id.keys())
            )
            ordered_alerts = tuple(alerts_by_id[k] for k in sorted(alerts_by_id.keys()))
            return FlowObservationDetailPayload(
                flow=flow_record,
                endpoints=ordered_endpoints,
                inbound_correlations=tuple(edges),
                linked_alerts=ordered_alerts,
                max_alert_links=max_alert_links,
                has_more=has_more,
            )

        return self._execute_read_tx(session, _work)

    def list_host_flows_window(
        self,
        host_ip: str,
        start_epoch_ns: int,
        end_epoch_ns: int,
        session: InvestigationSessionContext,
        *,
        direction: FlowDirection = FlowDirection.BOTH,
        limit: int = 50,
    ) -> Optional[HostFlowsWindowPayload]:
        domain = session.routing_domain_id
        null_cap = session.null_count_cap

        if direction == FlowDirection.BOTH:
            probe_q = CYPHER_TOOL4_INTEGRITY_PROBE_BOTH
            list_q = CYPHER_TOOL4_LIST_FLOWS_BOTH
            null_q = CYPHER_TOOL4_NULL_COUNTS_BOTH
        elif direction == FlowDirection.OUTBOUND:
            probe_q = CYPHER_TOOL4_INTEGRITY_PROBE_OUTBOUND
            list_q = CYPHER_TOOL4_LIST_FLOWS_OUTBOUND
            null_q = CYPHER_TOOL4_NULL_COUNTS_OUTBOUND
        else:
            probe_q = CYPHER_TOOL4_INTEGRITY_PROBE_INBOUND
            list_q = CYPHER_TOOL4_LIST_FLOWS_INBOUND
            null_q = CYPHER_TOOL4_NULL_COUNTS_INBOUND

        def _work(tx: Any) -> Optional[HostFlowsWindowPayload]:
            anchor_rows = _run_registered_query(
                tx,
                CYPHER_TOOL4_ANCHOR_HOST,
                session=session,
                host_ip=host_ip,
                routing_domain_id=domain,
            )
            if not anchor_rows:
                return None
            if len(anchor_rows) > 1:
                raise InvestigationIntegrityError()

            anchor = anchor_rows[0]
            host_endpoint = IpEndpointRecord(
                scoped_id=anchor["scoped_id"],
                address=anchor["address"],
                routing_domain_id=_assert_domain_match(
                    anchor.get("routing_domain_id"), domain
                ),
            )

            probe_rows = _run_registered_query(
                tx,
                probe_q,
                session=session,
                host_ip=host_ip,
                routing_domain_id=domain,
                start_epoch_ns=start_epoch_ns,
                end_epoch_ns=end_epoch_ns,
            )
            if not probe_rows or int(probe_rows[0].get("corrupted_neighbor_count", 0)) > 0:
                raise InvestigationIntegrityError()

            flow_rows = _run_registered_query(
                tx,
                list_q,
                session=session,
                host_ip=host_ip,
                routing_domain_id=domain,
                start_epoch_ns=start_epoch_ns,
                end_epoch_ns=end_epoch_ns,
                fetch_limit=limit + 1,
            )
            has_more = len(flow_rows) > limit
            page_rows = flow_rows[:limit]
            flows = tuple(_row_to_flow_record(row, domain) for row in page_rows)

            null_rows = _run_registered_query(
                tx,
                null_q,
                session=session,
                host_ip=host_ip,
                routing_domain_id=domain,
                null_count_fetch_limit=null_cap + 1,
            )
            raw_missing = int(null_rows[0].get("missing_cnt", 0)) if null_rows else 0
            raw_non_ns = int(null_rows[0].get("non_ns_cnt", 0)) if null_rows else 0
            capped = raw_missing > null_cap or raw_non_ns > null_cap
            missing_cnt = min(raw_missing, null_cap)
            non_ns_cnt = min(raw_non_ns, null_cap)

            return HostFlowsWindowPayload(
                host_ip=host_ip,
                host_endpoint=host_endpoint,
                direction=direction,
                window_start_epoch_ns=str(start_epoch_ns),
                window_end_epoch_ns=str(end_epoch_ns),
                window_basis="FLOW_START_TIME",
                limit=limit,
                has_more=has_more,
                flows=flows,
                missing_start_ts_excluded_count=missing_cnt,
                non_ns_start_ts_excluded_count=non_ns_cnt,
                null_count_cap=null_cap,
                null_count_capped=capped,
                null_count_scope="HOST_DIRECTION_ALL_TIME",
                integrity_probe_scope="HOST_WINDOW_SCOPED",
            )

        return self._execute_read_tx(session, _work)


@contextmanager
def open_investigation_read_port(
    *,
    uri: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    max_wall_clock_sec: float = 30.0,
) -> Iterator[Neo4jInvestigationReadAdapter]:
    """Sole authorized port factory (`ADR-001`, `N-06`, `C-04`, `C-11`).

    Translates only connection/configuration errors during setup; never catches or remaps
    exceptions raised inside the caller's `with` block.
    """
    driver = None
    try:
        if uri is None or username is None or password is None:
            cfg = get_optional_neo4j_config()
            if cfg is None:
                raise InvestigationDatabaseUnavailableError()
            uri = cfg["uri"]
            username = cfg["username"]
            password = cfg["password"]

        base_timeout = get_neo4j_timeout_config(profile="api")
        bounded_retry = min(2.0, max(0.001, float(max_wall_clock_sec)))
        timeout_cfg = dict(base_timeout)
        timeout_cfg["max_transaction_retry_time_sec"] = bounded_retry
        driver_kwargs = get_neo4j_driver_kwargs(profile="api", timeout_config=timeout_cfg)

        driver = GraphDatabase.driver(
            uri,
            auth=(username, password),
            **driver_kwargs,
        )
        driver.verify_connectivity()
    except InvestigationError:
        if driver is not None:
            driver.close()
        raise
    except (ServiceUnavailable, AuthError, DriverError, Neo4jError) as exc:
        if driver is not None:
            driver.close()
        raise _classify_neo4j_error(exc) from exc
    except Exception as exc:
        if driver is not None:
            driver.close()
        raise InvestigationDatabaseUnavailableError() from exc

    try:
        yield Neo4jInvestigationReadAdapter(driver)
    finally:
        driver.close()
