"""
Neo4j Graph Read Repository.

Implements query execution for the Phase 4 FastAPI backend using managed read
transactions (session.execute_read) on a shared Neo4j Driver. All Cypher queries
are parameterized, fully materialized within transaction callbacks, and return
plain Python primitives/dictionaries.
Supports V2 scoped IP identities and explicit ambiguity detection across RoutingDomains.
"""

import ipaddress
import logging
import re
from decimal import Decimal, InvalidOperation
from typing import List, Dict, Any, Optional, Tuple, Union

from neo4j import unit_of_work

from src.config import get_neo4j_timeout_config, validate_timeout_seconds
from src.ingestion.v2_models import scoped_ip_id

logger = logging.getLogger(__name__)

_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1
_FIXED_DECIMAL_RE = re.compile(r"^-?[0-9]+(?:\.[0-9]+)?$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class AmbiguousEndpointError(ValueError):
    """Raised when an address-only query matches multiple endpoints across different routing domains."""

    def __init__(self, address: str, matching_domains: List[str], matching_scoped_ids: List[str]):
        super().__init__(
            f"Address '{address}' is ambiguous: matches multiple endpoints across routing domains "
            f"{matching_domains} ({matching_scoped_ids}). Specify 'domain' or 'scoped_id' to disambiguate."
        )
        self.address = address
        self.matching_domains = matching_domains
        self.matching_scoped_ids = matching_scoped_ids


class Neo4jReadRepository:
    """Read-only repository for querying the network traffic and security alert graph."""

    def __init__(self, driver, read_timeout_sec: Optional[float] = None):
        self.driver = driver
        if read_timeout_sec is None:
            self.read_timeout_sec = get_neo4j_timeout_config()["read_query_timeout_sec"]
        else:
            self.read_timeout_sec = validate_timeout_seconds(
                read_timeout_sec, field_name="read_timeout_sec"
            )

    def _execute_read(self, session, work_fn, *args, **kwargs):
        wrapped = unit_of_work(timeout=self.read_timeout_sec)(work_fn)
        return session.execute_read(wrapped, *args, **kwargs)

    def check_connectivity(self) -> bool:
        """Verify Neo4j database connectivity.
        
        Returns True if database is reachable, False otherwise.
        """
        if self.driver is None:
            return False
        try:
            self.driver.verify_connectivity()
            return True
        except Exception as exc:
            exc_code = getattr(exc, "code", None)
            if exc_code:
                logger.warning(
                    "Neo4j connectivity check failed (%s, code=%s).",
                    type(exc).__name__,
                    exc_code,
                )
            else:
                logger.warning("Neo4j connectivity check failed (%s).", type(exc).__name__)
            return False

    @staticmethod
    def _resolve_endpoint(
        tx,
        address: str,
        domain: Optional[str] = None,
        scoped_id: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """Resolve an endpoint to (scoped_id, address, domain_id).

        Semantics:
        A. scoped_id supplied -> deterministic lookup
        B. address + domain supplied -> deterministic lookup
        C. address supplied and exactly one matching IP exists -> return it
        D. address supplied and multiple IP nodes match -> raise AmbiguousEndpointError

        Returns:
            Tuple of (scoped_id, address, domain_id) or (None, None, None) if not found.
        """
        if scoped_id:
            res = tx.run(
                "MATCH (ip:IPAddress {scoped_id: $scoped_id}) "
                "RETURN ip.scoped_id AS scoped_id, ip.address AS address, ip.routing_domain_id AS domain_id",
                scoped_id=scoped_id,
            )
            rec = res.single()
            if not rec:
                return None, None, None
            return rec.get("scoped_id"), rec.get("address") or address, rec.get("domain_id")

        norm_domain = domain.strip().lower() if domain and domain.strip() else None
        if norm_domain:
            target_scoped = scoped_ip_id(norm_domain, address)
            res = tx.run(
                "MATCH (ip:IPAddress {scoped_id: $scoped_id}) "
                "RETURN ip.scoped_id AS scoped_id, ip.address AS address, ip.routing_domain_id AS domain_id",
                scoped_id=target_scoped,
            )
            rec = res.single()
            if not rec:
                # Also try matching by address and domain property directly
                res2 = tx.run(
                    "MATCH (ip:IPAddress {address: $address, routing_domain_id: $domain}) "
                    "RETURN ip.scoped_id AS scoped_id, ip.address AS address, ip.routing_domain_id AS domain_id",
                    address=address,
                    domain=norm_domain,
                )
                rec2 = res2.single()
                if not rec2:
                    return None, None, None
                return rec2.get("scoped_id"), rec2.get("address") or address, rec2.get("domain_id") or norm_domain
            return rec.get("scoped_id") or target_scoped, rec.get("address") or address, rec.get("domain_id") or norm_domain

        # Only address is supplied
        check_res = tx.run(
            "MATCH (ip:IPAddress {address: $address}) "
            "RETURN count(ip) AS c, "
            "       collect(ip.scoped_id) AS matching_scoped_ids, "
            "       collect(ip.routing_domain_id) AS matching_domains",
            address=address,
        )
        rec = check_res.single()
        if not rec or rec.get("c") == 0:
            return None, None, None

        matching_domains = [d for d in (rec.get("matching_domains") or []) if d is not None]
        matching_scoped_ids = [s for s in (rec.get("matching_scoped_ids") or []) if s is not None]
        distinct_domains = sorted(set(matching_domains))

        c_val = rec.get("c")
        if (c_val is not None and c_val > 1) or len(distinct_domains) > 1:
            raise AmbiguousEndpointError(
                address=address,
                matching_domains=distinct_domains or ["default"],
                matching_scoped_ids=matching_scoped_ids,
            )

        resolved_scoped = matching_scoped_ids[0] if matching_scoped_ids else None
        resolved_domain = matching_domains[0] if matching_domains else None
        return resolved_scoped, address, resolved_domain

    def list_ips(self, limit: int = 50, offset: int = 0, domain: Optional[str] = None) -> Tuple[List[Dict[str, Any]], int]:
        """List observed IP addresses with pagination, optionally filtered by routing domain."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        norm_domain = domain.strip().lower() if domain and domain.strip() else None

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            if norm_domain:
                count_res = tx.run(
                    "MATCH (ip:IPAddress) WHERE ip.routing_domain_id = $domain RETURN count(ip) AS total",
                    domain=norm_domain,
                )
                total = count_res.single()["total"]

                page_res = tx.run(
                    "MATCH (ip:IPAddress) "
                    "WHERE ip.routing_domain_id = $domain "
                    "RETURN ip.address AS address, ip.scoped_id AS scoped_id, ip.routing_domain_id AS routing_domain_id "
                    "ORDER BY ip.address ASC, ip.scoped_id ASC "
                    "SKIP $offset LIMIT $limit",
                    domain=norm_domain,
                    offset=offset,
                    limit=limit,
                )
            else:
                count_res = tx.run("MATCH (ip:IPAddress) RETURN count(ip) AS total")
                total = count_res.single()["total"]

                page_res = tx.run(
                    "MATCH (ip:IPAddress) "
                    "RETURN ip.address AS address, ip.scoped_id AS scoped_id, ip.routing_domain_id AS routing_domain_id "
                    "ORDER BY ip.address ASC, ip.scoped_id ASC "
                    "SKIP $offset LIMIT $limit",
                    offset=offset,
                    limit=limit,
                )
            items = [
                {
                    "address": record["address"],
                    "scoped_id": record.get("scoped_id"),
                    "routing_domain_id": record.get("routing_domain_id"),
                }
                for record in page_res
            ]
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def get_ip_detail(
        self,
        address: str,
        domain: Optional[str] = None,
        scoped_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve local graph context, associated Layer 2 identifiers, flow counts, and volume metrics for an IP."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        cypher = """
        MATCH (ip:IPAddress)
        WHERE (
            ($scoped_id IS NOT NULL AND ip.scoped_id = $scoped_id)
            OR ($scoped_id IS NULL AND ip.address = $address AND ($domain IS NULL OR ip.routing_domain_id = $domain))
        )
        CALL {
            WITH ip
            OPTIONAL MATCH (ip)-[out_c:COMMUNICATED_TO]->(out_peer:IPAddress)
            RETURN count(out_c) AS outbound_aggs,
                   count(DISTINCT out_peer) AS distinct_outbound_peers,
                   count(DISTINCT out_c.dst_port) AS distinct_destination_ports,
                   count(CASE WHEN out_c.observed_packet_count IS NOT NULL
                                   AND out_c.observed_bytes IS NOT NULL
                                   AND out_c.first_seen IS NOT NULL
                                   AND out_c.last_seen IS NOT NULL
                                   AND out_c.observed_window_seconds IS NOT NULL
                              THEN 1 END) AS outbound_enriched_aggs,
                   sum(out_c.observed_packet_count) AS raw_pkts_sent,
                   sum(out_c.observed_bytes) AS raw_bytes_sent,
                   min(out_c.first_seen) AS min_out_first,
                   max(out_c.last_seen) AS max_out_last
        }
        CALL {
            WITH ip
            OPTIONAL MATCH (in_peer:IPAddress)-[in_c:COMMUNICATED_TO]->(ip)
            RETURN count(in_c) AS inbound_aggs,
                   count(DISTINCT in_peer) AS distinct_inbound_peers,
                   count(CASE WHEN in_c.observed_packet_count IS NOT NULL
                                   AND in_c.observed_bytes IS NOT NULL
                                   AND in_c.first_seen IS NOT NULL
                                   AND in_c.last_seen IS NOT NULL
                                   AND in_c.observed_window_seconds IS NOT NULL
                              THEN 1 END) AS inbound_enriched_aggs,
                   sum(in_c.observed_packet_count) AS raw_pkts_recv,
                   sum(in_c.observed_bytes) AS raw_bytes_recv,
                   min(in_c.first_seen) AS min_in_first,
                   max(in_c.last_seen) AS max_in_last
        }
        RETURN ip.address AS address,
               ip.scoped_id AS scoped_id,
               ip.routing_domain_id AS routing_domain_id,
               COLLECT {
                   MATCH (ip)-[:OBSERVED_WITH]->(l2:Layer2Identifier)
                   RETURN l2.identifier ORDER BY l2.identifier ASC
               } AS layer2_identifiers,
               outbound_aggs,
               inbound_aggs,
               distinct_outbound_peers,
               distinct_inbound_peers,
               distinct_destination_ports,
               outbound_enriched_aggs,
               inbound_enriched_aggs,
               CASE WHEN outbound_enriched_aggs > 0 THEN raw_pkts_sent ELSE null END AS observed_packets_sent,
               CASE WHEN inbound_enriched_aggs > 0 THEN raw_pkts_recv ELSE null END AS observed_packets_received,
               CASE WHEN outbound_enriched_aggs > 0 THEN raw_bytes_sent ELSE null END AS observed_bytes_sent,
               CASE WHEN inbound_enriched_aggs > 0 THEN raw_bytes_recv ELSE null END AS observed_bytes_received,
               CASE WHEN outbound_enriched_aggs > 0 OR inbound_enriched_aggs > 0
                    THEN (CASE WHEN min_out_first IS NOT NULL AND min_in_first IS NOT NULL
                               THEN (CASE WHEN min_out_first < min_in_first THEN min_out_first ELSE min_in_first END)
                               ELSE coalesce(min_out_first, min_in_first) END)
                    ELSE null END AS first_observed,
               CASE WHEN outbound_enriched_aggs > 0 OR inbound_enriched_aggs > 0
                    THEN (CASE WHEN max_out_last IS NOT NULL AND max_in_last IS NOT NULL
                               THEN (CASE WHEN max_out_last > max_in_last THEN max_out_last ELSE max_in_last END)
                               ELSE coalesce(max_out_last, max_in_last) END)
                    ELSE null END AS last_observed,
               COUNT { MATCH (ip)-[:SOURCE_OF]->(:AlertFact) } AS alerts_originated,
               COUNT { MATCH (:AlertFact)-[:TARGETS]->(ip) } AS alerts_targeted
        """

        def _work(tx) -> Optional[Dict[str, Any]]:
            scoped_id_val, addr_val, dom_val = self._resolve_endpoint(tx, address=address, domain=domain, scoped_id=scoped_id)
            if addr_val is None:
                return None

            res = tx.run(cypher, address=addr_val, scoped_id=scoped_id_val, domain=dom_val)
            record = res.single()
            if not record:
                return None

            out_aggs = int(record["outbound_aggs"])
            in_aggs = int(record["inbound_aggs"])
            tot_aggs = out_aggs + in_aggs
            enr_aggs = int(record["outbound_enriched_aggs"]) + int(record["inbound_enriched_aggs"])

            if tot_aggs == 0:
                mode = "none"
            elif enr_aggs == 0:
                mode = "basic"
            elif enr_aggs == tot_aggs:
                mode = "enriched"
            else:
                mode = "mixed"

            return {
                "address": record["address"],
                "scoped_id": record.get("scoped_id"),
                "routing_domain_id": record.get("routing_domain_id"),
                "layer2_identifiers": [str(x) for x in record["layer2_identifiers"]],
                "outbound_flows": out_aggs,
                "inbound_flows": in_aggs,
                "alerts_originated": int(record["alerts_originated"]),
                "alerts_targeted": int(record["alerts_targeted"]),
                "traffic_metrics_mode": mode,
                "distinct_outbound_peers": int(record["distinct_outbound_peers"]),
                "distinct_inbound_peers": int(record["distinct_inbound_peers"]),
                "distinct_destination_ports": int(record["distinct_destination_ports"]),
                "observed_packets_sent": int(record["observed_packets_sent"]) if record["observed_packets_sent"] is not None else None,
                "observed_packets_received": int(record["observed_packets_received"]) if record["observed_packets_received"] is not None else None,
                "observed_bytes_sent": int(record["observed_bytes_sent"]) if record["observed_bytes_sent"] is not None else None,
                "observed_bytes_received": int(record["observed_bytes_received"]) if record["observed_bytes_received"] is not None else None,
                "first_observed": float(record["first_observed"]) if record["first_observed"] is not None else None,
                "last_observed": float(record["last_observed"]) if record["last_observed"] is not None else None,
            }

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def get_traffic_analytics_summary(self) -> Dict[str, Any]:
        """Retrieve overall traffic analytics summary and distribution metrics."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        def _work(tx) -> Dict[str, Any]:
            summary_cypher = """
            MATCH ()-[c:COMMUNICATED_TO]->()
            WITH count(c) AS total_aggs,
                 count(CASE WHEN c.observed_packet_count IS NOT NULL
                                 AND c.observed_bytes IS NOT NULL
                                 AND c.first_seen IS NOT NULL
                                 AND c.last_seen IS NOT NULL
                                 AND c.observed_window_seconds IS NOT NULL
                            THEN 1 END) AS enriched_aggs,
                 sum(c.observed_packet_count) AS total_pkts,
                 sum(c.observed_bytes) AS total_bytes,
                 min(c.first_seen) AS first_obs,
                 max(c.last_seen) AS last_obs
            RETURN total_aggs, enriched_aggs, total_pkts, total_bytes, first_obs, last_obs
            """
            s_rec = tx.run(summary_cypher).single()
            if not s_rec or s_rec["total_aggs"] == 0:
                return {
                    "traffic_metrics_mode": "none",
                    "total_communication_aggregates": 0,
                    "enriched_communication_aggregates": 0,
                    "basic_communication_aggregates": 0,
                    "total_observed_packets": None,
                    "total_observed_bytes": None,
                    "first_observed": None,
                    "last_observed": None,
                    "protocol_distribution": [],
                    "destination_port_distribution": [],
                    "top_fan_out": [],
                    "top_fan_in": [],
                }

            total_aggs = int(s_rec["total_aggs"])
            enriched_aggs = int(s_rec["enriched_aggs"])
            basic_aggs = total_aggs - enriched_aggs

            if enriched_aggs == 0:
                mode = "basic"
                total_pkts = None
                total_bytes = None
                first_obs = None
                last_obs = None
            elif enriched_aggs == total_aggs:
                mode = "enriched"
                total_pkts = int(s_rec["total_pkts"]) if s_rec["total_pkts"] is not None else None
                total_bytes = int(s_rec["total_bytes"]) if s_rec["total_bytes"] is not None else None
                first_obs = float(s_rec["first_obs"]) if s_rec["first_obs"] is not None else None
                last_obs = float(s_rec["last_obs"]) if s_rec["last_obs"] is not None else None
            else:
                mode = "mixed"
                total_pkts = int(s_rec["total_pkts"]) if s_rec["total_pkts"] is not None else None
                total_bytes = int(s_rec["total_bytes"]) if s_rec["total_bytes"] is not None else None
                first_obs = float(s_rec["first_obs"]) if s_rec["first_obs"] is not None else None
                last_obs = float(s_rec["last_obs"]) if s_rec["last_obs"] is not None else None

            # 2. Protocol Distribution
            proto_cypher = """
            MATCH ()-[c:COMMUNICATED_TO]->()
            RETURN c.protocol AS protocol,
                   count(c) AS agg_count,
                   count(CASE WHEN c.observed_packet_count IS NOT NULL
                                   AND c.observed_bytes IS NOT NULL
                                   AND c.first_seen IS NOT NULL
                                   AND c.last_seen IS NOT NULL
                                   AND c.observed_window_seconds IS NOT NULL
                              THEN 1 END) AS enriched_count,
                   sum(c.observed_packet_count) AS pkts,
                   sum(c.observed_bytes) AS bytes
            ORDER BY agg_count DESC, protocol ASC
            """
            proto_res = tx.run(proto_cypher)
            proto_dist = []
            for r in proto_res:
                enr_count = int(r.get('enriched_count', r.get('enr_count', 0)))
                proto_dist.append({
                    "protocol": r["protocol"],
                    "communication_aggregate_count": int(r["agg_count"]),
                    "observed_packet_count": int(r["pkts"]) if enr_count > 0 and r["pkts"] is not None else None,
                    "observed_bytes": int(r["bytes"]) if enr_count > 0 and r["bytes"] is not None else None,
                })

            # 3. Destination Port Distribution
            port_cypher = """
            MATCH ()-[c:COMMUNICATED_TO]->()
            WHERE c.dst_port IS NOT NULL
            RETURN c.dst_port AS dst_port,
                   count(c) AS agg_count,
                   count(CASE WHEN c.observed_packet_count IS NOT NULL
                                   AND c.observed_bytes IS NOT NULL
                                   AND c.first_seen IS NOT NULL
                                   AND c.last_seen IS NOT NULL
                                   AND c.observed_window_seconds IS NOT NULL
                              THEN 1 END) AS enriched_count,
                   sum(c.observed_packet_count) AS pkts,
                   sum(c.observed_bytes) AS bytes
            ORDER BY agg_count DESC, dst_port ASC
            LIMIT 10
            """
            port_res = tx.run(port_cypher)
            port_dist = []
            for r in port_res:
                enr_count = int(r.get('enriched_count', r.get('enr_count', 0)))
                port_dist.append({
                    "dst_port": int(r["dst_port"]),
                    "communication_aggregate_count": int(r["agg_count"]),
                    "observed_packet_count": int(r["pkts"]) if enr_count > 0 and r["pkts"] is not None else None,
                    "observed_bytes": int(r["bytes"]) if enr_count > 0 and r["bytes"] is not None else None,
                })

            # 4. Top Fan-out (grouped per scoped IPAddress node so overlapping domains are never merged)
            fan_out_cypher = """
            MATCH (src:IPAddress)-[:COMMUNICATED_TO]->(dst:IPAddress)
            WITH src, count(DISTINCT dst) AS distinct_destination_ips
            ORDER BY distinct_destination_ips DESC, src.address ASC, src.scoped_id ASC
            LIMIT 10
            RETURN src.address AS address, distinct_destination_ips
            """
            fan_out_res = tx.run(fan_out_cypher)
            top_fan_out = [
                {"address": r["address"], "distinct_destination_ips": int(r["distinct_destination_ips"])}
                for r in fan_out_res
            ]

            # 5. Top Fan-in (grouped per scoped IPAddress node so overlapping domains are never merged)
            fan_in_cypher = """
            MATCH (src:IPAddress)-[:COMMUNICATED_TO]->(dst:IPAddress)
            WITH dst, count(DISTINCT src) AS distinct_source_ips
            ORDER BY distinct_source_ips DESC, dst.address ASC, dst.scoped_id ASC
            LIMIT 10
            RETURN dst.address AS address, distinct_source_ips
            """
            fan_in_res = tx.run(fan_in_cypher)
            top_fan_in = [
                {"address": r["address"], "distinct_source_ips": int(r["distinct_source_ips"])}
                for r in fan_in_res
            ]

            return {
                "traffic_metrics_mode": mode,
                "total_communication_aggregates": total_aggs,
                "enriched_communication_aggregates": enriched_aggs,
                "basic_communication_aggregates": basic_aggs,
                "total_observed_packets": total_pkts,
                "total_observed_bytes": total_bytes,
                "first_observed": first_obs,
                "last_observed": last_obs,
                "protocol_distribution": proto_dist,
                "destination_port_distribution": port_dist,
                "top_fan_out": top_fan_out,
                "top_fan_in": top_fan_in,
            }

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def get_endpoints_analytics(
        self,
        sort_by: str = "fan_out",
        limit: int = 50,
        offset: int = 0,
        domain: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Retrieve factual endpoint analytics and flow metrics with flexible sorting and pagination."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        sort_clauses = {
            "fan_out": "ORDER BY distinct_outbound_peers DESC, address ASC, scoped_id ASC",
            "fan_in": "ORDER BY distinct_inbound_peers DESC, address ASC, scoped_id ASC",
            "observed_bytes_sent": "ORDER BY CASE WHEN observed_bytes_sent IS NULL THEN 1 ELSE 0 END, observed_bytes_sent DESC, address ASC, scoped_id ASC",
            "observed_bytes_received": "ORDER BY CASE WHEN observed_bytes_received IS NULL THEN 1 ELSE 0 END, observed_bytes_received DESC, address ASC, scoped_id ASC",
            "observed_packets_sent": "ORDER BY CASE WHEN observed_packets_sent IS NULL THEN 1 ELSE 0 END, observed_packets_sent DESC, address ASC, scoped_id ASC",
            "observed_packets_received": "ORDER BY CASE WHEN observed_packets_received IS NULL THEN 1 ELSE 0 END, observed_packets_received DESC, address ASC, scoped_id ASC",
            "first_observed": "ORDER BY CASE WHEN first_observed IS NULL THEN 1 ELSE 0 END, first_observed ASC, address ASC, scoped_id ASC",
            "last_observed": "ORDER BY CASE WHEN last_observed IS NULL THEN 1 ELSE 0 END, last_observed DESC, address ASC, scoped_id ASC",
        }
        order_clause = sort_clauses.get(sort_by, sort_clauses["fan_out"])

        norm_domain = domain.strip().lower() if domain and domain.strip() else None
        where_clause = "WHERE ip.routing_domain_id = $domain" if norm_domain else ""
        count_cypher = f"MATCH (ip:IPAddress) {where_clause} RETURN count(ip) AS total"

        page_cypher = f"""
        MATCH (ip:IPAddress)
        {where_clause}
        CALL {{
            WITH ip
            OPTIONAL MATCH (ip)-[out_c:COMMUNICATED_TO]->(out_peer:IPAddress)
            RETURN count(out_c) AS outbound_aggs,
                   count(DISTINCT out_peer) AS distinct_outbound_peers,
                   count(DISTINCT out_c.dst_port) AS distinct_destination_ports,
                   count(CASE WHEN out_c.observed_packet_count IS NOT NULL
                                   AND out_c.observed_bytes IS NOT NULL
                                   AND out_c.first_seen IS NOT NULL
                                   AND out_c.last_seen IS NOT NULL
                                   AND out_c.observed_window_seconds IS NOT NULL
                              THEN 1 END) AS outbound_enriched_aggs,
                   sum(out_c.observed_packet_count) AS raw_pkts_sent,
                   sum(out_c.observed_bytes) AS raw_bytes_sent,
                   min(out_c.first_seen) AS min_out_first,
                   max(out_c.last_seen) AS max_out_last
        }}
        CALL {{
            WITH ip
            OPTIONAL MATCH (in_peer:IPAddress)-[in_c:COMMUNICATED_TO]->(ip)
            RETURN count(in_c) AS inbound_aggs,
                   count(DISTINCT in_peer) AS distinct_inbound_peers,
                   count(CASE WHEN in_c.observed_packet_count IS NOT NULL
                                   AND in_c.observed_bytes IS NOT NULL
                                   AND in_c.first_seen IS NOT NULL
                                   AND in_c.last_seen IS NOT NULL
                                   AND in_c.observed_window_seconds IS NOT NULL
                              THEN 1 END) AS inbound_enriched_aggs,
                   sum(in_c.observed_packet_count) AS raw_pkts_recv,
                   sum(in_c.observed_bytes) AS raw_bytes_recv,
                   min(in_c.first_seen) AS min_in_first,
                   max(in_c.last_seen) AS max_in_last
        }}
        WITH ip,
             outbound_aggs, inbound_aggs,
             distinct_outbound_peers, distinct_inbound_peers, distinct_destination_ports,
             outbound_enriched_aggs, inbound_enriched_aggs,
             CASE WHEN outbound_enriched_aggs > 0 THEN raw_pkts_sent ELSE null END AS observed_packets_sent,
             CASE WHEN inbound_enriched_aggs > 0 THEN raw_pkts_recv ELSE null END AS observed_packets_received,
             CASE WHEN outbound_enriched_aggs > 0 THEN raw_bytes_sent ELSE null END AS observed_bytes_sent,
             CASE WHEN inbound_enriched_aggs > 0 THEN raw_bytes_recv ELSE null END AS observed_bytes_received,
             CASE WHEN outbound_enriched_aggs > 0 OR inbound_enriched_aggs > 0
                  THEN (CASE WHEN min_out_first IS NOT NULL AND min_in_first IS NOT NULL
                             THEN (CASE WHEN min_out_first < min_in_first THEN min_out_first ELSE min_in_first END)
                             ELSE coalesce(min_out_first, min_in_first) END)
                  ELSE null END AS first_observed,
             CASE WHEN outbound_enriched_aggs > 0 OR inbound_enriched_aggs > 0
                  THEN (CASE WHEN max_out_last IS NOT NULL AND max_in_last IS NOT NULL
                             THEN (CASE WHEN max_out_last > max_in_last THEN max_out_last ELSE max_in_last END)
                             ELSE coalesce(max_out_last, max_in_last) END)
                  ELSE null END AS last_observed
        RETURN ip.address AS address,
               ip.scoped_id AS scoped_id,
               ip.routing_domain_id AS routing_domain_id,
               outbound_aggs,
               inbound_aggs,
               distinct_outbound_peers,
               distinct_inbound_peers,
               distinct_destination_ports,
               outbound_enriched_aggs,
               inbound_enriched_aggs,
               observed_packets_sent,
               observed_packets_received,
               observed_bytes_sent,
               observed_bytes_received,
               first_observed,
               last_observed
        {order_clause}
        SKIP $offset LIMIT $limit
        """

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            params: Dict[str, Any] = {"offset": offset, "limit": limit}
            if norm_domain:
                params["domain"] = norm_domain
            total = tx.run(count_cypher, **params).single()["total"]
            page_res = tx.run(page_cypher, **params)
            items = []
            for record in page_res:
                out_aggs = int(record["outbound_aggs"])
                in_aggs = int(record["inbound_aggs"])
                tot_aggs = out_aggs + in_aggs
                enr_aggs = int(record["outbound_enriched_aggs"]) + int(record["inbound_enriched_aggs"])

                if tot_aggs == 0:
                    mode = "none"
                elif enr_aggs == 0:
                    mode = "basic"
                elif enr_aggs == tot_aggs:
                    mode = "enriched"
                else:
                    mode = "mixed"

                items.append({
                    "address": record["address"],
                    "scoped_id": record.get("scoped_id"),
                    "routing_domain_id": record.get("routing_domain_id"),
                    "outbound_communication_aggregates": out_aggs,
                    "inbound_communication_aggregates": in_aggs,
                    "distinct_outbound_peers": int(record["distinct_outbound_peers"]),
                    "distinct_inbound_peers": int(record["distinct_inbound_peers"]),
                    "distinct_destination_ports": int(record["distinct_destination_ports"]),
                    "observed_packets_sent": int(record["observed_packets_sent"]) if record["observed_packets_sent"] is not None else None,
                    "observed_packets_received": int(record["observed_packets_received"]) if record["observed_packets_received"] is not None else None,
                    "observed_bytes_sent": int(record["observed_bytes_sent"]) if record["observed_bytes_sent"] is not None else None,
                    "observed_bytes_received": int(record["observed_bytes_received"]) if record["observed_bytes_received"] is not None else None,
                    "first_observed": float(record["first_observed"]) if record["first_observed"] is not None else None,
                    "last_observed": float(record["last_observed"]) if record["last_observed"] is not None else None,
                    "traffic_metrics_mode": mode,
                })
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def list_ip_peers(
        self,
        address: str,
        direction: str = "all",
        limit: int = 50,
        offset: int = 0,
        domain: Optional[str] = None,
        scoped_id: Optional[str] = None,
    ) -> Optional[Tuple[List[Dict[str, Any]], int]]:
        """List communicating peers and observed protocols for an IP address.
        
        Returns None if the specified IP is not found in the graph.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        def _work(tx) -> Optional[Tuple[List[Dict[str, Any]], int]]:
            scoped_id_val, addr_val, _ = self._resolve_endpoint(tx, address=address, domain=domain, scoped_id=scoped_id)
            if addr_val is None:
                return None

            match_clause = (
                "MATCH (src:IPAddress {scoped_id: $scoped_id})-[c:COMMUNICATED_TO]->(peer:IPAddress)"
                if scoped_id_val
                else "MATCH (src:IPAddress {address: $address})-[c:COMMUNICATED_TO]->(peer:IPAddress)"
            )
            match_inbound = (
                "MATCH (peer:IPAddress)-[c:COMMUNICATED_TO]->(dst:IPAddress {scoped_id: $scoped_id})"
                if scoped_id_val
                else "MATCH (peer:IPAddress)-[c:COMMUNICATED_TO]->(dst:IPAddress {address: $address})"
            )

            if direction == "outbound":
                subquery = f"""
                {match_clause}
                WITH peer.address AS peer_address, 'outbound' AS dir, collect(DISTINCT c.protocol) AS raw_proto
                RETURN peer_address, dir AS direction, raw_proto
                """
            elif direction == "inbound":
                subquery = f"""
                {match_inbound}
                WITH peer.address AS peer_address, 'inbound' AS dir, collect(DISTINCT c.protocol) AS raw_proto
                RETURN peer_address, dir AS direction, raw_proto
                """
            else:  # "all"
                subquery = f"""
                {match_clause}
                WITH peer.address AS peer_address, 'outbound' AS dir, collect(DISTINCT c.protocol) AS raw_proto
                RETURN peer_address, dir AS direction, raw_proto
                UNION ALL
                {match_inbound}
                WITH peer.address AS peer_address, 'inbound' AS dir, collect(DISTINCT c.protocol) AS raw_proto
                RETURN peer_address, dir AS direction, raw_proto
                """

            params: Dict[str, Any] = {"address": addr_val, "scoped_id": scoped_id_val}
            count_cypher = f"CALL {{ {subquery} }} RETURN count(*) AS total"
            total = tx.run(count_cypher, **params).single()["total"]

            page_cypher = f"""
            CALL {{ {subquery} }}
            RETURN peer_address, direction, raw_proto
            ORDER BY peer_address ASC, direction ASC
            SKIP $offset LIMIT $limit
            """
            params["offset"] = offset
            params["limit"] = limit
            page_res = tx.run(page_cypher, **params)
            items = []
            for r in page_res:
                sorted_protos = sorted(list(set(r["raw_proto"])))
                items.append({
                    "peer_address": r["peer_address"],
                    "direction": r["direction"],
                    "protocols": sorted_protos,
                })
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def list_ip_layer2(
        self,
        address: str,
        limit: int = 50,
        offset: int = 0,
        domain: Optional[str] = None,
        scoped_id: Optional[str] = None,
    ) -> Optional[Tuple[List[Dict[str, Any]], int]]:
        """List Layer 2 identifiers associated with a specific IP address.
        
        Returns None if the specified IP is not found in the graph.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        def _work(tx) -> Optional[Tuple[List[Dict[str, Any]], int]]:
            scoped_id_val, addr_val, _ = self._resolve_endpoint(tx, address=address, domain=domain, scoped_id=scoped_id)
            if addr_val is None:
                return None

            match_part = (
                "MATCH (ip:IPAddress {scoped_id: $scoped_id})-[:OBSERVED_WITH]->(l2:Layer2Identifier)"
                if scoped_id_val
                else "MATCH (ip:IPAddress {address: $address})-[:OBSERVED_WITH]->(l2:Layer2Identifier)"
            )
            count_cypher = f"{match_part} RETURN count(l2) AS total"
            params: Dict[str, Any] = {"address": addr_val, "scoped_id": scoped_id_val}
            total = tx.run(count_cypher, **params).single()["total"]

            page_cypher = f"""
            {match_part}
            RETURN l2.identifier AS identifier
            ORDER BY l2.identifier ASC
            SKIP $offset LIMIT $limit
            """
            params["offset"] = offset
            params["limit"] = limit
            page_res = tx.run(page_cypher, **params)
            items = [{"identifier": r["identifier"]} for r in page_res]
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def list_layer2_identifiers(
        self,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """List all observed Layer 2 identifiers with pagination."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            count_res = tx.run("MATCH (l2:Layer2Identifier) RETURN count(l2) AS total")
            total = count_res.single()["total"]

            page_res = tx.run(
                "MATCH (l2:Layer2Identifier) "
                "RETURN l2.identifier AS identifier "
                "ORDER BY l2.identifier ASC "
                "SKIP $offset LIMIT $limit",
                offset=offset,
                limit=limit,
            )
            items = [{"identifier": record["identifier"]} for record in page_res]
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def list_communications(
        self,
        source_ip: Optional[str] = None,
        target_ip: Optional[str] = None,
        protocol: Optional[str] = None,
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
        sort_by: str = "identity",
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """List Layer 3 directional communications with optional exact-match filtering, sorting, and pagination."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        proto_upper = protocol.strip().upper() if protocol and protocol.strip() else None

        conditions = []
        params: Dict[str, Any] = {"limit": limit, "offset": offset}

        if source_ip is not None:
            conditions.append("src.address = $source_ip")
            params["source_ip"] = source_ip
        if target_ip is not None:
            conditions.append("dst.address = $target_ip")
            params["target_ip"] = target_ip
        if proto_upper is not None:
            conditions.append("c.protocol = $protocol")
            params["protocol"] = proto_upper
        if src_port is not None:
            conditions.append("c.src_port = $src_port")
            params["src_port"] = src_port
        if dst_port is not None:
            conditions.append("c.dst_port = $dst_port")
            params["dst_port"] = dst_port

        where_clause = ("WHERE " + " AND ".join(conditions)) if conditions else ""

        sort_clauses = {
            "identity": """
            ORDER BY src.address ASC, dst.address ASC, c.protocol ASC,
                     CASE WHEN c.src_port IS NULL THEN 1 ELSE 0 END, c.src_port ASC,
                     CASE WHEN c.dst_port IS NULL THEN 1 ELSE 0 END, c.dst_port ASC,
                     CASE WHEN c.flow_key IS NULL THEN 1 ELSE 0 END, c.flow_key ASC,
                     src.scoped_id ASC, dst.scoped_id ASC
            """,
            "observed_bytes": """
            ORDER BY CASE WHEN c.observed_bytes IS NULL THEN 1 ELSE 0 END, c.observed_bytes DESC,
                     src.address ASC, dst.address ASC, c.protocol ASC,
                     CASE WHEN c.flow_key IS NULL THEN 1 ELSE 0 END, c.flow_key ASC,
                     src.scoped_id ASC, dst.scoped_id ASC
            """,
            "observed_packets": """
            ORDER BY CASE WHEN c.observed_packet_count IS NULL THEN 1 ELSE 0 END, c.observed_packet_count DESC,
                     src.address ASC, dst.address ASC, c.protocol ASC,
                     CASE WHEN c.flow_key IS NULL THEN 1 ELSE 0 END, c.flow_key ASC,
                     src.scoped_id ASC, dst.scoped_id ASC
            """,
            "first_seen": """
            ORDER BY CASE WHEN c.first_seen IS NULL THEN 1 ELSE 0 END, c.first_seen ASC,
                     src.address ASC, dst.address ASC, c.protocol ASC,
                     CASE WHEN c.flow_key IS NULL THEN 1 ELSE 0 END, c.flow_key ASC,
                     src.scoped_id ASC, dst.scoped_id ASC
            """,
        }
        order_clause = sort_clauses.get(sort_by, sort_clauses["identity"])

        count_cypher = f"MATCH (src:IPAddress)-[c:COMMUNICATED_TO]->(dst:IPAddress) {where_clause} RETURN count(c) AS total"
        page_cypher = f"""
        MATCH (src:IPAddress)-[c:COMMUNICATED_TO]->(dst:IPAddress)
        {where_clause}
        RETURN src.address AS source_ip,
               dst.address AS target_ip,
               c.protocol AS protocol,
               c.flow_key AS flow_key,
               c.src_port AS src_port,
               c.dst_port AS dst_port,
               c.observed_packet_count AS observed_packet_count,
               c.observed_bytes AS observed_bytes,
               c.first_seen AS first_seen,
               c.last_seen AS last_seen,
               c.observed_window_seconds AS observed_window_seconds
        {order_clause}
        SKIP $offset LIMIT $limit
        """

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            total = tx.run(count_cypher, **params).single()["total"]
            page_res = tx.run(page_cypher, **params)
            items = [
                {
                    "source_ip": r["source_ip"],
                    "target_ip": r["target_ip"],
                    "protocol": r["protocol"],
                    "flow_key": r["flow_key"],
                    "src_port": r["src_port"],
                    "dst_port": r["dst_port"],
                    "observed_packet_count": r["observed_packet_count"],
                    "observed_bytes": r["observed_bytes"],
                    "first_seen": r["first_seen"],
                    "last_seen": r["last_seen"],
                    "observed_window_seconds": r["observed_window_seconds"],
                }
                for r in page_res
            ]
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def list_alert_facts(
        self,
        source_ip: Optional[str] = None,
        target_ip: Optional[str] = None,
        priority: Optional[int] = None,
        sid: Optional[int] = None,
        protocol: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """List normalized AlertFact entities with optional filtering, deterministic sorting, and pagination."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        proto_upper = protocol.strip().upper() if protocol and protocol.strip() else None

        conditions = []
        params: Dict[str, Any] = {"limit": limit, "offset": offset}

        if source_ip is not None:
            conditions.append("src.address = $source_ip")
            params["source_ip"] = source_ip
        if target_ip is not None:
            conditions.append("dst.address = $target_ip")
            params["target_ip"] = target_ip
        if priority is not None:
            conditions.append("fact.priority = $priority")
            params["priority"] = priority
        if sid is not None:
            conditions.append("fact.sid = $sid")
            params["sid"] = sid
        if proto_upper is not None:
            conditions.append("fact.protocol = $protocol")
            params["protocol"] = proto_upper

        where_clause = ("WHERE " + " AND ".join(conditions)) if conditions else ""

        count_cypher = f"""
        MATCH (src:IPAddress)-[:SOURCE_OF]->(fact:AlertFact)-[:TARGETS]->(dst:IPAddress)
        {where_clause}
        RETURN count(fact) AS total
        """

        page_cypher = f"""
        MATCH (src:IPAddress)-[:SOURCE_OF]->(fact:AlertFact)-[:TARGETS]->(dst:IPAddress)
        {where_clause}
        RETURN fact.fact_key AS fact_key,
               src.address AS source_ip,
               dst.address AS target_ip,
               fact.sid AS sid,
               fact.gid AS gid,
               fact.rev AS rev,
               fact.message AS message,
               fact.priority AS priority,
               fact.protocol AS protocol,
               fact.src_port AS src_port,
               fact.dst_port AS dst_port
        ORDER BY CASE WHEN fact.priority IS NULL THEN 1 ELSE 0 END, fact.priority ASC,
                 CASE WHEN fact.sid IS NULL THEN 1 ELSE 0 END, fact.sid ASC,
                 fact.fact_key ASC
        SKIP $offset LIMIT $limit
        """

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            total = tx.run(count_cypher, **params).single()["total"]
            page_res = tx.run(page_cypher, **params)
            items = [
                {
                    "fact_key": r["fact_key"],
                    "source_ip": r["source_ip"],
                    "target_ip": r["target_ip"],
                    "sid": r["sid"],
                    "gid": r["gid"],
                    "rev": r["rev"],
                    "message": r["message"],
                    "priority": r["priority"],
                    "protocol": r["protocol"],
                    "src_port": r["src_port"],
                    "dst_port": r["dst_port"],
                }
                for r in page_res
            ]
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def get_alert_fact(self, fact_key: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single normalized AlertFact by its deterministic fact_key."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        cypher = """
        MATCH (src:IPAddress)-[:SOURCE_OF]->(fact:AlertFact {fact_key: $fact_key})-[:TARGETS]->(dst:IPAddress)
        RETURN fact.fact_key AS fact_key,
               src.address AS source_ip,
               dst.address AS target_ip,
               fact.sid AS sid,
               fact.gid AS gid,
               fact.rev AS rev,
               fact.message AS message,
               fact.priority AS priority,
               fact.protocol AS protocol,
               fact.src_port AS src_port,
               fact.dst_port AS dst_port
        """

        def _work(tx) -> Optional[Dict[str, Any]]:
            res = tx.run(cypher, fact_key=fact_key)
            record = res.single()
            if not record:
                return None
            return {
                "fact_key": record["fact_key"],
                "source_ip": record["source_ip"],
                "target_ip": record["target_ip"],
                "sid": record["sid"],
                "gid": record["gid"],
                "rev": record["rev"],
                "message": record["message"],
                "priority": record["priority"],
                "protocol": record["protocol"],
                "src_port": record["src_port"],
                "dst_port": record["dst_port"],
            }

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def list_traffic_alert_correlations(
        self,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """List correlated pairs where traffic communication and an alert fact share endpoints."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        count_cypher = """
        MATCH (src:IPAddress)-[:SOURCE_OF]->(fact:AlertFact)-[:TARGETS]->(dst:IPAddress),
              (src)-[c:COMMUNICATED_TO]->(dst)
        WHERE (fact.routing_domain_id IS NULL OR src.routing_domain_id IS NULL OR fact.routing_domain_id = src.routing_domain_id)
        RETURN count(*) AS total
        """

        page_cypher = """
        MATCH (src:IPAddress)-[:SOURCE_OF]->(fact:AlertFact)-[:TARGETS]->(dst:IPAddress),
              (src)-[c:COMMUNICATED_TO]->(dst)
        WHERE (fact.routing_domain_id IS NULL OR src.routing_domain_id IS NULL OR fact.routing_domain_id = src.routing_domain_id)
        RETURN src.address AS source_ip,
               dst.address AS target_ip,
               c.protocol AS traffic_protocol,
               c.flow_key AS traffic_flow_key,
               c.src_port AS traffic_src_port,
               c.dst_port AS traffic_dst_port,
               fact.fact_key AS fact_key,
               fact.sid AS sid,
               fact.message AS message,
               fact.priority AS priority,
               fact.protocol AS alert_protocol
        ORDER BY src.address ASC, dst.address ASC, c.protocol ASC,
                 CASE WHEN c.flow_key IS NULL THEN 1 ELSE 0 END, c.flow_key ASC,
                 fact.fact_key ASC
        SKIP $offset LIMIT $limit
        """

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            total = tx.run(count_cypher).single()["total"]
            page_res = tx.run(page_cypher, offset=offset, limit=limit)
            items = [
                {
                    "source_ip": r["source_ip"],
                    "target_ip": r["target_ip"],
                    "traffic_protocol": r["traffic_protocol"],
                    "traffic_flow_key": r["traffic_flow_key"],
                    "traffic_src_port": r["traffic_src_port"],
                    "traffic_dst_port": r["traffic_dst_port"],
                    "fact_key": r["fact_key"],
                    "sid": r["sid"],
                    "message": r["message"],
                    "priority": r["priority"],
                    "alert_protocol": r["alert_protocol"],
                }
                for r in page_res
            ]
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def get_neighborhood(
        self,
        address: str,
        depth: int = 1,
        max_nodes: int = 50,
        domain: Optional[str] = None,
        scoped_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve bounded local graph neighborhood (depth 1 or 2) around an IP address.

        Parallel same-protocol flows with distinct flow_key are preserved.
        Returns None if center IP does not exist. Raises AmbiguousEndpointError if ambiguous.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        # Select safe fixed Cypher query by validated depth
        if depth == 1:
            cypher = """
            MATCH (center:IPAddress)
            WHERE (
                ($scoped_id IS NOT NULL AND center.scoped_id = $scoped_id)
                OR ($scoped_id IS NULL AND center.address = $address)
            )
            OPTIONAL MATCH (center)-[r1:COMMUNICATED_TO]->(out_ip:IPAddress)
            OPTIONAL MATCH (in_ip:IPAddress)-[r2:COMMUNICATED_TO]->(center)
            OPTIONAL MATCH (center)-[r3:OBSERVED_WITH]->(l2:Layer2Identifier)
            RETURN center.address AS center,
                   collect(DISTINCT {
                       id: CASE WHEN out_ip.routing_domain_id = 'default' OR out_ip.routing_domain_id IS NULL
                                THEN 'ip:' + out_ip.address
                                ELSE 'ip:' + coalesce(out_ip.scoped_id, out_ip.address) END,
                       type: 'IPAddress',
                       value: out_ip.address,
                       scoped_id: out_ip.scoped_id,
                       routing_domain_id: out_ip.routing_domain_id
                   }) AS out_ips,
                   collect(DISTINCT {
                       id: CASE WHEN in_ip.routing_domain_id = 'default' OR in_ip.routing_domain_id IS NULL
                                THEN 'ip:' + in_ip.address
                                ELSE 'ip:' + coalesce(in_ip.scoped_id, in_ip.address) END,
                       type: 'IPAddress',
                       value: in_ip.address,
                       scoped_id: in_ip.scoped_id,
                       routing_domain_id: in_ip.routing_domain_id
                   }) AS in_ips,
                   collect(DISTINCT {id: 'l2:' + l2.identifier, type: 'Layer2Identifier', value: l2.identifier}) AS l2_nodes,
                   collect(DISTINCT {
                       source: CASE WHEN center.routing_domain_id = 'default' OR center.routing_domain_id IS NULL
                                    THEN 'ip:' + center.address
                                    ELSE 'ip:' + coalesce(center.scoped_id, center.address) END,
                       target: CASE WHEN out_ip.routing_domain_id = 'default' OR out_ip.routing_domain_id IS NULL
                                    THEN 'ip:' + out_ip.address
                                    ELSE 'ip:' + coalesce(out_ip.scoped_id, out_ip.address) END,
                       type: 'COMMUNICATED_TO',
                       protocol: r1.protocol,
                       flow_key: r1.flow_key,
                       src_port: r1.src_port,
                       dst_port: r1.dst_port,
                       observed_packet_count: r1.observed_packet_count,
                       observed_bytes: r1.observed_bytes,
                       first_seen: r1.first_seen,
                       last_seen: r1.last_seen,
                       observed_window_seconds: r1.observed_window_seconds
                   }) AS out_edges,
                   collect(DISTINCT {
                       source: CASE WHEN in_ip.routing_domain_id = 'default' OR in_ip.routing_domain_id IS NULL
                                    THEN 'ip:' + in_ip.address
                                    ELSE 'ip:' + coalesce(in_ip.scoped_id, in_ip.address) END,
                       target: CASE WHEN center.routing_domain_id = 'default' OR center.routing_domain_id IS NULL
                                    THEN 'ip:' + center.address
                                    ELSE 'ip:' + coalesce(center.scoped_id, center.address) END,
                       type: 'COMMUNICATED_TO',
                       protocol: r2.protocol,
                       flow_key: r2.flow_key,
                       src_port: r2.src_port,
                       dst_port: r2.dst_port,
                       observed_packet_count: r2.observed_packet_count,
                       observed_bytes: r2.observed_bytes,
                       first_seen: r2.first_seen,
                       last_seen: r2.last_seen,
                       observed_window_seconds: r2.observed_window_seconds
                   }) AS in_edges,
                   collect(DISTINCT {
                       source: CASE WHEN center.routing_domain_id = 'default' OR center.routing_domain_id IS NULL
                                    THEN 'ip:' + center.address
                                    ELSE 'ip:' + coalesce(center.scoped_id, center.address) END,
                       target: 'l2:' + l2.identifier,
                       type: 'OBSERVED_WITH',
                       protocol: null,
                       flow_key: null,
                       src_port: null,
                       dst_port: null,
                       observed_packet_count: null,
                       observed_bytes: null,
                       first_seen: null,
                       last_seen: null,
                       observed_window_seconds: null
                   }) AS l2_edges
            """
        else:  # depth == 2
            cypher = """
            MATCH (center:IPAddress)
            WHERE (
                ($scoped_id IS NOT NULL AND center.scoped_id = $scoped_id)
                OR ($scoped_id IS NULL AND center.address = $address)
            )
            OPTIONAL MATCH p = (center)-[r:COMMUNICATED_TO|OBSERVED_WITH*1..2]-(target)
            WHERE ALL(
                n IN nodes(p)
                WHERE NOT n:IPAddress
                   OR center.routing_domain_id IS NULL
                   OR n.routing_domain_id IS NULL
                   OR n.routing_domain_id = center.routing_domain_id
            )
            WITH center, collect(DISTINCT p) AS paths
            RETURN center.address AS center, paths
            """

        def _work(tx) -> Optional[Dict[str, Any]]:
            scoped_id_val, addr_val, dom_val = self._resolve_endpoint(tx, address=address, domain=domain, scoped_id=scoped_id)
            if addr_val is None:
                return None

            center_id = f"ip:{scoped_id_val}" if (dom_val and dom_val != "default" and scoped_id_val) else f"ip:{addr_val}"
            nodes_map = {center_id: {
                "id": center_id,
                "type": "IPAddress",
                "value": addr_val,
                "scoped_id": scoped_id_val,
                "routing_domain_id": dom_val,
            }}
            candidate_edges = []

            if depth == 1:
                rec = tx.run(cypher, address=addr_val, scoped_id=scoped_id_val).single()
                for group in [rec["out_ips"], rec["in_ips"], rec["l2_nodes"]]:
                    for n in group:
                        if n.get("value") is not None:
                            nodes_map[n["id"]] = n

                for egroup in [rec["out_edges"], rec["in_edges"], rec["l2_edges"]]:
                    for e in egroup:
                        if e.get("source") and e.get("target") and "None" not in e["source"] and "None" not in e["target"]:
                            candidate_edges.append(e)
            else:
                rec = tx.run(cypher, address=addr_val, scoped_id=scoped_id_val).single()
                paths = rec["paths"]
                for p in paths:
                    if p is not None:
                        for n in p.nodes:
                            if "IPAddress" in n.labels:
                                r_dom = n.get("routing_domain_id")
                                r_scoped = n.get("scoped_id")
                                nid = f"ip:{r_scoped}" if (r_dom and r_dom != "default" and r_scoped) else f"ip:{n['address']}"
                                nodes_map[nid] = {
                                    "id": nid,
                                    "type": "IPAddress",
                                    "value": n["address"],
                                    "scoped_id": r_scoped,
                                    "routing_domain_id": r_dom,
                                }
                            elif "Layer2Identifier" in n.labels:
                                nid = f"l2:{n['identifier']}"
                                nodes_map[nid] = {"id": nid, "type": "Layer2Identifier", "value": n["identifier"]}
                        for rel in p.relationships:
                            src_node = rel.start_node
                            dst_node = rel.end_node
                            if "IPAddress" in src_node.labels:
                                s_dom = src_node.get("routing_domain_id")
                                s_scoped = src_node.get("scoped_id")
                                src_id = f"ip:{s_scoped}" if (s_dom and s_dom != "default" and s_scoped) else f"ip:{src_node['address']}"
                            else:
                                src_id = f"l2:{src_node['identifier']}"

                            if "IPAddress" in dst_node.labels:
                                d_dom = dst_node.get("routing_domain_id")
                                d_scoped = dst_node.get("scoped_id")
                                dst_id = f"ip:{d_scoped}" if (d_dom and d_dom != "default" and d_scoped) else f"ip:{dst_node['address']}"
                            else:
                                dst_id = f"l2:{dst_node['identifier']}"

                            candidate_edges.append({
                                "source": src_id,
                                "target": dst_id,
                                "type": rel.type,
                                "protocol": rel.get("protocol"),
                                "flow_key": rel.get("flow_key"),
                                "src_port": rel.get("src_port"),
                                "dst_port": rel.get("dst_port"),
                                "observed_packet_count": rel.get("observed_packet_count"),
                                "observed_bytes": rel.get("observed_bytes"),
                                "first_seen": rel.get("first_seen"),
                                "last_seen": rel.get("last_seen"),
                                "observed_window_seconds": rel.get("observed_window_seconds"),
                            })

            # Shortest hop distance from the center, ignoring edge direction
            adjacent: Dict[str, List[str]] = {}
            for e in candidate_edges:
                adjacent.setdefault(e["source"], []).append(e["target"])
                adjacent.setdefault(e["target"], []).append(e["source"])
            hops = {center_id: 0}
            frontier = [center_id]
            while frontier:
                reached = []
                for nid in frontier:
                    for other in adjacent.get(nid, []):
                        if other in nodes_map and other not in hops:
                            hops[other] = hops[nid] + 1
                            reached.append(other)
                frontier = reached

            def node_key(x):
                return (x["type"], x["value"], x["id"])

            others = [n for nid, n in nodes_map.items() if nid != center_id]
            if len(nodes_map) > max_nodes:
                # Trim nearest first so every retained node keeps a retained route to the center
                reachable = sorted(
                    (n for n in others if n["id"] in hops),
                    key=lambda x: (hops[x["id"]], node_key(x)),
                )
                others = reachable[: max_nodes - 1]
            retained_nodes = [nodes_map[center_id]] + sorted(others, key=node_key)
            omitted_node_count = len(nodes_map) - len(retained_nodes)
            retained_node_ids = {n["id"] for n in retained_nodes}

            # Filter edges to only those where both endpoints are in retained nodes
            valid_edges = []
            seen_edges = set()
            for e in candidate_edges:
                if e["source"] in retained_node_ids and e["target"] in retained_node_ids:
                    edge_key = (
                        e["source"],
                        e["target"],
                        e["type"],
                        e.get("protocol"),
                        e.get("flow_key"),
                        e.get("src_port"),
                        e.get("dst_port"),
                    )
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        valid_edges.append(e)

            # Sort edges deterministically
            sorted_edges = sorted(
                valid_edges,
                key=lambda x: (
                    x["source"],
                    x["target"],
                    x["type"],
                    x.get("protocol") or "",
                    x.get("flow_key") or "",
                    x.get("src_port") or 0,
                    x.get("dst_port") or 0,
                ),
            )

            return {
                "center": addr_val,
                "center_id": center_id,
                "depth": depth,
                "nodes": retained_nodes,
                "edges": sorted_edges,
                "has_more_nodes": omitted_node_count > 0,
                "omitted_node_count": omitted_node_count,
            }

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def get_shortest_path(
        self,
        source: str,
        target: str,
        max_hops: int = 5,
        source_domain: Optional[str] = None,
        target_domain: Optional[str] = None,
        source_scoped_id: Optional[str] = None,
        target_scoped_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Find the shortest directional communication path between two IP addresses.

        Returns dict with path details or error flag ('source_not_found', 'target_not_found', 'no_path').
        Raises AmbiguousEndpointError if source or target address is ambiguous across domains.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        def _work(tx) -> Dict[str, Any]:
            src_scoped, src_addr, src_dom = self._resolve_endpoint(
                tx, address=source, domain=source_domain, scoped_id=source_scoped_id
            )
            if src_addr is None:
                return {"error": "source_not_found"}

            dst_scoped, dst_addr, _ = self._resolve_endpoint(
                tx, address=target, domain=target_domain, scoped_id=target_scoped_id
            )
            if dst_addr is None:
                return {"error": "target_not_found"}

            if (src_scoped and dst_scoped and src_scoped == dst_scoped) or (not src_scoped and not dst_scoped and src_addr == dst_addr):
                return {
                    "source": src_addr,
                    "target": dst_addr,
                    "hops": [src_addr],
                    "protocols": [],
                    "length": 0,
                    "hop_identities": [
                        {"address": src_addr, "scoped_id": src_scoped, "routing_domain_id": src_dom}
                    ],
                }

            src_match = "(src:IPAddress {scoped_id: $src_scoped})" if src_scoped else "(src:IPAddress {address: $source})"
            dst_match = "(dst:IPAddress {scoped_id: $dst_scoped})" if dst_scoped else "(dst:IPAddress {address: $target})"
            cypher = f"""
            MATCH {src_match}, {dst_match}
            MATCH p = shortestPath((src)-[:COMMUNICATED_TO*1..10]->(dst))
            WHERE length(p) <= $max_hops
            RETURN [n IN nodes(p) | n.address] AS hops,
                   [r IN relationships(p) | r.protocol] AS protocols,
                   length(p) AS length,
                   [n IN nodes(p) | n.scoped_id] AS hop_scoped_ids,
                   [n IN nodes(p) | n.routing_domain_id] AS hop_domains
            """
            res = tx.run(
                cypher,
                src_scoped=src_scoped,
                dst_scoped=dst_scoped,
                source=src_addr,
                target=dst_addr,
                max_hops=max_hops,
            )

            record = res.single()
            if not record:
                return {"error": "no_path"}

            result = {
                "source": src_addr,
                "target": dst_addr,
                "hops": [str(h) for h in record["hops"]],
                "protocols": [str(p) for p in record["protocols"]],
                "length": int(record["length"]),
            }
            scoped_ids = record.get("hop_scoped_ids")
            domains = record.get("hop_domains")
            if scoped_ids is not None and domains is not None:
                result["hop_identities"] = [
                    {"address": address, "scoped_id": scoped, "routing_domain_id": domain}
                    for address, scoped, domain in zip(result["hops"], scoped_ids, domains)
                ]
            return result

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    @staticmethod
    def _record_to_flow_observation(record) -> Dict[str, Any]:
        """Materialize a FlowObservation Cypher record into a plain Python dictionary."""
        return {
            "observation_id": record["observation_id"],
            "flow_key": record["flow_key"],
            "zeek_uid": record["zeek_uid"],
            "routing_domain_id": record["routing_domain_id"],
            "src_scoped_id": record["src_scoped_id"],
            "dst_scoped_id": record["dst_scoped_id"],
            "src_ip": record["src_ip"],
            "dst_ip": record["dst_ip"],
            "protocol": record["protocol"],
            "src_port": record["src_port"],
            "dst_port": record["dst_port"],
            "community_id": record["community_id"],
            "start_ts": record["start_ts"],
            "end_ts": record["end_ts"],
            "start_epoch_decimal": record["start_epoch_decimal"],
            "end_epoch_decimal": record["end_epoch_decimal"],
            "duration_decimal": record["duration_decimal"],
            "start_epoch_ns": record["start_epoch_ns"],
            "end_epoch_ns": record["end_epoch_ns"],
            "orig_bytes": record["orig_bytes"],
            "resp_bytes": record["resp_bytes"],
            "orig_pkts": record["orig_pkts"],
            "resp_pkts": record["resp_pkts"],
            "orig_ip_bytes": record["orig_ip_bytes"],
            "resp_ip_bytes": record["resp_ip_bytes"],
            "missed_bytes": record["missed_bytes"],
            "service": record["service"],
            "conn_state": record["conn_state"],
            "history": record["history"],
            "local_orig": record["local_orig"],
            "local_resp": record["local_resp"],
            "sensor_id": record["sensor_id"],
            "source_type": record["source_type"],
            "source_provenance": record["source_provenance"],
        }

    @staticmethod
    def _normalize_optional_filter_domain(routing_domain_id: Optional[str]) -> Optional[str]:
        """Validate and normalize an optional routing_domain_id filter, failing closed."""
        if routing_domain_id is None:
            return None
        if not isinstance(routing_domain_id, str):
            raise ValueError(f"routing_domain_id must be a string or None, got {routing_domain_id!r}")
        cleaned = routing_domain_id.strip().lower()
        if not cleaned:
            raise ValueError("routing_domain_id must not be empty or whitespace when specified")
        if "#" in cleaned:
            raise ValueError(f"routing_domain_id cannot contain delimiter '#': {routing_domain_id!r}")
        return cleaned

    @staticmethod
    def _normalize_optional_source_type(source_type: Optional[str]) -> Optional[str]:
        """Validate and normalize an optional source_type predicate."""
        if source_type is None:
            return None
        if not isinstance(source_type, str):
            raise ValueError(f"source_type must be a string or None, got {source_type!r}")
        cleaned = source_type.strip().lower()
        if not cleaned:
            raise ValueError("source_type must not be empty or whitespace when specified")
        return cleaned

    @staticmethod
    def _resolve_endpoint_integrity(
        *,
        entity_label: str,
        entity_id: str,
        rel_type: str,
        node_domain: Any,
        node_scoped_id: Any,
        node_ip: Any,
        raw_endpoints: Any,
        require_endpoint: bool = False,
    ) -> Tuple[Any, Any]:
        """Validate linked IPAddress endpoint cardinality, domain, and property consistency.

        Fails closed (ValueError -> sanitized HTTP 500) on multiple/duplicate endpoint
        relationships, cross-domain linked IPAddress nodes, unexpected node labels, missing
        required endpoint relationships/properties, or contradictions with persisted node properties.
        """
        if raw_endpoints is None:
            if require_endpoint:
                raise ValueError(
                    f"Missing required {rel_type} endpoint collection for {entity_label} '{entity_id}'"
                )
            return node_scoped_id, node_ip
        if not isinstance(raw_endpoints, list):
            raise ValueError(f"Invalid {rel_type} endpoint collection for {entity_label} '{entity_id}'")

        endpoints = [ep for ep in raw_endpoints if ep is not None]
        if not endpoints:
            if require_endpoint:
                raise ValueError(
                    f"Missing required {rel_type} IPAddress relationship for {entity_label} '{entity_id}'"
                )
            return node_scoped_id, node_ip
        if len(endpoints) > 1:
            raise ValueError(
                f"Multiple or duplicate {rel_type} relationships ({len(endpoints)}) persisted for "
                f"{entity_label} '{entity_id}'"
            )

        ep = endpoints[0]
        if not isinstance(ep, dict):
            raise ValueError(f"Invalid {rel_type} endpoint entry for {entity_label} '{entity_id}'")

        if "labels" in ep:
            ep_labels = ep.get("labels")
            if (
                not isinstance(ep_labels, list)
                or any(not isinstance(lbl, str) for lbl in ep_labels)
                or set(ep_labels) != {"IPAddress"}
            ):
                raise ValueError(
                    f"Linked {rel_type} target node has unexpected labels {ep_labels!r} "
                    f"for {entity_label} '{entity_id}' (expected ['IPAddress'])"
                )

        if not isinstance(node_domain, str) or not node_domain.strip() or "#" in node_domain:
            raise ValueError(f"Malformed routing_domain_id on {entity_label} '{entity_id}'")
        norm_domain = node_domain.strip().lower()

        ep_scoped = ep.get("scoped_id")
        ep_addr = ep.get("address")
        ep_domain = ep.get("routing_domain_id")

        if not isinstance(ep_scoped, str) or not ep_scoped.strip() or ep_scoped != ep_scoped.strip():
            raise ValueError(
                f"Linked {rel_type} IPAddress missing valid scoped_id for {entity_label} '{entity_id}'"
            )
        if not isinstance(ep_addr, str) or not ep_addr.strip() or ep_addr != ep_addr.strip():
            raise ValueError(
                f"Linked {rel_type} IPAddress missing valid address for {entity_label} '{entity_id}'"
            )
        try:
            canon_ep_addr = str(ipaddress.ip_address(ep_addr))
        except ValueError as exc:
            raise ValueError(
                f"Linked {rel_type} IPAddress has invalid address {ep_addr!r} for {entity_label} '{entity_id}'"
            ) from exc
        if ep_addr != canon_ep_addr:
            raise ValueError(
                f"Linked {rel_type} IPAddress has non-canonical address {ep_addr!r} "
                f"(expected {canon_ep_addr!r}) for {entity_label} '{entity_id}'"
            )

        if (
            not isinstance(ep_domain, str)
            or not ep_domain.strip()
            or ep_domain != ep_domain.strip()
            or "#" in ep_domain
            or ep_domain.lower() != norm_domain
        ):
            raise ValueError(
                f"Cross-domain or malformed {rel_type} IPAddress routing_domain_id {ep_domain!r} "
                f"for {entity_label} '{entity_id}' (expected {norm_domain!r})"
            )

        expected_scoped = scoped_ip_id(norm_domain, canon_ep_addr)
        if ep_scoped != expected_scoped:
            raise ValueError(
                f"Contradictory {rel_type} IPAddress scoped_id {ep_scoped!r} vs address {canon_ep_addr!r} "
                f"for {entity_label} '{entity_id}'"
            )

        if node_scoped_id is not None:
            if not isinstance(node_scoped_id, str) or node_scoped_id != ep_scoped:
                raise ValueError(
                    f"Contradictory {rel_type} scoped_id {ep_scoped!r} vs {entity_label} {node_scoped_id!r}"
                )

        if node_ip is not None:
            if not isinstance(node_ip, str) or not node_ip.strip():
                raise ValueError(
                    f"Malformed stored IP {node_ip!r} on {entity_label} '{entity_id}'"
                )
            try:
                canon_node_ip = str(ipaddress.ip_address(node_ip.strip()))
            except ValueError as exc:
                raise ValueError(
                    f"Invalid stored IP {node_ip!r} on {entity_label} '{entity_id}'"
                ) from exc
            if canon_node_ip != canon_ep_addr:
                raise ValueError(
                    f"Contradictory {rel_type} IPAddress address {canon_ep_addr!r} vs {entity_label} {canon_node_ip!r}"
                )

        resolved_scoped = node_scoped_id if node_scoped_id is not None else ep_scoped
        resolved_ip = node_ip if node_ip is not None else ep_addr
        return resolved_scoped, resolved_ip

    def get_flow_observation(
        self,
        observation_id: str,
        *,
        routing_domain_id: Optional[str] = None,
        source_type: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a single discrete FlowObservation by its unique observation_id."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")
        if not isinstance(observation_id, str) or not observation_id.strip():
            raise ValueError("observation_id must be a non-empty string")

        clean_id = observation_id.strip()
        norm_domain = self._normalize_optional_filter_domain(routing_domain_id)
        norm_source_type = self._normalize_optional_source_type(source_type)
        cypher = """
        MATCH (fo:FlowObservation {observation_id: $observation_id})
        WHERE fo.routing_domain_id IS NOT NULL
          AND trim(fo.routing_domain_id) <> ''
          AND NOT fo.routing_domain_id CONTAINS '#'
          AND ($routing_domain_id IS NULL OR toLower(trim(fo.routing_domain_id)) = $routing_domain_id)
          AND ($source_type IS NULL OR fo.source_type = $source_type)
        OPTIONAL MATCH (fo)-[r_orig:HAS_ORIGINATOR]->(orig:IPAddress)
        WITH fo,
             collect(CASE WHEN r_orig IS NOT NULL THEN {
                 scoped_id: orig.scoped_id,
                 address: orig.address,
                 routing_domain_id: orig.routing_domain_id
             } END) AS orig_endpoints
        OPTIONAL MATCH (fo)-[r_resp:HAS_RESPONDER]->(resp:IPAddress)
        WITH fo, orig_endpoints,
             collect(CASE WHEN r_resp IS NOT NULL THEN {
                 scoped_id: resp.scoped_id,
                 address: resp.address,
                 routing_domain_id: resp.routing_domain_id
             } END) AS resp_endpoints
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
               fo.start_epoch_ns AS start_epoch_ns,
               fo.end_epoch_ns AS end_epoch_ns,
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
               fo.source_provenance AS source_provenance,
               orig_endpoints AS orig_endpoints,
               resp_endpoints AS resp_endpoints
        """

        def _work(tx) -> Optional[Dict[str, Any]]:
            res = tx.run(
                cypher,
                observation_id=clean_id,
                routing_domain_id=norm_domain,
                source_type=norm_source_type,
            )
            rec = res.single()
            if not rec:
                return None
            item = self._record_to_flow_observation(rec)
            raw_orig = rec.get("orig_endpoints") if hasattr(rec, "get") else None
            raw_resp = rec.get("resp_endpoints") if hasattr(rec, "get") else None
            item["src_scoped_id"], item["src_ip"] = self._resolve_endpoint_integrity(
                entity_label="FlowObservation",
                entity_id=clean_id,
                rel_type="HAS_ORIGINATOR",
                node_domain=item.get("routing_domain_id"),
                node_scoped_id=item.get("src_scoped_id"),
                node_ip=item.get("src_ip"),
                raw_endpoints=raw_orig,
            )
            item["dst_scoped_id"], item["dst_ip"] = self._resolve_endpoint_integrity(
                entity_label="FlowObservation",
                entity_id=clean_id,
                rel_type="HAS_RESPONDER",
                node_domain=item.get("routing_domain_id"),
                node_scoped_id=item.get("dst_scoped_id"),
                node_ip=item.get("dst_ip"),
                raw_endpoints=raw_resp,
            )
            return item

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    @classmethod
    def _validate_flow_observation_record_integrity(
        cls,
        record: Any,
        *,
        expected_source_type: str = "zeek",
    ) -> None:
        """Verify persisted FlowObservation node, relationship, and correlation integrity (fail closed)."""
        obs_id = record["observation_id"]
        if not isinstance(obs_id, str) or not _SHA256_HEX_RE.fullmatch(obs_id):
            raise ValueError(f"Corrupt FlowObservation observation_id {obs_id!r}")

        flow_key = record["flow_key"]
        if not isinstance(flow_key, str) or not _SHA256_HEX_RE.fullmatch(flow_key):
            raise ValueError(f"Corrupt FlowObservation flow_key {flow_key!r} for '{obs_id}'")

        for req_field in ("zeek_uid", "sensor_id", "protocol", "start_ts"):
            val = record[req_field]
            if not isinstance(val, str) or not val.strip() or val != val.strip():
                raise ValueError(f"Corrupt FlowObservation {req_field} {val!r} for '{obs_id}'")

        source_type = record["source_type"]
        if source_type != expected_source_type:
            raise ValueError(
                f"Unexpected FlowObservation source_type {source_type!r} (expected {expected_source_type!r}) for '{obs_id}'"
            )

        _, canon_src_ip, canon_dst_ip, _, _ = cls._validate_node_endpoints_and_times(
            entity_label="FlowObservation",
            entity_id=obs_id,
            node_domain=record["routing_domain_id"],
            src_ip=record["src_ip"],
            dst_ip=record["dst_ip"],
            src_scoped_id=record["src_scoped_id"],
            dst_scoped_id=record["dst_scoped_id"],
            epoch_pairs=(
                (
                    "start_epoch_ns",
                    record["start_epoch_ns"],
                    "start_epoch_decimal",
                    record["start_epoch_decimal"],
                ),
                (
                    "end_epoch_ns",
                    record["end_epoch_ns"],
                    "end_epoch_decimal",
                    record["end_epoch_decimal"],
                ),
            ),
        )
        if record["src_ip"] != canon_src_ip or record["dst_ip"] != canon_dst_ip:
            raise ValueError(
                f"Non-canonical FlowObservation endpoint IP ({record['src_ip']!r}, {record['dst_ip']!r}) for '{obs_id}'"
            )
        if "%" in record["src_ip"] or "%" in record["dst_ip"]:
            raise ValueError(
                f"Unsupported IPv6 zone/scope identifier on FlowObservation '{obs_id}'"
            )

        raw_flow_labels = record.get("flow_labels") if hasattr(record, "get") else None
        if raw_flow_labels is not None:
            if (
                not isinstance(raw_flow_labels, list)
                or any(not isinstance(lbl, str) for lbl in raw_flow_labels)
                or set(raw_flow_labels) != {"FlowObservation"}
            ):
                raise ValueError(
                    f"FlowObservation '{obs_id}' has unexpected labels {raw_flow_labels!r}"
                )

        if record["start_epoch_decimal"] is not None and record["end_epoch_decimal"] is not None:
            if Decimal(record["end_epoch_decimal"]) < Decimal(record["start_epoch_decimal"]):
                raise ValueError(
                    f"FlowObservation '{obs_id}' has end_epoch_decimal earlier than start_epoch_decimal"
                )

        raw_dur = record["duration_decimal"]
        if raw_dur is not None:
            if not isinstance(raw_dur, str) or raw_dur != raw_dur.strip() or not _FIXED_DECIMAL_RE.fullmatch(raw_dur):
                raise ValueError(f"Invalid FlowObservation duration_decimal {raw_dur!r} for '{obs_id}'")
            try:
                dur_dec = Decimal(raw_dur)
            except InvalidOperation as exc:
                raise ValueError(f"Invalid FlowObservation duration_decimal {raw_dur!r} for '{obs_id}'") from exc
            if not dur_dec.is_finite() or dur_dec < 0:
                raise ValueError(f"Negative or non-finite FlowObservation duration_decimal {raw_dur!r} for '{obs_id}'")

        for port_field in ("src_port", "dst_port"):
            port_val = record[port_field]
            if port_val is not None:
                if isinstance(port_val, bool) or not isinstance(port_val, int) or not (0 <= port_val <= 65535):
                    raise ValueError(f"Corrupt FlowObservation {port_field} {port_val!r} for '{obs_id}'")

        for opt_field in ("community_id", "service", "conn_state", "end_ts", "source_provenance"):
            opt_val = record[opt_field]
            if opt_val is not None:
                if not isinstance(opt_val, str) or not opt_val.strip() or opt_val != opt_val.strip():
                    raise ValueError(f"Corrupt FlowObservation {opt_field} {opt_val!r} for '{obs_id}'")

        if (record.get("has_duplicate_observation_id") if hasattr(record, "get") else None) is True:
            raise ValueError(f"Duplicate FlowObservation nodes share observation_id '{obs_id}'")
        if (record.get("has_reversed_originator") if hasattr(record, "get") else None) is True:
            raise ValueError(f"Reversed HAS_ORIGINATOR relationship persisted on FlowObservation '{obs_id}'")
        if (record.get("has_reversed_responder") if hasattr(record, "get") else None) is True:
            raise ValueError(f"Reversed HAS_RESPONDER relationship persisted on FlowObservation '{obs_id}'")

        raw_orig = record.get("orig_endpoints") if hasattr(record, "get") else None
        raw_resp = record.get("resp_endpoints") if hasattr(record, "get") else None
        cls._resolve_endpoint_integrity(
            entity_label="FlowObservation",
            entity_id=obs_id,
            rel_type="HAS_ORIGINATOR",
            node_domain=record["routing_domain_id"],
            node_scoped_id=record["src_scoped_id"],
            node_ip=record["src_ip"],
            raw_endpoints=raw_orig,
            require_endpoint=True,
        )
        cls._resolve_endpoint_integrity(
            entity_label="FlowObservation",
            entity_id=obs_id,
            rel_type="HAS_RESPONDER",
            node_domain=record["routing_domain_id"],
            node_scoped_id=record["dst_scoped_id"],
            node_ip=record["dst_ip"],
            raw_endpoints=raw_resp,
            require_endpoint=True,
        )

        has_corr = record.get("has_persisted_correlation") if hasattr(record, "get") else None
        if not isinstance(has_corr, bool):
            raise ValueError(
                f"Invalid has_persisted_correlation {has_corr!r} for FlowObservation '{obs_id}'"
            )
        if (record.get("has_reversed_correlation") if hasattr(record, "get") else None) is True:
            raise ValueError(
                f"Reversed CORRELATED_WITH relationship persisted from FlowObservation '{obs_id}'"
            )
        if (record.get("has_non_alert_correlation") if hasattr(record, "get") else None) is True:
            raise ValueError(
                f"CORRELATED_WITH relationship from non-AlertEvent node persisted to FlowObservation '{obs_id}'"
            )
        if (record.get("has_mismatched_correlation_domain") if hasattr(record, "get") else None) is True:
            raise ValueError(
                f"Contradictory CORRELATED_WITH.routing_domain_id persisted for FlowObservation '{obs_id}'"
            )
        if (record.get("has_corrupt_correlation_status") if hasattr(record, "get") else None) is True:
            raise ValueError(
                f"Corrupt or unrecognized CORRELATED_WITH.verification_status persisted for FlowObservation '{obs_id}'"
            )

    @staticmethod
    def _record_to_triage_flow_observation(record) -> Dict[str, Any]:
        """Materialize a compact V2 Zeek FlowObservation triage record (never exposing ns index)."""
        return {
            "observation_id": record["observation_id"],
            "routing_domain_id": record["routing_domain_id"],
            "source_type": record["source_type"],
            "sensor_id": record["sensor_id"],
            "zeek_uid": record["zeek_uid"],
            "community_id": record["community_id"],
            "src_ip": record["src_ip"],
            "dst_ip": record["dst_ip"],
            "src_port": record["src_port"],
            "dst_port": record["dst_port"],
            "protocol": record["protocol"],
            "start_ts": record["start_ts"],
            "start_epoch_decimal": record["start_epoch_decimal"],
            "duration_decimal": record["duration_decimal"],
            "service": record["service"],
            "conn_state": record["conn_state"],
            "has_persisted_correlation": record["has_persisted_correlation"],
        }

    def list_flow_observations(
        self,
        routing_domain_id: Optional[str] = None,
        sensor_id: Optional[str] = None,
        community_id: Optional[str] = None,
        start_epoch_ns_min: Optional[int] = None,
        start_epoch_ns_max: Optional[int] = None,
        limit: int = 50,
        offset: int = 0,
        *,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        protocol: Optional[str] = None,
        source_type: str = "zeek",
        triage_compact: bool = False,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """List discrete FlowObservation nodes with deterministic pagination, source isolation, and exact filtering.

        Temporal range filters (`start_epoch_ns_min`, `start_epoch_ns_max`) operate strictly on
        the exact integer `start_epoch_ns` property (never lexicographic string comparisons).
        Endpoint filters (`src_ip`, `dst_ip`) match exact observed originator/responder direction.
        Observations sharing `flow_key` or `community_id` are never collapsed, and uncorrelated
        observations remain fully discoverable.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")
        if not isinstance(triage_compact, bool):
            raise ValueError(f"triage_compact must be a boolean, got {triage_compact!r}")

        max_limit = 200 if triage_compact else 1000
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= max_limit):
            raise ValueError(f"limit must be an integer in 1..{max_limit}, got {limit!r}")
        if isinstance(offset, bool) or not isinstance(offset, int) or not (0 <= offset <= _INT64_MAX):
            raise ValueError(f"offset must be an integer in 0..{_INT64_MAX}, got {offset!r}")

        if start_epoch_ns_min is not None:
            if isinstance(start_epoch_ns_min, bool) or not isinstance(start_epoch_ns_min, int):
                raise ValueError(f"start_epoch_ns_min must be an integer or None, got {start_epoch_ns_min!r}")
            if not (_INT64_MIN <= start_epoch_ns_min <= _INT64_MAX):
                raise ValueError(
                    f"start_epoch_ns_min must fit in signed 64-bit integer range [{_INT64_MIN}, {_INT64_MAX}]"
                )
        if start_epoch_ns_max is not None:
            if isinstance(start_epoch_ns_max, bool) or not isinstance(start_epoch_ns_max, int):
                raise ValueError(f"start_epoch_ns_max must be an integer or None, got {start_epoch_ns_max!r}")
            if not (_INT64_MIN <= start_epoch_ns_max <= _INT64_MAX):
                raise ValueError(
                    f"start_epoch_ns_max must fit in signed 64-bit integer range [{_INT64_MIN}, {_INT64_MAX}]"
                )
        if (
            start_epoch_ns_min is not None
            and start_epoch_ns_max is not None
            and start_epoch_ns_min > start_epoch_ns_max
        ):
            raise ValueError("start_epoch_ns_min cannot be greater than start_epoch_ns_max")

        norm_domain = self._normalize_optional_filter_domain(routing_domain_id)
        norm_source_type = self._normalize_optional_source_type(source_type)
        if norm_source_type is None:
            raise ValueError("source_type must be a non-empty string")

        norm_sensor: Optional[str] = None
        if sensor_id is not None:
            if not isinstance(sensor_id, str) or not sensor_id.strip():
                raise ValueError("sensor_id must not be empty or whitespace when specified")
            norm_sensor = sensor_id.strip().lower()

        norm_cid: Optional[str] = None
        if community_id is not None:
            if not isinstance(community_id, str) or not community_id.strip():
                raise ValueError("community_id must not be empty or whitespace when specified")
            norm_cid = community_id.strip()

        canon_src_ip: Optional[str] = None
        if src_ip is not None:
            if not isinstance(src_ip, str) or not src_ip.strip():
                raise ValueError("src_ip must not be empty or whitespace when specified")
            cleaned_src = src_ip.strip()
            if "%" in cleaned_src:
                raise ValueError(
                    f"Invalid src_ip address (IPv6 zone/scope identifiers are not supported): {src_ip!r}"
                )
            try:
                canon_src_ip = str(ipaddress.ip_address(cleaned_src))
            except ValueError as exc:
                raise ValueError(f"Invalid src_ip address: {src_ip!r}") from exc

        canon_dst_ip: Optional[str] = None
        if dst_ip is not None:
            if not isinstance(dst_ip, str) or not dst_ip.strip():
                raise ValueError("dst_ip must not be empty or whitespace when specified")
            cleaned_dst = dst_ip.strip()
            if "%" in cleaned_dst:
                raise ValueError(
                    f"Invalid dst_ip address (IPv6 zone/scope identifiers are not supported): {dst_ip!r}"
                )
            try:
                canon_dst_ip = str(ipaddress.ip_address(cleaned_dst))
            except ValueError as exc:
                raise ValueError(f"Invalid dst_ip address: {dst_ip!r}") from exc

        norm_protocol: Optional[str] = None
        if protocol is not None:
            if not isinstance(protocol, str) or not protocol.strip():
                raise ValueError("protocol must not be empty or whitespace when specified")
            norm_protocol = protocol.strip().upper()

        conditions: List[str] = ["fo.source_type = $source_type"]
        filter_params: Dict[str, Any] = {"source_type": norm_source_type}

        if norm_domain is not None:
            conditions.append("fo.routing_domain_id = $routing_domain_id")
            filter_params["routing_domain_id"] = norm_domain
        if norm_sensor is not None:
            conditions.append("fo.sensor_id = $sensor_id")
            filter_params["sensor_id"] = norm_sensor
        if norm_cid is not None:
            conditions.append("fo.community_id = $community_id")
            filter_params["community_id"] = norm_cid
        if canon_src_ip is not None:
            conditions.append("fo.src_ip = $src_ip")
            filter_params["src_ip"] = canon_src_ip
        if canon_dst_ip is not None:
            conditions.append("fo.dst_ip = $dst_ip")
            filter_params["dst_ip"] = canon_dst_ip
        if norm_protocol is not None:
            conditions.append("fo.protocol = $protocol")
            filter_params["protocol"] = norm_protocol
        if start_epoch_ns_min is not None:
            conditions.append("fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns >= $start_epoch_ns_min")
            filter_params["start_epoch_ns_min"] = start_epoch_ns_min
        if start_epoch_ns_max is not None:
            conditions.append("fo.start_epoch_ns IS NOT NULL AND fo.start_epoch_ns <= $start_epoch_ns_max")
            filter_params["start_epoch_ns_max"] = start_epoch_ns_max

        where_clause = "WHERE " + " AND ".join(conditions)

        count_cypher = f"MATCH (fo:FlowObservation) {where_clause} RETURN count(fo) AS total"
        page_cypher = f"""
        MATCH (fo:FlowObservation)
        {where_clause}
        WITH fo
        ORDER BY CASE WHEN fo.start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
                 fo.start_epoch_ns ASC,
                 fo.observation_id ASC
        SKIP $offset
        LIMIT $limit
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
               fo.start_epoch_ns AS start_epoch_ns,
               fo.end_epoch_ns AS end_epoch_ns,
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
               fo.source_provenance AS source_provenance,
               labels(fo) AS flow_labels,
               EXISTS {{
                   MATCH (dup:FlowObservation {{observation_id: fo.observation_id}})
                   WHERE dup <> fo
               }} AS has_duplicate_observation_id,
               [(fo)-[:HAS_ORIGINATOR]->(orig) | {{
                   scoped_id: orig.scoped_id,
                   address: orig.address,
                   routing_domain_id: orig.routing_domain_id,
                   labels: labels(orig)
               }}] AS orig_endpoints,
               [(fo)-[:HAS_RESPONDER]->(resp) | {{
                   scoped_id: resp.scoped_id,
                   address: resp.address,
                   routing_domain_id: resp.routing_domain_id,
                   labels: labels(resp)
               }}] AS resp_endpoints,
               EXISTS {{ MATCH ()-[:HAS_ORIGINATOR]->(fo) }} AS has_reversed_originator,
               EXISTS {{ MATCH ()-[:HAS_RESPONDER]->(fo) }} AS has_reversed_responder,
               EXISTS {{ MATCH (fo)-[:CORRELATED_WITH]->() }} AS has_reversed_correlation,
               EXISTS {{
                   MATCH (other)-[:CORRELATED_WITH]->(fo)
                   WHERE NOT other:AlertEvent
               }} AS has_non_alert_correlation,
               EXISTS {{
                   MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo)
                   WHERE ae.source_type = 'suricata'
                     AND ae.routing_domain_id = fo.routing_domain_id
                     AND r.routing_domain_id IS NOT NULL
                     AND r.routing_domain_id <> fo.routing_domain_id
               }} AS has_mismatched_correlation_domain,
               EXISTS {{
                   MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo)
                   WHERE ae.source_type = 'suricata'
                     AND ae.routing_domain_id = fo.routing_domain_id
                     AND (r.routing_domain_id IS NULL OR r.routing_domain_id = fo.routing_domain_id)
                     AND (
                         r.verification_status IS NULL
                         OR r.verification_status IN ['verified', 'unverified_incomplete']
                     )
               }} AS has_persisted_correlation,
               EXISTS {{
                   MATCH (ae:AlertEvent)-[r:CORRELATED_WITH]->(fo)
                   WHERE ae.source_type = 'suricata'
                     AND ae.routing_domain_id = fo.routing_domain_id
                     AND (r.routing_domain_id IS NULL OR r.routing_domain_id = fo.routing_domain_id)
                     AND r.verification_status IS NOT NULL
                     AND NOT r.verification_status IN ['verified', 'unverified_incomplete']
               }} AS has_corrupt_correlation_status
        """

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            count_rec = tx.run(count_cypher, **filter_params).single()
            total = int(count_rec["total"]) if count_rec else 0
            if total == 0 or offset >= total or offset > _INT64_MAX - limit:
                return [], total
            page_res = tx.run(
                page_cypher,
                **filter_params,
                offset=offset,
                limit=limit,
            )
            items: List[Dict[str, Any]] = []
            seen_obs_ids = set()
            for r in page_res:
                obs_id = r["observation_id"]
                if obs_id in seen_obs_ids:
                    raise ValueError(f"Duplicate FlowObservation identity '{obs_id}' returned on page")
                seen_obs_ids.add(obs_id)

                if triage_compact:
                    self._validate_flow_observation_record_integrity(
                        r,
                        expected_source_type=norm_source_type,
                    )
                    items.append(self._record_to_triage_flow_observation(r))
                else:
                    if (r.get("has_duplicate_observation_id") if hasattr(r, "get") else None) is True:
                        raise ValueError(f"Duplicate FlowObservation nodes share observation_id '{obs_id}'")
                    if (r.get("has_reversed_originator") if hasattr(r, "get") else None) is True:
                        raise ValueError(
                            f"Reversed HAS_ORIGINATOR relationship persisted on FlowObservation '{obs_id}'"
                        )
                    if (r.get("has_reversed_responder") if hasattr(r, "get") else None) is True:
                        raise ValueError(
                            f"Reversed HAS_RESPONDER relationship persisted on FlowObservation '{obs_id}'"
                        )
                    if (r.get("has_reversed_correlation") if hasattr(r, "get") else None) is True:
                        raise ValueError(
                            f"Reversed CORRELATED_WITH relationship persisted from FlowObservation '{obs_id}'"
                        )
                    if (r.get("has_non_alert_correlation") if hasattr(r, "get") else None) is True:
                        raise ValueError(
                            f"CORRELATED_WITH relationship from non-AlertEvent node persisted to FlowObservation '{obs_id}'"
                        )
                    if (r.get("has_mismatched_correlation_domain") if hasattr(r, "get") else None) is True:
                        raise ValueError(
                            f"Contradictory CORRELATED_WITH.routing_domain_id persisted for FlowObservation '{obs_id}'"
                        )
                    if (r.get("has_corrupt_correlation_status") if hasattr(r, "get") else None) is True:
                        raise ValueError(
                            f"Corrupt CORRELATED_WITH.verification_status persisted for FlowObservation '{obs_id}'"
                        )
                    raw_orig = r.get("orig_endpoints") if hasattr(r, "get") else None
                    raw_resp = r.get("resp_endpoints") if hasattr(r, "get") else None
                    if raw_orig is not None:
                        self._resolve_endpoint_integrity(
                            entity_label="FlowObservation",
                            entity_id=obs_id,
                            rel_type="HAS_ORIGINATOR",
                            node_domain=r["routing_domain_id"],
                            node_scoped_id=r["src_scoped_id"],
                            node_ip=r["src_ip"],
                            raw_endpoints=raw_orig,
                        )
                    if raw_resp is not None:
                        self._resolve_endpoint_integrity(
                            entity_label="FlowObservation",
                            entity_id=obs_id,
                            rel_type="HAS_RESPONDER",
                            node_domain=r["routing_domain_id"],
                            node_scoped_id=r["dst_scoped_id"],
                            node_ip=r["dst_ip"],
                            raw_endpoints=raw_resp,
                        )
                    items.append(self._record_to_flow_observation(r))
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    @staticmethod
    def _record_to_alert_event(record) -> Dict[str, Any]:
        """Materialize an AlertEvent Cypher record into a plain Python dictionary."""
        return {
            "event_id": record["event_id"],
            "alert_definition_id": record["alert_definition_id"],
            "source_record_id": record["source_record_id"],
            "log_source_id": record["log_source_id"],
            "sensor_id": record["sensor_id"],
            "ruleset_namespace": record["ruleset_namespace"],
            "routing_domain_id": record["routing_domain_id"],
            "flow_key": record["flow_key"],
            "src_scoped_id": record["src_scoped_id"],
            "dst_scoped_id": record["dst_scoped_id"],
            "src_ip": record["src_ip"],
            "dst_ip": record["dst_ip"],
            "timestamp_source": record["timestamp_source"],
            "timestamp_epoch_decimal": record["timestamp_epoch_decimal"],
            "timestamp_epoch_ns": record["timestamp_epoch_ns"],
            "protocol": record["protocol"],
            "src_port": record["src_port"],
            "dst_port": record["dst_port"],
            "flow_id": record["flow_id"],
            "community_id": record["community_id"],
            "gid": record["gid"],
            "sid": record["sid"],
            "rev": record["rev"],
            "signature": record["signature"],
            "category": record["category"],
            "severity": record["severity"],
            "action": record["action"],
            "app_proto": record["app_proto"],
            "direction": record["direction"],
            "tx_id": record["tx_id"],
            "pcap_cnt": record["pcap_cnt"],
            "source_type": record["source_type"],
            "source_provenance": record["source_provenance"],
        }

    @staticmethod
    def _resolve_alert_definition_engine(
        alert_item: Dict[str, Any],
        raw_definitions: Any,
    ) -> Optional[str]:
        """Resolve AlertDefinition.engine factually without fabricating missing links.

        Raises ValueError (fail closed -> HTTP 500 at API boundary) if multiple or
        contradictory AlertDefinition relationships exist for the AlertEvent.
        """
        if raw_definitions is None:
            return None
        if not isinstance(raw_definitions, list):
            raise ValueError("Invalid alert_definitions structure returned from repository query")

        defs = [d for d in raw_definitions if d is not None]
        if not defs:
            return None
        if len(defs) > 1:
            raise ValueError(
                f"Contradictory AlertDefinition relationships ({len(defs)}) persisted for AlertEvent "
                f"'{alert_item.get('event_id')}'"
            )

        def_row = defs[0]
        if not isinstance(def_row, dict):
            raise ValueError("Invalid AlertDefinition metadata entry")

        def_id = def_row.get("definition_id")
        if not isinstance(def_id, str) or not def_id.strip() or def_id != alert_item.get("alert_definition_id"):
            raise ValueError(
                f"Contradictory AlertDefinition.definition_id {def_id!r} for AlertEvent "
                f"'{alert_item.get('event_id')}' (expected {alert_item.get('alert_definition_id')!r})"
            )

        def_ns = def_row.get("ruleset_namespace")
        event_ns = alert_item.get("ruleset_namespace")
        if not isinstance(def_ns, str) or not def_ns.strip() or def_ns != def_ns.strip():
            raise ValueError("Missing or invalid AlertDefinition.ruleset_namespace")
        if not isinstance(event_ns, str) or def_ns.lower() != event_ns.strip().lower():
            raise ValueError(
                f"Contradictory AlertDefinition.ruleset_namespace {def_ns!r} vs AlertEvent {event_ns!r}"
            )

        def_gid = def_row.get("gid")
        event_gid = alert_item.get("gid")
        if def_gid is not None and (isinstance(def_gid, bool) or not isinstance(def_gid, int)):
            raise ValueError(f"Invalid AlertDefinition.gid {def_gid!r}")
        if def_gid != event_gid:
            raise ValueError(
                f"Contradictory AlertDefinition.gid {def_gid!r} vs AlertEvent {event_gid!r}"
            )

        def_sid = def_row.get("sid")
        event_sid = alert_item.get("sid")
        if isinstance(def_sid, bool) or not isinstance(def_sid, int) or def_sid != event_sid:
            raise ValueError(
                f"Contradictory or missing AlertDefinition.sid {def_sid!r} vs AlertEvent {event_sid!r}"
            )

        def_engine = def_row.get("engine")
        if def_engine is None:
            return None
        if not isinstance(def_engine, str) or not def_engine.strip() or def_engine != def_engine.strip():
            raise ValueError(f"Invalid AlertDefinition.engine {def_engine!r}")

        event_source_type = alert_item.get("source_type")
        if isinstance(event_source_type, str) and event_source_type.strip():
            if def_engine != event_source_type.strip().lower():
                raise ValueError(
                    f"Contradictory AlertDefinition.engine {def_engine!r} vs AlertEvent.source_type "
                    f"{event_source_type!r}"
                )
        return def_engine

    def get_alert_event(
        self,
        event_id: str,
        *,
        routing_domain_id: Optional[str] = None,
        source_type: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a single discrete AlertEvent by its unique event_id."""
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        norm_domain = self._normalize_optional_filter_domain(routing_domain_id)
        norm_source_type = self._normalize_optional_source_type(source_type)

        if not event_id or not str(event_id).strip():
            return None

        cleaned_id = str(event_id).strip()
        cypher = """
        MATCH (ae:AlertEvent {event_id: $event_id})
        WHERE ae.routing_domain_id IS NOT NULL
          AND trim(ae.routing_domain_id) <> ''
          AND NOT ae.routing_domain_id CONTAINS '#'
          AND ($routing_domain_id IS NULL OR toLower(trim(ae.routing_domain_id)) = $routing_domain_id)
          AND ($source_type IS NULL OR ae.source_type = $source_type)
        OPTIONAL MATCH (ae)-[r_src:HAS_SOURCE]->(src_ip:IPAddress)
        WITH ae,
             collect(CASE WHEN r_src IS NOT NULL THEN {
                 scoped_id: src_ip.scoped_id,
                 address: src_ip.address,
                 routing_domain_id: src_ip.routing_domain_id
             } END) AS src_endpoints
        OPTIONAL MATCH (ae)-[r_dst:HAS_DESTINATION]->(dst_ip:IPAddress)
        WITH ae, src_endpoints,
             collect(CASE WHEN r_dst IS NOT NULL THEN {
                 scoped_id: dst_ip.scoped_id,
                 address: dst_ip.address,
                 routing_domain_id: dst_ip.routing_domain_id
             } END) AS dst_endpoints
        OPTIONAL MATCH (ae)-[r_def:TRIGGERED_RULE]->(ad:AlertDefinition)
        WITH ae, src_endpoints, dst_endpoints,
             collect(CASE WHEN r_def IS NOT NULL THEN {
                 definition_id: ad.definition_id,
                 engine: ad.engine,
                 ruleset_namespace: ad.ruleset_namespace,
                 gid: ad.gid,
                 sid: ad.sid
             } END) AS alert_definitions
        RETURN ae.event_id AS event_id,
               ae.alert_definition_id AS alert_definition_id,
               ae.source_record_id AS source_record_id,
               ae.log_source_id AS log_source_id,
               ae.sensor_id AS sensor_id,
               ae.ruleset_namespace AS ruleset_namespace,
               ae.routing_domain_id AS routing_domain_id,
               ae.flow_key AS flow_key,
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
               ae.flow_id AS flow_id,
               ae.community_id AS community_id,
               ae.gid AS gid,
               ae.sid AS sid,
               ae.rev AS rev,
               ae.signature AS signature,
               ae.category AS category,
               ae.severity AS severity,
               ae.action AS action,
               ae.app_proto AS app_proto,
               ae.direction AS direction,
               ae.tx_id AS tx_id,
               ae.pcap_cnt AS pcap_cnt,
               ae.source_type AS source_type,
               ae.source_provenance AS source_provenance,
               src_endpoints AS src_endpoints,
               dst_endpoints AS dst_endpoints,
               alert_definitions AS alert_definitions
        """

        def _work(tx) -> Optional[Dict[str, Any]]:
            record = tx.run(
                cypher,
                event_id=cleaned_id,
                routing_domain_id=norm_domain,
                source_type=norm_source_type,
            ).single()
            if not record:
                return None
            item = self._record_to_alert_event(record)
            raw_src = record.get("src_endpoints") if hasattr(record, "get") else None
            raw_dst = record.get("dst_endpoints") if hasattr(record, "get") else None
            item["src_scoped_id"], item["src_ip"] = self._resolve_endpoint_integrity(
                entity_label="AlertEvent",
                entity_id=cleaned_id,
                rel_type="HAS_SOURCE",
                node_domain=item.get("routing_domain_id"),
                node_scoped_id=item.get("src_scoped_id"),
                node_ip=item.get("src_ip"),
                raw_endpoints=raw_src,
            )
            item["dst_scoped_id"], item["dst_ip"] = self._resolve_endpoint_integrity(
                entity_label="AlertEvent",
                entity_id=cleaned_id,
                rel_type="HAS_DESTINATION",
                node_domain=item.get("routing_domain_id"),
                node_scoped_id=item.get("dst_scoped_id"),
                node_ip=item.get("dst_ip"),
                raw_endpoints=raw_dst,
            )
            raw_defs = record.get("alert_definitions") if hasattr(record, "get") else None
            item["engine"] = self._resolve_alert_definition_engine(item, raw_defs)
            return item

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    def list_alert_events(
        self,
        *,
        routing_domain_id: Optional[str] = None,
        sensor_id: Optional[str] = None,
        flow_key: Optional[str] = None,
        community_id: Optional[str] = None,
        flow_id: Optional[Union[int, str]] = None,
        sid: Optional[int] = None,
        alert_definition_id: Optional[str] = None,
        severity: Optional[int] = None,
        start_epoch_ns: Optional[int] = None,
        end_epoch_ns: Optional[int] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """List discrete Suricata AlertEvent nodes with optional indexed filtering and pagination.

        Supports optional exact-match filters on `routing_domain_id`, `sensor_id`,
        `flow_key`, `community_id`, `flow_id`, `sid`, `alert_definition_id`
        (resolved via `(:AlertEvent)-[:TRIGGERED_RULE]->(:AlertDefinition)` using the
        unique `AlertDefinition.definition_id` constraint), and `severity`.

        Temporal filtering operates strictly on lossless signed 64-bit integer
        nanosecond property `timestamp_epoch_ns`. Events missing a resolved epoch
        timestamp (e.g. timezone-naive timestamps) are excluded when temporal
        bounds are provided and ordered last (`NULLS LAST`) otherwise.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError(f"limit must be a positive integer, got {limit!r}")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError(f"offset must be a non-negative integer, got {offset!r}")

        if start_epoch_ns is not None:
            if isinstance(start_epoch_ns, bool) or not isinstance(start_epoch_ns, int):
                raise ValueError(f"start_epoch_ns must be an integer or None, got {start_epoch_ns!r}")
            if not (_INT64_MIN <= start_epoch_ns <= _INT64_MAX):
                raise ValueError(f"start_epoch_ns exceeds 64-bit signed integer range: {start_epoch_ns}")

        if end_epoch_ns is not None:
            if isinstance(end_epoch_ns, bool) or not isinstance(end_epoch_ns, int):
                raise ValueError(f"end_epoch_ns must be an integer or None, got {end_epoch_ns!r}")
            if not (_INT64_MIN <= end_epoch_ns <= _INT64_MAX):
                raise ValueError(f"end_epoch_ns exceeds 64-bit signed integer range: {end_epoch_ns}")

        if sid is not None:
            if isinstance(sid, bool) or not isinstance(sid, int) or not (0 <= sid <= _INT64_MAX):
                raise ValueError(f"sid must be an integer in 0..{_INT64_MAX} or None, got {sid!r}")

        if severity is not None:
            if isinstance(severity, bool) or not isinstance(severity, int) or not (0 <= severity <= _INT64_MAX):
                raise ValueError(f"severity must be an integer in 0..{_INT64_MAX} or None, got {severity!r}")

        norm_def_id: Optional[str] = None
        if alert_definition_id is not None:
            if not isinstance(alert_definition_id, str):
                raise ValueError(f"alert_definition_id must be a string or None, got {alert_definition_id!r}")
            cleaned_def_id = alert_definition_id.strip().lower()
            if cleaned_def_id:
                norm_def_id = cleaned_def_id

        flow_id_str: Optional[str] = None
        if flow_id is not None:
            if isinstance(flow_id, bool):
                raise ValueError(f"flow_id must be a non-negative integer or decimal string, got {flow_id!r}")
            if isinstance(flow_id, int):
                if flow_id < 0:
                    raise ValueError(f"flow_id must be non-negative, got {flow_id!r}")
                flow_id_str = str(flow_id)
            elif isinstance(flow_id, str):
                cleaned_flow_id = flow_id.strip()
                if not cleaned_flow_id or not cleaned_flow_id.isascii() or not cleaned_flow_id.isdigit():
                    raise ValueError(f"flow_id string must contain ASCII digits only, got {flow_id!r}")
                flow_id_str = str(int(cleaned_flow_id))
            else:
                raise ValueError(f"flow_id must be an int, str, or None, got {flow_id!r}")

        effective_limit = min(limit, 1000)
        clauses: List[str] = []
        params: Dict[str, Any] = {
            "limit": effective_limit,
            "offset": offset,
        }

        if norm_def_id is not None:
            match_clause = "MATCH (ae:AlertEvent)-[:TRIGGERED_RULE]->(ad:AlertDefinition)"
            clauses.append("ad.definition_id = $alert_definition_id")
            params["alert_definition_id"] = norm_def_id
        else:
            match_clause = "MATCH (ae:AlertEvent)"

        if routing_domain_id and routing_domain_id.strip():
            clauses.append("ae.routing_domain_id = $routing_domain_id")
            params["routing_domain_id"] = routing_domain_id.strip().lower()
        if sensor_id and sensor_id.strip():
            clauses.append("ae.sensor_id = $sensor_id")
            params["sensor_id"] = sensor_id.strip().lower()
        if flow_key and flow_key.strip():
            clauses.append("ae.flow_key = $flow_key")
            params["flow_key"] = flow_key.strip()
        if community_id and community_id.strip():
            clauses.append("ae.community_id = $community_id")
            params["community_id"] = community_id.strip()
        if flow_id_str is not None:
            clauses.append("ae.flow_id = $flow_id")
            params["flow_id"] = flow_id_str
        if sid is not None:
            clauses.append("ae.sid = $sid")
            params["sid"] = sid
        if severity is not None:
            clauses.append("ae.severity = $severity")
            params["severity"] = severity
        if start_epoch_ns is not None:
            clauses.append("ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns >= $start_epoch_ns")
            params["start_epoch_ns"] = start_epoch_ns
        if end_epoch_ns is not None:
            clauses.append("ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns <= $end_epoch_ns")
            params["end_epoch_ns"] = end_epoch_ns

        where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        count_cypher = f"""
        {match_clause}
        {where_clause}
        RETURN count(ae) AS total
        """

        page_cypher = f"""
        {match_clause}
        {where_clause}
        RETURN ae.event_id AS event_id,
               ae.alert_definition_id AS alert_definition_id,
               ae.source_record_id AS source_record_id,
               ae.log_source_id AS log_source_id,
               ae.sensor_id AS sensor_id,
               ae.ruleset_namespace AS ruleset_namespace,
               ae.routing_domain_id AS routing_domain_id,
               ae.flow_key AS flow_key,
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
               ae.flow_id AS flow_id,
               ae.community_id AS community_id,
               ae.gid AS gid,
               ae.sid AS sid,
               ae.rev AS rev,
               ae.signature AS signature,
               ae.category AS category,
               ae.severity AS severity,
               ae.action AS action,
               ae.app_proto AS app_proto,
               ae.direction AS direction,
               ae.tx_id AS tx_id,
               ae.pcap_cnt AS pcap_cnt,
               ae.source_type AS source_type,
               ae.source_provenance AS source_provenance
        ORDER BY CASE WHEN ae.timestamp_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
                 ae.timestamp_epoch_ns ASC,
                 ae.event_id ASC
        SKIP $offset
        LIMIT $limit
        """

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            total = int(tx.run(count_cypher, **params).single()["total"])
            page_res = tx.run(page_cypher, **params)
            items = [self._record_to_alert_event(r) for r in page_res]
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    @staticmethod
    def _expected_int64_epoch_ns(raw_decimal: Any) -> Optional[int]:
        """Compute exact signed 64-bit nanosecond index for a persisted fixed-point Decimal string.

        Returns None when `raw_decimal` is None, has nonzero fractional digits past the
        9th decimal place (sub-nanosecond precision), or falls outside signed int64 bounds.
        Raises ValueError if `raw_decimal` is not a valid finite fixed-point decimal string.
        """
        if raw_decimal is None:
            return None
        if not isinstance(raw_decimal, str) or not _FIXED_DECIMAL_RE.fullmatch(raw_decimal):
            raise ValueError(f"Invalid persisted timestamp_epoch_decimal: {raw_decimal!r}")
        try:
            dec = Decimal(raw_decimal)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid persisted timestamp_epoch_decimal: {raw_decimal!r}") from exc
        if not dec.is_finite():
            raise ValueError(f"Non-finite persisted timestamp_epoch_decimal: {raw_decimal!r}")

        sign, digits, exp = dec.as_tuple()
        if not isinstance(exp, int):
            raise ValueError(f"Non-finite persisted timestamp_epoch_decimal: {raw_decimal!r}")
        if not digits or all(d == 0 for d in digits):
            return 0

        digit_str = "".join(str(d) for d in digits).lstrip("0")
        stripped = digit_str.rstrip("0")
        trailing_zeros = len(digit_str) - len(stripped)

        eff_ns_exp = exp + trailing_zeros + 9
        if eff_ns_exp < 0 or eff_ns_exp >= 19:
            return None

        ns_mag = int(stripped) * (10 ** eff_ns_exp)
        ns_int = -ns_mag if sign else ns_mag
        if ns_int < _INT64_MIN or ns_int > _INT64_MAX:
            return None
        return ns_int

    @classmethod
    def _validate_triage_record_integrity(cls, record: Any) -> None:
        """Verify zero-traversal self-consistency of persisted AlertEvent properties.

        Fails closed (ValueError -> sanitized HTTP 500 at API boundary) when persisted
        node properties contradict each other (mismatched IP families, missing or
        contradictory scoped endpoint IDs, or corrupt/mismatched timestamp_epoch_ns).
        """
        event_id = record["event_id"]
        raw_domain = record["routing_domain_id"]
        if (
            not isinstance(raw_domain, str)
            or not raw_domain.strip()
            or raw_domain != raw_domain.strip()
            or "#" in raw_domain
        ):
            raise ValueError(f"Corrupt AlertEvent routing_domain_id {raw_domain!r} for '{event_id}'")
        norm_domain = raw_domain.lower()

        raw_src_ip = record["src_ip"]
        raw_dst_ip = record["dst_ip"]
        if (
            not isinstance(raw_src_ip, str)
            or not raw_src_ip.strip()
            or raw_src_ip != raw_src_ip.strip()
            or not isinstance(raw_dst_ip, str)
            or not raw_dst_ip.strip()
            or raw_dst_ip != raw_dst_ip.strip()
        ):
            raise ValueError(f"Corrupt AlertEvent IP properties for '{event_id}'")

        try:
            src_ip_obj = ipaddress.ip_address(raw_src_ip)
            dst_ip_obj = ipaddress.ip_address(raw_dst_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid persisted AlertEvent IP address for '{event_id}'") from exc

        if src_ip_obj.version != dst_ip_obj.version:
            raise ValueError(
                f"Mismatched AlertEvent IP address families (IPv{src_ip_obj.version} vs "
                f"IPv{dst_ip_obj.version}) for '{event_id}'"
            )

        raw_src_scoped = record["src_scoped_id"]
        raw_dst_scoped = record["dst_scoped_id"]
        expected_src_scoped = scoped_ip_id(norm_domain, str(src_ip_obj))
        expected_dst_scoped = scoped_ip_id(norm_domain, str(dst_ip_obj))
        if not isinstance(raw_src_scoped, str) or raw_src_scoped != expected_src_scoped:
            raise ValueError(
                f"Contradictory AlertEvent src_scoped_id {raw_src_scoped!r} vs "
                f"{expected_src_scoped!r} for '{event_id}'"
            )
        if not isinstance(raw_dst_scoped, str) or raw_dst_scoped != expected_dst_scoped:
            raise ValueError(
                f"Contradictory AlertEvent dst_scoped_id {raw_dst_scoped!r} vs "
                f"{expected_dst_scoped!r} for '{event_id}'"
            )

        raw_ts_ns = record["timestamp_epoch_ns"]
        if raw_ts_ns is not None:
            if (
                isinstance(raw_ts_ns, bool)
                or not isinstance(raw_ts_ns, int)
                or not (_INT64_MIN <= raw_ts_ns <= _INT64_MAX)
            ):
                raise ValueError(
                    f"Corrupt AlertEvent timestamp_epoch_ns {raw_ts_ns!r} for '{event_id}'"
                )

        expected_ts_ns = cls._expected_int64_epoch_ns(record["timestamp_epoch_decimal"])
        if raw_ts_ns != expected_ts_ns:
            raise ValueError(
                f"Contradictory AlertEvent timestamp_epoch_ns {raw_ts_ns!r} vs "
                f"timestamp_epoch_decimal {record['timestamp_epoch_decimal']!r} for '{event_id}'"
            )

        if not isinstance(record["has_persisted_correlation"], bool):
            raise ValueError(
                f"Invalid has_persisted_correlation {record['has_persisted_correlation']!r} "
                f"for '{event_id}'"
            )

    @staticmethod
    def _record_to_triage_alert_event(record) -> Dict[str, Any]:
        """Materialize a compact V2 Suricata AlertEvent triage record (never exposing ns index)."""
        return {
            "event_id": record["event_id"],
            "routing_domain_id": record["routing_domain_id"],
            "source_type": record["source_type"],
            "sensor_id": record["sensor_id"],
            "sid": record["sid"],
            "signature": record["signature"],
            "severity": record["severity"],
            "category": record["category"],
            "src_ip": record["src_ip"],
            "dst_ip": record["dst_ip"],
            "src_port": record["src_port"],
            "dst_port": record["dst_port"],
            "protocol": record["protocol"],
            "timestamp_source": record["timestamp_source"],
            "timestamp_epoch_decimal": record["timestamp_epoch_decimal"],
            "has_persisted_correlation": record["has_persisted_correlation"],
        }

    def list_alert_events_for_triage(
        self,
        *,
        routing_domain_id: Optional[str] = None,
        sensor_id: Optional[str] = None,
        sid: Optional[int] = None,
        severity: Optional[int] = None,
        start_epoch_ns: Optional[int] = None,
        end_epoch_ns: Optional[int] = None,
        source_type: str = "suricata",
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Read-only paginated listing of V2 AlertEvents with factual persisted-link presence.

        Enforces `source_type` (default 'suricata'), strict filter validation (explicit
        blank strings fail closed), bounded `limit` (1..200) and signed int64 `offset`,
        deterministic `timestamp_epoch_ns` ASC (NULLS LAST), `event_id` ASC ordering,
        self-consistency validation on persisted node properties (zero extra graph
        traversals), and domain-scoped non-multiplying `EXISTS` presence detection for
        persisted `(:AlertEvent)-[r:CORRELATED_WITH]->(fo:FlowObservation)` edges.

        Note on isolation: count and page queries run inside one `execute_read`
        transaction. Under Neo4j Read Committed isolation, `total` and `items` agree on
        an unchanged dataset, but snapshot consistency is not guaranteed if concurrent
        ingestion writes occur between the count and page statements.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        norm_domain = self._normalize_optional_filter_domain(routing_domain_id)
        norm_source_type = self._normalize_optional_source_type(source_type)
        if norm_source_type is None:
            raise ValueError("source_type must be a non-empty string")

        norm_sensor: Optional[str] = None
        if sensor_id is not None:
            if not isinstance(sensor_id, str) or not sensor_id.strip():
                raise ValueError("sensor_id must not be empty or whitespace when specified")
            norm_sensor = sensor_id.strip().lower()

        if sid is not None:
            if isinstance(sid, bool) or not isinstance(sid, int) or not (0 <= sid <= _INT64_MAX):
                raise ValueError(f"sid must be an integer in 0..{_INT64_MAX} or None, got {sid!r}")

        if severity is not None:
            if isinstance(severity, bool) or not isinstance(severity, int) or not (0 <= severity <= _INT64_MAX):
                raise ValueError(f"severity must be an integer in 0..{_INT64_MAX} or None, got {severity!r}")

        if start_epoch_ns is not None:
            if isinstance(start_epoch_ns, bool) or not isinstance(start_epoch_ns, int):
                raise ValueError(f"start_epoch_ns must be an integer or None, got {start_epoch_ns!r}")
            if not (_INT64_MIN <= start_epoch_ns <= _INT64_MAX):
                raise ValueError(f"start_epoch_ns exceeds 64-bit signed integer range: {start_epoch_ns}")

        if end_epoch_ns is not None:
            if isinstance(end_epoch_ns, bool) or not isinstance(end_epoch_ns, int):
                raise ValueError(f"end_epoch_ns must be an integer or None, got {end_epoch_ns!r}")
            if not (_INT64_MIN <= end_epoch_ns <= _INT64_MAX):
                raise ValueError(f"end_epoch_ns exceeds 64-bit signed integer range: {end_epoch_ns}")

        if start_epoch_ns is not None and end_epoch_ns is not None and start_epoch_ns > end_epoch_ns:
            raise ValueError("start_epoch_ns cannot be greater than end_epoch_ns")

        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 200):
            raise ValueError(f"limit must be an integer in 1..200, got {limit!r}")
        if isinstance(offset, bool) or not isinstance(offset, int) or not (0 <= offset <= _INT64_MAX):
            raise ValueError(f"offset must be an integer in 0..{_INT64_MAX}, got {offset!r}")

        clauses: List[str] = ["ae.source_type = $source_type"]
        filter_params: Dict[str, Any] = {"source_type": norm_source_type}

        if norm_domain is not None:
            clauses.append("ae.routing_domain_id = $routing_domain_id")
            filter_params["routing_domain_id"] = norm_domain
        if norm_sensor is not None:
            clauses.append("ae.sensor_id = $sensor_id")
            filter_params["sensor_id"] = norm_sensor
        if sid is not None:
            clauses.append("ae.sid = $sid")
            filter_params["sid"] = sid
        if severity is not None:
            clauses.append("ae.severity = $severity")
            filter_params["severity"] = severity
        if start_epoch_ns is not None:
            clauses.append("ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns >= $start_epoch_ns")
            filter_params["start_epoch_ns"] = start_epoch_ns
        if end_epoch_ns is not None:
            clauses.append("ae.timestamp_epoch_ns IS NOT NULL AND ae.timestamp_epoch_ns <= $end_epoch_ns")
            filter_params["end_epoch_ns"] = end_epoch_ns

        where_clause = f"WHERE {' AND '.join(clauses)}"

        count_cypher = f"""
        MATCH (ae:AlertEvent)
        {where_clause}
        RETURN count(ae) AS total
        """

        page_cypher = f"""
        MATCH (ae:AlertEvent)
        {where_clause}
        WITH ae
        ORDER BY CASE WHEN ae.timestamp_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
                 ae.timestamp_epoch_ns ASC,
                 ae.event_id ASC
        SKIP $offset
        LIMIT $limit
        RETURN ae.event_id AS event_id,
               ae.routing_domain_id AS routing_domain_id,
               ae.source_type AS source_type,
               ae.sensor_id AS sensor_id,
               ae.sid AS sid,
               ae.signature AS signature,
               ae.severity AS severity,
               ae.category AS category,
               ae.src_ip AS src_ip,
               ae.dst_ip AS dst_ip,
               ae.src_scoped_id AS src_scoped_id,
               ae.dst_scoped_id AS dst_scoped_id,
               ae.src_port AS src_port,
               ae.dst_port AS dst_port,
               ae.protocol AS protocol,
               ae.timestamp_source AS timestamp_source,
               ae.timestamp_epoch_decimal AS timestamp_epoch_decimal,
               ae.timestamp_epoch_ns AS timestamp_epoch_ns,
               EXISTS {{
                   MATCH (ae)-[r:CORRELATED_WITH]->(fo:FlowObservation)
                   WHERE fo.source_type = 'zeek'
                     AND fo.routing_domain_id = ae.routing_domain_id
                     AND (r.routing_domain_id IS NULL OR r.routing_domain_id = ae.routing_domain_id)
               }} AS has_persisted_correlation
        """

        def _work(tx) -> Tuple[List[Dict[str, Any]], int]:
            count_rec = tx.run(count_cypher, **filter_params).single()
            total = int(count_rec["total"]) if count_rec else 0
            if total == 0 or offset >= total or offset > _INT64_MAX - limit:
                return [], total
            page_res = tx.run(
                page_cypher,
                **filter_params,
                offset=offset,
                limit=limit,
            )
            items: List[Dict[str, Any]] = []
            seen_event_ids = set()
            for r in page_res:
                self._validate_triage_record_integrity(r)
                ev_id = r["event_id"]
                if ev_id in seen_event_ids:
                    raise ValueError(f"Duplicate AlertEvent identity '{ev_id}' returned on triage page")
                seen_event_ids.add(ev_id)
                items.append(self._record_to_triage_alert_event(r))
            return items, total

        with self.driver.session() as session:
            return self._execute_read(session, _work)

    @classmethod
    def _validate_node_endpoints_and_times(
        cls,
        *,
        entity_label: str,
        entity_id: str,
        node_domain: Any,
        src_ip: Any,
        dst_ip: Any,
        src_scoped_id: Any,
        dst_scoped_id: Any,
        epoch_pairs: Tuple[Tuple[str, Any, str, Any], ...],
    ) -> Tuple[str, str, str, str, str]:
        """Validate self-consistent domain, canonical IPs, scoped IDs, and nanosecond indices."""
        if (
            not isinstance(node_domain, str)
            or not node_domain.strip()
            or node_domain != node_domain.strip()
            or "#" in node_domain
        ):
            raise ValueError(f"Malformed {entity_label} routing_domain_id {node_domain!r} for '{entity_id}'")
        norm_domain = node_domain.lower()

        if (
            not isinstance(src_ip, str)
            or not src_ip.strip()
            or src_ip != src_ip.strip()
            or not isinstance(dst_ip, str)
            or not dst_ip.strip()
            or dst_ip != dst_ip.strip()
        ):
            raise ValueError(f"Malformed {entity_label} IP properties for '{entity_id}'")

        try:
            src_ip_obj = ipaddress.ip_address(src_ip)
            dst_ip_obj = ipaddress.ip_address(dst_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid persisted {entity_label} IP address for '{entity_id}'") from exc

        if src_ip_obj.version != dst_ip_obj.version:
            raise ValueError(
                f"Mismatched {entity_label} IP address families (IPv{src_ip_obj.version} vs "
                f"IPv{dst_ip_obj.version}) for '{entity_id}'"
            )

        canon_src_ip = str(src_ip_obj)
        canon_dst_ip = str(dst_ip_obj)
        expected_src_scoped = scoped_ip_id(norm_domain, canon_src_ip)
        expected_dst_scoped = scoped_ip_id(norm_domain, canon_dst_ip)
        if not isinstance(src_scoped_id, str) or src_scoped_id != expected_src_scoped:
            raise ValueError(
                f"Contradictory {entity_label} src_scoped_id {src_scoped_id!r} vs "
                f"{expected_src_scoped!r} for '{entity_id}'"
            )
        if not isinstance(dst_scoped_id, str) or dst_scoped_id != expected_dst_scoped:
            raise ValueError(
                f"Contradictory {entity_label} dst_scoped_id {dst_scoped_id!r} vs "
                f"{expected_dst_scoped!r} for '{entity_id}'"
            )

        for ns_field, raw_ns, dec_field, raw_dec in epoch_pairs:
            if raw_ns is not None:
                if (
                    isinstance(raw_ns, bool)
                    or not isinstance(raw_ns, int)
                    or not (_INT64_MIN <= raw_ns <= _INT64_MAX)
                ):
                    raise ValueError(
                        f"Corrupt {entity_label} {ns_field} {raw_ns!r} for '{entity_id}'"
                    )
            expected_ns = cls._expected_int64_epoch_ns(raw_dec)
            if raw_ns != expected_ns:
                raise ValueError(
                    f"Contradictory {entity_label} {ns_field} {raw_ns!r} vs "
                    f"{dec_field} {raw_dec!r} for '{entity_id}'"
                )

        return norm_domain, canon_src_ip, canon_dst_ip, expected_src_scoped, expected_dst_scoped

    def get_alert_event_investigation_graph(
        self,
        event_id: str,
        *,
        routing_domain_id: Optional[str] = None,
        include_unverified: bool = False,
        max_correlations: int = 25,
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a strictly bounded, read-only investigation graph centered on one Suricata AlertEvent.

        Scope & integrity guarantees:
        - Centered on a single `AlertEvent` (`source_type = 'suricata'`) identified by `event_id`
          (and optional `routing_domain_id` filter).
        - Includes only persisted `HAS_SOURCE`, `HAS_DESTINATION`, optional `TRIGGERED_RULE`,
          and bounded in-domain `CORRELATED_WITH` relationships to Zeek `FlowObservation` nodes
          (`source_type = 'zeek'`) plus their persisted `HAS_ORIGINATOR` / `HAS_RESPONDER` endpoints.
        - Does NOT expand outward from shared `IPAddress` nodes to unrelated alerts or flows.
        - Defaults to `include_unverified=False` (`verification_status` null coalesced to `'verified'`),
          hiding `unverified_incomplete` edges unless `include_unverified=True` is explicitly set.
        - Fails closed (`ValueError` -> sanitized HTTP 500) on unknown/corrupt `verification_status`,
          duplicate/cross-domain endpoint links, contradictory `AlertDefinition` metadata, or
          inconsistent endpoint/epoch properties.

        Note on isolation: Queries execute inside one `execute_read` transaction. Under Neo4j
        Read Committed isolation, edge counts and bounded rows agree on an unchanged dataset,
        while concurrent ingestion writes between statements can cause Read Committed skew.
        """
        if self.driver is None:
            raise ConnectionError("Database driver unavailable")

        if not isinstance(event_id, str) or not event_id.strip():
            return None

        cleaned_id = event_id.strip()
        norm_domain = self._normalize_optional_filter_domain(routing_domain_id)
        if not isinstance(include_unverified, bool):
            raise ValueError(f"include_unverified must be a boolean, got {include_unverified!r}")
        if isinstance(max_correlations, bool) or not isinstance(max_correlations, int) or not (1 <= max_correlations <= 50):
            raise ValueError(f"max_correlations must be an integer in 1..50, got {max_correlations!r}")

        allowed_statuses = (
            ["verified", "unverified_incomplete"] if include_unverified else ["verified"]
        )

        alert_cypher = """
        MATCH (ae:AlertEvent {event_id: $event_id})
        WHERE ae.source_type = 'suricata'
          AND ae.routing_domain_id IS NOT NULL
          AND trim(ae.routing_domain_id) <> ''
          AND NOT ae.routing_domain_id CONTAINS '#'
          AND ($routing_domain_id IS NULL OR toLower(trim(ae.routing_domain_id)) = $routing_domain_id)
        RETURN ae.event_id AS event_id,
               ae.alert_definition_id AS alert_definition_id,
               ae.sensor_id AS sensor_id,
               ae.ruleset_namespace AS ruleset_namespace,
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
               ae.gid AS gid,
               ae.sid AS sid,
               ae.signature AS signature,
               ae.category AS category,
               ae.severity AS severity,
               ae.source_type AS source_type,
               [(ae)-[:HAS_SOURCE]->(src_ip:IPAddress) | {
                   scoped_id: src_ip.scoped_id,
                   address: src_ip.address,
                   routing_domain_id: src_ip.routing_domain_id
               }] AS src_endpoints,
               [(ae)-[:HAS_DESTINATION]->(dst_ip:IPAddress) | {
                   scoped_id: dst_ip.scoped_id,
                   address: dst_ip.address,
                   routing_domain_id: dst_ip.routing_domain_id
               }] AS dst_endpoints,
               [(ae)-[:TRIGGERED_RULE]->(ad:AlertDefinition) | {
                   definition_id: ad.definition_id,
                   engine: ad.engine,
                   ruleset_namespace: ad.ruleset_namespace,
                   gid: ad.gid,
                   sid: ad.sid
               }] AS alert_definitions
        """

        count_correlations_cypher = """
        MATCH (ae:AlertEvent {event_id: $event_id})-[r:CORRELATED_WITH]->(fo:FlowObservation)
        WHERE ae.source_type = 'suricata'
          AND ae.routing_domain_id = $ae_domain
          AND fo.source_type = 'zeek'
          AND fo.routing_domain_id = ae.routing_domain_id
          AND (r.routing_domain_id IS NULL OR r.routing_domain_id = ae.routing_domain_id)
        RETURN sum(
                   CASE
                       WHEN r.verification_status IS NOT NULL
                        AND NOT r.verification_status IN ['verified', 'unverified_incomplete']
                       THEN 1 ELSE 0
                   END
               ) AS invalid_status_count,
               sum(
                   CASE
                       WHEN coalesce(r.verification_status, 'verified') = 'verified'
                       THEN 1 ELSE 0
                   END
               ) AS verified_count,
               sum(
                   CASE
                       WHEN r.verification_status = 'unverified_incomplete'
                       THEN 1 ELSE 0
                   END
               ) AS unverified_count
        """

        fetch_correlations_cypher = """
        MATCH (ae:AlertEvent {event_id: $event_id})-[r:CORRELATED_WITH]->(fo:FlowObservation)
        WHERE ae.source_type = 'suricata'
          AND ae.routing_domain_id = $ae_domain
          AND fo.source_type = 'zeek'
          AND fo.routing_domain_id = ae.routing_domain_id
          AND (r.routing_domain_id IS NULL OR r.routing_domain_id = ae.routing_domain_id)
          AND coalesce(r.verification_status, 'verified') IN $allowed_statuses
        ORDER BY CASE WHEN coalesce(r.verification_status, 'verified') = 'verified' THEN 0 ELSE 1 END ASC,
                 CASE WHEN fo.start_epoch_ns IS NULL THEN 1 ELSE 0 END ASC,
                 fo.start_epoch_ns ASC,
                 fo.observation_id ASC,
                 CASE WHEN r.evidence_digest IS NULL THEN 1 ELSE 0 END ASC,
                 r.evidence_digest ASC,
                 CASE WHEN r.policy_fingerprint IS NULL THEN 1 ELSE 0 END ASC,
                 r.policy_fingerprint ASC,
                 CASE WHEN r.decided_at_utc IS NULL THEN 1 ELSE 0 END ASC,
                 r.decided_at_utc ASC,
                 CASE WHEN r.last_incomplete_at_utc IS NULL THEN 1 ELSE 0 END ASC,
                 r.last_incomplete_at_utc ASC,
                 CASE WHEN r.last_incomplete_reason IS NULL THEN 1 ELSE 0 END ASC,
                 r.last_incomplete_reason ASC,
                 CASE WHEN r.correlation_method IS NULL THEN 1 ELSE 0 END ASC,
                 r.correlation_method ASC,
                 CASE WHEN r.temporal_delta_decimal IS NULL THEN 1 ELSE 0 END ASC,
                 r.temporal_delta_decimal ASC,
                 CASE WHEN r.sensor_context IS NULL THEN 1 ELSE 0 END ASC,
                 r.sensor_context ASC,
                 CASE WHEN r.tuple_orientation IS NULL THEN 1 ELSE 0 END ASC,
                 r.tuple_orientation ASC,
                 CASE WHEN r.community_id_agreement IS NULL THEN 1 ELSE 0 END ASC,
                 r.community_id_agreement ASC,
                 CASE WHEN r.temporal_relation IS NULL THEN 1 ELSE 0 END ASC,
                 r.temporal_relation ASC
        LIMIT $fetch_limit
        RETURN fo.observation_id AS observation_id,
               fo.zeek_uid AS zeek_uid,
               fo.routing_domain_id AS fo_routing_domain_id,
               fo.source_type AS fo_source_type,
               fo.sensor_id AS fo_sensor_id,
               fo.src_scoped_id AS fo_src_scoped_id,
               fo.dst_scoped_id AS fo_dst_scoped_id,
               fo.src_ip AS fo_src_ip,
               fo.dst_ip AS fo_dst_ip,
               fo.src_port AS fo_src_port,
               fo.dst_port AS fo_dst_port,
               fo.protocol AS fo_protocol,
               fo.service AS fo_service,
               fo.conn_state AS fo_conn_state,
               fo.start_ts AS fo_start_ts,
               fo.start_epoch_decimal AS fo_start_epoch_decimal,
               fo.end_epoch_decimal AS fo_end_epoch_decimal,
               fo.duration_decimal AS fo_duration_decimal,
               fo.start_epoch_ns AS fo_start_epoch_ns,
               fo.end_epoch_ns AS fo_end_epoch_ns,
               [(fo)-[:HAS_ORIGINATOR]->(orig:IPAddress) | {
                   scoped_id: orig.scoped_id,
                   address: orig.address,
                   routing_domain_id: orig.routing_domain_id
               }] AS orig_endpoints,
               [(fo)-[:HAS_RESPONDER]->(resp:IPAddress) | {
                   scoped_id: resp.scoped_id,
                   address: resp.address,
                   routing_domain_id: resp.routing_domain_id
               }] AS resp_endpoints,
               coalesce(r.routing_domain_id, ae.routing_domain_id) AS edge_routing_domain_id,
               r.correlation_method AS correlation_method,
               r.evidence_version AS evidence_version,
               r.policy_fingerprint AS policy_fingerprint,
               r.evidence_digest AS evidence_digest,
               r.tuple_orientation AS tuple_orientation,
               r.community_id_agreement AS community_id_agreement,
               r.temporal_relation AS temporal_relation,
               r.temporal_delta_decimal AS temporal_delta_decimal,
               r.used_decimal_fallback AS used_decimal_fallback,
               r.sensor_context AS sensor_context,
               coalesce(r.verification_status, 'verified') AS verification_status,
               r.last_incomplete_reason AS last_incomplete_reason,
               r.last_incomplete_at_utc AS last_incomplete_at_utc,
               r.decided_at_utc AS decided_at_utc
        """

        def _work(tx) -> Optional[Dict[str, Any]]:
            alert_rows = list(
                tx.run(
                    alert_cypher,
                    event_id=cleaned_id,
                    routing_domain_id=norm_domain,
                )
            )
            if not alert_rows:
                return None
            if len(alert_rows) > 1:
                raise ValueError(
                    f"Multiple AlertEvent nodes ({len(alert_rows)}) persisted for event_id '{cleaned_id}'"
                )
            alert_rec = alert_rows[0]

            raw_src = alert_rec.get("src_endpoints") if hasattr(alert_rec, "get") else None
            raw_dst = alert_rec.get("dst_endpoints") if hasattr(alert_rec, "get") else None
            raw_defs = alert_rec.get("alert_definitions") if hasattr(alert_rec, "get") else None

            ae_domain_raw = alert_rec["routing_domain_id"]
            self._validate_node_endpoints_and_times(
                entity_label="AlertEvent",
                entity_id=cleaned_id,
                node_domain=ae_domain_raw,
                src_ip=alert_rec["src_ip"],
                dst_ip=alert_rec["dst_ip"],
                src_scoped_id=alert_rec["src_scoped_id"],
                dst_scoped_id=alert_rec["dst_scoped_id"],
                epoch_pairs=(
                    (
                        "timestamp_epoch_ns",
                        alert_rec["timestamp_epoch_ns"],
                        "timestamp_epoch_decimal",
                        alert_rec["timestamp_epoch_decimal"],
                    ),
                ),
            )
            self._resolve_endpoint_integrity(
                entity_label="AlertEvent",
                entity_id=cleaned_id,
                rel_type="HAS_SOURCE",
                node_domain=ae_domain_raw,
                node_scoped_id=alert_rec["src_scoped_id"],
                node_ip=alert_rec["src_ip"],
                raw_endpoints=raw_src,
            )
            self._resolve_endpoint_integrity(
                entity_label="AlertEvent",
                entity_id=cleaned_id,
                rel_type="HAS_DESTINATION",
                node_domain=ae_domain_raw,
                node_scoped_id=alert_rec["dst_scoped_id"],
                node_ip=alert_rec["dst_ip"],
                raw_endpoints=raw_dst,
            )
            def_check_item = {
                "event_id": alert_rec["event_id"],
                "alert_definition_id": alert_rec["alert_definition_id"],
                "ruleset_namespace": alert_rec["ruleset_namespace"],
                "gid": alert_rec["gid"],
                "sid": alert_rec["sid"],
                "source_type": alert_rec["source_type"],
            }
            resolved_engine = self._resolve_alert_definition_engine(def_check_item, raw_defs)

            center_node_id = f"alert:{alert_rec['event_id']}"
            nodes_by_id: Dict[str, Dict[str, Any]] = {
                center_node_id: {
                    "id": center_node_id,
                    "type": "AlertEvent",
                    "is_center": True,
                    "event_id": alert_rec["event_id"],
                    "routing_domain_id": ae_domain_raw,
                    "source_type": alert_rec["source_type"],
                    "sensor_id": alert_rec["sensor_id"],
                    "sid": alert_rec["sid"],
                    "signature": alert_rec["signature"],
                    "severity": alert_rec["severity"],
                    "category": alert_rec["category"],
                    "src_ip": alert_rec["src_ip"],
                    "dst_ip": alert_rec["dst_ip"],
                    "src_port": alert_rec["src_port"],
                    "dst_port": alert_rec["dst_port"],
                    "protocol": alert_rec["protocol"],
                    "timestamp_source": alert_rec["timestamp_source"],
                    "timestamp_epoch_decimal": alert_rec["timestamp_epoch_decimal"],
                }
            }
            edges: List[Dict[str, Any]] = []
            seen_structural_ids = set()
            structural_role_targets: Dict[Tuple[str, str], str] = {}

            def _extract_single_endpoint_scoped_id(raw_endpoints_list: Any) -> Optional[str]:
                if not isinstance(raw_endpoints_list, list):
                    return None
                valid_eps = [ep for ep in raw_endpoints_list if ep is not None]
                if len(valid_eps) != 1:
                    return None
                return valid_eps[0]["scoped_id"]

            def _add_ip_node_and_structural_edge(
                raw_endpoints_list: Any,
                rel_type: str,
                source_node_id: str,
                source_entity_id: str,
            ) -> None:
                if not isinstance(raw_endpoints_list, list):
                    return
                valid_eps = [ep for ep in raw_endpoints_list if ep is not None]
                if len(valid_eps) != 1:
                    return
                ep = valid_eps[0]
                canon_addr = str(ipaddress.ip_address(ep["address"]))
                ip_node_id = f"ip:{ep['scoped_id']}"
                candidate_ip_node = {
                    "id": ip_node_id,
                    "type": "IPAddress",
                    "is_center": False,
                    "scoped_id": ep["scoped_id"],
                    "address": canon_addr,
                    "routing_domain_id": ep["routing_domain_id"],
                }
                if ip_node_id in nodes_by_id:
                    if nodes_by_id[ip_node_id] != candidate_ip_node:
                        raise ValueError(
                            f"Contradictory IPAddress nodes persisted for scoped_id '{ep['scoped_id']}'"
                        )
                else:
                    nodes_by_id[ip_node_id] = candidate_ip_node
                role_key = (source_node_id, rel_type)
                existing_target = structural_role_targets.get(role_key)
                if existing_target is not None and existing_target != ip_node_id:
                    raise ValueError(
                        f"Contradictory {rel_type} endpoint targets ({existing_target!r} vs "
                        f"{ip_node_id!r}) for '{source_node_id}'"
                    )
                structural_role_targets[role_key] = ip_node_id
                edge_id = f"{rel_type.lower()}:{source_entity_id}|{ep['scoped_id']}"
                if edge_id not in seen_structural_ids:
                    seen_structural_ids.add(edge_id)
                    edges.append(
                        {
                            "id": edge_id,
                            "source": source_node_id,
                            "target": ip_node_id,
                            "type": rel_type,
                        }
                    )

            _add_ip_node_and_structural_edge(raw_src, "HAS_SOURCE", center_node_id, cleaned_id)
            _add_ip_node_and_structural_edge(raw_dst, "HAS_DESTINATION", center_node_id, cleaned_id)

            if isinstance(raw_defs, list):
                valid_defs = [d for d in raw_defs if d is not None]
                if len(valid_defs) == 1:
                    d_row = valid_defs[0]
                    rule_node_id = f"rule:{d_row['definition_id']}"
                    if rule_node_id not in nodes_by_id:
                        nodes_by_id[rule_node_id] = {
                            "id": rule_node_id,
                            "type": "AlertDefinition",
                            "is_center": False,
                            "definition_id": d_row["definition_id"],
                            "engine": resolved_engine,
                            "ruleset_namespace": d_row["ruleset_namespace"],
                            "gid": d_row["gid"],
                            "sid": d_row["sid"],
                        }
                    rule_edge_id = f"triggered_rule:{cleaned_id}|{d_row['definition_id']}"
                    if rule_edge_id not in seen_structural_ids:
                        seen_structural_ids.add(rule_edge_id)
                        edges.append(
                            {
                                "id": rule_edge_id,
                                "source": center_node_id,
                                "target": rule_node_id,
                                "type": "TRIGGERED_RULE",
                            }
                        )

            count_rec = tx.run(
                count_correlations_cypher,
                event_id=cleaned_id,
                ae_domain=ae_domain_raw,
            ).single()
            invalid_count = int(count_rec["invalid_status_count"] or 0) if count_rec else 0
            if invalid_count > 0:
                raise ValueError(
                    f"Corrupt or unrecognized CORRELATED_WITH.verification_status persisted for "
                    f"AlertEvent '{cleaned_id}'"
                )

            verified_count = int(count_rec["verified_count"] or 0) if count_rec else 0
            unverified_count = int(count_rec["unverified_count"] or 0) if count_rec else 0
            total_matching = verified_count + unverified_count if include_unverified else verified_count
            hidden_unverified = 0 if include_unverified else unverified_count

            corr_rows = []
            has_more_from_fetch = False
            if total_matching > 0:
                fetched_rows = list(
                    tx.run(
                        fetch_correlations_cypher,
                        event_id=cleaned_id,
                        ae_domain=ae_domain_raw,
                        allowed_statuses=allowed_statuses,
                        fetch_limit=max_correlations + 1,
                    )
                )
                has_more_from_fetch = len(fetched_rows) > max_correlations
                corr_rows = fetched_rows[:max_correlations]

            edge_occurrence_counts: Dict[Tuple[str, str, str], int] = {}
            flow_endpoint_signatures: Dict[str, Tuple[Optional[str], Optional[str]]] = {}
            for row in corr_rows:
                obs_id = row["observation_id"]
                if not isinstance(obs_id, str) or not obs_id.strip():
                    raise ValueError(f"Missing or corrupt FlowObservation.observation_id linked to '{cleaned_id}'")

                fo_domain = row["fo_routing_domain_id"]
                self._validate_node_endpoints_and_times(
                    entity_label="FlowObservation",
                    entity_id=obs_id,
                    node_domain=fo_domain,
                    src_ip=row["fo_src_ip"],
                    dst_ip=row["fo_dst_ip"],
                    src_scoped_id=row["fo_src_scoped_id"],
                    dst_scoped_id=row["fo_dst_scoped_id"],
                    epoch_pairs=(
                        (
                            "start_epoch_ns",
                            row["fo_start_epoch_ns"],
                            "start_epoch_decimal",
                            row["fo_start_epoch_decimal"],
                        ),
                        (
                            "end_epoch_ns",
                            row["fo_end_epoch_ns"],
                            "end_epoch_decimal",
                            row["fo_end_epoch_decimal"],
                        ),
                    ),
                )
                raw_orig = row.get("orig_endpoints") if hasattr(row, "get") else None
                raw_resp = row.get("resp_endpoints") if hasattr(row, "get") else None
                self._resolve_endpoint_integrity(
                    entity_label="FlowObservation",
                    entity_id=obs_id,
                    rel_type="HAS_ORIGINATOR",
                    node_domain=fo_domain,
                    node_scoped_id=row["fo_src_scoped_id"],
                    node_ip=row["fo_src_ip"],
                    raw_endpoints=raw_orig,
                )
                self._resolve_endpoint_integrity(
                    entity_label="FlowObservation",
                    entity_id=obs_id,
                    rel_type="HAS_RESPONDER",
                    node_domain=fo_domain,
                    node_scoped_id=row["fo_dst_scoped_id"],
                    node_ip=row["fo_dst_ip"],
                    raw_endpoints=raw_resp,
                )

                flow_node_id = f"flow:{obs_id}"
                candidate_flow_node = {
                    "id": flow_node_id,
                    "type": "FlowObservation",
                    "is_center": False,
                    "observation_id": obs_id,
                    "zeek_uid": row["zeek_uid"],
                    "routing_domain_id": fo_domain,
                    "source_type": row["fo_source_type"],
                    "sensor_id": row["fo_sensor_id"],
                    "src_ip": row["fo_src_ip"],
                    "dst_ip": row["fo_dst_ip"],
                    "src_port": row["fo_src_port"],
                    "dst_port": row["fo_dst_port"],
                    "protocol": row["fo_protocol"],
                    "service": row["fo_service"],
                    "conn_state": row["fo_conn_state"],
                    "start_ts": row["fo_start_ts"],
                    "start_epoch_decimal": row["fo_start_epoch_decimal"],
                    "duration_decimal": row["fo_duration_decimal"],
                }
                current_ep_sig = (
                    _extract_single_endpoint_scoped_id(raw_orig),
                    _extract_single_endpoint_scoped_id(raw_resp),
                )
                if flow_node_id in nodes_by_id:
                    if (
                        nodes_by_id[flow_node_id] != candidate_flow_node
                        or flow_endpoint_signatures.get(flow_node_id) != current_ep_sig
                    ):
                        raise ValueError(
                            f"Contradictory duplicate FlowObservation nodes persisted for "
                            f"observation_id '{obs_id}'"
                        )
                else:
                    nodes_by_id[flow_node_id] = candidate_flow_node
                    flow_endpoint_signatures[flow_node_id] = current_ep_sig

                _add_ip_node_and_structural_edge(raw_orig, "HAS_ORIGINATOR", flow_node_id, obs_id)
                _add_ip_node_and_structural_edge(raw_resp, "HAS_RESPONDER", flow_node_id, obs_id)

                digest_key = row["evidence_digest"] if isinstance(row["evidence_digest"], str) and row["evidence_digest"] else "none"
                occ_key = (cleaned_id, obs_id, digest_key)
                occ_idx = edge_occurrence_counts.get(occ_key, 0) + 1
                edge_occurrence_counts[occ_key] = occ_idx
                corr_edge_id = f"corr:{cleaned_id}|{obs_id}|{digest_key}|{occ_idx}"

                edges.append(
                    {
                        "id": corr_edge_id,
                        "source": center_node_id,
                        "target": flow_node_id,
                        "type": "CORRELATED_WITH",
                        "event_id": alert_rec["event_id"],
                        "observation_id": obs_id,
                        "zeek_uid": row["zeek_uid"],
                        "routing_domain_id": row["edge_routing_domain_id"],
                        "correlation_method": row["correlation_method"],
                        "evidence_version": row["evidence_version"],
                        "policy_fingerprint": row["policy_fingerprint"],
                        "evidence_digest": row["evidence_digest"],
                        "tuple_orientation": row["tuple_orientation"],
                        "community_id_agreement": row["community_id_agreement"],
                        "temporal_relation": row["temporal_relation"],
                        "temporal_delta_decimal": row["temporal_delta_decimal"],
                        "used_decimal_fallback": row["used_decimal_fallback"],
                        "sensor_context": row["sensor_context"],
                        "verification_status": row["verification_status"],
                        "last_incomplete_reason": row["last_incomplete_reason"],
                        "last_incomplete_at_utc": row["last_incomplete_at_utc"],
                        "decided_at_utc": row["decided_at_utc"],
                    }
                )

            returned_correlations = len(corr_rows)
            if has_more_from_fetch:
                effective_total = max(total_matching, returned_correlations + 1)
                has_more_correlations = True
            else:
                effective_total = returned_correlations
                has_more_correlations = False

            return {
                "center_event_id": alert_rec["event_id"],
                "center_node_id": center_node_id,
                "routing_domain_id": ae_domain_raw,
                "include_unverified": include_unverified,
                "max_correlations": max_correlations,
                "returned_correlations": returned_correlations,
                "total_matching_correlations": effective_total,
                "hidden_unverified_correlations": hidden_unverified,
                "has_more_correlations": has_more_correlations,
                "nodes": list(nodes_by_id.values()),
                "edges": edges,
            }

        with self.driver.session() as session:
            return self._execute_read(session, _work)
