"""Additive routing-domain identity fields on graph and path responses."""

from unittest.mock import MagicMock

import pytest

from src.api.models import GraphNeighborhoodResponse, PathResponse
from src.graph.read_repository import Neo4jReadRepository

ADDRESS = "10.0.0.5"
PEER = "10.0.0.9"


def _repo(tx):
    session = MagicMock()
    session.execute_read.side_effect = lambda work, *a, **k: work(tx, *a, **k)
    driver = MagicMock()
    driver.session.return_value.__enter__.return_value = session
    return Neo4jReadRepository(driver)


def _result(record):
    result = MagicMock()
    result.single.return_value = record
    return result


def _endpoint(address, domain):
    return _result({"scoped_id": f"{domain}#{address}", "address": address, "domain_id": domain})


@pytest.mark.parametrize("domain", ["lab", "default"])
def test_neighborhood_names_center_node_and_scoped_identity(domain):
    tx = MagicMock()
    record = {key: [] for key in ("out_ips", "in_ips", "l2_nodes", "out_edges", "in_edges", "l2_edges")}
    tx.run.side_effect = [_endpoint(ADDRESS, domain), _result(record)]

    result = _repo(tx).get_neighborhood(ADDRESS, domain=domain)
    response = GraphNeighborhoodResponse(**result)

    expected_id = f"ip:{domain}#{ADDRESS}" if domain != "default" else f"ip:{ADDRESS}"
    assert response.center == ADDRESS
    assert response.center_id == expected_id
    center = response.nodes[0]
    assert (center.id, center.routing_domain_id, center.scoped_id) == (
        expected_id,
        domain,
        f"{domain}#{ADDRESS}",
    )


def test_path_adds_hop_identities_without_changing_addresses():
    tx = MagicMock()
    record = {
        "hops": [ADDRESS, PEER],
        "protocols": ["TCP"],
        "length": 1,
        "hop_scoped_ids": [f"lab#{ADDRESS}", f"lab#{PEER}"],
        "hop_domains": ["lab", "lab"],
    }
    tx.run.side_effect = [_endpoint(ADDRESS, "lab"), _endpoint(PEER, "lab"), _result(record)]

    response = PathResponse(
        **_repo(tx).get_shortest_path(ADDRESS, PEER, source_domain="lab", target_domain="lab")
    )

    assert response.hops == [ADDRESS, PEER]
    assert [(h.address, h.scoped_id, h.routing_domain_id) for h in response.hop_identities] == [
        (ADDRESS, f"lab#{ADDRESS}", "lab"),
        (PEER, f"lab#{PEER}", "lab"),
    ]


def test_zero_length_path_keeps_the_endpoint_identity():
    tx = MagicMock()
    tx.run.side_effect = [_endpoint(ADDRESS, "lab"), _endpoint(ADDRESS, "lab")]

    response = PathResponse(
        **_repo(tx).get_shortest_path(ADDRESS, ADDRESS, source_domain="lab", target_domain="lab")
    )

    assert response.hops == [ADDRESS]
    assert response.hop_identities[0].scoped_id == f"lab#{ADDRESS}"
