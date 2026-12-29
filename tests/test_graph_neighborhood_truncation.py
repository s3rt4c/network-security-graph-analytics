"""V1 neighborhood truncation keeps a connected subgraph and reports the cut."""

from unittest.mock import MagicMock

import pytest

from src.api.models import GraphNeighborhoodResponse
from src.graph.read_repository import Neo4jReadRepository

CENTER = "10.0.0.50"
MIDDLE = "10.0.0.90"
FAR = "10.0.0.10"


class _Node(dict):
    def __init__(self, label, **props):
        super().__init__(props)
        self.labels = frozenset({label})


class _Rel(dict):
    def __init__(self, start, end, rel_type="COMMUNICATED_TO", **props):
        super().__init__(props)
        self.start_node, self.end_node, self.type = start, end, rel_type


class _Path:
    def __init__(self, *rels):
        self.relationships = rels
        self.nodes = [n for rel in rels for n in (rel.start_node, rel.end_node)]


def _ip(address, domain="default"):
    return _Node(
        "IPAddress", address=address, routing_domain_id=domain, scoped_id=f"{domain}#{address}"
    )


def _neighborhood(paths, max_nodes, address=CENTER, domain="default"):
    endpoint, result = MagicMock(), MagicMock()
    endpoint.single.return_value = {
        "scoped_id": f"{domain}#{address}",
        "address": address,
        "domain_id": domain,
    }
    result.single.return_value = {"center": address, "paths": paths}
    tx = MagicMock()
    tx.run.side_effect = [endpoint, result]
    session = MagicMock()
    session.execute_read.side_effect = lambda work, *a, **k: work(tx, *a, **k)
    driver = MagicMock()
    driver.session.return_value.__enter__.return_value = session
    return Neo4jReadRepository(driver).get_neighborhood(
        address, depth=2, max_nodes=max_nodes, domain=domain
    )


def _ids(result):
    return [n["id"] for n in result["nodes"]]


def _assert_connected(result):
    reached, grew = {result["center_id"]}, True
    while grew:
        grew = False
        for edge in result["edges"]:
            ends = {edge["source"], edge["target"]}
            assert ends <= set(_ids(result))
            if ends & reached and not ends <= reached:
                reached |= ends
                grew = True
    assert reached == set(_ids(result))


def _chain():
    center, middle, far = _ip(CENTER), _ip(MIDDLE), _ip(FAR)
    near = _Rel(center, middle, flow_key="a")
    return [_Path(near), _Path(near, _Rel(middle, far, flow_key="b"))]


def test_truncation_keeps_the_intermediate_hop_before_a_distant_node():
    result = _neighborhood(_chain(), max_nodes=2)

    assert _ids(result) == [f"ip:{CENTER}", f"ip:{MIDDLE}"]
    _assert_connected(result)
    assert (result["has_more_nodes"], result["omitted_node_count"]) == (True, 1)


def test_max_nodes_one_keeps_only_the_center():
    result = _neighborhood(_chain(), max_nodes=1)

    assert _ids(result) == [f"ip:{CENTER}"]
    assert result["edges"] == []
    assert (result["has_more_nodes"], result["omitted_node_count"]) == (True, 2)


def test_exact_limit_is_not_truncated_and_keeps_the_existing_order():
    result = _neighborhood(_chain(), max_nodes=3)

    assert _ids(result) == [f"ip:{CENTER}", f"ip:{FAR}", f"ip:{MIDDLE}"]
    assert [(e["source"], e["target"]) for e in result["edges"]] == [
        (f"ip:{CENTER}", f"ip:{MIDDLE}"),
        (f"ip:{MIDDLE}", f"ip:{FAR}"),
    ]
    assert (result["has_more_nodes"], result["omitted_node_count"]) == (False, 0)


def test_equal_distances_keep_the_deterministic_order_despite_reversed_edges():
    center = _ip(CENTER)
    first, second, third = _ip("10.0.0.1"), _ip("10.0.0.2"), _ip("10.0.0.3")
    beyond = _ip("10.0.0.0")
    to_third = _Rel(third, center, flow_key="t")
    paths = [
        _Path(to_third),
        _Path(to_third, _Rel(beyond, third, flow_key="x")),
        _Path(_Rel(center, second, flow_key="s")),
        _Path(_Rel(first, center, flow_key="f")),
    ]

    result = _neighborhood(paths, max_nodes=3)

    assert _ids(result) == [f"ip:{CENTER}", "ip:10.0.0.1", "ip:10.0.0.2"]
    assert [(e["source"], e["target"]) for e in result["edges"]] == [
        ("ip:10.0.0.1", f"ip:{CENTER}"),
        (f"ip:{CENTER}", "ip:10.0.0.2"),
    ]
    _assert_connected(result)

    full = _neighborhood(paths, max_nodes=4)
    assert _ids(full)[1:] == ["ip:10.0.0.1", "ip:10.0.0.2", "ip:10.0.0.3"]
    _assert_connected(full)


def test_parallel_edges_survive_truncation():
    center, middle, far = _ip(CENTER), _ip(MIDDLE), _ip(FAR)
    one = _Rel(center, middle, protocol="TCP", flow_key="1" * 64)
    two = _Rel(center, middle, protocol="TCP", flow_key="2" * 64)
    paths = [_Path(one), _Path(two), _Path(one, _Rel(middle, far, flow_key="3" * 64))]

    result = _neighborhood(paths, max_nodes=2)

    assert [e["flow_key"] for e in result["edges"]] == ["1" * 64, "2" * 64]


def test_l2_node_counts_as_one_hop():
    center, middle, far = _ip(CENTER), _ip(MIDDLE), _ip(FAR)
    l2 = _Node("Layer2Identifier", identifier="02:00:00:00:00:01")
    observed = _Rel(center, l2, "OBSERVED_WITH")
    near = _Rel(center, middle, flow_key="a")
    paths = [_Path(observed), _Path(near), _Path(near, _Rel(middle, far, flow_key="b"))]

    result = _neighborhood(paths, max_nodes=3)

    assert _ids(result) == [f"ip:{CENTER}", f"ip:{MIDDLE}", "l2:02:00:00:00:00:01"]
    _assert_connected(result)


@pytest.mark.parametrize("domain", ["corp", "lab"])
def test_scoped_center_with_a_shared_l2_identifier_stays_in_its_domain(domain):
    center, middle, far = _ip(CENTER, domain), _ip(MIDDLE, domain), _ip(FAR, domain)
    l2 = _Node("Layer2Identifier", identifier="02:00:00:00:00:01")
    observed = _Rel(center, l2, "OBSERVED_WITH")
    paths = [_Path(observed), _Path(observed, _Rel(middle, l2, "OBSERVED_WITH")),
             _Path(_Rel(far, center, flow_key="a"))]

    result = _neighborhood(paths, max_nodes=3, domain=domain)

    assert result["center_id"] == f"ip:{domain}#{CENTER}"
    assert _ids(result) == [
        f"ip:{domain}#{CENTER}", f"ip:{domain}#{FAR}", "l2:02:00:00:00:00:01"
    ]
    _assert_connected(result)
    response = GraphNeighborhoodResponse(**result)
    assert (response.has_more_nodes, response.omitted_node_count) == (True, 1)


def test_response_without_truncation_fields_still_validates():
    response = GraphNeighborhoodResponse(center=CENTER, depth=1, nodes=[], edges=[])

    assert (response.center_id, response.has_more_nodes, response.omitted_node_count) == (
        None, False, 0
    )


def _depth_one(max_nodes):
    """Depth-1 record holding a neighbor with no edge, so it cannot reach the center."""
    endpoint, result = MagicMock(), MagicMock()
    endpoint.single.return_value = {
        "scoped_id": f"default#{CENTER}",
        "address": CENTER,
        "domain_id": "default",
    }
    peers = [
        {"id": f"ip:{a}", "type": "IPAddress", "value": a} for a in (MIDDLE, FAR)
    ]
    result.single.return_value = {
        "out_ips": peers,
        "in_ips": [],
        "l2_nodes": [],
        "out_edges": [
            {"source": f"ip:{CENTER}", "target": f"ip:{MIDDLE}", "type": "COMMUNICATED_TO"}
        ],
        "in_edges": [],
        "l2_edges": [],
    }
    tx = MagicMock()
    tx.run.side_effect = [endpoint, result]
    session = MagicMock()
    session.execute_read.side_effect = lambda work, *a, **k: work(tx, *a, **k)
    driver = MagicMock()
    driver.session.return_value.__enter__.return_value = session
    return Neo4jReadRepository(driver).get_neighborhood(CENTER, max_nodes=max_nodes)


def test_unreached_node_is_kept_when_the_limit_is_not_exceeded():
    result = _depth_one(max_nodes=3)

    assert _ids(result) == [f"ip:{CENTER}", f"ip:{FAR}", f"ip:{MIDDLE}"]
    assert len(result["edges"]) == 1
    assert (result["has_more_nodes"], result["omitted_node_count"]) == (False, 0)


def test_unreached_node_is_dropped_when_the_limit_is_exceeded():
    result = _depth_one(max_nodes=2)

    assert _ids(result) == [f"ip:{CENTER}", f"ip:{MIDDLE}"]
    _assert_connected(result)
    assert (result["has_more_nodes"], result["omitted_node_count"]) == (True, 1)
