import pytest

from app.graph.store import GraphError, GraphStore, key_of
from app.models import CVE, Domain, FileHash, IPAddress, ThreatActor

ACTOR = ThreatActor(value="Sample Actor")
DOM = Domain(value="evil.test")
IP = IPAddress(value="203.0.113.7")
H = FileHash(value="d41d8cd98f00b204e9800998ecf8427e")
C = CVE(value="CVE-2021-44228")


@pytest.fixture
def g():
    s = GraphStore()
    for n in (ACTOR, DOM, IP, H, C):
        s.add_node(n)
    s.add_edge(key_of(ACTOR), "uses", key_of(DOM))
    s.add_edge(key_of(DOM), "resolves_to", key_of(IP))
    s.add_edge(key_of(H), "communicates_with", key_of(IP))
    s.add_edge(key_of(H), "exploits", key_of(C))
    return s


def test_add_and_get_node(g):
    assert len(g) == 5
    assert g.get_node(key_of(IP)) == IP
    assert g.get_node(("ip", "198.51.100.1")) is None


def test_duplicate_node_ignored(g):
    assert g.add_node(IPAddress(value="203.0.113.7")) is False
    assert len(g) == 5


def test_duplicate_edge_ignored(g):
    assert g.add_edge(key_of(ACTOR), "uses", key_of(DOM)) is False
    assert len(g.edges()) == 4


def test_invalid_relationship(g):
    with pytest.raises(GraphError):
        g.add_edge(key_of(IP), "uses", key_of(ACTOR))  # wrong direction/types
    with pytest.raises(GraphError):
        g.add_edge(key_of(ACTOR), "bogus", key_of(DOM))


def test_edge_with_unknown_node(g):
    with pytest.raises(GraphError):
        g.add_edge(key_of(ACTOR), "uses", ("ip", "198.51.100.1"))


def test_neighbors(g):
    assert g.neighbors(key_of(IP)) == sorted([key_of(DOM), key_of(H)])
    assert g.neighbors(key_of(IP), relation="resolves_to") == [key_of(DOM)]
    assert g.neighbors(key_of(C)) == [key_of(H)]
    with pytest.raises(GraphError):
        g.neighbors(("ip", "198.51.100.1"))


def test_find_path_mixed_directions(g):
    path = g.find_path(key_of(ACTOR), key_of(C))
    assert path == [
        (key_of(ACTOR), "uses", key_of(DOM)),
        (key_of(DOM), "resolves_to", key_of(IP)),
        (key_of(H), "communicates_with", key_of(IP)),
        (key_of(H), "exploits", key_of(C)),
    ]


def test_find_path_none_and_trivial(g):
    lone = IPAddress(value="198.51.100.9")
    g.add_node(lone)
    assert g.find_path(key_of(ACTOR), key_of(lone)) is None
    assert g.find_path(key_of(IP), key_of(IP)) == []
    with pytest.raises(GraphError):
        g.find_path(key_of(IP), ("ip", "198.51.100.1"))
