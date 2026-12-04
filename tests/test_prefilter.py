"""Blocklist parsing, range lookups and the ban-lookup dict (no network)."""

from ipaddress import ip_address as A

from custom_components.login_analyser.prefilter import (
    BanLookup,
    RangeSet,
    build_rangeset,
    parse_countries,
    parse_networks,
)

SAMPLE = """
# comment
; also a comment
10.0.0.0/8
100.64.0.0/10
192.168.0.0/16
224.0.0.0/3
0.0.0.0/1
1.10.16.0/20 ; SBL256894
5.6.7.8
{"cidr":"2.26.75.0/24","sblid":"SBL698389","rir":"ripencc"}
{"type":"metadata","timestamp":1}
2001:db8::/32
2a06:1234::/32
not-an-ip
"""


def test_parse_skips_private_bogons_and_huge_ranges():
    nets = {str(n) for n in parse_networks(SAMPLE)}
    assert nets == {"1.10.16.0/20", "5.6.7.8/32", "2.26.75.0/24", "2a06:1234::/32"}


def test_rangeset_membership_and_merge():
    rs = build_rangeset("1.0.0.0/24\n1.0.1.0/24\n9.9.9.9\n2a06:1234::/32\n")
    assert A("1.0.0.5") in rs and A("1.0.1.255") in rs
    assert A("1.0.2.0") not in rs
    assert A("9.9.9.9") in rs and A("9.9.9.8") not in rs
    assert A("2a06:1234::1") in rs and A("2a06:1235::1") not in rs
    assert rs.has_family(4) and rs.has_family(6)
    assert not RangeSet([]).has_family(4)


def test_parse_countries():
    assert parse_countries("cy, uk gr;CY") == (["CY", "GB", "GR"], [])
    assert parse_countries("CN, Russia")[1] == ["RUSSIA"]
    assert parse_countries("") == ([], [])


class _Pf:
    def should_block(self, addr):
        return str(addr) == "8.8.8.8"


def test_ban_lookup_semantics():
    b = BanLookup()
    assert bool(b)  # HA skips the check entirely for a falsy dict
    assert A("8.8.8.8") not in b  # no prefilter attached yet
    b.prefilter = _Pf()
    assert A("8.8.8.8") in b  # prefilter says block
    assert A("8.8.8.8") not in b.keys()  # but it is not a real ban
    assert A("1.1.1.1") not in b
    b[A("1.1.1.1")] = object()
    assert A("1.1.1.1") in b and len(b) == 1


class _Broken:
    def should_block(self, addr):
        raise RuntimeError("boom")


def test_ban_lookup_never_raises():
    b = BanLookup()
    b.prefilter = _Broken()
    assert A("8.8.8.8") not in b
