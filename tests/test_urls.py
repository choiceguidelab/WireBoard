# -*- coding: utf-8 -*-
"""URL 의 대괄호 판정이 파이썬 패치 버전에 따라 달라지지 않는지."""
import json

import pytest

from services.diagnosis.search import parse_query
from services.parser.har_parser import HarParser
from utils.urls import split_url

BAD = ["[결론]", "a[결론] 정상a", "[x]", "[]", "[192.0.2.1]", "[2001:db8::1", "2001:db8::1]", "[[2001:db8::1]]", "a[2001:db8::1]",
       "[2001:db8::1]a", "[2001:db8::1]:x", "[2001:db8::zz]", "[1:2]", "[fe80::1%eth0]", "[v1.x]", "[x]@[2001:db8::1]", "[2001:db8::1]@a.example.com"]


def har(*hosts):
    return json.dumps({"log": {"entries": [
        {"startedDateTime": "2026-01-01T00:00:00Z", "time": 1, "request": {"method": "GET", "url": f"https://{h}/a", "headers": []},
         "response": {"status": 503, "headers": []}} for h in hosts]}}).encode()


@pytest.mark.parametrize("host", BAD)
def test_brackets_hold_only_ipv6(host):
    with pytest.raises(ValueError):
        split_url(f"https://{host}/a")
    warnings = []
    sessions = HarParser().parse(har(host, "ok.example.com"), warnings)
    assert [s.meta["hostname"] for s in sessions] == ["ok.example.com"] and len(warnings) == 2
    assert parse_query(f"https://{host}/a")[0] is None


@pytest.mark.parametrize("host,name,port", [
    ("[2001:DB8::1]", "2001:db8::1", None), ("[2001:db8::1]:8443", "2001:db8::1", 8443), ("u:p@[2001:db8::1]", "2001:db8::1", None),
    ("[::ffff:192.0.2.1]", "::ffff:192.0.2.1", None), ("192.0.2.1:80", "192.0.2.1", 80), ("a.example.com", "a.example.com", None)])
def test_good_hosts(host, name, port):
    for lead in ("", " ", "\t", "\x01"):
        got = split_url(f"{lead}https://{host}/a?b=[x]#[y]")
        assert (got.scheme, got.hostname, got.port, got.path) == ("https", name, port, "/a")
    assert HarParser().parse(har(host))[0].meta["hostname"] == name
