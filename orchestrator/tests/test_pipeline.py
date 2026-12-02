"""Uji pipeline dengan semua dependency eksternal di-mock."""

import json
from datetime import UTC, datetime
from unittest.mock import Mock, call

import pytest

from reconduit import pipeline
from reconduit.core.crtsh_client import CrtshClient, CrtshHTTPError
from reconduit.core.go_bridge import (
    EngineExecutionError,
    EngineProtocolError,
    EngineTimeoutError,
    GoBridge,
)
from reconduit.core.models import HostResult, HttpResult, PortResult, ProbeEndpoint, Subdomain
from reconduit.pipeline import ReconPipeline


@pytest.fixture(autouse=True)
def deps(monkeypatch):
    crtsh = Mock(spec=CrtshClient)
    bridge = Mock(spec=GoBridge)
    crtsh.enumerate.return_value = []
    bridge.resolve.return_value = [HostResult("example.test", "", False)]
    bridge.portscan.return_value = []
    bridge.httpprobe.return_value = []
    monkeypatch.setattr(pipeline, "CrtshClient", Mock(return_value=crtsh))
    monkeypatch.setattr(pipeline, "GoBridge", Mock(return_value=bridge))
    return crtsh, bridge


def test_pipeline_sequence_deduplication_and_joined_report(deps):
    crtsh, bridge = deps
    calls = Mock()
    calls.attach_mock(crtsh, "crtsh")
    calls.attach_mock(bridge, "bridge")
    crtsh.enumerate.return_value = [
        Subdomain("www.example.test"),
        Subdomain("API.example.test."),
        Subdomain("www.example.test"),
        Subdomain("example.test.evil.test"),
        Subdomain("badexample.test"),
        Subdomain("not a domain"),
    ]
    host = HostResult("example.test", "192.0.2.1", True)
    bridge.resolve.return_value = [
        host,
        host,
        HostResult("api.example.test", "192.0.2.1", True),
        HostResult("api.example.test", "192.0.2.2", True),
        HostResult("www.example.test", "", False),
    ]
    first = PortResult("192.0.2.1", 80, True)
    closed = PortResult("192.0.2.1", 443, False)
    second = PortResult("192.0.2.2", 443, True)
    bridge.portscan.return_value = [first, closed, second, first]
    web = HttpResult("http://example.test:80", 200, "Local", "fixture", "192.0.2.1", "example.test")
    tls = HttpResult("https://api.example.test:443", 302, "", "", "192.0.2.2", "api.example.test")
    bridge.httpprobe.return_value = [web, tls, web]
    stages = []
    requested_ports = [80, 443]
    result = ReconPipeline().scan(
        " Example.TEST. ",
        ports=requested_ports,
        concurrency=5,
        rate=30,
        insecure_tls=True,
        progress=stages.append,
    )
    assert calls.mock_calls == [
        call.crtsh.enumerate("example.test"),
        call.bridge.resolve(
            ["example.test", "api.example.test", "www.example.test"], concurrency=5
        ),
        call.bridge.portscan(["192.0.2.1", "192.0.2.2"], ports=(80, 443), concurrency=5, rate=30),
        call.bridge.httpprobe(
            [
                ProbeEndpoint("192.0.2.1", 80, "example.test"),
                ProbeEndpoint("192.0.2.1", 80, "api.example.test"),
                ProbeEndpoint("192.0.2.2", 443, "api.example.test"),
            ],
            concurrency=5,
            rate=30,
            insecure_tls=True,
        ),
    ]
    assert stages == ["crtsh", "resolve", "portscan", "httpprobe"]
    assert result.summary == {
        "candidate_domains": 3,
        "resolved_domains": 2,
        "resolved_ips": 2,
        "open_endpoints": 2,
        "http_services": 2,
    }
    assert result.ports == (first, closed, second)
    assert result.http == (web, tls)
    requested_ports.append(8080)
    exported = result.to_dict()
    assert json.loads(json.dumps(exported, allow_nan=False)) == exported
    assert exported["schema_version"] == 2
    assert exported["options"]["ports"] == [80, 443]
    assert exported["options"]["insecure_tls"] is True
    assets = {asset["domain"]: asset for asset in exported["assets"]}
    assert assets["www.example.test"] == {
        "domain": "www.example.test",
        "resolved": False,
        "hosts": [],
    }
    assert assets["example.test"]["hosts"][0]["ports"][0]["http"][0]["url"] == web.url
    assert assets["api.example.test"]["hosts"][0]["ports"][0]["http"] == []
    assert assets["api.example.test"]["hosts"][1]["ports"][0]["http"][0]["url"] == tls.url
    started = datetime.fromisoformat(result.started_at)
    finished = datetime.fromisoformat(result.finished_at)
    assert started.utcoffset() == UTC.utcoffset(None)
    assert finished >= started


def test_skip_portscan_stops_after_resolve(deps):
    crtsh, bridge = deps
    bridge.resolve.return_value = [HostResult("example.test", "192.0.2.1", True)]
    progress = []
    result = ReconPipeline(crtsh_client=crtsh, bridge=bridge).scan(
        "example.test", skip_portscan=True, progress=progress.append
    )
    bridge.portscan.assert_not_called()
    bridge.httpprobe.assert_not_called()
    assert progress == ["crtsh", "resolve"]
    assert result.ports == result.http == ()
    assert result.to_dict()["options"]["skip_portscan"] is True
    assert result.assets[0]["hosts"] == [{"ip": "192.0.2.1", "ports": []}]


def test_empty_ct_still_resolves_apex_and_unresolved_ips_are_not_scanned(deps):
    crtsh, bridge = deps
    result = ReconPipeline().scan("example.test")
    crtsh.enumerate.assert_called_once_with("example.test")
    bridge.resolve.assert_called_once_with(["example.test"], concurrency=None)
    bridge.portscan.assert_not_called()
    bridge.httpprobe.assert_not_called()
    assert result.subdomains == (Subdomain("example.test"),)
    assert result.summary["resolved_domains"] == 0
    assert result.summary["resolved_ips"] == 0
    assert result.to_dict()["options"]["ports"] is None


def test_no_open_ports_skips_http(deps):
    _, bridge = deps
    bridge.resolve.return_value = [HostResult("example.test", "192.0.2.1", True)]
    bridge.portscan.return_value = [PortResult("192.0.2.1", 80, False)]
    stages = []
    result = ReconPipeline().scan("example.test", progress=stages.append)
    bridge.portscan.assert_called_once_with(["192.0.2.1"], ports=None, concurrency=None, rate=None)
    bridge.httpprobe.assert_not_called()
    assert result.summary["open_endpoints"] == 0
    assert stages == ["crtsh", "resolve", "portscan"]


@pytest.mark.parametrize("stage", ["crtsh", "resolve", "portscan", "httpprobe"])
def test_failure_propagates_and_stops_later_stages(deps, stage):
    crtsh, bridge = deps
    bridge.resolve.return_value = [HostResult("example.test", "192.0.2.1", True)]
    bridge.portscan.return_value = [PortResult("192.0.2.1", 80, True)]
    errors = {
        "crtsh": CrtshHTTPError(429, "60"),
        "resolve": EngineExecutionError("resolve", 1, "failed"),
        "portscan": EngineTimeoutError("portscan", 3),
        "httpprobe": EngineProtocolError("bad output"),
    }
    method = crtsh.enumerate if stage == "crtsh" else getattr(bridge, stage)
    method.side_effect = errors[stage]
    with pytest.raises(type(errors[stage])) as info:
        ReconPipeline().scan("example.test")
    assert info.value is errors[stage]
    methods = [crtsh.enumerate, bridge.resolve, bridge.portscan, bridge.httpprobe]
    for later in methods[["crtsh", "resolve", "portscan", "httpprobe"].index(stage) + 1 :]:
        later.assert_not_called()


@pytest.mark.parametrize(
    ("domain", "options"),
    [
        ("https://example.test", {}),
        ("*.example.test", {}),
        ("127.0.0.1", {}),
        ("example.test", {"ports": [0]}),
        ("example.test", {"ports": [True]}),
        ("example.test", {"ports": [65536]}),
        ("example.test", {"ports": "80"}),
        ("example.test", {"concurrency": 0}),
        ("example.test", {"concurrency": True}),
        ("example.test", {"rate": 0}),
        ("example.test", {"rate": True}),
        ("example.test", {"rate": 1_000_001}),
        ("example.test", {"skip_portscan": 1}),
        ("example.test", {"insecure_tls": "false"}),
        ("example.test", {"progress": 42}),
    ],
)
def test_invalid_input_stops_before_enumeration(deps, domain, options):
    crtsh, bridge = deps
    with pytest.raises((ValueError, TypeError)):
        ReconPipeline().scan(domain, **options)
    crtsh.enumerate.assert_not_called()
    bridge.resolve.assert_not_called()


@pytest.mark.parametrize(
    "hosts",
    [
        [],
        [HostResult("outside.test", "192.0.2.1", True)],
        [HostResult("example.test", "not an IP", True)],
        [HostResult("example.test", "2001:db8::1", True)],
        [HostResult("example.test", "192.0.2.1", False)],
    ],
)
def test_resolver_contract_failure_stops_network_scan(deps, hosts):
    _, bridge = deps
    bridge.resolve.return_value = hosts
    with pytest.raises(EngineProtocolError):
        ReconPipeline().scan("example.test")
    bridge.portscan.assert_not_called()


@pytest.mark.parametrize(
    "result",
    [
        PortResult("192.0.2.2", 80, True),
        PortResult("192.0.2.1", 0, True),
        PortResult("192.0.2.1", 443, True),
    ],
)
def test_portscan_contract_failure_stops_http(deps, result):
    _, bridge = deps
    bridge.resolve.return_value = [HostResult("example.test", "192.0.2.1", True)]
    bridge.portscan.return_value = [result]
    with pytest.raises(EngineProtocolError):
        ReconPipeline().scan("example.test", ports=[80])
    bridge.httpprobe.assert_not_called()


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.2:80",
        "http://192.0.2.1:443",
        "ftp://192.0.2.1:80",
        "http://user@192.0.2.1:80",
        "http://192.0.2.1:99999",
        "http://other.test:80",
        "http://[2001:db8::1]:80",
        "not a URL",
    ],
)
def test_http_results_must_belong_to_open_endpoints(deps, url):
    _, bridge = deps
    bridge.resolve.return_value = [HostResult("example.test", "192.0.2.1", True)]
    bridge.portscan.return_value = [PortResult("192.0.2.1", 80, True)]
    bridge.httpprobe.return_value = [HttpResult(url, 200, "", "")]
    with pytest.raises(EngineProtocolError):
        ReconPipeline().scan("example.test")


def test_url_without_explicit_default_port_still_joins(deps):
    _, bridge = deps
    bridge.resolve.return_value = [HostResult("example.test", "192.0.2.1", True)]
    bridge.portscan.return_value = [PortResult("192.0.2.1", 80, True)]
    bridge.httpprobe.return_value = [HttpResult("http://192.0.2.1", 200, "", "")]
    result = ReconPipeline().scan("example.test")
    assert result.assets[0]["hosts"][0]["ports"][0]["http"][0]["url"] == "http://192.0.2.1"
