"""Fixture laporan sintetis, tanpa pemindaian jaringan."""

import pytest

from reconduit.core.models import HostResult, HttpResult, PortResult, Subdomain
from reconduit.pipeline import ScanResult


@pytest.fixture
def scan_result():
    return ScanResult(
        domain="example.test",
        subdomains=tuple(
            Subdomain(name)
            for name in (
                "example.test",
                "www.example.test",
                "missing.example.test",
                "dns.example.test",
            )
        ),
        hosts=(
            HostResult("example.test", "192.0.2.1", True),
            HostResult("www.example.test", "192.0.2.1", True),
            HostResult("missing.example.test", "", False),
            HostResult("dns.example.test", "192.0.2.2", True),
        ),
        ports=(
            PortResult("192.0.2.1", 80, True),
            PortResult("192.0.2.1", 22, True),
            PortResult("192.0.2.1", 443, False),
        ),
        http=(HttpResult("http://192.0.2.1:80", 200, 'Halo, "dunia" café', "fixture"),),
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:00:01+00:00",
        requested_ports=(80, 22, 443),
        concurrency=2,
        rate=10,
        skip_portscan=False,
        insecure_tls=False,
    )
