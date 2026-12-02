"""Entry point asli, engine Go asli, CT HTTPS lokal, dan target HTTP/TLS lokal."""

import csv
import io
import json

import pytest

from reconduit.report.json_report import load_json

pytestmark = pytest.mark.integration


def test_real_scan_and_offline_report_conversion(local_runtime, tmp_path):
    local = local_runtime
    destination = tmp_path / "hasil.json"
    scan = local.run(
        "scan",
        "localhost",
        "--ports",
        local.ports,
        "--concurrency",
        "2",
        "--engine",
        local.engine,
        "-o",
        destination,
    )
    assert scan.returncode == 0, (scan.stdout, scan.stderr)
    result = load_json(destination)
    assert result.domain == "localhost"
    assert result.summary == {
        "candidate_domains": 1,
        "resolved_domains": 1,
        "resolved_ips": 1,
        "open_endpoints": 2,
        "http_services": 2,
    }
    assert {(h.status_code, h.title, h.server_header) for h in result.http} == {
        (201, "HTTP lokal", "reconduit-integration"),
        (202, "HTTPS lokal", "reconduit-integration"),
    }
    assert {h.url.split(":", 1)[0] for h in result.http} == {"http", "https"}
    assert result.insecure_tls is False
    assert local.plain.requests == local.tls.requests == ["/"]
    assert len(local.proxy.queries) == 1
    converted = tmp_path / "hasil.csv"
    # Konversi harus tetap berhasil walaupun lokasi engine sengaja tidak ada.
    offline = {"RECONDUIT_ENGINE": str(tmp_path / "missing-engine")}
    csv_result = local.run(
        "report", destination, "--format", "csv", "-o", converted, extra_env=offline
    )
    assert csv_result.returncode == 0, csv_result.stderr
    rows = list(csv.DictReader(io.StringIO(converted.read_text(encoding="utf-8"))))
    assert len(rows) == 2 and {r["title"] for r in rows} == {"HTTP lokal", "HTTPS lokal"}
    json_result = local.run("report", destination, "--format", "json", extra_env=offline)
    assert json_result.returncode == 0, json_result.stderr
    assert json.loads(json_result.stdout) == result.to_dict()
    assert json_result.stderr == "" and len(local.proxy.queries) == 1
    version = local.run("version", "--engine", local.engine)
    assert version.returncode == 0, version.stderr
    assert version.stdout.splitlines() == ["reconduit 0.1.0", "reconduit-engine 0.1.0"]


def test_skip_portscan_does_not_connect_to_target(local_runtime, tmp_path):
    local = local_runtime
    destination = tmp_path / "dns.json"
    scan = local.run(
        "scan",
        "localhost",
        "--skip-portscan",
        "--ports",
        local.ports,
        "--engine",
        local.engine,
        "-o",
        destination,
    )
    assert scan.returncode == 0, scan.stderr
    result = load_json(destination)
    assert result.skip_portscan is True and result.ports == result.http == ()
    assert result.summary["resolved_domains"] == result.summary["resolved_ips"] == 1
    assert local.plain.connections == local.tls.connections == 0
    assert len(local.proxy.queries) == 1


def test_ct_failure_stops_scan_and_does_not_write_success(local_runtime, tmp_path):
    local = local_runtime
    local.proxy.status = 503
    destination = tmp_path / "failed.json"
    scan = local.run(
        "scan", "localhost", "--ports", local.ports, "--engine", local.engine, "-o", destination
    )
    assert scan.returncode == 1
    assert "503" in scan.stderr and "Traceback" not in scan.stderr
    assert scan.stdout == "" and not destination.exists()
    assert local.plain.connections == local.tls.connections == 0
    assert len(local.proxy.queries) == 3
