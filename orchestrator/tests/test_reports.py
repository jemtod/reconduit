"""Uji format laporan, validasi file tersimpan, dan teks dari target."""

import csv
import io
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest
from rich.console import Console

from reconduit.report import ReportError, _io
from reconduit.report.csv_report import render_csv, write_csv
from reconduit.report.json_report import load_json, parse_report, render_json, write_json
from reconduit.report.rows import FIELDS
from reconduit.report.terminal import print_summary


def test_json_round_trip(scan_result, tmp_path):
    path = tmp_path / "laporan" / "hasil.json"
    assert write_json(scan_result, path) == path
    assert load_json(path) == scan_result
    contents = path.read_text(encoding="utf-8")
    assert "café" in contents and contents.endswith("\n")
    assert json.loads(contents) == scan_result.to_dict()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("schema_version", True),
        ("domain", "EXAMPLE.TEST"),
        ("started_at", "2026-01-01T00:00:00"),
        ("finished_at", "2025-01-01T00:00:00Z"),
        ("hosts", []),
        ("hosts", None),
        ("summary", {}),
        ("assets", []),
    ],
)
def test_invalid_report_fields(scan_result, field, value):
    data = scan_result.to_dict()
    data[field] = value
    with pytest.raises(ReportError):
        parse_report(data)


@pytest.mark.parametrize(
    "change",
    [
        lambda data: data.pop("domain"),
        lambda data: data.update(extra="unknown"),
        lambda data: data["options"].update(concurrency=0),
        lambda data: data["options"].update(ports=[True]),
        lambda data: data["options"].update(skip_portscan=True),
        lambda data: data["options"].update(extra=False),
        lambda data: data["subdomains"].append({"domain": "outside.test"}),
        lambda data: data["subdomains"].append({"domain": "example.test"}),
        lambda data: data["hosts"][0].update(resolved="true"),
        lambda data: data["hosts"][0].update(ip="not an IP"),
        lambda data: data["hosts"][2].update(ip="192.0.2.1"),
        lambda data: data["ports"][0].update(ip="192.0.2.99"),
        lambda data: data["ports"][0].update(port=0),
        lambda data: data["ports"][0].update(port=8080),
        lambda data: data["http"][0].update(url="http://192.0.2.1:443"),
        lambda data: data["http"][0].update(url="https://outside.test"),
        lambda data: data["http"][0].update(title=None),
    ],
)
def test_inconsistent_or_bad_schema_is_rejected(scan_result, change):
    data = scan_result.to_dict()
    change(data)
    with pytest.raises(ReportError):
        parse_report(data)


@pytest.mark.parametrize("contents", [b"not JSON", b"[]", b"null", b"{}", b"[] []", b"\xff"])
def test_bad_saved_json(tmp_path, contents):
    path = tmp_path / "bad.json"
    path.write_bytes(contents)
    with pytest.raises(ReportError):
        load_json(path)


def test_atomic_write_preserves_previous_file_on_failure(scan_result, tmp_path, monkeypatch):
    destination = tmp_path / "existing.json"
    destination.write_text("previous", encoding="utf-8")
    monkeypatch.setattr(_io.os, "replace", Mock(side_effect=PermissionError("read only")))
    with pytest.raises(PermissionError):
        write_json(scan_result, destination)
    assert destination.read_text() == "previous"
    assert list(tmp_path.iterdir()) == [destination]


def test_csv_preserves_shared_ip_non_web_closed_and_unresolved(scan_result, tmp_path):
    contents = render_csv(scan_result)
    reader = csv.DictReader(io.StringIO(contents))
    rows = list(reader)
    assert reader.fieldnames == list(FIELDS)
    assert len(rows) == 8
    assert {row["target"] for row in rows} == {"example.test"}
    web = [row for row in rows if row["url"]]
    assert len(web) == 2
    assert {row["domain"] for row in web} == {"example.test", "www.example.test"}
    assert web[0]["title"] == 'Halo, "dunia" café'
    assert all(row["open"] == "false" for row in rows if row["port"] == "443")
    assert all(not row["url"] and row["open"] == "true" for row in rows if row["port"] == "22")
    assert (
        next(row for row in rows if row["domain"] == "missing.example.test")["resolved"] == "false"
    )
    dns = next(row for row in rows if row["domain"] == "dns.example.test")
    assert dns["ip"] == "192.0.2.2" and dns["port"] == dns["open"] == ""
    path = tmp_path / "hasil.csv"
    assert write_csv(scan_result, path) == path
    assert path.read_text(encoding="utf-8") == contents


@pytest.mark.parametrize(
    "title", ['=HYPERLINK("x")', "+SUM(1,1)", "-1+2", "@SUM(1)", "  =1+1", "\ttext", "\ntext"]
)
def test_csv_neutralizes_formula_but_json_keeps_original(scan_result, title):
    modified = replace(scan_result, http=(replace(scan_result.http[0], title=title),))
    rows = list(csv.DictReader(io.StringIO(render_csv(modified))))
    assert next(row for row in rows if row["url"])["title"] == "'" + title
    assert json.loads(render_json(modified))["http"][0]["title"] == title


def test_terminal_prints_literal_markup_and_removes_controls(scan_result):
    modified = replace(
        scan_result, http=(replace(scan_result.http[0], title="[red]literal[/red]\x1b\x07"),)
    )
    stream = io.StringIO()
    print_summary(modified, console=Console(file=stream, width=240, color_system=None))
    output = stream.getvalue()
    assert "[red]literal[/red]" in output
    assert "\x1b" not in output and "\x07" not in output
    assert "tidak resolve" in output


def test_terminal_limits_rows_and_marks_skipped_stages(scan_result):
    stream = io.StringIO()
    print_summary(
        scan_result, console=Console(file=stream, width=160, color_system=None), max_rows=2
    )
    assert "2 dari 8 baris" in stream.getvalue()
    skipped = replace(scan_result, ports=(), http=(), skip_portscan=True)
    stream = io.StringIO()
    print_summary(skipped, console=Console(file=stream, width=160, color_system=None))
    assert "--skip-portscan" in stream.getvalue()


def test_terminal_keeps_endpoint_readable_at_80_columns(scan_result):
    stream = io.StringIO()
    print_summary(
        scan_result, console=Console(file=stream, width=80, color_system=None), max_rows=1
    )
    assert "192.0.2.1:80" in stream.getvalue()
    assert "http 200" in stream.getvalue()
