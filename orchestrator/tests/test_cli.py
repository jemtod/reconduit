"""Uji CLI dengan pipeline/bridge tiruan; tidak ada pemindaian sungguhan."""

import csv
import io
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from reconduit import cli
from reconduit.core.crtsh_client import CrtshHTTPError
from reconduit.core.go_bridge import EngineNotFoundError
from reconduit.report.json_report import load_json, write_json

runner = CliRunner()


@pytest.fixture(autouse=True)
def dependencies(monkeypatch, scan_result):
    pipeline = Mock()
    pipeline.scan.return_value = scan_result

    def scan(*args, **kwargs):
        for stage in ("crtsh", "resolve", "portscan", "httpprobe"):
            kwargs["progress"](stage)
        return pipeline.scan.return_value

    pipeline.scan.side_effect = scan
    factory = Mock(return_value=pipeline)
    bridge = Mock()
    bridge.version.return_value = "0.1.0"
    bridge_factory = Mock(return_value=bridge)
    monkeypatch.setattr(cli, "ReconPipeline", factory)
    monkeypatch.setattr(cli, "GoBridge", bridge_factory)
    return pipeline, factory, bridge, bridge_factory


@pytest.mark.parametrize(
    "args",
    [
        ["--help"],
        ["scan", "--help"],
        ["report", "--help"],
        ["diff", "--help"],
        ["version", "--help"],
    ],
)
def test_help_never_scans(args, dependencies):
    pipeline, factory, _, bridge_factory = dependencies
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    assert "Usage" in result.output
    factory.assert_not_called()
    bridge_factory.assert_not_called()
    pipeline.scan.assert_not_called()


def test_scan_writes_json_and_forwards_options(tmp_path, dependencies, scan_result):
    pipeline, _, _, bridge_factory = dependencies
    destination = tmp_path / "nested" / "hasil.json"
    result = runner.invoke(
        cli.app,
        [
            "scan",
            "EXAMPLE.TEST.",
            "-o",
            str(destination),
            "--ports",
            "80,22,443",
            "--concurrency",
            "2",
            "--rate",
            "25",
            "--insecure-tls",
            "--process-timeout",
            "60",
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert load_json(destination) == scan_result
    assert "Target:" in result.stdout
    assert "Laporan tersimpan:" in result.stderr
    kwargs = pipeline.scan.call_args.kwargs
    assert pipeline.scan.call_args.args == ("example.test",)
    assert kwargs["ports"] == [80, 22, 443] and kwargs["concurrency"] == 2
    assert kwargs["rate"] == 25
    assert kwargs["insecure_tls"] is True
    assert callable(kwargs["progress"])
    bridge_factory.assert_called_once_with(None, process_timeout=60.0)


def test_scan_default_destination_and_csv_inference(tmp_path, dependencies, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(cli.app, ["scan", "example.test"])
    assert result.exit_code == 0, result.output
    assert dependencies[0].scan.call_args.kwargs["rate"] == 10
    assert load_json("results/example.test.json").domain == "example.test"
    destination = tmp_path / "hasil.csv"
    result = runner.invoke(cli.app, ["scan", "example.test", "-o", str(destination)])
    assert result.exit_code == 0, result.output
    assert len(list(csv.DictReader(io.StringIO(destination.read_text())))) == 8


@pytest.mark.parametrize("format", ["json", "csv"])
def test_scan_stdout_contains_only_report(format, dependencies):
    result = runner.invoke(cli.app, ["scan", "example.test", "--format", format, "-o", "-"])
    assert result.exit_code == 0, (result.output, result.exception)
    if format == "json":
        assert json.loads(result.stdout)["domain"] == "example.test"
    else:
        assert len(list(csv.DictReader(io.StringIO(result.stdout)))) == 8
    assert "Target:" not in result.stdout
    assert "Target:" in result.stderr


def test_skip_flag_is_forwarded(tmp_path, dependencies, scan_result):
    pipeline, _, _, _ = dependencies
    pipeline.scan.return_value = replace(scan_result, ports=(), http=(), skip_portscan=True)
    result = runner.invoke(
        cli.app, ["scan", "example.test", "--skip-portscan", "-o", str(tmp_path / "skip.json")]
    )
    assert result.exit_code == 0, result.output
    assert pipeline.scan.call_args.kwargs["skip_portscan"] is True
    assert "--skip-portscan" in result.stdout


@pytest.mark.parametrize(
    "options",
    [
        ["--ports", "0"],
        ["--ports", "80,"],
        ["--ports", "80-90"],
        ["--ports", "65536"],
        ["--concurrency", "0"],
        ["--format", "xml"],
    ],
)
def test_bad_scan_options_never_start(options, dependencies):
    pipeline, _, _, _ = dependencies
    result = runner.invoke(cli.app, ["scan", "example.test", *options])
    assert result.exit_code == 2, result.output
    pipeline.scan.assert_not_called()


def test_bad_target_and_destination_never_start(tmp_path, dependencies):
    pipeline, _, _, _ = dependencies
    for args in (["scan", "https://example.test"], ["scan", "example.test", "-o", str(tmp_path)]):
        result = runner.invoke(cli.app, args)
        assert result.exit_code == 2, result.output
    pipeline.scan.assert_not_called()


def test_bad_process_configuration_never_scans(dependencies):
    pipeline, _, _, factory = dependencies
    factory.side_effect = ValueError("process_timeout harus positif")
    result = runner.invoke(cli.app, ["scan", "example.test", "--process-timeout", "0"])
    assert result.exit_code == 2, result.output
    pipeline.scan.assert_not_called()


@pytest.mark.parametrize("error", [CrtshHTTPError(429, "60"), EngineNotFoundError("binary hilang")])
def test_scan_failure_does_not_replace_report(tmp_path, dependencies, error):
    pipeline, _, _, _ = dependencies
    pipeline.scan.side_effect = error
    path = tmp_path / "existing.json"
    path.write_text("previous")
    result = runner.invoke(cli.app, ["scan", "example.test", "-o", str(path)])
    assert result.exit_code == 1, result.output
    assert "Error:" in result.stderr and "Traceback" not in result.output
    assert path.read_text() == "previous"


def test_keyboard_interrupt_has_nonzero_exit(dependencies):
    pipeline, _, _, _ = dependencies
    pipeline.scan.side_effect = KeyboardInterrupt
    result = runner.invoke(cli.app, ["scan", "example.test", "-o", "-"])
    assert result.exit_code == 130, result.output
    assert result.stdout == ""


@pytest.mark.parametrize("format", ["json", "csv", "terminal"])
def test_report_conversion_is_offline(tmp_path, dependencies, scan_result, format):
    _, factory, _, bridge_factory = dependencies
    source = tmp_path / "source.json"
    write_json(scan_result, source)
    result = runner.invoke(cli.app, ["report", str(source), "--format", format])
    assert result.exit_code == 0, (result.output, result.exception)
    if format == "json":
        assert json.loads(result.stdout) == scan_result.to_dict()
    elif format == "csv":
        assert len(list(csv.DictReader(io.StringIO(result.stdout)))) == 8
    else:
        assert "Target:" in result.stdout
    factory.assert_not_called()
    bridge_factory.assert_not_called()


def test_diff_command_is_offline(tmp_path, dependencies, scan_result):
    _, factory, _, bridge_factory = dependencies
    previous = tmp_path / "previous.json"
    current = tmp_path / "current.json"
    write_json(scan_result, previous)
    write_json(scan_result, current)

    result = runner.invoke(cli.app, ["diff", str(previous), str(current)])

    assert result.exit_code == 0, (result.output, result.exception)
    assert "Target: example.test" in result.stdout
    assert "Tidak ada perubahan." in result.stdout
    factory.assert_not_called()
    bridge_factory.assert_not_called()


def test_report_writes_file_and_prevents_source_overwrite(tmp_path, scan_result):
    source = tmp_path / "source.json"
    write_json(scan_result, source)
    destination = tmp_path / "converted.csv"
    result = runner.invoke(
        cli.app, ["report", str(source), "--format", "csv", "-o", str(destination)]
    )
    assert result.exit_code == 0, result.output
    assert destination.exists()
    result = runner.invoke(cli.app, ["report", str(source), "--format", "csv", "-o", str(source)])
    assert result.exit_code == 2, result.output
    assert load_json(source) == scan_result
    result = runner.invoke(cli.app, ["report", str(source), "-o", str(destination)])
    assert result.exit_code == 2, result.output


def test_report_invalid_json_is_clear_error(tmp_path, dependencies):
    source = tmp_path / "bad.json"
    source.write_text("not JSON")
    result = runner.invoke(cli.app, ["report", str(source), "--format", "csv"])
    assert result.exit_code == 1, result.output
    assert result.stdout == "" and "Error:" in result.stderr


def test_version_and_missing_engine(dependencies):
    _, factory, bridge, bridge_factory = dependencies
    result = runner.invoke(cli.app, ["version"])
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == ["reconduit 0.1.0", "reconduit-engine 0.1.0"]
    bridge_factory.assert_called_once_with(None, process_timeout=5)
    factory.assert_not_called()
    bridge.version.side_effect = EngineNotFoundError("build engine dahulu")
    result = runner.invoke(cli.app, ["version"])
    assert result.exit_code == 1 and "reconduit 0.1.0" in result.stdout
    assert "build engine dahulu" in result.stderr


def test_failed_file_write_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "write_json", Mock(side_effect=OSError("disk penuh")))
    destination = tmp_path / "failed.json"
    result = runner.invoke(cli.app, ["scan", "example.test", "-o", str(destination)])
    assert result.exit_code == 1
    assert "disk penuh" in result.stderr and "Laporan tersimpan" not in result.stderr
    assert not destination.exists()


def test_version_reports_bad_environment_configuration(dependencies):
    _, _, _, factory = dependencies
    factory.side_effect = ValueError("lokasi binary engine tidak boleh kosong")
    result = runner.invoke(cli.app, ["version"])
    assert result.exit_code == 1
    assert "tidak boleh kosong" in result.stderr
    assert "Traceback" not in result.output
