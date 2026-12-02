"""Semua pemanggilan subprocess di file ini di-mock; binary Go tidak dibutuhkan."""

import json
import os
import subprocess
from contextlib import contextmanager
from unittest.mock import Mock

import pytest

from reconduit.core import go_bridge
from reconduit.core.go_bridge import (
    EngineExecutionError,
    EngineNotFoundError,
    EngineProtocolError,
    EngineTimeoutError,
    GoBridge,
    GoBridgeError,
)
from reconduit.core.models import HostResult, HttpResult, PortResult, ProbeEndpoint


@pytest.fixture(autouse=True)
def runner(monkeypatch):
    monkeypatch.delenv("RECONDUIT_ENGINE", raising=False)
    mock = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="[]\n", stderr=""))
    monkeypatch.setattr(go_bridge.subprocess, "run", mock)
    return mock


@pytest.fixture
def binary(tmp_path):
    path = tmp_path / "engine with spaces"
    path.touch()  # Hanya placeholder; file tidak pernah dieksekusi.
    return path


@pytest.fixture
def bridge(binary):
    return GoBridge(binary, process_timeout=12)


def test_resolve_serialization_and_flags(bridge, runner, binary):
    data = [{"domain": "café.test", "ip": "192.0.2.1", "resolved": True}]
    runner.return_value.stdout = json.dumps(data)
    assert bridge.resolve(["café.test"], concurrency=50, timeout=1.5) == [HostResult(**data[0])]
    args, kwargs = runner.call_args
    assert args == ([str(binary), "resolve", "--concurrency", "50", "--timeout", "1500000000ns"],)
    assert json.loads(kwargs["input"]) == ["café.test"]
    assert "café" in kwargs["input"]
    assert kwargs == {
        "input": '["café.test"]',
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "strict",
        "timeout": 12,
        "check": False,
        "shell": False,
    }


def test_portscan_serialization_and_flags(bridge, runner, binary):
    data = [{"ip": "192.0.2.1", "port": 443, "open": True, "status": "open", "latency_ms": 3}]
    runner.return_value.stdout = json.dumps(data)
    assert bridge.portscan(["192.0.2.1"], ports=[80, 443], concurrency=5, rate=12) == [
        PortResult(**data[0])
    ]
    args, kwargs = runner.call_args
    assert args[0] == [
        str(binary),
        "portscan",
        "--concurrency",
        "5",
        "--rate",
        "12",
        "--ports",
        "80,443",
    ]
    assert json.loads(kwargs["input"]) == ["192.0.2.1"]


def test_httpprobe_serialization_and_flags(bridge, runner, binary):
    data = [
        {
            "ip": "192.0.2.1",
            "domain": "www.example.test",
            "url": "https://www.example.test:443",
            "status_code": 200,
            "title": "",
            "server_header": "",
        }
    ]
    runner.return_value.stdout = json.dumps(data)
    endpoint = ProbeEndpoint("192.0.2.1", 443, "www.example.test")
    assert bridge.httpprobe(
        [endpoint], concurrency=3, timeout=0.5, rate=12, max_body_bytes=4096, insecure_tls=True
    ) == [HttpResult(**data[0])]
    args, kwargs = runner.call_args
    assert args[0] == [
        str(binary),
        "httpprobe",
        "--concurrency",
        "3",
        "--timeout",
        "500000000ns",
        "--rate",
        "12",
        "--max-body-bytes",
        "4096",
        "--insecure-tls",
    ]
    assert json.loads(kwargs["input"]) == [endpoint.to_dict()]


@pytest.mark.parametrize("stage", ["resolve", "portscan", "httpprobe"])
def test_empty_input_is_array(bridge, runner, stage):
    assert getattr(bridge, stage)([]) == []
    assert runner.call_args.kwargs["input"] == "[]"
    assert runner.call_args.args[0][1:] == [stage]


def test_empty_custom_ports_use_engine_defaults(bridge, runner):
    bridge.portscan(["::1"], ports=[])
    assert "--ports" not in runner.call_args.args[0]


@pytest.mark.parametrize("stdout", ["", "not JSON", "[] []", "null", "{}", "[null]", "[1]"])
def test_bad_json_or_shape_is_protocol_error(bridge, runner, stdout):
    runner.return_value.stdout = stdout
    with pytest.raises(EngineProtocolError, match="resolve"):
        bridge.resolve([])


@pytest.mark.parametrize(
    ("stage", "stdout"),
    [
        ("resolve", '[{"domain":"x.test","ip":"","resolved":"false"}]'),
        ("resolve", '[{"domain":"x.test","ip":"","resolved":false,"extra":1}]'),
        ("resolve", '[{"domain":"x.test"}]'),
        ("portscan", '[{"ip":"192.0.2.1","port":true,"open":true,"status":"open","latency_ms":1}]'),
        ("portscan", '[{"ip":"192.0.2.1","port":80,"open":false,"status":"refused"}]'),
        ("httpprobe", '[{"url":"x","status_code":200,"title":null,"server_header":""}]'),
    ],
)
def test_result_schema_mismatch(bridge, runner, stage, stdout):
    runner.return_value.stdout = stdout
    with pytest.raises(EngineProtocolError, match="elemen 0"):
        getattr(bridge, stage)([])


@pytest.mark.parametrize("code", [1, 2, -15])
def test_nonzero_exit_preserves_diagnostic(bridge, runner, code):
    runner.return_value.returncode = code
    runner.return_value.stderr = "invalid IP address\n"
    runner.return_value.stdout = "partial garbage"
    with pytest.raises(EngineExecutionError, match="invalid IP address") as info:
        bridge.portscan([])
    assert isinstance(info.value, GoBridgeError)
    assert info.value.stage == "portscan"
    assert info.value.returncode == code
    assert info.value.stderr == "invalid IP address\n"


def test_empty_diagnostic_has_explanation(bridge, runner):
    runner.return_value.returncode = 1
    with pytest.raises(EngineExecutionError, match="tidak memberikan diagnostik"):
        bridge.resolve([])


def test_missing_binary_does_not_launch(tmp_path, runner):
    with pytest.raises(EngineNotFoundError, match="build engine Go"):
        GoBridge(tmp_path / "missing").resolve([])
    runner.assert_not_called()


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (FileNotFoundError("loader missing"), EngineNotFoundError),
        (PermissionError("permission denied"), EngineExecutionError),
        (OSError("exec format error"), EngineExecutionError),
        (subprocess.TimeoutExpired("engine", 12), EngineTimeoutError),
        (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte"), EngineProtocolError),
    ],
)
def test_subprocess_errors_are_wrapped(bridge, runner, failure, expected):
    runner.side_effect = failure
    with pytest.raises(expected) as info:
        bridge.resolve([])
    assert info.value.__cause__ is failure
    if isinstance(info.value, EngineTimeoutError):
        assert info.value.timeout == 12
        assert info.value.stage == "resolve"


def test_environment_override_and_explicit_path_priority(monkeypatch, binary, tmp_path, runner):
    monkeypatch.setenv("RECONDUIT_ENGINE", str(binary))
    GoBridge().resolve([])
    assert runner.call_args.args[0][0] == str(binary)
    explicit = tmp_path / "explicit"
    explicit.touch()
    GoBridge(explicit).resolve([])
    assert runner.call_args.args[0][0] == str(explicit)


def test_packaged_resource_lives_until_process_finishes(monkeypatch, tmp_path, runner):
    name = "reconduit-engine.exe" if os.name == "nt" else "reconduit-engine"
    path = tmp_path / "bin" / name
    path.parent.mkdir()
    path.touch()
    resource_files = Mock(return_value=tmp_path)
    monkeypatch.setattr(go_bridge, "files", resource_files)
    active = False

    @contextmanager
    def resource_context(resource):
        nonlocal active
        assert resource == path
        active = True
        try:
            yield path
        finally:
            active = False

    def execute(*args, **kwargs):
        assert active
        return subprocess.CompletedProcess(args[0], 0, stdout="[]", stderr="")

    monkeypatch.setattr(go_bridge, "as_file", resource_context)
    runner.side_effect = execute
    assert GoBridge().resolve([]) == []
    assert not active
    resource_files.assert_called_once_with("reconduit")


def test_missing_packaged_resource(monkeypatch, tmp_path, runner):
    monkeypatch.setattr(go_bridge, "files", lambda _: tmp_path)
    with pytest.raises(EngineNotFoundError):
        GoBridge().version()
    runner.assert_not_called()


def test_version(bridge, runner):
    runner.return_value.stdout = "reconduit-engine 0.1.0\n"
    assert bridge.version() == "0.1.0"
    assert runner.call_args.args[0][1:] == ["version"]
    assert runner.call_args.kwargs["input"] == ""


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "0.1.0",
        "other 0.1.0",
        "reconduit-engine",
        "reconduit-engine\n0.1.0",
        "reconduit-engine 0.1.0 extra",
    ],
)
def test_bad_version(bridge, runner, stdout):
    runner.return_value.stdout = stdout
    with pytest.raises(EngineProtocolError):
        bridge.version()


@pytest.mark.parametrize("value", [0, -1, True, "3", None, float("inf"), float("nan"), 10**1000])
def test_invalid_process_timeout(value):
    with pytest.raises((ValueError, TypeError)):
        GoBridge(process_timeout=value)


def test_empty_binary_path(monkeypatch):
    with pytest.raises((ValueError, TypeError)):
        GoBridge("")
    monkeypatch.setenv("RECONDUIT_ENGINE", " ")
    with pytest.raises((ValueError, TypeError)):
        GoBridge()


@pytest.mark.parametrize(
    ("stage", "args", "kwargs"),
    [
        ("resolve", ("x.test",), {}),
        ("resolve", ([1],), {}),
        ("resolve", ([],), {"concurrency": True}),
        ("resolve", ([],), {"concurrency": 0}),
        ("resolve", ([],), {"concurrency": 1.5}),
        ("resolve", ([],), {"timeout": False}),
        ("resolve", ([],), {"timeout": 0}),
        ("resolve", ([],), {"timeout": 1e-12}),
        ("resolve", ([],), {"timeout": 1e308}),
        ("resolve", ([],), {"timeout": float("nan")}),
        ("portscan", (["localhost"],), {}),
        ("portscan", (["fe80::1%eth0"],), {}),
        ("portscan", ([],), {"ports": "80,443"}),
        ("portscan", ([],), {"ports": [True]}),
        ("portscan", ([],), {"ports": [0]}),
        ("portscan", ([],), {"ports": [65536]}),
        ("httpprobe", ([{"ip": "127.0.0.1", "port": 80}],), {}),
        ("httpprobe", ("x",), {}),
        ("httpprobe", ([PortResult("localhost", 80)],), {}),
        ("httpprobe", ([PortResult("127.0.0.1", 0)],), {}),
        ("httpprobe", ([PortResult("127.0.0.1", 65536)],), {}),
        ("httpprobe", ([],), {"max_body_bytes": 0}),
        ("httpprobe", ([],), {"insecure_tls": 1}),
    ],
)
def test_invalid_arguments_never_launch(bridge, runner, stage, args, kwargs):
    with pytest.raises((ValueError, TypeError)):
        getattr(bridge, stage)(*args, **kwargs)
    runner.assert_not_called()


def test_input_encoding_and_size_validated_before_launch(bridge, runner, monkeypatch):
    with pytest.raises(ValueError, match="UTF-8"):
        bridge.resolve(["\ud800.test"])
    monkeypatch.setattr(go_bridge, "MAX_INPUT_BYTES", 8)
    with pytest.raises(ValueError, match="batas"):
        bridge.resolve(["a" * 8])
    runner.assert_not_called()


def test_excessively_nested_json_is_protocol_error(bridge, runner):
    runner.return_value.stdout = "[" * 2000 + "]" * 2000
    with pytest.raises(EngineProtocolError):
        bridge.resolve([])
