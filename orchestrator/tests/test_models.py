"""Uji kontrak model tanpa memerlukan engine Go."""

import json
from dataclasses import FrozenInstanceError

import pytest

from reconduit.core.models import HostResult, HttpResult, PortResult, ProbeEndpoint, Subdomain


@pytest.mark.parametrize(
    ("model", "data"),
    [
        (Subdomain, {"domain": "contoh.test"}),
        (HostResult, {"domain": "contoh.test", "ip": "192.0.2.1", "resolved": True}),
        (HostResult, {"domain": "gagal.test", "ip": "", "resolved": False}),
        (
            PortResult,
            {
                "ip": "192.0.2.1",
                "port": 443,
                "open": True,
                "status": "open",
                "latency_ms": 5,
            },
        ),
        (
            HttpResult,
            {
                "url": "https://192.0.2.1:443",
                "status_code": 200,
                "title": "Halaman café",
                "server_header": "fixture",
                "ip": "192.0.2.1",
                "domain": "",
            },
        ),
    ],
)
def test_model_json_round_trip(model, data):
    instance = model.from_dict(data)
    assert instance.to_dict() == data
    assert json.loads(json.dumps(instance.to_dict())) == data
    assert model(**data) == instance
    exported = instance.to_dict()
    exported.clear()
    assert instance.to_dict() == data


@pytest.mark.parametrize(
    ("model", "data"),
    [
        (Subdomain, None),
        (Subdomain, []),
        (Subdomain, {1: "name"}),
        (Subdomain, {}),
        (Subdomain, {"domain": "x.test", "extra": True}),
        (Subdomain, {"domain": None}),
        (Subdomain, {"domain": 42}),
        (HostResult, {"domain": "x.test", "ip": "", "resolved": "false"}),
        (HostResult, {"domain": "x.test", "ip": "", "resolved": 0}),
        (PortResult, {"ip": "192.0.2.1", "port": True, "open": True}),
        (PortResult, {"ip": "192.0.2.1", "port": 80.0, "open": True}),
        (PortResult, {"ip": "192.0.2.1", "port": 80, "open": 1}),
        # Default constructor tidak boleh menyembunyikan field hasil Go yang hilang.
        (PortResult, {"ip": "192.0.2.1", "port": 80}),
        (HttpResult, {"url": "http://x", "status_code": "200", "title": "", "server_header": ""}),
    ],
)
def test_model_rejects_schema_mismatch(model, data):
    with pytest.raises((ValueError, TypeError)):
        model.from_dict(data)


def test_constructor_checks_types_and_models_are_immutable():
    with pytest.raises(TypeError, match="port"):
        PortResult("192.0.2.1", True)
    instance = PortResult("192.0.2.1", 80)
    assert instance.open is False
    with pytest.raises(FrozenInstanceError):
        instance.port = 443


def test_port_status_defaults_and_probe_endpoint_payload():
    assert PortResult("192.0.2.1", 80, True).status == "open"
    assert ProbeEndpoint("192.0.2.1", 80, "www.example.test").to_dict() == {
        "ip": "192.0.2.1",
        "port": 80,
        "domain": "www.example.test",
    }
