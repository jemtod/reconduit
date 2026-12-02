"""Serialisasi dan pembacaan laporan JSON versi 1."""

import json
import os
from datetime import datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

from reconduit.core.crtsh_client import in_scope, normalize_domain
from reconduit.core.go_bridge import GoBridgeError
from reconduit.core.models import HostResult, HttpResult, PortResult, Subdomain
from reconduit.pipeline import ScanResult, _http_endpoint, _validate_options
from reconduit.report import ReportError
from reconduit.report._io import atomic_write


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, allow_nan=False, indent=2) + "\n"


def write_json(result: ScanResult, path: str | os.PathLike[str]) -> Path:
    return atomic_write(path, render_json(result))


def _fields(data: object, expected: set[str], label: str) -> dict:
    if not isinstance(data, dict) or set(data) != expected:
        raise ValueError(f"field {label} tidak sesuai skema")
    return data


def _items(data: object, model: type) -> tuple:
    if not isinstance(data, list):
        raise TypeError(f"daftar {model.__name__} harus berupa array")
    return tuple(model.from_dict(item) for item in data)


def parse_report(data: object) -> ScanResult:
    try:
        record = _fields(
            data,
            {
                "schema_version",
                "domain",
                "started_at",
                "finished_at",
                "options",
                "summary",
                "subdomains",
                "hosts",
                "ports",
                "http",
                "assets",
            },
            "laporan",
        )
        schema_version = record["schema_version"]
        if type(schema_version) is not int or schema_version not in {1, 2}:
            raise ValueError("schema_version yang didukung adalah 1 atau 2")
        domain = normalize_domain(record["domain"])
        if domain != record["domain"]:
            raise ValueError("domain target harus sudah dinormalisasi")
        option_fields = {"ports", "concurrency", "skip_portscan", "insecure_tls"}
        if schema_version == 2:
            option_fields.add("rate")
        options = _fields(record["options"], option_fields, "options")
        rate = options.get("rate")
        if rate is not None and (type(rate) is not int or not 1 <= rate <= 1_000_000):
            raise ValueError("rate harus berupa integer dalam rentang 1..1000000")
        requested_ports = _validate_options(
            options["ports"],
            options["concurrency"],
            options["skip_portscan"],
            options["insecure_tls"],
        )
        for name in ("started_at", "finished_at"):
            if type(record[name]) is not str:
                raise TypeError(f"{name} harus berupa timestamp string")
        started = datetime.fromisoformat(record["started_at"])
        finished = datetime.fromisoformat(record["finished_at"])
        if (
            started.utcoffset() != timedelta(0)
            or finished.utcoffset() != timedelta(0)
            or finished < started
        ):
            raise ValueError("timestamp harus berzona UTC dengan finished_at >= started_at")
        result = ScanResult(
            domain=domain,
            subdomains=_items(record["subdomains"], Subdomain),
            hosts=_items(record["hosts"], HostResult),
            ports=_port_items(record["ports"], schema_version),
            http=_http_items(record["http"], schema_version),
            started_at=record["started_at"],
            finished_at=record["finished_at"],
            requested_ports=requested_ports,
            concurrency=options["concurrency"],
            rate=rate,
            skip_portscan=options["skip_portscan"],
            insecure_tls=options["insecure_tls"],
        )
        names = {sub.domain for sub in result.subdomains}
        if domain not in names or len(names) != len(result.subdomains):
            raise ValueError("daftar kandidat harus unik dan mencakup target utama")
        if any(normalize_domain(name) != name or not in_scope(name, domain) for name in names):
            raise ValueError("kandidat berada di luar domain target atau belum dinormalisasi")
        if {host.domain for host in result.hosts} != names:
            raise ValueError("hasil DNS tidak mencakup tepat seluruh kandidat")
        ips: set[str] = set()
        for host in result.hosts:
            if host.resolved:
                ips.add(str(IPv4Address(host.ip)))
            elif host.ip:
                raise ValueError("domain unresolved tidak boleh memiliki IP")
        for port in result.ports:
            if port.ip not in ips or not 1 <= port.port <= 65535:
                raise ValueError("endpoint port tidak merujuk IP resolved/port valid")
            if requested_ports and port.port not in requested_ports:
                raise ValueError("hasil memuat port yang tidak diminta")
        opened = {(p.ip, p.port) for p in result.ports if p.open}
        if any(_http_endpoint(h) not in opened for h in result.http):
            raise ValueError("hasil HTTP tidak merujuk endpoint terbuka")
        domain_ips = {(host.domain, host.ip) for host in result.hosts if host.resolved}
        if any(h.domain and (h.domain, h.ip) not in domain_ips for h in result.http):
            raise ValueError("hasil HTTP memuat domain/IP yang tidak tercatat pada DNS")
        if result.skip_portscan and (result.ports or result.http):
            raise ValueError("laporan skip_portscan tidak boleh memiliki hasil TCP/HTTP")
        if record["summary"] != result.summary or record["assets"] != result.assets:
            raise ValueError("summary/assets tidak konsisten dengan hasil tiap tahap")
        return result
    except (TypeError, ValueError, GoBridgeError, RecursionError) as exc:
        raise ReportError(f"Laporan JSON tidak valid: {exc}") from exc


def _port_items(data: object, schema_version: int) -> tuple[PortResult, ...]:
    if schema_version == 2:
        return _items(data, PortResult)
    if not isinstance(data, list):
        raise TypeError("daftar PortResult harus berupa array")
    results = []
    for item in data:
        if not isinstance(item, dict) or set(item) != {"ip", "port", "open"}:
            raise ValueError("field PortResult v1 tidak sesuai skema")
        results.append(
            PortResult(
                ip=item["ip"],
                port=item["port"],
                open=item["open"],
                status="open" if item["open"] is True else "unknown",
                latency_ms=0,
            )
        )
    return tuple(results)


def _http_items(data: object, schema_version: int) -> tuple[HttpResult, ...]:
    if schema_version == 2:
        return _items(data, HttpResult)
    if not isinstance(data, list):
        raise TypeError("daftar HttpResult harus berupa array")
    results = []
    for item in data:
        if not isinstance(item, dict) or set(item) != {
            "url",
            "status_code",
            "title",
            "server_header",
        }:
            raise ValueError("field HttpResult v1 tidak sesuai skema")
        results.append(HttpResult(**item))
    return tuple(results)


def load_json(path: str | os.PathLike[str]) -> ScanResult:
    try:
        contents = Path(path).read_text(encoding="utf-8")
        data = json.loads(contents)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ReportError(f"Tidak dapat membaca JSON UTF-8 dari {path}: {exc}") from exc
    return parse_report(data)
