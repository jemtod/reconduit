"""Bandingkan dua laporan scan yang sudah tersimpan, tanpa akses jaringan."""

import json
from dataclasses import dataclass
from typing import Any

from reconduit.pipeline import ScanResult
from reconduit.report import ReportError


def _canonical(record: dict[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _records_by_key(
    records, key_fields: tuple[str, ...]
) -> dict[tuple[object, ...], dict[str, Any]]:
    result: dict[tuple[object, ...], dict[str, Any]] = {}
    for record in records:
        data = record.to_dict()
        key = tuple(data[field] for field in key_fields)
        result[key] = data
    return result


def _port_state(record: dict[str, Any]) -> dict[str, Any]:
    """Ignore timing noise while retaining outcome fields introduced by the schema."""
    return {key: value for key, value in record.items() if key != "latency_ms"}


@dataclass(frozen=True, slots=True)
class ReportDiff:
    target: str
    added_domains: tuple[str, ...]
    removed_domains: tuple[str, ...]
    added_ips: tuple[str, ...]
    removed_ips: tuple[str, ...]
    added_hosts: tuple[tuple[str, str], ...]
    removed_hosts: tuple[tuple[str, str], ...]
    added_ports: tuple[dict[str, Any], ...]
    removed_ports: tuple[dict[str, Any], ...]
    changed_ports: tuple[tuple[dict[str, Any], dict[str, Any]], ...]
    added_http: tuple[dict[str, Any], ...]
    removed_http: tuple[dict[str, Any], ...]

    @property
    def has_changes(self) -> bool:
        return any(
            (
                self.added_domains,
                self.removed_domains,
                self.added_ips,
                self.removed_ips,
                self.added_hosts,
                self.removed_hosts,
                self.added_ports,
                self.removed_ports,
                self.changed_ports,
                self.added_http,
                self.removed_http,
            )
        )


def compare_reports(previous: ScanResult, current: ScanResult) -> ReportDiff:
    """Return sorted changes between two reports for the same target."""
    if previous.domain != current.domain:
        raise ReportError(f"Target laporan berbeda: {previous.domain!r} dan {current.domain!r}")

    previous_domains = {item.domain for item in previous.subdomains}
    current_domains = {item.domain for item in current.subdomains}
    previous_ips = {item.ip for item in previous.hosts if item.resolved}
    current_ips = {item.ip for item in current.hosts if item.resolved}
    previous_hosts = {(item.domain, item.ip) for item in previous.hosts if item.resolved}
    current_hosts = {(item.domain, item.ip) for item in current.hosts if item.resolved}

    previous_ports = _records_by_key(previous.ports, ("ip", "port"))
    current_ports = _records_by_key(current.ports, ("ip", "port"))
    previous_port_keys = set(previous_ports)
    current_port_keys = set(current_ports)
    added_ports = tuple(
        current_ports[key] for key in sorted(current_port_keys - previous_port_keys)
    )
    removed_ports = tuple(
        previous_ports[key] for key in sorted(previous_port_keys - current_port_keys)
    )
    changed_ports = tuple(
        (previous_ports[key], current_ports[key])
        for key in sorted(previous_port_keys & current_port_keys)
        if _canonical(_port_state(previous_ports[key]))
        != _canonical(_port_state(current_ports[key]))
    )

    previous_http = {_canonical(item.to_dict()): item.to_dict() for item in previous.http}
    current_http = {_canonical(item.to_dict()): item.to_dict() for item in current.http}
    added_http = tuple(
        current_http[key] for key in sorted(current_http.keys() - previous_http.keys())
    )
    removed_http = tuple(
        previous_http[key] for key in sorted(previous_http.keys() - current_http.keys())
    )

    return ReportDiff(
        target=previous.domain,
        added_domains=tuple(sorted(current_domains - previous_domains)),
        removed_domains=tuple(sorted(previous_domains - current_domains)),
        added_ips=tuple(sorted(current_ips - previous_ips)),
        removed_ips=tuple(sorted(previous_ips - current_ips)),
        added_hosts=tuple(sorted(current_hosts - previous_hosts)),
        removed_hosts=tuple(sorted(previous_hosts - current_hosts)),
        added_ports=added_ports,
        removed_ports=removed_ports,
        changed_ports=changed_ports,
        added_http=added_http,
        removed_http=removed_http,
    )


def _json(record: dict[str, Any]) -> str:
    return json.dumps(_printable(record), ensure_ascii=False, sort_keys=True)


def _printable(value: Any) -> Any:
    if isinstance(value, str):
        return "".join(char if char.isprintable() else " " for char in value)
    if isinstance(value, list):
        return [_printable(item) for item in value]
    if isinstance(value, dict):
        return {key: _printable(item) for key, item in value.items()}
    return value


def render_diff(diff: ReportDiff) -> str:
    """Render a stable, terminal-safe text summary of report changes."""
    lines = [f"Target: {_printable(diff.target)}"]
    if not diff.has_changes:
        lines.append("Tidak ada perubahan.")
        return "\n".join(lines) + "\n"

    sections = (
        ("Domain", diff.added_domains, diff.removed_domains),
        ("IP", diff.added_ips, diff.removed_ips),
    )
    for label, added, removed in sections:
        if added or removed:
            lines.append(f"{label}:")
            lines.extend(f"  + {_printable(value)}" for value in added)
            lines.extend(f"  - {_printable(value)}" for value in removed)

    if diff.added_hosts or diff.removed_hosts:
        lines.append("Relasi domain-IP:")
        lines.extend(f"  + {_printable(domain)} -> {ip}" for domain, ip in diff.added_hosts)
        lines.extend(f"  - {_printable(domain)} -> {ip}" for domain, ip in diff.removed_hosts)

    if diff.added_ports or diff.removed_ports or diff.changed_ports:
        lines.append("Endpoint TCP:")
        for record in diff.added_ports:
            lines.append(f"  + {record['ip']}:{record['port']} {_json(record)}")
        for record in diff.removed_ports:
            lines.append(f"  - {record['ip']}:{record['port']} {_json(record)}")
        for before, after in diff.changed_ports:
            key = f"{after['ip']}:{after['port']}"
            lines.append(f"  ~ {key} {_json(before)} -> {_json(after)}")

    if diff.added_http or diff.removed_http:
        lines.append("Layanan HTTP:")
        for record in diff.added_http:
            lines.append(f"  + {_json(record)}")
        for record in diff.removed_http:
            lines.append(f"  - {_json(record)}")

    return "\n".join(lines) + "\n"
