"""Flatten relasi aset; domain unresolved dan endpoint non-web tetap disertakan."""

from collections.abc import Iterator

from reconduit.pipeline import ScanResult

FIELDS = (
    "target",
    "domain",
    "resolved",
    "ip",
    "port",
    "open",
    "status",
    "latency_ms",
    "url",
    "status_code",
    "title",
    "server_header",
)


def iter_rows(result: ScanResult) -> Iterator[dict[str, str | int | bool]]:
    port_details = {(item.ip, item.port): item for item in result.ports}
    for asset in result.assets:
        base = dict.fromkeys(FIELDS, "")
        base.update(target=result.domain, domain=asset["domain"], resolved=asset["resolved"])
        if not asset["hosts"]:
            yield base
        for host in asset["hosts"]:
            host_row = {**base, "ip": host["ip"]}
            if not host["ports"]:
                yield host_row
            for port in host["ports"]:
                details = port_details[(host["ip"], port["port"])]
                port_row = {
                    **host_row,
                    "port": port["port"],
                    "open": port["open"],
                    "status": details.status,
                    "latency_ms": details.latency_ms,
                }
                if not port["http"]:
                    yield port_row
                for service in port["http"]:
                    yield {
                        **port_row,
                        **{
                            key: service[key]
                            for key in ("url", "status_code", "title", "server_header")
                        },
                    }
