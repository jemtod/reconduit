"""Urutan recon dan penggabungan hasil dengan relasi domain/IP/endpoint."""

from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address
from urllib.parse import urlsplit

from reconduit.core.crtsh_client import CrtshClient, in_scope, normalize_domain
from reconduit.core.go_bridge import EngineProtocolError, GoBridge
from reconduit.core.models import HostResult, HttpResult, PortResult, ProbeEndpoint, Subdomain


@dataclass(frozen=True, slots=True)
class ScanResult:
    domain: str
    subdomains: tuple[Subdomain, ...]
    hosts: tuple[HostResult, ...]
    ports: tuple[PortResult, ...]
    http: tuple[HttpResult, ...]
    started_at: str
    finished_at: str
    requested_ports: tuple[int, ...] | None
    concurrency: int | None
    rate: int | None
    skip_portscan: bool
    insecure_tls: bool

    @property
    def summary(self) -> dict[str, int]:
        return {
            "candidate_domains": len(self.subdomains),
            "resolved_domains": len({h.domain for h in self.hosts if h.resolved}),
            "resolved_ips": len({h.ip for h in self.hosts if h.resolved}),
            "open_endpoints": len({(p.ip, p.port) for p in self.ports if p.open}),
            "http_services": len(self.http),
        }

    @property
    def assets(self) -> list[dict[str, object]]:
        """Hubungkan IP bersama ke setiap domain, tanpa scan IP yang sama dua kali."""
        hosts: dict[str, list[str]] = defaultdict(list)
        ports: dict[str, list[PortResult]] = defaultdict(list)
        http: dict[tuple[str, str, int], list[dict[str, object]]] = defaultdict(list)
        legacy_http: dict[tuple[str, int], list[dict[str, object]]] = defaultdict(list)
        for host in self.hosts:
            if host.resolved and host.ip not in hosts[host.domain]:
                hosts[host.domain].append(host.ip)
        for result in self.ports:
            ports[result.ip].append(result)
        for result in self.http:
            endpoint = _http_endpoint(result)
            service = {
                "url": result.url,
                "status_code": result.status_code,
                "title": result.title,
                "server_header": result.server_header,
            }
            if result.domain:
                http[(result.domain, *endpoint)].append(service)
            else:
                legacy_http[endpoint].append(service)
        return [
            {
                "domain": subdomain.domain,
                "resolved": bool(hosts[subdomain.domain]),
                "hosts": [
                    {
                        "ip": ip,
                        "ports": [
                            {
                                "port": p.port,
                                "open": p.open,
                                "http": http[(subdomain.domain, ip, p.port)]
                                + legacy_http[(ip, p.port)],
                            }
                            for p in ports[ip]
                        ],
                    }
                    for ip in hosts[subdomain.domain]
                ],
            }
            for subdomain in self.subdomains
        ]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 2,
            "domain": self.domain,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "options": {
                "ports": list(self.requested_ports) if self.requested_ports is not None else None,
                "concurrency": self.concurrency,
                "rate": self.rate,
                "skip_portscan": self.skip_portscan,
                "insecure_tls": self.insecure_tls,
            },
            "summary": self.summary,
            "subdomains": [s.to_dict() for s in self.subdomains],
            "hosts": [h.to_dict() for h in self.hosts],
            "ports": [p.to_dict() for p in self.ports],
            "http": [h.to_dict() for h in self.http],
            "assets": self.assets,
        }


def _http_endpoint(result: HttpResult) -> tuple[str, int]:
    try:
        parsed = urlsplit(result.url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
        ):
            raise ValueError("URL bukan endpoint HTTP/HTTPS")
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        hostname = parsed.hostname.lower()
        if result.domain:
            domain = normalize_domain(result.domain)
            if domain != result.domain or hostname != domain:
                raise ValueError("hostname URL berbeda dari domain hasil")
            ip = str(IPv4Address(result.ip))
        else:
            url_ip = str(IPv4Address(hostname))
            ip = str(IPv4Address(result.ip or hostname))
            if ip != url_ip:
                raise ValueError("IP URL berbeda dari IP hasil")
        if not 1 <= port <= 65535:
            raise ValueError("port URL tidak valid")
    except ValueError as exc:
        raise EngineProtocolError(f"URL hasil httpprobe tidak valid: {result.url!r}") from exc
    return ip, port


def _validate_options(
    ports: Sequence[int] | None, concurrency: int | None, skip_portscan: bool, insecure_tls: bool
) -> tuple[int, ...] | None:
    if concurrency is not None:
        if type(concurrency) is not int:
            raise TypeError("concurrency harus berupa integer")
        if concurrency <= 0:
            raise ValueError("concurrency harus positif")
    if type(skip_portscan) is not bool or type(insecure_tls) is not bool:
        raise TypeError("skip_portscan dan insecure_tls harus berupa boolean")
    if ports is None:
        return None
    if isinstance(ports, (str, bytes)) or not isinstance(ports, Sequence):
        raise TypeError("ports harus berupa sequence integer")
    result = tuple(ports)
    for port in result:
        if type(port) is not int:
            raise TypeError("port harus berupa integer")
        if not 1 <= port <= 65535:
            raise ValueError("port harus berada dalam rentang 1..65535")
    return result


def _validate_rate(rate: int | None) -> int | None:
    if rate is not None:
        if type(rate) is not int:
            raise TypeError("rate harus berupa integer")
        if not 1 <= rate <= 1_000_000:
            raise ValueError("rate harus berada dalam rentang 1..1000000 operasi per detik")
    return rate


class ReconPipeline:
    def __init__(
        self, *, crtsh_client: CrtshClient | None = None, bridge: GoBridge | None = None
    ) -> None:
        self.crtsh_client = crtsh_client if crtsh_client is not None else CrtshClient()
        self.bridge = bridge if bridge is not None else GoBridge()

    def scan(
        self,
        domain: str,
        *,
        ports: Sequence[int] | None = None,
        concurrency: int | None = None,
        rate: int | None = None,
        skip_portscan: bool = False,
        insecure_tls: bool = False,
        progress: Callable[[str], None] | None = None,
    ) -> ScanResult:
        target = normalize_domain(domain)
        requested_ports = _validate_options(ports, concurrency, skip_portscan, insecure_tls)
        rate = _validate_rate(rate)
        if progress is not None and not callable(progress):
            raise TypeError("progress harus callable atau None")
        started_at = datetime.now(UTC).isoformat()

        def notify(stage: str) -> None:
            if progress is not None:
                progress(stage)

        notify("crtsh")
        names = {target}
        for candidate in self.crtsh_client.enumerate(target):
            try:
                name = normalize_domain(candidate.domain)
            except (TypeError, ValueError):
                continue
            if in_scope(name, target):
                names.add(name)
        domains = [target, *sorted(names - {target})]
        notify("resolve")
        hosts = tuple(dict.fromkeys(self.bridge.resolve(domains, concurrency=concurrency)))
        for host in hosts:
            if host.domain not in names:
                raise EngineProtocolError("Resolver mengembalikan domain di luar daftar kandidat")
            if host.resolved:
                try:
                    IPv4Address(host.ip)
                except ValueError as exc:
                    raise EngineProtocolError("Resolver mengembalikan IP yang bukan IPv4") from exc
            elif host.ip != "":
                raise EngineProtocolError("Resolver mengembalikan IP untuk domain unresolved")
        if {h.domain for h in hosts} != names:
            raise EngineProtocolError("Hasil resolver tidak mencakup seluruh domain kandidat")
        ips = list(dict.fromkeys(host.ip for host in hosts if host.resolved))
        domains_by_ip: dict[str, list[str]] = defaultdict(list)
        for host in hosts:
            if host.resolved and host.domain not in domains_by_ip[host.ip]:
                domains_by_ip[host.ip].append(host.domain)
        port_results: tuple[PortResult, ...] = ()
        http_results: tuple[HttpResult, ...] = ()
        if not skip_portscan and ips:
            notify("portscan")
            port_results = tuple(
                dict.fromkeys(
                    self.bridge.portscan(
                        ips, ports=requested_ports, concurrency=concurrency, rate=rate
                    )
                )
            )
            for result in port_results:
                if result.ip not in ips or not 1 <= result.port <= 65535:
                    raise EngineProtocolError(
                        "Portscan mengembalikan endpoint di luar IP/port valid"
                    )
                if requested_ports and result.port not in requested_ports:
                    raise EngineProtocolError("Portscan mengembalikan port yang tidak diminta")
            opened = [result for result in port_results if result.open]
            if opened:
                notify("httpprobe")
                probe_endpoints = [
                    ProbeEndpoint(ip=result.ip, port=result.port, domain=domain)
                    for result in opened
                    for domain in domains_by_ip[result.ip]
                ]
                http_results = tuple(
                    dict.fromkeys(
                        self.bridge.httpprobe(
                            probe_endpoints,
                            concurrency=concurrency,
                            rate=rate,
                            insecure_tls=insecure_tls,
                        )
                    )
                )
                allowed = {(result.ip, result.port) for result in opened}
                domain_ips = {(host.domain, host.ip) for host in hosts if host.resolved}
                for result in http_results:
                    endpoint = _http_endpoint(result)
                    if endpoint not in allowed:
                        raise EngineProtocolError(
                            "Httpprobe mengembalikan endpoint yang tidak terbuka"
                        )
                    if result.domain and (result.domain, endpoint[0]) not in domain_ips:
                        raise EngineProtocolError(
                            "Httpprobe mengembalikan domain/IP di luar hasil DNS"
                        )
        return ScanResult(
            domain=target,
            subdomains=tuple(Subdomain(name) for name in domains),
            hosts=hosts,
            ports=port_results,
            http=http_results,
            started_at=started_at,
            finished_at=datetime.now(UTC).isoformat(),
            requested_ports=requested_ports,
            concurrency=concurrency,
            rate=rate,
            skip_portscan=skip_portscan,
            insecure_tls=insecure_tls,
        )
