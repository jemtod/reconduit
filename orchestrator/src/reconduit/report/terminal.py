"""Ringkasan terminal Rich dengan teks target ditampilkan secara literal."""

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from reconduit.pipeline import ScanResult
from reconduit.report.rows import iter_rows


def plain_text(value: object) -> str:
    return " ".join("".join(char if char.isprintable() else " " for char in str(value)).split())


def print_summary(
    result: ScanResult, *, console: Console | None = None, max_rows: int = 20
) -> None:
    if type(max_rows) is not int or max_rows <= 0:
        raise ValueError("max_rows harus berupa integer positif")
    output = console if console is not None else Console(highlight=False, markup=False)
    output.print(Text(f"Target: {plain_text(result.domain)}", style="bold"))
    summary = result.summary
    output.print(
        Text(
            f"Kandidat: {summary['candidate_domains']} | Domain resolve: {summary['resolved_domains']} | "
            f"IP resolve: {summary['resolved_ips']} | Port terbuka: {summary['open_endpoints']} | "
            f"HTTP: {summary['http_services']}"
        )
    )
    if result.skip_portscan:
        output.print("Port scan dan HTTP probe dilewati (--skip-portscan).", markup=False)
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, padding=(0, 1))
    table.add_column("Domain", overflow="fold")
    table.add_column("Endpoint", no_wrap=True)
    table.add_column("TCP", no_wrap=True)
    table.add_column("ms", no_wrap=True, justify="right")
    table.add_column("HTTP", no_wrap=True)
    table.add_column("Judul", max_width=40, overflow="ellipsis")
    table.add_column("Server", max_width=24, overflow="fold")
    total = 0
    for total, row in enumerate(iter_rows(result), start=1):
        if total > max_rows:
            continue
        endpoint = f"{row['ip']}:{row['port']}" if row["port"] else row["ip"]
        if not row["resolved"]:
            endpoint = "tidak resolve"
        labels = {
            "open": "buka",
            "refused": "ditolak",
            "timeout": "timeout",
            "unreachable": "tak terjangkau",
            "error": "error",
            "unknown": "tidak diketahui",
        }
        tcp = labels.get(str(row["status"]), "-") if row["status"] else "-"
        web = f"{str(row['url']).split(':', 1)[0]} {row['status_code']}" if row["url"] else "-"
        table.add_row(
            *(
                Text(plain_text(value))
                for value in (
                    row["domain"],
                    endpoint or "-",
                    tcp,
                    str(row["latency_ms"]) if type(row["latency_ms"]) is int else "-",
                    web,
                    row["title"] or "-",
                    row["server_header"] or "-",
                )
            )
        )
    if total:
        output.print(table)
    if total > max_rows:
        output.print(
            f"Menampilkan {max_rows} dari {total} baris; hasil lengkap tersedia pada laporan.",
            markup=False,
        )
