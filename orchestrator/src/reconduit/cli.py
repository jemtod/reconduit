"""Entry point reconduit: scan domain, konversi laporan, dan versi engine."""

import sys
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from reconduit import __version__
from reconduit.core.crtsh_client import CrtshError, normalize_domain
from reconduit.core.go_bridge import DEFAULT_PROCESS_TIMEOUT, GoBridge, GoBridgeError
from reconduit.pipeline import ReconPipeline, ScanResult
from reconduit.report import ReportError
from reconduit.report.csv_report import render_csv, write_csv
from reconduit.report.diff import compare_reports, render_diff
from reconduit.report.json_report import load_json, render_json, write_json
from reconduit.report.terminal import plain_text, print_summary

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
    pretty_exceptions_enable=False,
    help="Recon domain untuk bug bounty/pentest dalam scope yang diizinkan.",
)


class FileFormat(str, Enum):
    json = "json"
    csv = "csv"


class ReportFormat(str, Enum):
    json = "json"
    csv = "csv"
    terminal = "terminal"


_STAGES = {
    "crtsh": "Mengambil kandidat dari crt.sh...",
    "resolve": "Melakukan DNS resolve...",
    "portscan": "Memeriksa port TCP...",
    "httpprobe": "Memeriksa layanan HTTP/HTTPS...",
}


def _errors() -> Console:
    return Console(stderr=True, highlight=False, markup=False)


def _failed(exc: Exception) -> None:
    _errors().print(Text(f"Error: {plain_text(exc)}", style="red"))
    raise typer.Exit(1)


def _ports(value: str | None) -> list[int] | None:
    if value is None:
        return None
    try:
        ports = [int(item.strip()) for item in value.split(",")]
        if any(not 1 <= port <= 65535 for port in ports):
            raise ValueError("port di luar rentang")
    except ValueError as exc:
        raise typer.BadParameter(
            "gunakan daftar port 1..65535 yang dipisahkan koma", param_hint="--ports"
        ) from exc
    return ports


def _output(result: ScanResult, kind: str, destination: Path) -> None:
    if str(destination) == "-":
        sys.stdout.write(render_csv(result) if kind == "csv" else render_json(result))
        sys.stdout.flush()
    else:
        writer = write_csv if kind == "csv" else write_json
        path = writer(result, destination)
        _errors().print(Text(f"Laporan tersimpan: {plain_text(path)}"))


@app.command()
def scan(
    domain: Annotated[str, typer.Argument(help="Domain target dalam scope yang diizinkan.")],
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="File laporan; '-' untuk stdout.")
    ] = None,
    ports: Annotated[
        str | None, typer.Option("--ports", help="Daftar port, misalnya 80,443,8080.")
    ] = None,
    concurrency: Annotated[
        int | None, typer.Option("--concurrency", min=1, help="Batas concurrency tiap tahap Go.")
    ] = None,
    rate: Annotated[
        int,
        typer.Option(
            "--rate",
            min=1,
            max=1_000_000,
            help="Batas operasi TCP dan HTTP per detik pada setiap tahap (default: 10).",
        ),
    ] = 10,
    skip_portscan: Annotated[
        bool, typer.Option("--skip-portscan", help="Hanya enumerasi CT dan DNS resolve.")
    ] = False,
    format: Annotated[
        FileFormat | None,
        typer.Option("--format", help="Format file; default mengikuti ekstensi output."),
    ] = None,
    insecure_tls: Annotated[
        bool, typer.Option("--insecure-tls", help="Nonaktifkan verifikasi sertifikat TLS.")
    ] = False,
    engine: Annotated[
        Path | None,
        typer.Option("--engine", exists=True, dir_okay=False, help="Lokasi binary Go kustom."),
    ] = None,
    process_timeout: Annotated[
        float,
        typer.Option("--process-timeout", help="Batas waktu tiap subprocess Go, dalam detik."),
    ] = DEFAULT_PROCESS_TIMEOUT,
) -> None:
    """Jalankan pipeline dan simpan laporan JSON/CSV."""
    try:
        target = normalize_domain(domain)
    except (TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc), param_hint="domain") from exc
    port_list = _ports(ports)
    kind = (
        format.value
        if format is not None
        else ("csv" if output and output.suffix.lower() == ".csv" else "json")
    )
    destination = output if output is not None else Path("results") / f"{target}.{kind}"
    if destination.is_dir():
        raise typer.BadParameter("output harus berupa file, bukan direktori", param_hint="--output")
    try:
        bridge = GoBridge(engine, process_timeout=process_timeout)
    except (TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc), param_hint="--process-timeout/--engine") from exc
    try:
        with _errors().status(Text("Menyiapkan pipeline..."), spinner="dots") as status:
            result = ReconPipeline(bridge=bridge).scan(
                target,
                ports=port_list,
                concurrency=concurrency,
                rate=rate,
                skip_portscan=skip_portscan,
                insecure_tls=insecure_tls,
                progress=lambda stage: status.update(Text(_STAGES.get(stage, stage))),
            )
        _output(result, kind, destination)
        print_summary(
            result,
            console=_errors()
            if str(destination) == "-"
            else Console(highlight=False, markup=False),
        )
    except KeyboardInterrupt:
        _errors().print("Operasi dibatalkan.", markup=False)
        raise typer.Exit(130) from None
    except (CrtshError, GoBridgeError, ReportError, OSError, TypeError, ValueError) as exc:
        _failed(exc)


@app.command()
def report(
    source: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="File JSON reconduit tersimpan.")
    ],
    format: Annotated[
        ReportFormat, typer.Option("--format", help="Format hasil konversi.")
    ] = ReportFormat.terminal,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="File tujuan; default JSON/CSV ke stdout.")
    ] = None,
) -> None:
    """Baca laporan JSON tanpa melakukan pemindaian baru."""
    if format == ReportFormat.terminal and output is not None:
        raise typer.BadParameter("format terminal tidak memakai file output", param_hint="--output")
    if output is not None and str(output) != "-" and source.resolve() == output.resolve():
        raise typer.BadParameter(
            "file output harus berbeda dari file sumber", param_hint="--output"
        )
    try:
        result = load_json(source)
        if format == ReportFormat.terminal:
            print_summary(result)
        else:
            _output(result, format.value, output if output is not None else Path("-"))
    except (ReportError, GoBridgeError, OSError, TypeError, ValueError) as exc:
        _failed(exc)


@app.command()
def version(
    engine: Annotated[
        Path | None,
        typer.Option("--engine", exists=True, dir_okay=False, help="Lokasi binary Go kustom."),
    ] = None,
) -> None:
    """Tampilkan versi orchestrator dan engine Go yang terdeteksi."""
    typer.echo(f"reconduit {__version__}")
    try:
        engine_version = GoBridge(engine, process_timeout=5).version()
    except (GoBridgeError, OSError, TypeError, ValueError) as exc:
        _failed(exc)
    typer.echo(f"reconduit-engine {engine_version}")


@app.command()
def diff(
    previous: Annotated[
        Path,
        typer.Argument(exists=True, dir_okay=False, help="Laporan JSON yang lebih lama."),
    ],
    current: Annotated[
        Path,
        typer.Argument(exists=True, dir_okay=False, help="Laporan JSON yang lebih baru."),
    ],
) -> None:
    """Bandingkan dua laporan JSON tersimpan tanpa menjalankan scan."""
    try:
        changes = compare_reports(load_json(previous), load_json(current))
        typer.echo(render_diff(changes), nl=False)
    except (ReportError, OSError, TypeError, ValueError) as exc:
        _failed(exc)
