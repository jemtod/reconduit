"""Laporan CSV per domain/IP/port/service, dengan pengamanan formula spreadsheet."""

import csv
import io
import os
from pathlib import Path

from reconduit.pipeline import ScanResult
from reconduit.report._io import atomic_write
from reconduit.report.rows import FIELDS, iter_rows


def _cell(value: str | int | bool) -> str | int:
    if type(value) is bool:
        return "true" if value else "false"
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def render_csv(result: ScanResult) -> str:
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in iter_rows(result):
        writer.writerow({name: _cell(value) for name, value in row.items()})
    return stream.getvalue()


def write_csv(result: ScanResult, path: str | os.PathLike[str]) -> Path:
    return atomic_write(path, render_csv(result))
