"""Jalankan satu tahap engine Go dan validasi kontrak hasil JSON-nya."""

import json
import math
import os
import subprocess
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from importlib.resources import as_file, files
from ipaddress import ip_address
from pathlib import Path
from typing import TypeVar

from reconduit.core.crtsh_client import normalize_domain
from reconduit.core.models import HostResult, HttpResult, PortResult, ProbeEndpoint

MAX_INPUT_BYTES = 16 << 20
DEFAULT_PROCESS_TIMEOUT = 300.0
_Result = TypeVar("_Result", HostResult, PortResult, HttpResult)


class GoBridgeError(RuntimeError):
    """Kegagalan komunikasi atau eksekusi engine."""


class EngineNotFoundError(GoBridgeError):
    """Binary engine tidak ditemukan pada lokasi yang dipilih."""


class EngineExecutionError(GoBridgeError):
    def __init__(self, stage: str, returncode: int | None, stderr: str) -> None:
        self.stage = stage
        self.returncode = returncode
        self.stderr = stderr
        status = f"exit code {returncode}" if returncode is not None else "gagal dijalankan"
        detail = stderr.strip()[:2048] or "engine tidak memberikan diagnostik"
        super().__init__(f"Engine tahap {stage} ({status}): {detail}")


class EngineTimeoutError(GoBridgeError):
    def __init__(self, stage: str, timeout: float) -> None:
        self.stage = stage
        self.timeout = timeout
        super().__init__(f"Engine tahap {stage} melewati batas waktu proses {timeout:g} detik")


class EngineProtocolError(GoBridgeError):
    """Output engine tidak sesuai kontrak JSON atau versi."""


def _positive_int(value: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} harus berupa integer")
    if value <= 0:
        raise ValueError(f"{name} harus berupa integer positif")


def _positive_seconds(value: float, name: str) -> None:
    if type(value) not in (int, float):
        raise TypeError(f"{name} harus berupa angka positif dan finite")
    try:
        valid = math.isfinite(value) and value > 0
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError(f"{name} harus berupa angka positif dan finite")


def _duration(seconds: float) -> str:
    _positive_seconds(seconds, "timeout operasi")
    # Go menerima durasi integer dalam nanodetik, bukan notasi eksponen float.
    if seconds > ((1 << 63) - 1) / 1_000_000_000:
        raise ValueError("timeout operasi melebihi batas time.Duration Go")
    nanoseconds = round(seconds * 1_000_000_000)
    if not 1 <= nanoseconds <= (1 << 63) - 1:
        raise ValueError("timeout operasi harus antara 1 ns dan batas time.Duration Go")
    return f"{nanoseconds}ns"


def _strings(values: Sequence[str], name: str) -> list[str]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise TypeError(f"{name} harus berupa sequence string")
    result = list(values)
    if any(type(value) is not str for value in result):
        raise TypeError(f"setiap elemen {name} harus berupa string")
    return result


def _validate_ip(value: str) -> None:
    try:
        if "%" in value:
            raise ValueError("scope ID IPv6 tidak didukung engine")
        ip_address(value)
    except ValueError as exc:
        raise ValueError(f"IP literal tidak valid: {value!r}") from exc


class GoBridge:
    """Bridge sinkron; setiap method menjalankan proses engine yang terpisah.

    Prioritas binary: argumen constructor, RECONDUIT_ENGINE, resource paket.
    process_timeout membatasi total waktu subprocess; timeout pada method scan
    diteruskan ke Go sebagai batas waktu per lookup/koneksi/percobaan protokol.
    """

    def __init__(
        self,
        binary_path: str | os.PathLike[str] | None = None,
        *,
        process_timeout: float = DEFAULT_PROCESS_TIMEOUT,
    ) -> None:
        _positive_seconds(process_timeout, "process_timeout")
        self.process_timeout = process_timeout
        selected = binary_path if binary_path is not None else os.environ.get("RECONDUIT_ENGINE")
        if selected is not None and not os.fspath(selected).strip():
            raise ValueError("lokasi binary engine tidak boleh kosong")
        self.binary_path = Path(selected).expanduser().resolve() if selected is not None else None

    @contextmanager
    def _engine_path(self) -> Iterator[Path]:
        if self.binary_path is not None:
            yield self.binary_path
        else:
            name = "reconduit-engine.exe" if os.name == "nt" else "reconduit-engine"
            resource = files("reconduit").joinpath("bin", name)
            # Pertahankan resource sementara sampai subprocess selesai.
            with as_file(resource) as path:
                yield path

    def _execute(self, stage: str, flags: list[str], payload: object | None) -> str:
        try:
            serialized = (
                ""
                if payload is None
                else json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            )
            size = len(serialized.encode("utf-8"))
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ValueError(
                f"input tahap {stage} tidak dapat diserialisasi sebagai JSON UTF-8"
            ) from exc
        if size > MAX_INPUT_BYTES:
            raise ValueError(f"input tahap {stage} melebihi batas {MAX_INPUT_BYTES} byte")
        try:
            with self._engine_path() as binary:
                if not binary.is_file():
                    raise FileNotFoundError(f"binary tidak ditemukan: {binary}")
                result = subprocess.run(
                    [str(binary), stage, *flags],
                    input=serialized,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="strict",
                    timeout=self.process_timeout,
                    check=False,
                    shell=False,
                )
        except FileNotFoundError as exc:
            raise EngineNotFoundError(
                f"Binary engine tahap {stage} tidak ditemukan; build engine Go terlebih dahulu: {exc}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            # subprocess.run membunuh dan menunggu proses sebelum mengangkat error.
            raise EngineTimeoutError(stage, self.process_timeout) from exc
        except UnicodeError as exc:
            raise EngineProtocolError(
                f"Output engine tahap {stage} bukan UTF-8 yang valid"
            ) from exc
        except OSError as exc:
            raise EngineExecutionError(stage, None, str(exc)) from exc
        if result.returncode != 0:
            raise EngineExecutionError(stage, result.returncode, result.stderr)
        return result.stdout

    @staticmethod
    def _flags(
        concurrency: int | None, timeout: float | None, rate: int | None = None
    ) -> list[str]:
        flags: list[str] = []
        if concurrency is not None:
            _positive_int(concurrency, "concurrency")
            flags.extend(["--concurrency", str(concurrency)])
        if timeout is not None:
            flags.extend(["--timeout", _duration(timeout)])
        if rate is not None:
            _positive_int(rate, "rate")
            if rate > 1_000_000:
                raise ValueError("rate tidak boleh melebihi 1000000 operasi per detik")
            flags.extend(["--rate", str(rate)])
        return flags

    def _scan(
        self, stage: str, flags: list[str], payload: object, model: type[_Result]
    ) -> list[_Result]:
        stdout = self._execute(stage, flags, payload)
        try:
            data = json.loads(stdout)
        except (ValueError, TypeError, RecursionError) as exc:
            raise EngineProtocolError(f"Output engine tahap {stage} bukan JSON yang valid") from exc
        if not isinstance(data, list):
            raise EngineProtocolError(f"Output engine tahap {stage} harus berupa JSON array")
        results: list[_Result] = []
        for index, item in enumerate(data):
            try:
                results.append(model.from_dict(item))
            except (ValueError, TypeError) as exc:
                raise EngineProtocolError(
                    f"Output engine tahap {stage}, elemen {index}, tidak sesuai skema: {exc}"
                ) from exc
        return results

    def resolve(
        self,
        domains: Sequence[str],
        *,
        concurrency: int | None = None,
        timeout: float | None = None,
    ) -> list[HostResult]:
        return self._scan(
            "resolve", self._flags(concurrency, timeout), _strings(domains, "domains"), HostResult
        )

    def portscan(
        self,
        ips: Sequence[str],
        *,
        ports: Sequence[int] | None = None,
        concurrency: int | None = None,
        timeout: float | None = None,
        rate: int | None = None,
    ) -> list[PortResult]:
        addresses = _strings(ips, "ips")
        for address in addresses:
            _validate_ip(address)
        flags = self._flags(concurrency, timeout, rate)
        if ports is not None:
            if isinstance(ports, (str, bytes)) or not isinstance(ports, Sequence):
                raise TypeError("ports harus berupa sequence integer")
            for port in ports:
                _positive_int(port, "port")
                if port > 65535:
                    raise ValueError("port harus berada dalam rentang 1..65535")
            if ports:
                flags.extend(["--ports", ",".join(map(str, ports))])
        return self._scan("portscan", flags, addresses, PortResult)

    def httpprobe(
        self,
        endpoints: Sequence[ProbeEndpoint | PortResult],
        *,
        concurrency: int | None = None,
        timeout: float | None = None,
        rate: int | None = None,
        max_body_bytes: int | None = None,
        insecure_tls: bool = False,
    ) -> list[HttpResult]:
        if isinstance(endpoints, (str, bytes)) or not isinstance(endpoints, Sequence):
            raise TypeError("endpoints harus berupa sequence PortResult")
        payload: list[dict[str, str | int]] = []
        for endpoint in endpoints:
            if not isinstance(endpoint, (ProbeEndpoint, PortResult)):
                raise TypeError("setiap endpoint harus berupa ProbeEndpoint atau PortResult")
            _validate_ip(endpoint.ip)
            _positive_int(endpoint.port, "port")
            if endpoint.port > 65535:
                raise ValueError("port harus berada dalam rentang 1..65535")
            if (
                isinstance(endpoint, ProbeEndpoint)
                and endpoint.domain
                and normalize_domain(endpoint.domain) != endpoint.domain
            ):
                raise ValueError("domain probe harus berupa hostname DNS ternormalisasi")
            probe_endpoint = (
                endpoint
                if isinstance(endpoint, ProbeEndpoint)
                else ProbeEndpoint(endpoint.ip, endpoint.port)
            )
            payload.append(probe_endpoint.to_dict())
        flags = self._flags(concurrency, timeout, rate)
        if max_body_bytes is not None:
            _positive_int(max_body_bytes, "max_body_bytes")
            flags.extend(["--max-body-bytes", str(max_body_bytes)])
        if type(insecure_tls) is not bool:
            raise TypeError("insecure_tls harus berupa boolean")
        if insecure_tls:
            flags.append("--insecure-tls")
        return self._scan("httpprobe", flags, payload, HttpResult)

    def version(self) -> str:
        stdout = self._execute("version", [], None)
        parts = stdout.strip().split()
        if (
            len(stdout.strip().splitlines()) != 1
            or len(parts) != 2
            or parts[0] != "reconduit-engine"
        ):
            raise EngineProtocolError("Output versi harus berupa 'reconduit-engine <versi>'")
        return parts[1]
