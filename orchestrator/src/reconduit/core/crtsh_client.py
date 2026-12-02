"""Enumerasi pasif crt.sh dengan normalisasi dan pembatasan nama ke target."""

import json
import math
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from ipaddress import ip_address
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener

from reconduit import __version__
from reconduit.core.models import Subdomain

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 16 << 20
DEFAULT_MAX_RETRIES = 2
MAX_RETRIES_LIMIT = 5
DEFAULT_RETRY_BACKOFF = 0.5
DEFAULT_MAX_RETRY_WAIT = 10.0
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class CrtshError(RuntimeError):
    """Kegagalan enumerasi crt.sh; tidak boleh diperlakukan sebagai hasil kosong."""


class CrtshRequestError(CrtshError):
    """Koneksi, TLS, atau pembacaan respons gagal."""


class CrtshHTTPError(CrtshError):
    def __init__(self, status_code: int, retry_after: str | None = None) -> None:
        self.status_code = status_code
        self.retry_after = retry_after
        detail = f"; Retry-After: {retry_after}" if retry_after else ""
        super().__init__(f"crt.sh merespons HTTP {status_code}{detail}")


class CrtshProtocolError(CrtshError):
    """Respons crt.sh bukan JSON array yang dapat diproses."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_domain(value: str) -> str:
    """Normalisasi hostname DNS memakai codec IDNA bawaan, tanpa memperluas scope."""
    if type(value) is not str:
        raise TypeError("domain harus berupa string")
    raw = value.strip().removesuffix(".")
    try:
        domain = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("domain tidak dapat dikonversi menjadi hostname IDNA") from exc
    if not domain or len(domain) > 253 or any(not _LABEL.fullmatch(p) for p in domain.split(".")):
        raise ValueError("domain harus berupa hostname DNS, tanpa URL, wildcard, atau port")
    try:
        ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("target harus berupa nama domain, bukan IP literal")


def in_scope(name: str, target: str) -> bool:
    """Argumen harus sudah dinormalisasi; cocokkan apex atau batas label DNS."""
    return name == target or name.endswith("." + target)


class CrtshClient:
    """Enumerasi crt.sh dengan retry terbatas untuk kegagalan sementara.

    Timeout adalah timeout I/O urllib, bukan deadline total respons. Opener dapat
    diinjeksi untuk pengujian; default-nya tetap memverifikasi sertifikat HTTPS.
    Retry hanya dilakukan untuk kegagalan request, HTTP 429, dan HTTP 5xx.
    """

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_backoff: float = DEFAULT_RETRY_BACKOFF,
        max_retry_wait: float = DEFAULT_MAX_RETRY_WAIT,
        opener: OpenerDirector | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        if type(timeout) not in (int, float):
            raise TypeError("timeout crt.sh harus berupa angka")
        try:
            valid_timeout = math.isfinite(timeout) and timeout > 0
        except OverflowError:
            valid_timeout = False
        if not valid_timeout:
            raise ValueError("timeout crt.sh harus positif dan finite")
        if type(max_response_bytes) is not int:
            raise TypeError("max_response_bytes harus berupa integer")
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes harus positif")
        if type(max_retries) is not int:
            raise TypeError("max_retries harus berupa integer")
        if not 0 <= max_retries <= MAX_RETRIES_LIMIT:
            raise ValueError(f"max_retries harus berada dalam rentang 0..{MAX_RETRIES_LIMIT}")
        for name, value in (("retry_backoff", retry_backoff), ("max_retry_wait", max_retry_wait)):
            if type(value) not in (int, float):
                raise TypeError(f"{name} harus berupa angka")
            try:
                valid = math.isfinite(value) and value >= 0
            except OverflowError:
                valid = False
            if not valid:
                raise ValueError(f"{name} harus non-negatif dan finite")
            if name == "max_retry_wait" and value == 0:
                raise ValueError("max_retry_wait harus positif dan finite")
        if sleeper is not None and not callable(sleeper):
            raise TypeError("sleeper harus callable atau None")
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.max_retries = max_retries
        self.retry_backoff = float(retry_backoff)
        self.max_retry_wait = float(max_retry_wait)
        self._opener = opener if opener is not None else build_opener(_NoRedirect())
        self._sleep = sleeper if sleeper is not None else time.sleep

    def enumerate(self, domain: str) -> list[Subdomain]:
        target = normalize_domain(domain)
        query = urlencode({"q": f"%.{target}", "output": "json"})
        request = Request(
            f"https://crt.sh/?{query}",
            headers={"Accept": "application/json", "User-Agent": f"reconduit/{__version__}"},
            method="GET",
        )
        body = self._read_response(request)
        if len(body) > self.max_response_bytes:
            raise CrtshProtocolError(
                f"Respons crt.sh melebihi batas {self.max_response_bytes} byte"
            )
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise CrtshProtocolError("Respons crt.sh bukan JSON UTF-8 yang valid") from exc
        if not isinstance(data, list):
            raise CrtshProtocolError("Respons crt.sh harus berupa JSON array")
        names: set[str] = set()
        for index, record in enumerate(data):
            if not isinstance(record, dict) or type(record.get("name_value")) is not str:
                raise CrtshProtocolError(
                    f"Record crt.sh {index} membutuhkan field name_value string"
                )
            common_name = record.get("common_name")
            if common_name is not None and type(common_name) is not str:
                raise CrtshProtocolError(f"Record crt.sh {index} memiliki common_name tidak valid")
            for field in (record["name_value"], common_name or ""):
                for raw in field.splitlines():
                    candidate = raw.strip().removeprefix("*.")
                    try:
                        name = normalize_domain(candidate)
                    except (TypeError, ValueError):
                        continue  # SAN dapat berisi IP, wildcard, atau identitas non-DNS.
                    if in_scope(name, target):
                        names.add(name)
        return [Subdomain(name) for name in sorted(names)]

    def _read_response(self, request: Request) -> bytes:
        # urllib's proxy handler mutates Request while preparing CONNECT. Build
        # a fresh request per retry so an HTTPS request cannot become HTTP on
        # a later attempt.
        url = request.full_url
        headers = dict(request.header_items())
        method = request.get_method()
        for retry_index in range(self.max_retries + 1):
            try:
                attempt = Request(url, headers=headers, method=method)
                return self._read_once(attempt)
            except CrtshHTTPError as exc:
                retryable = exc.status_code == 429 or 500 <= exc.status_code <= 599
                if not retryable or retry_index >= self.max_retries:
                    raise
                delay = self._retry_after_delay(exc.retry_after, retry_index)
                if delay is None:
                    raise
            except CrtshRequestError:
                if retry_index >= self.max_retries:
                    raise
                delay = min(self.retry_backoff * (2**retry_index), self.max_retry_wait)
            self._sleep(delay)
        raise AssertionError("unreachable")

    def _read_once(self, request: Request) -> bytes:
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise CrtshHTTPError(response.status, response.headers.get("Retry-After"))
                return response.read(self.max_response_bytes + 1)
        except HTTPError as exc:
            retry_after = exc.headers.get("Retry-After") if exc.headers is not None else None
            exc.close()
            raise CrtshHTTPError(exc.code, retry_after) from exc
        except (URLError, OSError, HTTPException) as exc:
            raise CrtshRequestError(f"Permintaan crt.sh gagal: {exc}") from exc

    def _retry_after_delay(self, value: str | None, retry_index: int) -> float | None:
        fallback = min(self.retry_backoff * (2**retry_index), self.max_retry_wait)
        if not value:
            return fallback
        try:
            delay = float(value)
            if not math.isfinite(delay):
                raise ValueError
        except ValueError:
            try:
                retry_at = parsedate_to_datetime(value)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=UTC)
                delay = max(0.0, (retry_at - datetime.now(UTC)).total_seconds())
            except (TypeError, ValueError, OverflowError):
                return fallback
        if delay < 0:
            delay = 0.0
        # Do not retry before the server's requested time if it exceeds our
        # bounded wait. The original HTTP error is returned to the caller.
        if delay > self.max_retry_wait:
            return None
        return delay
