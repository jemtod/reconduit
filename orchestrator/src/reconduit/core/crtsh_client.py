"""Enumerasi pasif crt.sh dengan normalisasi dan pembatasan nama ke target."""

import json
import math
import re
from http.client import HTTPException
from ipaddress import ip_address
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, OpenerDirector, Request, build_opener

from reconduit import __version__
from reconduit.core.models import Subdomain

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 16 << 20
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
        super().__init__(f"crt.sh merespons HTTP {status_code}{detail}; tidak ada retry otomatis")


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
    """Satu GET HTTPS per enumerasi, tanpa redirect atau retry otomatis.

    Timeout adalah timeout I/O urllib, bukan deadline total respons. Opener dapat
    diinjeksi untuk pengujian; default-nya tetap memverifikasi sertifikat HTTPS.
    """

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        opener: OpenerDirector | None = None,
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
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self._opener = opener if opener is not None else build_opener(_NoRedirect())

    def enumerate(self, domain: str) -> list[Subdomain]:
        target = normalize_domain(domain)
        query = urlencode({"q": f"%.{target}", "output": "json"})
        request = Request(
            f"https://crt.sh/?{query}",
            headers={"Accept": "application/json", "User-Agent": f"reconduit/{__version__}"},
            method="GET",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise CrtshHTTPError(response.status, response.headers.get("Retry-After"))
                body = response.read(self.max_response_bytes + 1)
        except HTTPError as exc:
            retry_after = exc.headers.get("Retry-After") if exc.headers is not None else None
            exc.close()
            raise CrtshHTTPError(exc.code, retry_after) from exc
        except (URLError, OSError, HTTPException) as exc:
            raise CrtshRequestError(f"Permintaan crt.sh gagal: {exc}") from exc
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
