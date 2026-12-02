"""Uji respons crt.sh tiruan; tidak ada permintaan HTTP sungguhan."""

import io
import json
from email.message import Message
from http.client import IncompleteRead
from unittest.mock import Mock
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import OpenerDirector

import pytest

from reconduit.core import crtsh_client
from reconduit.core.crtsh_client import (
    CrtshClient,
    CrtshHTTPError,
    CrtshProtocolError,
    CrtshRequestError,
    normalize_domain,
)
from reconduit.core.models import Subdomain


class Response(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200):
        super().__init__(body)
        self.status = status
        self.headers = Message()


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("Test crt.sh tidak boleh mengakses jaringan")

    monkeypatch.setattr(OpenerDirector, "open", fail)


@pytest.fixture
def opener():
    return Mock(spec=OpenerDirector)


def respond(opener, data):
    response = Response(json.dumps(data).encode("utf-8"))
    opener.open.return_value = response
    return response


def test_enumeration_normalizes_filters_and_deduplicates(opener):
    response = respond(
        opener,
        [
            {
                "name_value": "WWW.Example.Test\napi.example.test",
                "common_name": "Mail.example.test.",
            },
            {"name_value": "*.example.test\r\n*.api.example.test\nwww.example.test"},
            {"name_value": "badexample.test\nexample.test.evil.test\n*.other.test\n192.0.2.1"},
            {"name_value": "bad_name.example.test\n*.*.example.test\nhttps://api.example.test\n"},
        ],
    )
    client = CrtshClient(opener=opener, timeout=5)
    result = client.enumerate(" Example.TEST. ")
    assert result == [
        Subdomain(name)
        for name in ("api.example.test", "example.test", "mail.example.test", "www.example.test")
    ]
    opener.open.assert_called_once()
    request = opener.open.call_args.args[0]
    assert request.get_method() == "GET"
    assert urlsplit(request.full_url).scheme == "https"
    assert urlsplit(request.full_url).netloc == "crt.sh"
    assert parse_qs(urlsplit(request.full_url).query) == {
        "q": ["%.example.test"],
        "output": ["json"],
    }
    assert request.get_header("Accept") == "application/json"
    assert request.get_header("User-agent").startswith("reconduit/")
    assert opener.open.call_args.kwargs == {"timeout": 5}
    assert response.closed


def test_idna_target_and_candidates(opener):
    respond(
        opener,
        [{"name_value": "www.bücher.example\nWWW.XN--BCHER-KVA.EXAMPLE.\nbücher.example.evil"}],
    )
    result = CrtshClient(opener=opener).enumerate("BÜCHER.example")
    assert result == [Subdomain("www.xn--bcher-kva.example")]
    request = opener.open.call_args.args[0]
    assert parse_qs(urlsplit(request.full_url).query)["q"] == ["%.xn--bcher-kva.example"]


@pytest.mark.parametrize(
    "data",
    [
        [],
        [{"name_value": "unrelated.test"}],
        [{"name_value": ""}],
        [{"name_value": "example.test", "common_name": None}],
    ],
)
def test_empty_and_optional_common_name(opener, data):
    respond(opener, data)
    result = CrtshClient(opener=opener).enumerate("example.test")
    assert result == (
        [Subdomain("example.test")] if data and data[0]["name_value"] == "example.test" else []
    )


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>maintenance</html>",
        b"[] []",
        b"null",
        b"{}",
        b"[null]",
        b"[{}]",
        b'[ {"name_value":null} ]',
        b'[{"name_value":123}]',
        b'[{"name_value":"x.test","common_name":3}]',
        b'[{"name_value":"\xff"}]',
    ],
)
def test_protocol_errors(opener, body):
    response = Response(body)
    opener.open.return_value = response
    with pytest.raises(CrtshProtocolError):
        CrtshClient(opener=opener).enumerate("example.test")
    assert response.closed


def test_response_size_is_bounded(opener):
    response = Response(b" " * 1024)
    response.read = Mock(wraps=response.read)
    opener.open.return_value = response
    with pytest.raises(CrtshProtocolError, match="batas 32 byte"):
        CrtshClient(opener=opener, max_response_bytes=32).enumerate("example.test")
    response.read.assert_called_once_with(33)
    assert response.closed


def test_http_error_keeps_retry_after_and_closes_response(opener):
    headers = Message()
    headers["Retry-After"] = "60"
    body = io.BytesIO(b"rate limited")
    error = HTTPError("https://crt.sh/", 429, "Too Many Requests", headers, body)
    opener.open.side_effect = error
    with pytest.raises(CrtshHTTPError, match="429") as info:
        CrtshClient(opener=opener, max_retries=0).enumerate("example.test")
    assert info.value.status_code == 429
    assert info.value.retry_after == "60"
    assert info.value.__cause__ is error
    assert body.closed
    opener.open.assert_called_once()


@pytest.mark.parametrize("status", [302, 503])
def test_non_200_response_is_not_empty_success(opener, status):
    response = Response(b"[]", status)
    opener.open.return_value = response
    with pytest.raises(CrtshHTTPError) as info:
        CrtshClient(opener=opener, max_retries=0).enumerate("example.test")
    assert info.value.status_code == status
    assert response.closed
    opener.open.assert_called_once()


@pytest.mark.parametrize(
    "error",
    [
        URLError("DNS failure"),
        TimeoutError("timed out"),
        OSError("reset"),
        IncompleteRead(b"partial", 20),
    ],
)
def test_request_errors_are_wrapped_without_retry(opener, error):
    opener.open.side_effect = error
    with pytest.raises(CrtshRequestError) as info:
        CrtshClient(opener=opener, max_retries=0).enumerate("example.test")
    assert info.value.__cause__ is error
    opener.open.assert_called_once()


def test_body_read_error_closes_response(opener):
    response = Response(b"")
    response.read = Mock(side_effect=IncompleteRead(b"partial", 10))
    opener.open.return_value = response
    with pytest.raises(CrtshRequestError):
        CrtshClient(opener=opener, max_retries=0).enumerate("example.test")
    assert response.closed


def test_retries_rate_limit_and_obeys_retry_after(opener):
    headers = Message()
    headers["Retry-After"] = "2"
    error_body = io.BytesIO(b"rate limited")
    error = HTTPError("https://crt.sh/", 429, "Too Many Requests", headers, error_body)
    response = respond(opener, [{"name_value": "www.example.test"}])
    opener.open.side_effect = [error, response]
    delays = []

    result = CrtshClient(opener=opener, sleeper=delays.append).enumerate("example.test")

    assert result == [Subdomain("www.example.test")]
    assert delays == [2.0]
    assert opener.open.call_count == 2
    assert error_body.closed and response.closed


def test_retries_server_error_and_obeys_response_retry_after(opener):
    temporary = Response(b"maintenance", 503)
    temporary.headers["Retry-After"] = "0"
    response = respond(opener, [])
    opener.open.side_effect = [temporary, response]
    delays = []

    result = CrtshClient(opener=opener, sleeper=delays.append).enumerate("example.test")

    assert result == []
    assert delays == [0.0]
    assert opener.open.call_count == 2
    assert temporary.closed and response.closed


def test_retries_transient_network_errors_with_bounded_backoff(opener):
    response = respond(opener, [])
    opener.open.side_effect = [URLError("temporary DNS failure"), OSError("reset"), response]
    delays = []

    result = CrtshClient(opener=opener, sleeper=delays.append).enumerate("example.test")

    assert result == []
    assert delays == [0.5, 1.0]
    assert opener.open.call_count == 3


def test_retry_constructs_a_fresh_https_request_each_time(opener):
    temporary = Response(b"maintenance", 503)
    response = respond(opener, [])
    opener.open.side_effect = [temporary, response]
    delays = []

    CrtshClient(opener=opener, sleeper=delays.append).enumerate("example.test")

    requests = [call.args[0] for call in opener.open.call_args_list]
    assert len(requests) == 2 and requests[0] is not requests[1]
    assert all(request.full_url.startswith("https://crt.sh/") for request in requests)
    assert delays == [0.5]


def test_retry_after_larger_than_wait_bound_is_not_retried(opener):
    headers = Message()
    headers["Retry-After"] = "11"
    body = io.BytesIO(b"rate limited")
    error = HTTPError("https://crt.sh/", 429, "Too Many Requests", headers, body)
    opener.open.side_effect = error
    delays = []

    with pytest.raises(CrtshHTTPError) as info:
        CrtshClient(opener=opener, sleeper=delays.append, max_retry_wait=10).enumerate(
            "example.test"
        )

    assert info.value.status_code == 429
    assert opener.open.call_count == 1
    assert delays == []
    assert body.closed


def test_retry_after_http_date_is_parsed(opener):
    headers = Message()
    headers["Retry-After"] = "Thu, 01 Jan 1970 00:00:00 GMT"
    body = io.BytesIO(b"rate limited")
    error = HTTPError("https://crt.sh/", 429, "Too Many Requests", headers, body)
    response = respond(opener, [])
    opener.open.side_effect = [error, response]
    delays = []

    result = CrtshClient(opener=opener, sleeper=delays.append).enumerate("example.test")

    assert result == []
    assert delays == [0.0]
    assert opener.open.call_count == 2


def test_default_opener_disables_redirects(monkeypatch, opener):
    factory = Mock(return_value=opener)
    monkeypatch.setattr(crtsh_client, "build_opener", factory)
    CrtshClient()
    handler = factory.call_args.args[0]
    assert isinstance(handler, crtsh_client._NoRedirect)
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://other.test") is None


@pytest.mark.parametrize(
    "domain",
    [
        None,
        42,
        "",
        " ",
        "https://example.test",
        "example.test:443",
        "*.example.test",
        "a..example.test",
        "example.test..",
        "bad_name.test",
        "-bad.test",
        "bad-.test",
        "127.0.0.1",
        "::1",
        "x@other.test",
        "a" * 64 + ".test",
    ],
)
def test_bad_target_never_requests(opener, domain):
    with pytest.raises((ValueError, TypeError)):
        CrtshClient(opener=opener).enumerate(domain)
    opener.open.assert_not_called()


@pytest.mark.parametrize(
    "options",
    [
        {"timeout": 0},
        {"timeout": -1},
        {"timeout": True},
        {"timeout": "3"},
        {"timeout": float("inf")},
        {"timeout": float("nan")},
        {"timeout": 10**1000},
        {"max_response_bytes": 0},
        {"max_response_bytes": True},
        {"max_retries": -1},
        {"max_retries": 6},
        {"max_retries": True},
        {"max_retries": 1.5},
        {"retry_backoff": float("nan")},
        {"max_retry_wait": 0},
        {"sleeper": 1},
    ],
)
def test_invalid_client_configuration(options):
    with pytest.raises((ValueError, TypeError)):
        CrtshClient(**options)


def test_normalize_dns_name_allows_local_hostname_and_rejects_oversize():
    assert normalize_domain(" LOCALHOST. ") == "localhost"
    with pytest.raises(ValueError):
        normalize_domain(".".join(["x" * 63] * 4))
