"""Fixture HTTPS CT lokal dan target loopback; tidak mengubah kode produksi."""

import io
import json
import os
import shutil
import socketserver
import ssl
import subprocess
import sys
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from threading import Lock, Thread
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

import reconduit


@pytest.fixture(scope="session")
def certificates(tmp_path_factory):
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.fail("Test integrasi memerlukan openssl untuk sertifikat TLS sementara")
    directory = tmp_path_factory.mktemp("integration-ca")
    ca, ca_key = directory / "ca.pem", directory / "ca.key"
    cert, key, csr = directory / "server.pem", directory / "server.key", directory / "server.csr"
    extensions = directory / "server.ext"
    extensions.write_text(
        "subjectAltName=DNS:crt.sh,DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",
        encoding="ascii",
    )
    commands = [
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=reconduit integration CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca),
        ],
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=crt.sh",
            "-keyout",
            str(key),
            "-out",
            str(csr),
        ],
        [
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(ca),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            str(extensions),
            "-out",
            str(cert),
        ],
    ]
    for command in commands:
        completed = subprocess.run(
            [openssl, *command], capture_output=True, text=True, timeout=30, check=False
        )
        assert completed.returncode == 0, completed.stderr
    empty_ca_dir = directory / "empty-ca"
    empty_ca_dir.mkdir()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return SimpleNamespace(ca=ca, ca_dir=empty_ca_dir, context=context)


@contextmanager
def running(server):
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=6)
        assert not thread.is_alive(), "Server fixture tidak berhenti"


class TargetServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, context=None):
        self.context = context
        self.connections = 0
        self.requests = []
        self.lock = Lock()
        super().__init__(("127.0.0.1", 0), TargetHandler)

    def get_request(self):
        connection, address = super().get_request()
        with self.lock:
            self.connections += 1
        connection.settimeout(5)
        try:
            if self.context is not None:
                connection = self.context.wrap_socket(connection, server_side=True)
            return connection, address
        except OSError:
            connection.close()
            raise


class TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "reconduit-integration"

    def do_GET(self):
        with self.server.lock:
            self.server.requests.append(self.path)
        title = "HTTPS lokal" if self.server.context else "HTTP lokal"
        body = f"<title>{title}</title>".encode()
        self.send_response(202 if self.server.context else 201)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def read_headers(stream: io.BufferedReader) -> bytes:
    data = bytearray()
    for _ in range(64):
        line = stream.readline(8193)
        if not line or len(line) > 8192 or len(data) + len(line) > 16384:
            raise ValueError("Header fixture tidak valid/terlalu besar")
        data.extend(line)
        if line in (b"\r\n", b"\n"):
            return bytes(data)
    raise ValueError("Terlalu banyak header fixture")


class CTProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, context):
        self.context = context
        self.status = 200
        self.queries = []
        self.errors = []
        self.lock = Lock()
        super().__init__(("127.0.0.1", 0), CTHandler)


class CTHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(5)
            with self.request.makefile("rb") as stream:
                connect = read_headers(stream).splitlines()[0].decode("ascii").split()
            if connect[:2] != ["CONNECT", "crt.sh:443"]:
                raise ValueError(f"CONNECT di luar fixture: {connect!r}")
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            with (
                self.server.context.wrap_socket(self.request, server_side=True) as secure,
                secure.makefile("rb") as stream,
            ):
                request = read_headers(stream).splitlines()[0].decode("ascii").split()
                if not request or request[0] != "GET":
                    raise ValueError("Fixture CT hanya menerima GET")
                query = parse_qs(urlsplit(request[1]).query)
                if query != {"q": ["%.localhost"], "output": ["json"]}:
                    raise ValueError(f"Query CT tidak sesuai fixture: {query!r}")
                with self.server.lock:
                    self.server.queries.append(query)
                    status = self.server.status
                body = json.dumps(
                    [
                        {
                            "name_value": "localhost\n*.localhost\noutside.test",
                            "common_name": "localhost",
                        }
                    ]
                ).encode("utf-8")
                header = f"HTTP/1.1 {status} {'OK' if status == 200 else 'Service Unavailable'}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                )
                secure.sendall(header + body)
        except (OSError, ValueError) as exc:
            with self.server.lock:
                self.server.errors.append(repr(exc))


@pytest.fixture
def local_runtime(certificates):
    executable = Path(sys.executable).with_name("reconduit.exe" if os.name == "nt" else "reconduit")
    if not executable.is_file():
        pytest.fail("Install entry point dahulu: python -m pip install -e './orchestrator[dev]'")
    engine = (
        Path(reconduit.__file__).parent
        / "bin"
        / ("reconduit-engine.exe" if os.name == "nt" else "reconduit-engine")
    )
    if not engine.is_file():
        pytest.fail("Binary Go belum dibangun; jalankan make build sebelum test integrasi")
    preflight = subprocess.run(
        [str(engine), "resolve", "--timeout", "1s"],
        input='["localhost"]',
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert preflight.returncode == 0, preflight.stderr
    hosts = json.loads(preflight.stdout)
    assert hosts and all(h["resolved"] and IPv4Address(h["ip"]).is_loopback for h in hosts), hosts
    with (
        running(TargetServer()) as plain,
        running(TargetServer(certificates.context)) as tls,
        running(CTProxy(certificates.context)) as proxy,
    ):
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.lower().endswith("_proxy") and key not in {"RECONDUIT_ENGINE", "PYTHONPATH"}
        }
        proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
        environment.update(
            HTTPS_PROXY=proxy_url,
            https_proxy=proxy_url,
            HTTP_PROXY=proxy_url,
            http_proxy=proxy_url,
            NO_PROXY="",
            no_proxy="",
            SSL_CERT_FILE=str(certificates.ca),
            SSL_CERT_DIR=str(certificates.ca_dir),
        )

        def run(*arguments, extra_env=None):
            return subprocess.run(
                [str(executable), *map(str, arguments)],
                env={**environment, **(extra_env or {})},
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=30,
                check=False,
            )

        yield SimpleNamespace(
            run=run,
            engine=engine,
            plain=plain,
            tls=tls,
            proxy=proxy,
            ports=f"{plain.server_port},{tls.server_port}",
        )
        assert not proxy.errors, proxy.errors
