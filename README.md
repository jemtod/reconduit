# reconduit

A reconnaissance scanner for a single target domain, with a Go scanning engine
and Python orchestration. The `reconduit` command runs passive Certificate
Transparency enumeration through crt.sh, IPv4 DNS resolution, TCP connect scans,
and HTTP/HTTPS probes, then produces JSON, CSV, and terminal reports.

Current version: `0.1.0`. Build from source; precompiled releases are planned.

## Authorized use

Use this tool only within the official scope of an authorized bug bounty program,
for research on your own domains, or for a pentest with written permission.
Certificate Transparency entries and DNS records do not grant authorization to
scan an asset. Check shared IP addresses and third-party infrastructure against
the program's rules before scanning.

crt.sh enumeration is passive with respect to the target. DNS lookups, TCP
connections, and HTTP GET requests are active operations. reconduit sends no
exploit payloads, performs no raw SYN scans, and does not require root. Default
concurrency is bounded, but it is not a connections-per-second rate limit.
Increase concurrency only when the scope and target capacity allow it.

## Architecture

Go handles network I/O using goroutines, a DNS worker pool, and semaphores that
limit concurrent connections. Python launches a separate, stateless Go process
for each stage, validates its JSON output, joins asset relationships, and formats
reports. This combines native Go concurrency with Python's scripting and
reporting tools without a daemon or cross-language bindings.

```mermaid
flowchart TD
    CLI[Python CLI: reconduit scan] --> CT[crt.sh: passive candidates]
    CT --> Names[Normalize, scope-filter, deduplicate, seed apex]
    Names --> DNS[Go: resolve IPv4]
    DNS --> IP[Unique resolved IP addresses]
    IP --> TCP[Go: TCP connect scan]
    TCP --> Open[Open endpoints]
    Open --> HTTP[Go: HTTP/HTTPS probe]
    HTTP --> Report[Python: join domains, IPs, ports, HTTP]
    Report --> JSON[JSON]
    Report --> CSV[CSV]
    Report --> Terminal[Rich terminal summary]
    DNS -->|skip-portscan| Report
```

```text
reconduit/
├── engine/
│   ├── go.mod
│   ├── main.go                  # Subcommands and JSON stdin/stdout
│   ├── main_test.go
│   ├── internal/types.go        # Shared JSON contract
│   ├── resolver/                # Concurrent IPv4 DNS lookups and tests
│   ├── portscan/                # TCP connect scanning and tests
│   └── httpprobe/               # HTTP/TLS probing and tests
├── orchestrator/
│   ├── pyproject.toml
│   ├── LICENSE                  # License included in Python distributions
│   ├── src/reconduit/
│   │   ├── cli.py
│   │   ├── __main__.py
│   │   ├── pipeline.py
│   │   ├── bin/                 # Engine produced by make build
│   │   ├── core/                # crtsh_client, go_bridge, models
│   │   └── report/              # JSON, CSV, terminal, and atomic file writes
│   └── tests/                   # Mocked unit tests and local integration tests
├── Makefile
├── .golangci.yml
├── .github/workflows/ci.yml
├── LICENSE
└── README.md
```

## Install from source

Requirements: **Go 1.22+**, **Python 3.11+**, GNU Make, and access to download
Python dependencies. Linux is the currently tested platform. Integration tests
also require OpenSSL; the Go race detector requires CGO and a C toolchain.

```bash
git clone https://github.com/jemtod/reconduit.git
cd reconduit
make build
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e './orchestrator[dev]'
reconduit version
reconduit --help
```

For runtime use only, run `pip install -e orchestrator/` without the `dev` extra.
`make build` places the engine at
`orchestrator/src/reconduit/bin/reconduit-engine`, where Python finds it as a
package resource. The build uses `-trimpath -buildvcs=false` and works without
Git metadata. To compile without Make:

```bash
mkdir -p orchestrator/src/reconduit/bin
go -C engine build -trimpath -buildvcs=false -o ../orchestrator/src/reconduit/bin/reconduit-engine .
```

If the default Go cache is not writable:

```bash
GOCACHE=/tmp/reconduit-go-cache make build
```

`python -m reconduit` provides the same CLI. Rebuild with `make build` after
changing Go source; an editable Python installation does not compile the engine.

## Usage

The following commands use `example.com` to illustrate syntax. Replace it with a
domain you own or are explicitly authorized to test; these examples do not grant
permission to scan that domain.

```bash
reconduit scan example.com -o results.json
reconduit scan example.com --ports 80,443,8080 --concurrency 50 -o results.json
reconduit scan example.com --skip-portscan -o dns.json
reconduit scan example.com -o results.csv
reconduit scan example.com --format csv -o -

reconduit report results.json
reconduit report results.json --format csv -o results.csv
reconduit report results.json --format json -o formatted.json
reconduit report results.json --format csv > results.csv
reconduit version
```

Without `-o`, scans save `results/<domain>.json`; `--format csv` changes the
default to `results/<domain>.csv`. If `--format` is omitted, a `.csv` destination
selects CSV and other extensions select JSON. An explicit format overrides the
extension. Parent directories are created as needed. Existing destination files
are replaced atomically after the complete report is written to a temporary file.

`--skip-portscan` stops after CT enumeration and DNS resolution, skipping both TCP
scanning and HTTP probing. It is not a fully passive mode. The apex target is
always included, even when CT returns no candidates. CT names are normalized to
lowercase/IDNA, wildcard prefixes are removed, multiline SAN entries are split,
and names outside the apex or `.target` suffix boundary are discarded. Shared
IPs are scanned once. CT or engine failures stop the pipeline instead of producing
a successful partial report.

| Additional scan flag | Purpose |
| --- | --- |
| `--engine /path/reconduit-engine` | Select a custom Go engine binary |
| `--process-timeout 600` | Total timeout per Go subprocess in seconds; default 300 |
| `--insecure-tls` | Explicitly disable certificate verification; verification is enabled by default |
| `--concurrency N` | Override concurrency across Go stages; omitted uses each stage's default |

Rich status messages go to stderr. For file output, a terminal summary of up to
20 rows goes to stdout. With `-o -`, stdout contains only JSON/CSV and the summary
moves to stderr. Target text is displayed literally without Rich markup or
terminal control characters. Long titles may be truncated in the summary; use
the report for the full collected values. CLI messages currently use Indonesian.

`report` reads an existing supported JSON report without contacting CT or running
the engine. Its default format is `terminal`; JSON/CSV without `-o` goes to stdout.
Terminal format does not accept an output file. Conversion cannot overwrite its
source file.

## Scan defaults and limitations

| Stage | Concurrency | Timeout | Behavior |
| --- | --- | --- | --- |
| crt.sh | One GET | 30 seconds per I/O operation | 16 MiB body limit, no automatic retries or redirects |
| DNS | 20 workers | 3 seconds per lookup | A records/IPv4 only, system resolver |
| TCP | 20 connections | 750 ms per connection | Connect and close without sending a payload |
| HTTP | 10 endpoints | 3 seconds per protocol attempt | GET root, HTTPS first, HTTP fallback |

Default ports:
`21,22,25,53,80,110,139,143,443,445,587,993,995,3306,3389,5432,6379,8000,8080,8443`.
Custom ports are comma-separated integers in `1..65535`, not ranges such as `80-90`.

- A resolved IPv4 address is not proof that a host is live. Failed or timed-out
  lookups are unresolved; multiple A records produce multiple host results.
- `open: false` can mean connection refusal, timeout, or another network failure.
  Closed and filtered ports are not distinguished.
- HTTP redirects are not followed, to avoid leaving the target. IP probes ignore
  proxy environment variables; the crt.sh client uses normal urllib behavior.
- HTTPS timeouts and certificate verification failures do not trigger an HTTP
  downgrade. Self-signed or mismatched certificates may cause an endpoint to be
  omitted unless `--insecure-tls` is selected. At most one HTTP result is returned
  per endpoint.
- HTTP uses IP literals. Domain-based virtual hosts, Host headers, and SNI are
  not supported yet, so responses may differ from requests using the domain name.
- HTTP bodies are limited to 1 MiB, headers to 64 KiB, and titles to 512 Unicode
  characters. Title extraction uses a best-effort regular expression rather than
  a full HTML parser. Scripts, unusual HTML, or non-UTF-8 encodings can produce
  inaccurate titles. Status and headers remain available if body reading fails
  after a response is received.
- The crt.sh timeout is an I/O timeout, not a total deadline for a slow response.
  CT enumeration is not guaranteed to be complete or continuously available.
- Domain validation checks DNS syntax and label boundaries, not the Public Suffix
  List, asset ownership, or authorization. The Go TCP/HTTP packages accept IPv6,
  but the main pipeline uses IPv4 DNS results. Windows is not verified.

## Go and Python contract

Go field definitions live in [types.go](engine/internal/types.go), mirrored by
Python dataclasses in [models.py](orchestrator/src/reconduit/core/models.py).
Each engine invocation runs one stage and exits. Python writes exactly one UTF-8
JSON array to stdin, closes stdin, reads stdout, and checks the exit code. There
is no daemon or persistent state. Settings are flags, not a JSON wrapper. Input
is limited to 16 MiB. Empty arrays produce `[]`, never `null`.

| Subcommand | stdin | stdout |
| --- | --- | --- |
| `resolve` | `["example.com"]` | `[{"domain":"example.com","ip":"192.0.2.1","resolved":true}]` |
| `portscan` | `["192.0.2.1"]` | `[{"ip":"192.0.2.1","port":443,"open":true}]` |
| `httpprobe` | `[{"ip":"192.0.2.1","port":443}]` | `[{"url":"https://192.0.2.1:443","status_code":200,"title":"Example","server_header":"fixture"}]` |

These addresses and responses illustrate the schema; they are not scan results.

| Model | Fields |
| --- | --- |
| `Subdomain` | `domain: str` |
| `HostResult` | `domain: str`, `ip: str`, `resolved: bool` |
| `PortResult` | `ip: str`, `port: int`, `open: bool` |
| `HttpResult` | `url: str`, `status_code: int`, `title: str`, `server_header: str` |

`Subdomain` is used by Python enumeration; resolver input is an array of strings.
Failed lookups use `ip: ""` and `resolved: false`. Titles and server headers may
be empty. Failed probes produce no item.

Probe input accepts and ignores an optional `open` field: callers must filter to
open ports first. Go results always include `open`. Python rejects missing or
extra result fields and does not silently coerce types, including booleans used
as integers. Resolver output follows input domain order, with unique IPv4 addresses
sorted within each domain. Scanner IP/port duplicates and probe endpoint
duplicates are removed, retaining first occurrence order.

The engine rejects `null`, null object fields, wrong types, unknown fields, and
trailing input after the array. Diagnostics and help go to stderr; stdout is
reserved for results. The `version` command is an exception: it prints
`reconduit-engine 0.1.0` without reading stdin.

```bash
ENGINE=./orchestrator/src/reconduit/bin/reconduit-engine
printf '["127.0.0.1"]\n' | "$ENGINE" resolve --workers 2 --timeout 1s
printf '[]\n' | "$ENGINE" portscan --ports 80,443 --concurrency 2
printf '[]\n' | "$ENGINE" httpprobe --timeout 2s --max-body-bytes 1048576
"$ENGINE" version
"$ENGINE" httpprobe --help
```

Resolver flags include `--workers`/`--concurrency`; scanner and probe use
`--concurrency`. All stages accept `--timeout` in Go duration syntax (`750ms`,
`3s`). Probe also accepts `--max-body-bytes` and `--insecure-tls`. CLI values must
be positive. The Go package APIs use defaults for zero-valued configuration and
reject negative values.

Binary selection order is the explicit `binary_path`, `RECONDUIT_ENGINE`, then
the package resource `reconduit/bin/reconduit-engine`. Failure at the selected
location does not silently fall back. Subprocesses use an argument list with
`shell=False`, explicit UTF-8, and a total process timeout.

| Python exception | Condition |
| --- | --- |
| `EngineNotFoundError` | Selected binary/resource is missing |
| `EngineExecutionError` | OS execution error or nonzero exit; retains stage, returncode, stderr |
| `EngineTimeoutError` | Total subprocess timeout; process is killed and waited for |
| `EngineProtocolError` | Output violates UTF-8, JSON, schema, or version format |

All inherit from `GoBridgeError`. CT errors inherit from `CrtshError`:
`CrtshRequestError`, `CrtshHTTPError` (status and Retry-After), and
`CrtshProtocolError`. Invalid local argument types raise `TypeError`; invalid
values raise `ValueError`. Individual lookup or connection failures are normal
scan results rather than automatic process failures.

| Exit code | Python CLI | Go engine |
| --- | --- | --- |
| `0` | Completed | Completed/help/version |
| `1` | CT/engine/report/I/O error | Runtime/cancellation/stdout write error |
| `2` | Invalid arguments/configuration | Invalid arguments/configuration/stdin |
| `130` | Ctrl+C during scan | Not used; scan SIGINT/SIGTERM returns `1` |

## Report format

JSON reports contain `schema_version: 1`, the target domain, UTC `started_at` and
`finished_at` timestamps, `options`, and stage results in `subdomains`, `hosts`,
`ports`, and `http`. `assets` joins domain → host/IP → port → HTTP results.
Unresolved domains have `resolved: false` and `hosts: []`. `summary` contains
`candidate_domains` (including the apex seed), `resolved_domains`, `resolved_ips`,
`open_endpoints`, and `http_services`. A requested port list of `null`/`[]` selects
Go defaults; null concurrency preserves stage defaults. Loading a report validates
its schema, timestamps, relationships, and summary/assets consistency.

CSV has one row per domain/IP/port/service relationship:

```text
target,domain,resolved,ip,port,open,url,status_code,title,server_header
```

Shared IPs appear under each related domain. Unresolved domains, IPs without a
port scan, closed ports, and non-web endpoints are retained; unavailable fields
are empty. Booleans are `true`/`false`. Potential spreadsheet formula strings are
prefixed with an apostrophe; JSON retains the original text.

## Test without internet scans

Install the `dev` extra first. Unit tests use mocks and loopback servers without
querying public crt.sh. Separate integration tests run the installed CLI and real
Go binary against local CT HTTPS and HTTP/HTTPS target fixtures on random ports.
OpenSSL creates a temporary CA used only by the test subprocess environment,
without changing the system trust store. TLS verification remains enabled.

```bash
make lint-python test-python PYTHON=python
make test-go
make integration PYTHON=python
```

`make integration` builds the engine first. Missing binaries or entry points fail
with setup instructions rather than skipping. Default pytest configuration
excludes the integration marker, so Python unit tests need neither Go nor OpenSSL.
After building, integration tests can also be run explicitly:

```bash
python -m pytest orchestrator/tests/integration -m integration -v
```

Full Go lint uses golangci-lint **v2.15.0**, which requires Go 1.26+ to install
from source; the engine minimum remains Go 1.22:

```bash
GOBIN="$PWD/.venv/bin" go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
make check PYTHON=python
```

For custom tool paths or writable caches:

```bash
GOCACHE=/tmp/reconduit-go-cache GOLANGCI_LINT_CACHE=/tmp/reconduit-golangci-cache make check PYTHON=python GOLANGCI_LINT=/path/golangci-lint
```

| Make target | Purpose |
| --- | --- |
| `build` | Compile the engine into the Python package resource directory |
| `test`, `test-go`, `test-python` | All unit tests or per language; Go includes race/coverage |
| `lint`, `lint-go`, `lint-python` | gofmt, vet, golangci-lint, Ruff; no source changes |
| `integration` | Build and run three local CLI scenarios |
| `check` | Lint, unit tests, and integration |
| `clean` | Remove generated engine binaries only |
| `help` | List targets and tool overrides |

Create a demo report offline without a Go binary:

```bash
python - <<'PY'
from unittest.mock import Mock
from reconduit.core.crtsh_client import CrtshClient
from reconduit.core.go_bridge import GoBridge
from reconduit.core.models import HostResult
from reconduit.pipeline import ReconPipeline
from reconduit.report.json_report import write_json

ct, engine = Mock(spec=CrtshClient), Mock(spec=GoBridge)
ct.enumerate.return_value = []
engine.resolve.return_value = [HostResult("example.test", "", False)]
result = ReconPipeline(crtsh_client=ct, bridge=engine).scan("example.test", skip_portscan=True)
write_json(result, "results/demo.json")
PY
reconduit report results/demo.json
reconduit report results/demo.json --format csv -o results/demo.csv
```

## Continuous integration

[ci.yml](.github/workflows/ci.yml) runs on pushes, pull requests, and manual
dispatch, using `contents: read` permissions and no persisted checkout credentials.

| Job | Checks |
| --- | --- |
| Go, matrix 1.22.x/1.26.x | Build, race tests, gofmt, vet; golangci-lint on Go 1.26.x |
| Python, matrix 3.11/3.14 | Install, Ruff, unit tests without a Go binary |
| Integration, Go 1.26.x/Python 3.11 | Wait for both jobs, build, then run local CLI scans |

Jobs use Ubuntu 24.04 and actions pinned to release tags. Setup's Go cache is
disabled because the engine has no external dependencies or `go.sum`; pip caching
uses `pyproject.toml`. Local verification includes `make check`, linter configuration
validation, and actionlint. Check GitHub Actions for actual hosted matrix results;
local YAML validation alone does not establish that hosted jobs passed.

## Distribution

Build from source and install Python as described above. Installing the Python
package alone does not download a Go binary.

Planned GitHub Releases will provide precompiled archives per platform, starting
with Linux amd64, alongside orchestrator source, the license, and SHA-256
checksums. With a matching precompiled binary, users will not need a Go toolchain:

```bash
# For an already obtained binary matching your platform; no release is published yet.
chmod +x /path/reconduit-engine
export RECONDUIT_ENGINE=/path/reconduit-engine
reconduit version
```

This is a distribution plan, not an existing release. Do not publish a wheel
containing the native engine as a universal `py3-none-any` wheel. Platform wheels
need appropriate tags and installation tests. Python package metadata includes
its own copy of the MIT license.

## Roadmap

- Precompiled releases per platform, starting with Linux amd64, with checksums.
- Windows support and build, packaging, and CI verification.
- Optional wordlist-based enumeration with scope and request-rate controls.
- Hostname-based HTTP probing with Host headers and SNI for virtual hosts.
- Requests-per-second limits independent of concurrency, and a fuller HTML parser.

## Contributing and license

Keep commits focused on their files and purpose, using scopes such as
`feat(engine): ...`, `feat(orchestrator): ...`, `test: ...`, `ci: ...`, and `docs: ...`.
Run the relevant checks before submitting changes. Generated binaries, caches,
build output, and scan results do not belong in source commits.

Licensed under the [MIT License](LICENSE). An identical copy in
[orchestrator/LICENSE](orchestrator/LICENSE) is included in Python distributions.
