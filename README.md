<div align="center">

<h1>reconduit</h1>

<p><strong>A scoped domain reconnaissance CLI with a concurrent Go engine and Python reports.</strong></p>

<p>
  <a href="https://github.com/jemtod/reconduit/actions/workflows/ci.yml"><img src="https://github.com/jemtod/reconduit/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/jemtod/reconduit" alt="MIT License"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go" alt="Go 1.22 or newer"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python" alt="Python 3.11 or newer"></a>
</p>

</div>

`reconduit` maps one authorized domain into candidate subdomains, IPv4 addresses,
TCP endpoints, and HTTP services. It saves results as JSON or CSV so you can
review a scan later or compare it with an earlier report.

> Use reconduit only on domains and infrastructure you own or are explicitly
> authorized to test. Certificate Transparency and DNS records do not grant
> permission to scan an asset.

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [Run a scan](#run-a-scan)
- [Work with reports](#work-with-reports)
- [Scope and scan behavior](#scope-and-scan-behavior)
- [Architecture](#architecture)
- [Development](#development)
- [Reference](#reference)
- [License](#license)

## What it does

- Finds candidate subdomains from crt.sh Certificate Transparency data.
- Resolves IPv4 addresses, then checks selected TCP ports with connect scans.
- Probes open endpoints over HTTP and HTTPS, using the candidate domain for
  virtual-host routing and TLS SNI.
- Produces terminal summaries and JSON or CSV reports.
- Converts saved JSON reports and compares scans without making network requests.

## Quick start

Build from source with **Go 1.22+**, **Python 3.11+**, GNU Make, and network
access to install Python dependencies. Linux is the currently tested platform.

```bash
git clone https://github.com/jemtod/reconduit.git
cd reconduit
make build
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e './orchestrator[dev]'
reconduit --help
```

Run a scan against a domain in your authorized scope:

```bash
reconduit scan example.com -o results.json
```

The example domain shows command syntax only. Replace it with an authorized
target. The first scan writes `results.json`; without `-o`, reconduit saves to
`results/<domain>.json`.

`make build` places the Go engine at
`orchestrator/src/reconduit/bin/reconduit-engine`. Rebuild it after changing Go
source. To install only runtime dependencies, use
`python -m pip install -e orchestrator/` instead of the `dev` extra.

## Run a scan

```bash
# Choose ports and adjust the TCP/HTTP request rate
reconduit scan example.com --ports 80,443,8080 --rate 5 -o scan.json

# Resolve names without TCP scanning or HTTP probing
reconduit scan example.com --skip-portscan -o dns.json

# Write CSV directly to standard output
reconduit scan example.com --format csv -o -

# Convert a saved JSON report
reconduit report scan.json --format csv -o scan.csv

# Compare two saved reports for the same target
reconduit diff previous.json scan.json

# Show CLI and detected engine versions
reconduit version
```

`--skip-portscan` stops after Certificate Transparency enumeration and DNS
resolution. It still makes network requests and is not a passive scan.

| Option | Purpose |
| --- | --- |
| `-o`, `--output PATH` | Write a report to a file. Use `-` for standard output. |
| `--format {json,csv}` | Select the scan report format. By default, `.csv` selects CSV and other extensions select JSON. |
| `--ports 80,443` | Set comma-separated ports from `1` to `65535`. Ranges such as `80-90` are not supported. |
| `--concurrency N` | Set the concurrency limit for Go stages. |
| `--rate N` | Limit TCP attempts and HTTP requests per second in each stage. Default: `10`. |
| `--process-timeout SECONDS` | Set the total timeout for each Go subprocess. Default: `300`. |
| `--insecure-tls` | Disable TLS certificate verification for HTTP probes. |
| `--engine PATH` | Use a specific Go engine binary. |
| `--skip-portscan` | Stop after CT enumeration and DNS resolution. |

Run `reconduit scan --help` or `reconduit --help` for the full CLI help. Status
messages go to stderr. When writing to a file, the terminal summary goes to
stdout. With `-o -`, stdout contains only JSON or CSV and the summary moves to
stderr. Some CLI status and error messages are currently in Indonesian.

## Work with reports

`reconduit report` reads an existing JSON report without contacting crt.sh or
running the Go engine. Its default format is a terminal summary. JSON and CSV
output go to stdout unless you provide `-o PATH`. Terminal output does not accept
an output file, and conversion cannot overwrite its source file.

`reconduit diff OLD.json NEW.json` compares reports for the same target. It lists
added or removed domains, IPs, TCP endpoints, and HTTP services, along with
changes in endpoint state. It does not make network requests.

Scan output files are written atomically after the complete report is ready.
Reconduit creates missing parent directories and replaces an existing
destination file only after the new report has been written successfully.

## Scope and scan behavior

Reconduit uses crt.sh for passive Certificate Transparency enumeration. DNS
lookups, TCP connections, and HTTP GET requests actively contact infrastructure.
The scanner sends no exploit payloads, performs no raw SYN scans, and does not
require root. TCP and HTTP concurrency is bounded; each stage is paced to 10
operations per second by default. Set `--rate` and `--concurrency` only when the
program scope and target capacity allow it.

Reconduit always includes the apex domain, even when crt.sh returns no candidates.
It normalizes candidate names to lowercase IDNA, removes wildcard prefixes,
splits multiline SAN entries, and keeps only the apex and its subdomains. Each
unique IP is TCP-scanned once; HTTP probes remain domain-specific to preserve
Host and TLS SNI. A crt.sh or engine failure stops the pipeline instead of
returning a successful partial report.

Review the program rules for shared IPs and third-party infrastructure before
scanning. Certificate Transparency records and DNS resolution identify possible
assets; they do not establish ownership or authorization.

## Architecture

```mermaid
flowchart TD
    CLI[Python CLI] --> CT[crt.sh candidates]
    CT --> Names[Normalize and filter names, add apex]
    Names --> DNS[Go: resolve IPv4]
    DNS --> IP[Unique resolved IPs]
    IP --> TCP[Go: TCP connect scan]
    TCP --> Open[Open endpoints]
    Open --> HTTP[Go: HTTP and HTTPS probes]
    HTTP --> Report[Python: join and format results]
    Report --> JSON[JSON]
    Report --> CSV[CSV]
    Report --> Terminal[Terminal summary]
    DNS -->|skip-portscan| Report
```

Go handles network I/O with goroutines, a DNS worker pool, and semaphores that
limit concurrent connections. Python starts a separate Go process for each
stage, validates its JSON output, joins domain-to-IP relationships, and writes
reports. The tools communicate through stdin and stdout; there is no daemon or
cross-language binding.

```text
reconduit/
├── engine/                 Go engine and tests
│   ├── internal/           Shared types and request pacing
│   ├── resolver/           Concurrent IPv4 DNS lookups
│   ├── portscan/           TCP connect scans
│   └── httpprobe/          HTTP and TLS probes
├── orchestrator/           Python CLI, pipeline, reports, and tests
├── Makefile                Build, test, lint, and integration targets
└── .github/workflows/ci.yml
```

## Development

Install the development extra from the repository root, then run the checks you
need:

```bash
python -m pip install -e './orchestrator[dev]'
make build
make test
make lint
make integration PYTHON=python
```

`make test` runs Go race tests and Python unit tests. Integration tests use local
fixtures and require OpenSSL; they do not scan public targets. The Go race
detector requires CGO and a C toolchain. `make integration` builds the engine
before running its tests. `make check PYTHON=python` runs lint, unit, and
integration checks.

| Make target | Purpose |
| --- | --- |
| `build` | Compile the Go engine into the Python package. |
| `test`, `test-go`, `test-python` | Run all unit tests or one language's tests. |
| `lint`, `lint-go`, `lint-python` | Run Go and Python formatting and lint checks. |
| `integration` | Build the engine and run local CLI integration tests. |
| `check` | Run lint, unit tests, and integration tests. |
| `clean` | Remove generated engine binaries. |

## Reference

<details>
<summary>Defaults and limitations</summary>

### Stage defaults

| Stage | Concurrency | Timeout | Behavior |
| --- | --- | --- | --- |
| crt.sh | One GET | 30 seconds per I/O operation | 16 MiB body limit; up to two retries for request errors, HTTP 429, and 5xx; honors bounded `Retry-After`; does not follow redirects. |
| DNS | 20 workers | 3 seconds per lookup | A records and IPv4 only, using the system resolver. |
| TCP | 20 connections | 750 ms per connection | Connects and closes without sending a payload. CLI rate default: 10 attempts per second. |
| HTTP | 10 endpoints | 3 seconds per protocol attempt | GETs the root path, tries HTTPS first, then HTTP when eligible. CLI rate default: 10 requests per second. |

Default ports:

```text
21,22,25,53,80,110,139,143,443,445,587,993,995,3306,3389,5432,6379,8000,8080,8443
```

### Results and limitations

- A resolved IPv4 address does not prove that a host is live. Failed or timed-out
  lookups are unresolved. Multiple A records produce multiple host results.
- TCP results include `open`, a status (`open`, `refused`, `timeout`,
  `unreachable`, or `error`), and `latency_ms`. A connect scan cannot reliably
  identify filtered ports.
- HTTP redirects are not followed. IP probes ignore proxy environment variables;
  the crt.sh client uses normal `urllib` behavior.
- HTTPS timeouts and certificate verification failures do not trigger an HTTP
  downgrade. A self-signed or mismatched certificate may cause an endpoint to be
  omitted unless `--insecure-tls` is selected. Each endpoint returns at most one
  HTTP result.
- HTTP requests use the candidate domain for the `Host` header and TLS SNI while
  pinning the socket to its resolved IP. This supports virtual hosts without a
  second DNS lookup.
- HTTP bodies are limited to 1 MiB, headers to 64 KiB, and titles to 512 Unicode
  characters. Title extraction uses a best-effort regular expression, so unusual
  HTML or encodings can produce inaccurate titles. Status and headers remain
  available if body reading fails after a response arrives.
- The crt.sh timeout limits I/O operations, not the total time for a slow
  response. CT enumeration may be incomplete or unavailable.
- Domain validation checks DNS syntax and label boundaries. It does not check the
  Public Suffix List, asset ownership, or authorization. The Go TCP and HTTP
  packages accept IPv6, but the main pipeline uses IPv4 DNS results. Windows has
  not been verified.

</details>

<details>
<summary>Report formats</summary>

JSON reports use `schema_version: 2` and include the target domain, UTC start and
finish times, options, and results in `subdomains`, `hosts`, `ports`, and `http`.
The `assets` field joins domain, host/IP, port, and HTTP results. The `summary`
field counts candidate domains (including the apex), resolved domains, resolved
IPs, open endpoints, and HTTP services. The loader also accepts schema version 1
reports and infers legacy TCP status as `unknown` when an older result had
`open: false`.

CSV has one row per domain/IP/port/service relationship:

```text
target,domain,resolved,ip,port,open,status,latency_ms,url,status_code,title,server_header
```

Shared IPs appear under each related domain. Unresolved domains, IPs without a
port scan, closed ports, and non-web endpoints remain in the report; unavailable
fields are empty. Booleans use `true` or `false`. CSV output prefixes potential
spreadsheet formula strings with an apostrophe; JSON keeps the original text.

</details>

<details>
<summary>Go engine interface</summary>

Go field definitions live in [types.go](engine/internal/types.go) and are mirrored
by Python dataclasses in
[models.py](orchestrator/src/reconduit/core/models.py). Each engine invocation
runs one stage and exits. Python sends one UTF-8 JSON array to stdin, closes
stdin, reads stdout, and checks the process exit code. Settings are command-line
flags, not a JSON wrapper. Input is limited to 16 MiB. Empty arrays return `[]`,
not `null`.

| Subcommand | Example input | Example output |
| --- | --- | --- |
| `resolve` | `["example.com"]` | `[{"domain":"example.com","ip":"192.0.2.1","resolved":true}]` |
| `portscan` | `["192.0.2.1"]` | `[{"ip":"192.0.2.1","port":443,"open":true,"status":"open","latency_ms":4}]` |
| `httpprobe` | `[{"ip":"192.0.2.1","port":443,"domain":"www.example.com"}]` | `[{"ip":"192.0.2.1","domain":"www.example.com","url":"https://www.example.com:443","status_code":200,"title":"Example","server_header":"fixture"}]` |

The example addresses and responses document the schema. They are not scan
results.

| Model | Fields |
| --- | --- |
| `Subdomain` | `domain: str` |
| `HostResult` | `domain: str`, `ip: str`, `resolved: bool` |
| `PortResult` | `ip: str`, `port: int`, `open: bool`, `status: str`, `latency_ms: int` |
| `ProbeEndpoint` | `ip: str`, `port: int`, optional `domain: str` |
| `HttpResult` | `ip: str`, `domain: str`, `url: str`, `status_code: int`, `title: str`, `server_header: str` |

Resolver input is an array of domain strings. Failed lookups use `ip: ""` and
`resolved: false`. Titles and server headers may be empty; failed probes produce
no item. Probe input can include a domain for HTTP Host and TLS SNI while the
connection stays pinned to the IP. Callers must filter for open ports first.

The engine rejects `null`, null object fields, wrong types, unknown fields, and
trailing input. Diagnostics and help go to stderr; stdout is reserved for
results. `version` prints the engine version without reading stdin. The Python
bridge rejects missing or extra fields and does not coerce types. Resolver output
follows input order and sorts unique IPv4 addresses within each domain. Duplicate
IP/port scans and identical probe endpoints are removed, retaining first-seen
order; distinct domains on one IP are probed separately.

Run the engine directly after `make build`:

```bash
ENGINE=./orchestrator/src/reconduit/bin/reconduit-engine
printf '["127.0.0.1"]\n' | "$ENGINE" resolve --workers 2 --timeout 1s
printf '[]\n' | "$ENGINE" portscan --ports 80,443 --concurrency 2
printf '[]\n' | "$ENGINE" httpprobe --timeout 2s --max-body-bytes 1048576
"$ENGINE" version
```

Resolver supports `--workers` and `--concurrency`; scanner and probe stages use
`--concurrency`. TCP and HTTP accept `--rate` operations per second. Direct Go
engine calls use `0` to disable pacing, while the Python CLI defaults to 10.
Stages accept `--timeout` in Go duration syntax, such as `750ms` or `3s`. Probe
also accepts `--max-body-bytes` and `--insecure-tls`. CLI values must be positive.

The engine binary is selected from the explicit `--engine` path, then
`RECONDUIT_ENGINE`, then the packaged `reconduit/bin/reconduit-engine` resource.
If the selected binary is missing or fails, reconduit does not silently fall
back to another path. Subprocesses use an argument list with `shell=False`,
explicit UTF-8, and a total timeout.

</details>

<details>
<summary>Testing, CI, and distribution</summary>

Python unit tests use mocks and loopback servers without querying public crt.sh.
Integration tests run the installed CLI and real Go binary against local CT,
HTTP, and HTTPS fixtures on random ports. OpenSSL creates a temporary test CA
without changing the system trust store. TLS verification stays enabled.

```bash
make lint-python test-python PYTHON=python
make test-go
make integration PYTHON=python
```

Full Go lint uses golangci-lint v2.15.0, which requires Go 1.26+ to install from
source. The engine itself supports Go 1.22+. To run the complete local suite:

```bash
GOBIN="$PWD/.venv/bin" go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
make check PYTHON=python
```

The [CI workflow](.github/workflows/ci.yml) checks Go 1.22 and 1.26, Python 3.11
and 3.14, and local-fixture integration tests on Ubuntu 24.04. Check GitHub
Actions for the current hosted results.

Reconduit currently builds from source; the Python package does not download a
Go binary. Precompiled GitHub releases are planned, starting with Linux amd64.
Windows support, optional wordlist enumeration, and fuller HTML parsing are
planned work. These plans are not available features.

</details>

## License

Licensed under the [MIT License](LICENSE). The copy at
[`orchestrator/LICENSE`](orchestrator/LICENSE) is included in Python
distributions.
