// reconduit-engine runs one stateless scanning stage per invocation.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"reconduit/engine/httpprobe"
	"reconduit/engine/internal"
	"reconduit/engine/portscan"
	"reconduit/engine/resolver"
)

// version can be set at build time with -ldflags '-X main.version=...'.
var version = "0.1.0"

const maxInputBytes = 16 << 20

const usage = `Usage: reconduit-engine <command> [flags]

Commands:
  resolve     Read domain strings from stdin; return IPv4 lookup results.
  portscan    Read IP strings from stdin; return TCP connect results.
  httpprobe   Read {ip, port} objects from stdin; return HTTP service results.
  version     Print engine version; no stdin required.

Stage stdin/stdout: one JSON array, followed by EOF. Diagnostics/help: stderr.
Use reconduit-engine <command> --help for command flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run separates process IO from os.Exit so the CLI contract can be tested.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	command := args[0]
	if command == "help" || command == "--help" || command == "-h" {
		if len(args) != 1 {
			return fail(stderr, 2, errors.New("help does not accept arguments"))
		}
		_, _ = io.WriteString(stderr, usage)
		return 0
	}
	if command != "resolve" && command != "portscan" && command != "httpprobe" && command != "version" {
		return fail(stderr, 2, fmt.Errorf("unknown command %q; use --help", command))
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var concurrency int
	var rate int
	var timeout time.Duration
	var ports string
	var insecureTLS bool
	var maxBodyBytes int64
	switch command {
	case "resolve":
		flags.IntVar(&concurrency, "workers", resolver.DefaultWorkers, "maximum concurrent DNS lookups")
		flags.IntVar(&concurrency, "concurrency", resolver.DefaultWorkers, "alias of --workers")
		flags.DurationVar(&timeout, "timeout", resolver.DefaultTimeout, "timeout per DNS lookup (e.g. 3s)")
	case "portscan":
		flags.IntVar(&concurrency, "concurrency", portscan.DefaultConcurrency, "maximum simultaneous TCP connections")
		flags.IntVar(&rate, "rate", 0, "maximum TCP connection attempts per second; 0 disables pacing")
		flags.DurationVar(&timeout, "timeout", portscan.DefaultTimeout, "timeout per TCP connection (e.g. 750ms)")
		flags.StringVar(&ports, "ports", "", "comma-separated ports; omitted uses common ports")
	case "httpprobe":
		flags.IntVar(&concurrency, "concurrency", httpprobe.DefaultConcurrency, "maximum concurrent endpoints")
		flags.IntVar(&rate, "rate", 0, "maximum HTTP requests per second; 0 disables pacing")
		flags.DurationVar(&timeout, "timeout", httpprobe.DefaultTimeout, "timeout per protocol attempt (e.g. 3s)")
		flags.Int64Var(&maxBodyBytes, "max-body-bytes", httpprobe.DefaultMaxBodyBytes, "maximum response body bytes inspected")
		flags.BoolVar(&insecureTLS, "insecure-tls", false, "explicitly disable TLS certificate verification")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2 // flag already wrote its diagnostic to stderr
	}
	if flags.NArg() != 0 {
		return fail(stderr, 2, errors.New("unexpected positional arguments; send targets as a JSON array on stdin"))
	}
	if command == "version" {
		if _, err := fmt.Fprintf(stdout, "reconduit-engine %s\n", version); err != nil {
			return fail(stderr, 1, fmt.Errorf("write version: %w", err))
		}
		return 0
	}
	if concurrency <= 0 || timeout <= 0 {
		return fail(stderr, 2, errors.New("concurrency/workers and timeout must be positive"))
	}
	if rate < 0 || rate > httpprobe.MaxRate {
		return fail(stderr, 2, fmt.Errorf("rate must be between 0 and %d", httpprobe.MaxRate))
	}
	if command == "httpprobe" && maxBodyBytes <= 0 {
		return fail(stderr, 2, errors.New("max-body-bytes must be positive"))
	}
	var results any
	var err error
	switch command {
	case "resolve":
		var domains []string
		domains, err = readArray[string](stdin)
		if err != nil {
			return fail(stderr, 2, err)
		}
		// CLI validation above guarantees a valid config.
		r, newErr := resolver.New(resolver.Config{Workers: concurrency, Timeout: timeout})
		if newErr != nil {
			return fail(stderr, 2, newErr)
		}
		results, err = r.Resolve(ctx, domains)
	case "portscan":
		portList, parseErr := parsePorts(ports)
		if parseErr != nil {
			return fail(stderr, 2, parseErr)
		}
		ips, inputErr := readArray[string](stdin)
		if inputErr != nil {
			return fail(stderr, 2, inputErr)
		}
		for _, ip := range ips {
			if !validIP(ip) {
				return fail(stderr, 2, fmt.Errorf("invalid IP address %q", ip))
			}
		}
		s, newErr := portscan.New(portscan.Config{Concurrency: concurrency, Timeout: timeout, Rate: rate})
		if newErr != nil {
			return fail(stderr, 2, newErr)
		}
		results, err = s.Scan(ctx, ips, portList)
	case "httpprobe":
		endpoints, inputErr := readArray[internal.ProbeEndpoint](stdin)
		if inputErr != nil {
			return fail(stderr, 2, inputErr)
		}
		for _, endpoint := range endpoints {
			if !validIP(endpoint.IP) || endpoint.Port < 1 || endpoint.Port > 65535 {
				return fail(stderr, 2, fmt.Errorf("invalid endpoint %q:%d", endpoint.IP, endpoint.Port))
			}
			if endpoint.Domain != "" && !httpprobe.ValidDomain(endpoint.Domain) {
				return fail(stderr, 2, fmt.Errorf("invalid domain %q", endpoint.Domain))
			}
		}
		p, newErr := httpprobe.New(httpprobe.Config{Concurrency: concurrency, Timeout: timeout, MaxBodyBytes: maxBodyBytes, Rate: rate, InsecureTLS: insecureTLS})
		if newErr != nil {
			return fail(stderr, 2, newErr)
		}
		results, err = p.Probe(ctx, endpoints)
	}
	if err != nil {
		return fail(stderr, 1, err)
	}
	if err := json.NewEncoder(stdout).Encode(results); err != nil {
		return fail(stderr, 1, fmt.Errorf("write JSON: %w", err))
	}
	return 0
}

func fail(stderr io.Writer, code int, err error) int {
	_, _ = fmt.Fprintf(stderr, "reconduit-engine: %v\n", err)
	return code
}

func validIP(value string) bool { return net.ParseIP(value) != nil }

func parsePorts(value string) ([]int, error) {
	if value == "" {
		return nil, nil
	}
	var ports []int
	for _, raw := range strings.Split(value, ",") {
		port, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q; expected comma-separated integers in 1..65535", raw)
		}
		ports = append(ports, port)
	}
	return ports, nil
}

// readArray consumes and validates the entire input before any network activity.
// Raw elements are checked separately because encoding/json accepts null for
// primitive values. Unknown object fields are rejected to catch contract drift.
func readArray[T any](reader io.Reader) ([]T, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("stdin exceeds %d-byte limit", maxInputBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("stdin must be valid UTF-8")
	}
	data = bytes.Trim(data, " \t\r\n")
	if len(data) == 0 || data[0] != '[' {
		return nil, errors.New("stdin must contain one JSON array (not null or an object)")
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(data, &elements); err != nil {
		return nil, fmt.Errorf("invalid JSON array: %w", err)
	}
	results := make([]T, 0, len(elements))
	for i, element := range elements {
		if bytes.Equal(element, []byte("null")) {
			return nil, fmt.Errorf("stdin element %d must not be null", i)
		}
		if len(element) > 0 && element[0] == '{' {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(element, &fields); err != nil {
				return nil, fmt.Errorf("stdin element %d: %w", i, err)
			}
			for name, value := range fields {
				if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
					return nil, fmt.Errorf("stdin element %d field %q must not be null", i, name)
				}
			}
		}
		var value T
		decoder := json.NewDecoder(bytes.NewReader(element))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("stdin element %d: %w", i, err)
		}
		results = append(results, value)
	}
	return results, nil
}
