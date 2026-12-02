package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"reconduit/engine/internal"
)

func invoke(t *testing.T, ctx context.Context, args []string, input string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(ctx, args, strings.NewReader(input), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRunEmptyArrays(t *testing.T) {
	for _, args := range [][]string{
		{"resolve"}, {"resolve", "--workers", "2"}, {"resolve", "--concurrency", "2"},
		{"portscan"}, {"portscan", "--ports", "80, 443", "--concurrency", "2", "--timeout", "10ms"},
		{"httpprobe"}, {"httpprobe", "--insecure-tls", "--max-body-bytes", "128"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := invoke(t, context.Background(), args, " \n [] \t\n")
			if code != 0 || stdout != "[]\n" || stderr != "" {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		})
	}
}

func TestRunHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"resolve", "--help"}, {"portscan", "--help"}, {"httpprobe", "--help"}, {"version", "--help"}} {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), args, errorReader{}, &stdout, &stderr)
		if code != 0 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"version"}, errorReader{}, &stdout, &stderr)
	if code != 0 || stdout.String() != "reconduit-engine "+version+"\n" || stderr.Len() != 0 {
		t.Fatalf("version: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestRunArgumentErrors(t *testing.T) {
	for _, args := range [][]string{
		nil, {"unknown"}, {"help", "extra"}, {"resolve", "domain.test"}, {"version", "extra"},
		{"version", "--unknown"}, {"resolve", "--workers", "0"}, {"resolve", "--workers", "-1"},
		{"resolve", "--concurrency", "0"}, {"portscan", "--concurrency", "0"},
		{"httpprobe", "--concurrency", "-1"}, {"httpprobe", "--max-body-bytes", "0"},
		{"httpprobe", "--max-body-bytes", "-1"}, {"httpprobe", "--insecure-tls=maybe"},
		{"portscan", "--timeout", "0s"}, {"resolve", "--timeout", "-1s"},
		{"resolve", "--timeout", "abc"}, {"resolve", "--workers"},
		{"portscan", "--ports", "0"}, {"portscan", "--ports", "65536"},
		{"portscan", "--ports", "80,"}, {"portscan", "--ports", "80-90"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			// Invalid flags must be rejected before stdin is read.
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), args, errorReader{}, &stdout, &stderr)
			if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunJSONErrors(t *testing.T) {
	for _, command := range []string{"resolve", "portscan", "httpprobe"} {
		for _, input := range []string{"", "null", "{}", "[", "[] []", "[] trailing", "[null]", "[1]", "[true]", "[[]]", "\u00a0[]", "[\"\xff\"]"} {
			t.Run(command+"/"+input, func(t *testing.T) {
				code, stdout, stderr := invoke(t, context.Background(), []string{command}, input)
				if code != 2 || stdout != "" || stderr == "" {
					t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
				}
			})
		}
	}
	for _, input := range []string{
		`[{}]`, `["127.0.0.1"]`, `[{"ip":"127.0.0.1"}]`, `[{"port":80}]`,
		`[{"ip":"127.0.0.1","port":"80"}]`, `[{"ip":"127.0.0.1","port":80.5}]`,
		`[{"ip":"127.0.0.1","port":80,"open":"true"}]`,
		`[{"ip":"127.0.0.1","port":80,"typo":true}]`,
		`[{"ip":"127.0.0.1","port":80,"open":null}]`,
		`[{"ip":null,"port":80}]`, `[{"ip":"127.0.0.1","port":null}]`,
		`[{"ip":"localhost","port":80}]`, `[{"ip":"127.0.0.1","port":65536}]`,
	} {
		code, stdout, stderr := invoke(t, context.Background(), []string{"httpprobe"}, input)
		if code != 2 || stdout != "" || stderr == "" {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q", input, code, stdout, stderr)
		}
	}
	code, stdout, stderr := invoke(t, context.Background(), []string{"portscan"}, `["127.0.0.1","localhost"]`)
	if code != 2 || stdout != "" || stderr == "" {
		t.Fatalf("invalid IP: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunLocalPipeline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "local-fixture")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<title>Reconduit &amp; localhost</title>")
	}))
	defer server.Close()
	host, portString, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	// Literal IP lookups use the actual default resolver without internet DNS.
	code, stdout, stderr := invoke(t, context.Background(), []string{"resolve", "--workers", "2"}, string(input))
	var hosts []internal.HostResult
	if err := json.Unmarshal([]byte(stdout), &hosts); err != nil {
		t.Fatalf("resolve: %v; stderr=%s", err, stderr)
	}
	if code != 0 || stderr != "" || len(hosts) != 1 || hosts[0] != (internal.HostResult{Domain: host, IP: host, Resolved: true}) {
		t.Fatalf("resolve: code=%d results=%+v stderr=%q", code, hosts, stderr)
	}
	ips, err := json.Marshal([]string{hosts[0].IP})
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = invoke(t, context.Background(), []string{"portscan", "--ports", portString}, string(ips))
	var ports []internal.PortResult
	if err := json.Unmarshal([]byte(stdout), &ports); err != nil {
		t.Fatalf("portscan: %v; stderr=%s", err, stderr)
	}
	if code != 0 || stderr != "" || len(ports) != 1 || ports[0].IP != host || ports[0].Port != port ||
		!ports[0].Open || ports[0].Status != "open" || ports[0].LatencyMS < 0 {
		t.Fatalf("portscan: code=%d results=%+v stderr=%q", code, ports, stderr)
	}
	endpoints, err := json.Marshal([]internal.ProbeEndpoint{{IP: host, Port: port}})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{string(endpoints), fmtEndpoint(host, portString)} {
		code, stdout, stderr = invoke(t, context.Background(), []string{"httpprobe"}, input)
		var results []internal.HttpResult
		if err := json.Unmarshal([]byte(stdout), &results); err != nil {
			t.Fatalf("httpprobe: %v; stderr=%s", err, stderr)
		}
		want := internal.HttpResult{IP: host, URL: server.URL, StatusCode: 200, Title: "Reconduit & localhost", ServerHeader: "local-fixture"}
		if code != 0 || stderr != "" || len(results) != 1 || results[0] != want {
			t.Fatalf("httpprobe: code=%d results=%+v stderr=%q", code, results, stderr)
		}
	}
}

func fmtEndpoint(ip, port string) string {
	return `[{"ip":"` + ip + `","port":` + port + `}]`
}

func TestRunCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, test := range []struct{ command, input string }{
		{"resolve", `["127.0.0.1"]`},
		{"portscan", `["127.0.0.1"]`},
		{"httpprobe", `[{"ip":"127.0.0.1","port":80}]`},
	} {
		code, stdout, stderr := invoke(t, ctx, []string{test.command}, test.input)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "context canceled") {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q", test.command, code, stdout, stderr)
		}
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestInputLimitsAndIOErrors(t *testing.T) {
	if _, err := readArray[string](strings.NewReader(strings.Repeat(" ", maxInputBytes+1))); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized input: %v", err)
	}
	if _, err := readArray[string](errorReader{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("stdin read error not preserved: %v", err)
	}
	for _, command := range []string{"resolve", "portscan", "httpprobe"} {
		var stderr bytes.Buffer
		code := run(context.Background(), []string{command}, errorReader{}, io.Discard, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), "read stdin") {
			t.Fatalf("%s read error: code=%d stderr=%q", command, code, stderr.String())
		}
	}
	for _, command := range []string{"resolve", "version"} {
		var stderr bytes.Buffer
		code := run(context.Background(), []string{command}, strings.NewReader("[]"), errorWriter{}, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "write") {
			t.Fatalf("%s write error: code=%d stderr=%q", command, code, stderr.String())
		}
	}
}
