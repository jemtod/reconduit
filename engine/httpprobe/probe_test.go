package httpprobe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"reconduit/engine/internal"
)

func newProber(t *testing.T, config Config) *Prober {
	t.Helper()
	p, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func endpoint(t *testing.T, rawURL string) internal.ProbeEndpoint {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return internal.ProbeEndpoint{IP: u.Hostname(), Port: port}
}

func localServer(t *testing.T, handler http.HandlerFunc, tls bool) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if tls {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

func TestConfig(t *testing.T) {
	for _, config := range []Config{{Concurrency: -1}, {Timeout: -1}, {MaxBodyBytes: -1}, {Rate: -1}, {Rate: MaxRate + 1}} {
		if _, err := New(config); err == nil {
			t.Fatalf("accepted config: %+v", config)
		}
	}
	p := newProber(t, Config{})
	if p.config.Concurrency != DefaultConcurrency || p.config.Timeout != DefaultTimeout || p.config.MaxBodyBytes != DefaultMaxBodyBytes || p.config.InsecureTLS {
		t.Fatalf("unexpected defaults: %+v", p.config)
	}
}

func TestProbeHTTP(t *testing.T) {
	// A proxy configured by the shell must not intercept supplied target IPs.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	s := localServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/" || r.UserAgent() != "reconduit/0.1.0" {
			t.Errorf("unexpected request: %+v", r)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "reconduit-fixture")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "<!-- <title>comment</title> --><TITLE lang=\"id\"> Halo\n dunia &amp; recon </TITLE>")
	}, false)
	p := newProber(t, Config{})
	e := endpoint(t, s.URL)
	got, err := p.Probe(context.Background(), []internal.ProbeEndpoint{e, e})
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, err = %v", got, err)
	}
	want := internal.HttpResult{IP: "127.0.0.1", URL: s.URL, StatusCode: 202, Title: "Halo dunia & recon", ServerHeader: "reconduit-fixture"}
	if got[0] != want {
		t.Fatalf("got %+v, want %+v", got[0], want)
	}
}

func TestProbeVirtualHostPinsIPAndUsesDomainForHostAndSNI(t *testing.T) {
	serverNames := make(chan string, 1)
	requestHosts := make(chan string, 1)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHosts <- r.Host
		_, _ = io.WriteString(w, "<title>virtual host</title>")
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		serverNames <- hello.ServerName
		return nil, nil
	}}
	s.StartTLS()
	t.Cleanup(s.Close)
	e := endpoint(t, s.URL)
	e.Domain = "virtual.example.test"
	p := newProber(t, Config{InsecureTLS: true})
	got, err := p.Probe(context.Background(), []internal.ProbeEndpoint{e})
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, err = %v", got, err)
	}
	if got[0].IP != "127.0.0.1" || got[0].Domain != e.Domain || !strings.HasPrefix(got[0].URL, "https://virtual.example.test:") {
		t.Fatalf("result lost domain/IP association: %+v", got[0])
	}
	select {
	case got := <-serverNames:
		if got != e.Domain {
			t.Fatalf("TLS SNI = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("no TLS SNI received")
	}
	select {
	case got := <-requestHosts:
		if got != e.Domain+":"+strconv.Itoa(e.Port) {
			t.Fatalf("HTTP Host = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("no HTTP request received")
	}
}

func TestProbeTLS(t *testing.T) {
	var requests atomic.Int32
	s := localServer(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "<title>TLS lokal</title>")
	}, true)
	p := newProber(t, Config{})
	got, err := p.Probe(context.Background(), []internal.ProbeEndpoint{endpoint(t, s.URL)})
	if err != nil || len(got) != 0 || requests.Load() != 0 {
		t.Fatalf("untrusted TLS should fail without downgrade: %+v, %v", got, err)
	}
	p = newProber(t, Config{InsecureTLS: true})
	got, err = p.Probe(context.Background(), []internal.ProbeEndpoint{endpoint(t, s.URL)})
	if err != nil || len(got) != 1 || got[0].URL != s.URL || got[0].Title != "TLS lokal" || requests.Load() != 1 {
		t.Fatalf("explicit TLS opt-in: %+v, %v", got, err)
	}
}

func TestProbeRedirectScope(t *testing.T) {
	var escaped atomic.Int32
	outside := localServer(t, func(w http.ResponseWriter, _ *http.Request) { escaped.Add(1); w.WriteHeader(200) }, false)
	s := localServer(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, outside.URL, http.StatusFound) }, false)
	p := newProber(t, Config{})
	got, err := p.Probe(context.Background(), []internal.ProbeEndpoint{endpoint(t, s.URL)})
	if err != nil || len(got) != 1 || got[0].StatusCode != 302 || got[0].URL != s.URL || escaped.Load() != 0 {
		t.Fatalf("redirect escaped scope or was lost: %+v, %v", got, err)
	}
}

func TestProbeBodyLimits(t *testing.T) {
	for _, test := range []struct {
		name, body, contentType, want string
		limit                         int64
	}{
		{"missing title", "<h1>hello</h1>", "text/html", "", 0},
		{"plain text", "<title>not HTML</title>", "text/plain", "", 0},
		{"bounded body", strings.Repeat("x", 128) + "<title>too late</title>", "text/html", "", 64},
		{"bounded title", "<title>" + strings.Repeat("界", 600) + "</title>", "text/html", strings.Repeat("界", 512), 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := localServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", test.contentType)
				_, _ = io.WriteString(w, test.body)
			}, false)
			p := newProber(t, Config{MaxBodyBytes: test.limit})
			got, err := p.Probe(context.Background(), []internal.ProbeEndpoint{endpoint(t, s.URL)})
			if err != nil || len(got) != 1 || got[0].Title != test.want {
				t.Fatalf("got %+v, err = %v", got, err)
			}
		})
	}
}

func TestProbeValidationAndEmpty(t *testing.T) {
	p := newProber(t, Config{})
	for _, e := range []internal.ProbeEndpoint{{IP: "example.com", Port: 80}, {IP: "127.0.0.1", Port: 0}, {IP: "127.0.0.1", Port: 65536}, {IP: "127.0.0.1", Port: -1}} {
		if _, err := p.Probe(context.Background(), []internal.ProbeEndpoint{e}); err == nil {
			t.Fatalf("accepted invalid endpoint: %+v", e)
		}
	}
	got, err := p.Probe(context.Background(), nil)
	data, marshalErr := json.Marshal(got)
	if err != nil || marshalErr != nil || string(data) != "[]" {
		t.Fatalf("empty JSON: %s, %v / %v", data, err, marshalErr)
	}
}

func TestProbeClosedPort(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := endpoint(t, "http://"+listener.Addr().String())
	_ = listener.Close()
	p := newProber(t, Config{Timeout: 50 * time.Millisecond})
	got, err := p.Probe(context.Background(), []internal.ProbeEndpoint{e})
	if err != nil || len(got) != 0 {
		t.Fatalf("closed port: %+v, %v", got, err)
	}
}

func TestProbeTimeout(t *testing.T) {
	s := localServer(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, true)
	p := newProber(t, Config{InsecureTLS: true, Timeout: 50 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := p.Probe(ctx, []internal.ProbeEndpoint{endpoint(t, s.URL)})
	// A timed-out HTTPS request must not downgrade: the TLS-only fixture would
	// respond with an HTTP 400 to plaintext, creating a misleading HTTP result.
	if err != nil || len(got) != 0 {
		t.Fatalf("timed-out endpoint: %+v, %v", got, err)
	}
}

func TestProbeCancellation(t *testing.T) {
	t.Run("before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got, err := newProber(t, Config{}).Probe(ctx, nil)
		if !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("got %+v, err = %v", got, err)
		}
	})
	t.Run("during", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s := localServer(t, func(_ http.ResponseWriter, r *http.Request) { cancel(); <-r.Context().Done() }, true)
		p := newProber(t, Config{Concurrency: 1, InsecureTLS: true})
		e := endpoint(t, s.URL)
		got, err := p.Probe(ctx, []internal.ProbeEndpoint{e, {IP: "127.0.0.1", Port: 1}})
		if !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("got %+v, err = %v", got, err)
		}
	})
}

func TestProbeConcurrencyAndOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	var active, peak atomic.Int32
	var endpoints []internal.ProbeEndpoint
	var urls []string
	for i := 0; i < 4; i++ {
		s := localServer(t, func(w http.ResponseWriter, r *http.Request) {
			n := active.Add(1)
			defer active.Add(-1)
			for old := peak.Load(); n > old; old = peak.Load() {
				if peak.CompareAndSwap(old, n) {
					break
				}
			}
			started <- struct{}{}
			select {
			case <-release:
				_, _ = io.WriteString(w, "<title>local</title>")
			case <-r.Context().Done():
			}
		}, true)
		endpoints = append(endpoints, endpoint(t, s.URL))
		urls = append(urls, s.URL)
	}
	p := newProber(t, Config{Concurrency: 2, Timeout: 5 * time.Second, InsecureTLS: true})
	type outcome struct {
		results []internal.HttpResult
		err     error
	}
	done := make(chan outcome, 1)
	go func() { results, err := p.Probe(ctx, endpoints); done <- outcome{results, err} }()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("requests did not start concurrently")
		}
	}
	close(release)
	select {
	case got := <-done:
		if got.err != nil || len(got.results) != 4 {
			t.Fatalf("got %+v", got)
		}
		for i, result := range got.results {
			if result.URL != urls[i] {
				t.Fatalf("result order: %+v", got.results)
			}
		}
	case <-ctx.Done():
		t.Fatal("probe did not finish")
	}
	if peak.Load() != 2 || active.Load() != 0 {
		t.Fatalf("peak = %d, active = %d", peak.Load(), active.Load())
	}
}
