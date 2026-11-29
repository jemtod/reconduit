package resolver

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"reconduit/engine/internal"
)

func newTestResolver(t *testing.T, config Config) *Resolver {
	t.Helper()
	r, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConfig(t *testing.T) {
	for _, config := range []Config{{Workers: -1}, {Timeout: -time.Second}} {
		if _, err := New(config); err == nil {
			t.Fatalf("expected invalid config: %+v", config)
		}
	}
	r := newTestResolver(t, Config{})
	if r.workers != DefaultWorkers || r.timeout != DefaultTimeout || r.lookup == nil {
		t.Fatal("defaults not applied")
	}
}

func TestResolveResults(t *testing.T) {
	r := newTestResolver(t, Config{Workers: 3, Lookup: func(_ context.Context, network, domain string) ([]net.IP, error) {
		if network != "ip4" {
			t.Errorf("network = %q, want ip4", network)
		}
		switch domain {
		case "multi.test":
			return []net.IP{net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), net.ParseIP("2001:db8::1"), nil}, nil
		case "missing.test":
			return nil, &net.DNSError{Err: "no such host", Name: domain, IsNotFound: true}
		case "empty.test":
			return nil, nil
		case "v6.test":
			return []net.IP{net.ParseIP("2001:db8::1")}, nil
		default:
			t.Errorf("unexpected lookup: %q", domain)
			return nil, nil
		}
	}})
	got, err := r.Resolve(context.Background(), []string{"multi.test", "missing.test", "empty.test", "v6.test", " ", "multi.test"})
	if err != nil {
		t.Fatal(err)
	}
	want := []internal.HostResult{
		{Domain: "multi.test", IP: "192.0.2.1", Resolved: true},
		{Domain: "multi.test", IP: "192.0.2.2", Resolved: true},
		{Domain: "missing.test"}, {Domain: "empty.test"}, {Domain: "v6.test"}, {Domain: " "},
		{Domain: "multi.test", IP: "192.0.2.1", Resolved: true},
		{Domain: "multi.test", IP: "192.0.2.2", Resolved: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestResolveEmptyJSON(t *testing.T) {
	r := newTestResolver(t, Config{Lookup: func(context.Context, string, string) ([]net.IP, error) {
		t.Error("empty input must not perform a lookup")
		return nil, nil
	}})
	for _, input := range [][]string{nil, {}} {
		got, err := r.Resolve(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(got)
		if err != nil || string(data) != "[]" {
			t.Fatalf("JSON = %s, err = %v", data, err)
		}
	}
}

func TestResolveTimeout(t *testing.T) {
	r := newTestResolver(t, Config{Timeout: 10 * time.Millisecond, Lookup: func(ctx context.Context, _, _ string) ([]net.IP, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := r.Resolve(ctx, []string{"slow.test"})
	if err != nil || len(got) != 1 || got[0].Resolved || got[0].IP != "" {
		t.Fatalf("got %+v, err = %v", got, err)
	}
}

func TestResolveConcurrencyLimit(t *testing.T) {
	const workers = 3
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 12)
	release := make(chan struct{})
	var active, peak atomic.Int32
	r := newTestResolver(t, Config{Workers: workers, Timeout: 5 * time.Second, Lookup: func(ctx context.Context, _, _ string) ([]net.IP, error) {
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
			return []net.IP{net.ParseIP("192.0.2.1")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}})
	done := make(chan error, 1)
	go func() {
		results, err := r.Resolve(ctx, []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test"})
		if err == nil && len(results) != 6 {
			err = errors.New("missing results")
		}
		done <- err
	}()
	for i := 0; i < workers; i++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("workers did not start concurrently")
		}
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("workers did not finish")
	}
	if got := peak.Load(); got != workers {
		t.Fatalf("peak concurrency = %d, want %d", got, workers)
	}
}

func TestResolveCancellation(t *testing.T) {
	for _, alreadyCanceled := range []bool{true, false} {
		t.Run(map[bool]string{true: "before", false: "during"}[alreadyCanceled], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := newTestResolver(t, Config{Workers: 1, Lookup: func(ctx context.Context, _, _ string) ([]net.IP, error) {
				cancel()
				<-ctx.Done()
				return nil, ctx.Err()
			}})
			if alreadyCanceled {
				cancel()
			}
			got, err := r.Resolve(ctx, []string{"a.test", "b.test", "c.test"})
			if !errors.Is(err, context.Canceled) || got != nil {
				t.Fatalf("got %+v, err = %v", got, err)
			}
		})
	}
}

// TestResolveLocalDNS exercises the real net.Resolver using a loopback DNS
// fixture. It accepts only A queries and returns two IPv4 addresses.
func TestResolveLocalDNS(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { _ = conn.Close(); <-done })
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			end := 12
			for end < n && buf[end] != 0 {
				end += 1 + int(buf[end])
			}
			end += 5 // zero byte, query type, query class
			if end > n {
				continue
			}
			if buf[end-4] != 0 || buf[end-3] != 1 {
				t.Error("expected an A query")
				continue
			}
			response := []byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0}
			response = append(response, buf[12:end]...)
			for _, last := range []byte{2, 1} {
				response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, last)
			}
			if _, err := conn.WriteTo(response, peer); err != nil {
				return
			}
		}
	}()
	dns := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", conn.LocalAddr().String())
	}}
	r := newTestResolver(t, Config{Lookup: dns.LookupIP, Timeout: time.Second})
	got, err := r.Resolve(context.Background(), []string{"reconduit.test."})
	want := []internal.HostResult{
		{Domain: "reconduit.test.", IP: "192.0.2.1", Resolved: true},
		{Domain: "reconduit.test.", IP: "192.0.2.2", Resolved: true},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, err = %v; want %+v", got, err, want)
	}
}
