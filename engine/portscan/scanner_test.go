package portscan

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func newScanner(t *testing.T, config Config) *Scanner {
	t.Helper()
	s, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestConfig(t *testing.T) {
	for _, config := range []Config{{Concurrency: -1}, {Timeout: -1}} {
		if _, err := New(config); err == nil {
			t.Fatalf("accepted invalid config: %+v", config)
		}
	}
	s := newScanner(t, Config{})
	if s.concurrency != DefaultConcurrency || s.timeout != DefaultTimeout || s.dial == nil {
		t.Fatal("defaults were not applied")
	}
}

func TestScanLocalTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	openPort := listener.Addr().(*net.TCPAddr).Port
	s := newScanner(t, Config{})
	got, err := s.Scan(context.Background(), []string{"127.0.0.1", "127.0.0.1"}, []int{openPort, closedPort, openPort})
	if err != nil || len(got) != 2 || got[0].IP != "127.0.0.1" || got[0].Port != openPort ||
		!got[0].Open || got[0].Status != "open" || got[0].LatencyMS < 0 || got[1].Port != closedPort ||
		got[1].Open || got[1].Status != "refused" || got[1].LatencyMS < 0 {
		t.Fatalf("got %+v, err = %v", got, err)
	}
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("scanner must close connection without sending a payload; read error = %v", err)
	}
}

func TestScanValidation(t *testing.T) {
	s := newScanner(t, Config{Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("invalid input must not connect")
		return nil, errors.New("unexpected dial")
	}})
	for _, input := range []struct {
		ips   []string
		ports []int
	}{
		{[]string{"127.0.0.1", "example.com"}, []int{80}},
		{[]string{"127.0.0.1"}, []int{80, 0}},
		{[]string{"127.0.0.1"}, []int{-1}},
		{[]string{"127.0.0.1"}, []int{65536}},
	} {
		if _, err := s.Scan(context.Background(), input.ips, input.ports); err == nil {
			t.Fatalf("accepted invalid inputs: %+v", input)
		}
	}
}

func TestScanDefaultsAndEmpty(t *testing.T) {
	s := newScanner(t, Config{Dial: func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" {
			t.Errorf("network = %q", network)
		}
		if _, _, err := net.SplitHostPort(address); err != nil {
			t.Error(err)
		}
		return nil, errors.New("closed")
	}})
	got, err := s.Scan(context.Background(), []string{"::1"}, nil)
	if err != nil || len(got) != len(DefaultPorts()) {
		t.Fatalf("default ports: got %+v, err = %v", got, err)
	}
	for i, port := range DefaultPorts() {
		if got[i].IP != "::1" || got[i].Port != port || got[i].Open || got[i].Status != "error" {
			t.Fatalf("result order: %+v", got)
		}
	}
	ports := DefaultPorts()
	ports[0] = -1
	if DefaultPorts()[0] < 1 {
		t.Fatal("mutated shared defaults")
	}
	got, err = s.Scan(context.Background(), nil, nil)
	data, marshalErr := json.Marshal(got)
	if err != nil || marshalErr != nil || string(data) != "[]" {
		t.Fatalf("empty input = %s, err = %v / %v", data, err, marshalErr)
	}
}

func TestScanTimeoutAndCancellation(t *testing.T) {
	t.Run("attempt timeout", func(t *testing.T) {
		s := newScanner(t, Config{Timeout: 10 * time.Millisecond, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		got, err := s.Scan(ctx, []string{"127.0.0.1"}, []int{80})
		if err != nil || len(got) != 1 || got[0].Open || got[0].Status != "timeout" {
			t.Fatalf("got %+v, err = %v", got, err)
		}
	})
	for _, before := range []bool{true, false} {
		t.Run(map[bool]string{true: "cancel before", false: "cancel during"}[before], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := newScanner(t, Config{Concurrency: 1, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				cancel()
				<-ctx.Done()
				return nil, ctx.Err()
			}})
			if before {
				cancel()
			}
			got, err := s.Scan(ctx, []string{"127.0.0.1"}, []int{80, 443, 8080})
			if !errors.Is(err, context.Canceled) || got != nil {
				t.Fatalf("got %+v, err = %v", got, err)
			}
		})
	}
}

func TestScanConcurrency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := make(chan struct{}, 6)
	release := make(chan struct{})
	var active, peak atomic.Int32
	s := newScanner(t, Config{Concurrency: 2, Timeout: 5 * time.Second, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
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
			left, right := net.Pipe()
			_ = right.Close()
			return left, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}})
	done := make(chan error, 1)
	go func() {
		_, err := s.Scan(ctx, []string{"127.0.0.1"}, []int{1, 2, 3, 4, 5, 6})
		done <- err
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("concurrent dials did not start")
		}
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("scan did not finish")
	}
	if peak.Load() != 2 || active.Load() != 0 {
		t.Fatalf("peak = %d, active = %d", peak.Load(), active.Load())
	}
}
