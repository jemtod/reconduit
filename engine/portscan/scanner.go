// Package portscan implements TCP connect scanning without raw sockets.
package portscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"reconduit/engine/internal"
)

const (
	DefaultConcurrency = 20
	DefaultTimeout     = 750 * time.Millisecond
)

// DefaultPorts returns a fresh copy so callers cannot mutate shared defaults.
func DefaultPorts() []int {
	return []int{21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 587, 993, 995, 3306, 3389, 5432, 6379, 8000, 8080, 8443}
}

type DialFunc func(context.Context, string, string) (net.Conn, error)

// Config uses defaults for zero values. Dial must honor its context and be safe
// for concurrent calls; nil uses net.Dialer.DialContext.
type Config struct {
	Concurrency int
	Timeout     time.Duration
	Rate        int
	Dial        DialFunc
}

type Scanner struct {
	concurrency int
	timeout     time.Duration
	rate        int
	dial        DialFunc
}

func New(config Config) (*Scanner, error) {
	if config.Concurrency < 0 || config.Timeout < 0 || config.Rate < 0 {
		return nil, fmt.Errorf("portscan: concurrency, timeout and rate must not be negative")
	}
	if config.Rate > 1_000_000 {
		return nil, fmt.Errorf("portscan: rate must not exceed 1000000 attempts per second")
	}
	if config.Concurrency == 0 {
		config.Concurrency = DefaultConcurrency
	}
	if config.Timeout == 0 {
		config.Timeout = DefaultTimeout
	}
	if config.Dial == nil {
		config.Dial = (&net.Dialer{}).DialContext
	}
	return &Scanner{config.Concurrency, config.Timeout, config.Rate, config.Dial}, nil
}

// Scan validates all inputs before connecting. Empty ports use the defaults.
// Duplicate IPs/ports are collapsed, retaining first appearance order. Results
// follow IP order then port order. A failed/timed-out connection has Open=false;
// parent cancellation aborts the stage without returning partial results.
func (s *Scanner) Scan(ctx context.Context, ips []string, ports []int) ([]internal.PortResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("portscan: %w", err)
	}
	if len(ports) == 0 {
		ports = DefaultPorts()
	}
	uniqueIPs := make([]string, 0, len(ips))
	seenIPs := make(map[string]bool, len(ips))
	for _, raw := range ips {
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, fmt.Errorf("portscan: invalid IP address %q", raw)
		}
		if address := ip.String(); !seenIPs[address] {
			uniqueIPs = append(uniqueIPs, address)
			seenIPs[address] = true
		}
	}
	uniquePorts := make([]int, 0, len(ports))
	seenPorts := make(map[int]bool, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("portscan: invalid port %d (must be 1..65535)", port)
		}
		if !seenPorts[port] {
			uniquePorts = append(uniquePorts, port)
			seenPorts[port] = true
		}
	}
	results := make([]internal.PortResult, 0)
	for _, ip := range uniqueIPs {
		for _, port := range uniquePorts {
			results = append(results, internal.PortResult{IP: ip, Port: port, Status: "error"})
		}
	}
	semaphore := make(chan struct{}, s.concurrency)
	pacer := internal.NewPacer(s.rate)
	var wg sync.WaitGroup
scan:
	for i := range results {
		select {
		case <-ctx.Done():
			break scan
		case semaphore <- struct{}{}:
		}
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			defer func() { <-semaphore }()
			if ctx.Err() != nil {
				return
			}
			if err := pacer.Wait(ctx); err != nil {
				return
			}
			attempt, cancel := context.WithTimeout(ctx, s.timeout)
			defer cancel()
			result := &results[index]
			started := time.Now()
			conn, err := s.dial(attempt, "tcp", net.JoinHostPort(result.IP, strconv.Itoa(result.Port)))
			if conn != nil {
				_ = conn.Close()
			}
			result.Open = err == nil && conn != nil && attempt.Err() == nil
			result.LatencyMS = time.Since(started).Milliseconds()
			if result.Open {
				result.Status = "open"
			} else {
				result.Status = connectionStatus(err, attempt.Err(), conn)
			}
		}(i)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("portscan: %w", err)
	}
	return results, nil
}

func connectionStatus(err, contextErr error, conn net.Conn) string {
	if contextErr != nil {
		if contextErr == context.DeadlineExceeded {
			return "timeout"
		}
		return "error"
	}
	if err == nil && conn != nil {
		return "open"
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return "timeout"
	}
	message := strings.ToLower(fmt.Sprint(err))
	if strings.Contains(message, "connection refused") {
		return "refused"
	}
	if strings.Contains(message, "no route to host") ||
		strings.Contains(message, "network is unreachable") ||
		strings.Contains(message, "host is unreachable") {
		return "unreachable"
	}
	return "error"
}
