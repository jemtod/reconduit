// Package portscan implements TCP connect scanning without raw sockets.
package portscan

import (
	"context"
	"fmt"
	"net"
	"strconv"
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
	Dial        DialFunc
}

type Scanner struct {
	concurrency int
	timeout     time.Duration
	dial        DialFunc
}

func New(config Config) (*Scanner, error) {
	if config.Concurrency < 0 || config.Timeout < 0 {
		return nil, fmt.Errorf("portscan: concurrency and timeout must not be negative")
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
	return &Scanner{config.Concurrency, config.Timeout, config.Dial}, nil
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
			results = append(results, internal.PortResult{IP: ip, Port: port})
		}
	}
	semaphore := make(chan struct{}, s.concurrency)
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
			attempt, cancel := context.WithTimeout(ctx, s.timeout)
			defer cancel()
			result := &results[index]
			conn, err := s.dial(attempt, "tcp", net.JoinHostPort(result.IP, strconv.Itoa(result.Port)))
			if conn != nil {
				_ = conn.Close()
			}
			result.Open = err == nil && conn != nil && attempt.Err() == nil
		}(i)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("portscan: %w", err)
	}
	return results, nil
}
