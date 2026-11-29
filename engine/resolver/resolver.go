// Package resolver performs bounded, concurrent IPv4 DNS lookups.
package resolver

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"reconduit/engine/internal"
)

const (
	DefaultWorkers = 20
	DefaultTimeout = 3 * time.Second
)

// LookupFunc matches net.Resolver.LookupIP and allows offline testing.
type LookupFunc func(context.Context, string, string) ([]net.IP, error)

// Config controls concurrency and the timeout of each lookup. Zero values use
// defaults; negative values are invalid. A nil Lookup uses the system resolver.
type Config struct {
	Workers int
	Timeout time.Duration
	Lookup  LookupFunc
}

// Resolver can be reused. Its lookup function must be safe for concurrent calls.
type Resolver struct {
	workers int
	timeout time.Duration
	lookup  LookupFunc
}

func New(config Config) (*Resolver, error) {
	if config.Workers < 0 {
		return nil, fmt.Errorf("resolver: workers must not be negative")
	}
	if config.Timeout < 0 {
		return nil, fmt.Errorf("resolver: timeout must not be negative")
	}
	if config.Workers == 0 {
		config.Workers = DefaultWorkers
	}
	if config.Timeout == 0 {
		config.Timeout = DefaultTimeout
	}
	if config.Lookup == nil {
		config.Lookup = net.DefaultResolver.LookupIP
	}
	return &Resolver{workers: config.Workers, timeout: config.Timeout, lookup: config.Lookup}, nil
}

// Resolve returns results in input order, with unique IPv4 addresses sorted
// within each domain. Lookup failures (including per-domain timeouts) yield one
// unresolved result. Parent cancellation aborts the stage and returns an error.
// An empty input returns a non-nil empty slice, which JSON encodes as [].
func (r *Resolver) Resolve(ctx context.Context, domains []string) ([]internal.HostResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolver: %w", err)
	}
	results := make([]internal.HostResult, 0, len(domains))
	if len(domains) == 0 {
		return results, nil
	}
	groups := make([][]internal.HostResult, len(domains))
	jobs := make(chan int)
	workers := min(r.workers, len(domains))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					continue
				}
				groups[index] = r.resolveOne(ctx, domains[index])
			}
		}()
	}
feed:
	for index := range domains {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolver: %w", err)
	}
	for _, group := range groups {
		results = append(results, group...)
	}
	return results, nil
}

func (r *Resolver) resolveOne(ctx context.Context, domain string) []internal.HostResult {
	unresolved := []internal.HostResult{{Domain: domain}}
	if strings.TrimSpace(domain) == "" {
		return unresolved
	}
	lookupCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	addresses, err := r.lookup(lookupCtx, "ip4", domain)
	if err != nil || lookupCtx.Err() != nil {
		return unresolved
	}
	unique := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		if ip := address.To4(); ip != nil {
			unique[ip.String()] = struct{}{}
		}
	}
	if len(unique) == 0 {
		return unresolved
	}
	ips := make([]string, 0, len(unique))
	for ip := range unique {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	results := make([]internal.HostResult, 0, len(ips))
	for _, ip := range ips {
		results = append(results, internal.HostResult{Domain: domain, IP: ip, Resolved: true})
	}
	return results
}
