// Package httpprobe probes root URLs with bounded HTTP GET requests.
package httpprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"reconduit/engine/internal"
)

const (
	DefaultConcurrency        = 10
	DefaultTimeout            = 3 * time.Second
	DefaultMaxBodyBytes int64 = 1 << 20
	MaxRate                   = 1_000_000
)

var titlePattern = regexp.MustCompile(`(?is)<title(?:\s[^>]*)?>(.*?)</title\s*>`)
var commentPattern = regexp.MustCompile(`(?s)<!--.*?-->`)

// Config uses defaults for zero values. InsecureTLS must be explicitly enabled
// to inspect endpoints with untrusted or mismatched certificates.
type Config struct {
	Concurrency  int
	Timeout      time.Duration
	MaxBodyBytes int64
	Rate         int
	InsecureTLS  bool
}

type Prober struct {
	config Config
}

func New(config Config) (*Prober, error) {
	if config.Concurrency < 0 || config.Timeout < 0 || config.MaxBodyBytes < 0 || config.Rate < 0 {
		return nil, fmt.Errorf("httpprobe: concurrency, timeout, body limit and rate must not be negative")
	}
	if config.Rate > MaxRate {
		return nil, fmt.Errorf("httpprobe: rate must not exceed %d requests per second", MaxRate)
	}
	if config.Concurrency == 0 {
		config.Concurrency = DefaultConcurrency
	}
	if config.Timeout == 0 {
		config.Timeout = DefaultTimeout
	}
	if config.MaxBodyBytes == 0 {
		config.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return &Prober{config: config}, nil
}

// Probe accepts endpoints already filtered to open ports by the caller. A
// domain sets the HTTP Host and TLS SNI while dialing the supplied IP directly.
// HTTPS is tried first, then HTTP on protocol/connection failure. Certificate
// verification failures and timeouts never downgrade to HTTP. Each endpoint
// yields at most one result. Failed endpoints are omitted.
func (p *Prober) Probe(ctx context.Context, endpoints []internal.ProbeEndpoint) ([]internal.HttpResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("httpprobe: %w", err)
	}
	unique := make([]internal.ProbeEndpoint, 0, len(endpoints))
	seen := make(map[string]bool, len(endpoints))
	for _, endpoint := range endpoints {
		ip := net.ParseIP(endpoint.IP)
		if ip == nil || endpoint.Port < 1 || endpoint.Port > 65535 {
			return nil, fmt.Errorf("httpprobe: invalid endpoint %q:%d", endpoint.IP, endpoint.Port)
		}
		endpoint.IP = ip.String()
		if endpoint.Domain != "" && !ValidDomain(endpoint.Domain) {
			return nil, fmt.Errorf("httpprobe: invalid domain %q", endpoint.Domain)
		}
		endpoint.Domain = strings.ToLower(endpoint.Domain)
		key := endpoint.Domain + "\x00" + net.JoinHostPort(endpoint.IP, strconv.Itoa(endpoint.Port))
		if !seen[key] {
			seen[key] = true
			unique = append(unique, endpoint)
		}
	}
	groups := make([]*internal.HttpResult, len(unique))
	semaphore := make(chan struct{}, p.config.Concurrency)
	pacer := internal.NewPacer(p.config.Rate)
	var wg sync.WaitGroup
probe:
	for i := range unique {
		select {
		case <-ctx.Done():
			break probe
		case semaphore <- struct{}{}:
		}
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			defer func() { <-semaphore }()
			endpoint := unique[index]
			address := net.JoinHostPort(endpoint.IP, strconv.Itoa(endpoint.Port))
			transport := &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, address)
				},
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					ServerName: endpoint.Domain,
					// Explicit opt-in is required; verification is enabled by default.
					InsecureSkipVerify: p.config.InsecureTLS, // #nosec G402
				},
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 64 << 10,
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{
				Transport:     transport,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			host := endpoint.Domain
			if host == "" {
				host = endpoint.IP
			}
			url := ""
			for _, scheme := range []string{"https", "http"} {
				if ctx.Err() != nil {
					return
				}
				url = scheme + "://" + net.JoinHostPort(host, strconv.Itoa(endpoint.Port))
				result, err := p.request(ctx, client, url, endpoint, pacer)
				if err == nil {
					groups[index] = result
					return
				}
				var networkError net.Error
				if errors.As(err, &networkError) && networkError.Timeout() {
					return
				}
				var unknown x509.UnknownAuthorityError
				var hostname x509.HostnameError
				var invalid x509.CertificateInvalidError
				if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) {
					return
				}
			}
		}(i)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("httpprobe: %w", err)
	}
	results := make([]internal.HttpResult, 0, len(unique))
	for _, group := range groups {
		if group != nil {
			results = append(results, *group)
		}
	}
	return results, nil
}

func (p *Prober) request(
	ctx context.Context, client *http.Client, url string, endpoint internal.ProbeEndpoint, pacer *internal.Pacer,
) (*internal.HttpResult, error) {
	if err := pacer.Wait(ctx); err != nil {
		return nil, err
	}
	attempt, cancel := context.WithTimeout(ctx, p.config.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(attempt, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "reconduit/0.1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	result := &internal.HttpResult{
		IP: endpoint.IP, Domain: endpoint.Domain, URL: url,
		StatusCode: resp.StatusCode, ServerHeader: resp.Header.Get("Server"),
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.config.MaxBodyBytes))
	if err == nil {
		contentType := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
		if contentType == "" || contentType == "text/html" || contentType == "application/xhtml+xml" {
			result.Title = extractTitle(body)
		}
	}
	// A response remains useful even when its body is truncated or times out.
	return result, nil
}

// ValidDomain reports whether the value is a plain DNS hostname suitable for
// an HTTP Host header and TLS ServerName.
func ValidDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 || net.ParseIP(domain) != nil ||
		strings.ContainsAny(domain, ":/@\\[]%") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
				(char >= '0' && char <= '9') || char == '-') {
				return false
			}
		}
	}
	return true
}

// extractTitle is a bounded best-effort extractor, not a full HTML parser.
func extractTitle(body []byte) string {
	body = commentPattern.ReplaceAll(body, nil)
	match := titlePattern.FindSubmatch(body)
	if len(match) != 2 {
		return ""
	}
	title := strings.Join(strings.Fields(html.UnescapeString(string(match[1]))), " ")
	runes := []rune(title)
	if len(runes) > 512 {
		title = string(runes[:512])
	}
	return title
}
