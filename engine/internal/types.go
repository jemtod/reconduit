// Package internal defines the JSON contract shared by the scanner stages.
// Each engine invocation reads one JSON array and writes one JSON array.
// Stage settings (workers, ports, timeouts) are passed as command-line flags.
package internal

// Subdomain represents a name obtained through passive enumeration.
type Subdomain struct {
	Domain string `json:"domain"`
}

// HostResult represents one IPv4 address for a name. Multiple A records produce
// multiple results. Failed lookups have an empty IP and Resolved set to false.
type HostResult struct {
	Domain   string `json:"domain"`
	IP       string `json:"ip"`
	Resolved bool   `json:"resolved"`
}

// PortResult records a TCP connect attempt and its classified outcome.
type PortResult struct {
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Open      bool   `json:"open"`
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
}

// ProbeEndpoint pins a virtual-host request to an already-scanned IP address.
// Domain is optional and supplies the HTTP Host header and TLS SNI name.
type ProbeEndpoint struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Domain string `json:"domain,omitempty"`
}

// HttpResult describes an HTTP response and the IP to which it was pinned.
type HttpResult struct {
	IP           string `json:"ip"`
	Domain       string `json:"domain"`
	URL          string `json:"url"`
	StatusCode   int    `json:"status_code"`
	Title        string `json:"title"`
	ServerHeader string `json:"server_header"`
}
