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

// PortResult records a TCP connect attempt. Only open results are passed to
// httpprobe; its input accepts the same object with the open field omitted.
type PortResult struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
	Open bool   `json:"open"`
}

// HttpResult describes an HTTP response. Unsuccessful probes produce no item.
type HttpResult struct {
	URL          string `json:"url"`
	StatusCode   int    `json:"status_code"`
	Title        string `json:"title"`
	ServerHeader string `json:"server_header"`
}
