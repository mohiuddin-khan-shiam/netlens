// Package probe implements DNS, TLS, and HTTP diagnostic probes using only the Go standard library.
package probe

import (
	"crypto/x509"
	"time"

	"netlens/internal/exitcode"
)

// Default threshold and timeout values.
const (
	DefaultTimeout      = 10 * time.Second
	DefaultTLSWarnDays  = 30
	DefaultTLSCritDays  = 7
	DefaultHTTPWarnMs   = int64(1000)
	DefaultHTTPCritMs   = int64(3000)
	DefaultMaxRedirects = 10
	DefaultConcurrency  = 4
)

// Thresholds controls warning and critical evaluation for probes.
type Thresholds struct {
	TLSWarnDays int   `json:"tls_warn_days"`
	TLSCritDays int   `json:"tls_crit_days"`
	HTTPWarnMs  int64 `json:"http_warn_ms"`
	HTTPCritMs  int64 `json:"http_crit_ms"`
}

// DefaultThresholds returns conservative production probe thresholds.
func DefaultThresholds() Thresholds {
	return Thresholds{
		TLSWarnDays: DefaultTLSWarnDays,
		TLSCritDays: DefaultTLSCritDays,
		HTTPWarnMs:  DefaultHTTPWarnMs,
		HTTPCritMs:  DefaultHTTPCritMs,
	}
}

// Normalized fills zero/unset threshold fields with defaults.
func (t Thresholds) Normalized() Thresholds {
	out := t
	if out.TLSWarnDays <= 0 {
		out.TLSWarnDays = DefaultTLSWarnDays
	}
	if out.TLSCritDays <= 0 {
		out.TLSCritDays = DefaultTLSCritDays
	}
	if out.HTTPWarnMs <= 0 {
		out.HTTPWarnMs = DefaultHTTPWarnMs
	}
	if out.HTTPCritMs <= 0 {
		out.HTTPCritMs = DefaultHTTPCritMs
	}
	return out
}

// Target describes a single diagnostic target to probe.
type Target struct {
	Name           string         `json:"name"`
	URL            string         `json:"url,omitempty"`
	Host           string         `json:"host"`
	Port           int            `json:"port,omitempty"`
	Checks         []string       `json:"checks"`
	DNSTypes       []string       `json:"dns_types,omitempty"`
	ExpectedStatus int            `json:"expected_status,omitempty"`
	MaxRedirects   int            `json:"max_redirects,omitempty"`
	Timeout        time.Duration  `json:"-"`
	Insecure       bool           `json:"insecure,omitempty"`
	Thresholds     Thresholds     `json:"thresholds"`
	RootCAs        *x509.CertPool `json:"-"`
}

// Result aggregates all probe outputs for one target.
type Result struct {
	Target    string          `json:"target"`
	Host      string          `json:"host"`
	URL       string          `json:"url,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Status    exitcode.Status `json:"status"`
	Messages  []string        `json:"messages,omitempty"`
	DNS       *DNSResult      `json:"dns,omitempty"`
	TLS       *TLSResult      `json:"tls,omitempty"`
	HTTP      *HTTPResult     `json:"http,omitempty"`
}

// Summary aggregates overall batch results.
type Summary struct {
	Total    int             `json:"total"`
	OK       int             `json:"ok"`
	Warn     int             `json:"warn"`
	Critical int             `json:"critical"`
	Status   exitcode.Status `json:"status"`
	Results  []Result        `json:"results"`
}

// DNSResult holds the outcome of DNS record lookups.
type DNSResult struct {
	Host       string              `json:"host"`
	DurationMs float64             `json:"duration_ms"`
	Records    map[string][]string `json:"records"`
	Errors     map[string]string   `json:"errors,omitempty"`
	Status     exitcode.Status     `json:"status"`
	Message    string              `json:"message,omitempty"`
}

// CertInfo describes a single X.509 certificate in a peer chain.
type CertInfo struct {
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	SerialNumber  string    `json:"serial_number"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	DaysRemaining int       `json:"days_remaining"`
	DNSNames      []string  `json:"dns_names,omitempty"`
	IsCA          bool      `json:"is_ca"`
}

// TLSResult holds TLS handshake details and certificate evaluation.
type TLSResult struct {
	Address       string          `json:"address"`
	ServerName    string          `json:"server_name"`
	DurationMs    float64         `json:"duration_ms"`
	Version       string          `json:"version,omitempty"`
	CipherSuite   string          `json:"cipher_suite,omitempty"`
	Verified      bool            `json:"verified"`
	HostnameMatch bool            `json:"hostname_match"`
	DaysRemaining int             `json:"days_remaining"`
	Chain         []CertInfo      `json:"chain,omitempty"`
	Error         string          `json:"error,omitempty"`
	Status        exitcode.Status `json:"status"`
	Message       string          `json:"message,omitempty"`
}

// PhaseTimings stores per-phase HTTP request latency in milliseconds.
type PhaseTimings struct {
	DNSMs   float64 `json:"dns_ms"`
	TCPMs   float64 `json:"tcp_ms"`
	TLSMs   float64 `json:"tls_ms"`
	TTFBMs  float64 `json:"ttfb_ms"`
	TotalMs float64 `json:"total_ms"`
	Reused  bool    `json:"reused"`
}

// RedirectHop describes one HTTP request/response hop in a redirect chain.
type RedirectHop struct {
	URL        string       `json:"url"`
	StatusCode int          `json:"status_code"`
	Location   string       `json:"location,omitempty"`
	Timings    PhaseTimings `json:"timings"`
}

// HTTPResult holds the outcome of an HTTP diagnostic probe.
type HTTPResult struct {
	URL            string          `json:"url"`
	FinalURL       string          `json:"final_url,omitempty"`
	StatusCode     int             `json:"status_code"`
	ExpectedStatus int             `json:"expected_status,omitempty"`
	Proto          string          `json:"proto,omitempty"`
	BytesRead      int64           `json:"bytes_read"`
	Redirects      []RedirectHop   `json:"redirects,omitempty"`
	Timings        PhaseTimings    `json:"timings"`
	Error          string          `json:"error,omitempty"`
	Status         exitcode.Status `json:"status"`
	Message        string          `json:"message,omitempty"`
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}
