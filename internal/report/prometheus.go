package report

import (
	"fmt"
	"io"
	"strings"

	"netlens/internal/probe"
)

// WritePrometheus emits metrics in Prometheus text exposition format (0.0.4).
func WritePrometheus(w io.Writer, summary probe.Summary) error {
	var b strings.Builder

	b.WriteString("# HELP netlens_probe_status Probe status code (0=ok, 1=warn, 2=critical).\n")
	b.WriteString("# TYPE netlens_probe_status gauge\n")
	for _, r := range summary.Results {
		fmt.Fprintf(&b, "netlens_probe_status{target=\"%s\",host=\"%s\"} %d\n",
			escLabel(r.Target), escLabel(r.Host), r.Status.Rank())
	}

	b.WriteString("# HELP netlens_dns_duration_seconds DNS lookup duration in seconds.\n")
	b.WriteString("# TYPE netlens_dns_duration_seconds gauge\n")
	b.WriteString("# HELP netlens_dns_record_count Total DNS records resolved for target.\n")
	b.WriteString("# TYPE netlens_dns_record_count gauge\n")
	for _, r := range summary.Results {
		if r.DNS == nil {
			continue
		}
		count := 0
		for _, vals := range r.DNS.Records {
			count += len(vals)
		}
		labels := fmt.Sprintf("target=\"%s\",host=\"%s\"", escLabel(r.Target), escLabel(r.Host))
		fmt.Fprintf(&b, "netlens_dns_duration_seconds{%s} %.6f\n", labels, r.DNS.DurationMs/1000.0)
		fmt.Fprintf(&b, "netlens_dns_record_count{%s} %d\n", labels, count)
	}

	b.WriteString("# HELP netlens_tls_duration_seconds TLS handshake duration in seconds.\n")
	b.WriteString("# TYPE netlens_tls_duration_seconds gauge\n")
	b.WriteString("# HELP netlens_tls_cert_expiry_days Days remaining until leaf certificate expiry.\n")
	b.WriteString("# TYPE netlens_tls_cert_expiry_days gauge\n")
	for _, r := range summary.Results {
		if r.TLS == nil {
			continue
		}
		labels := fmt.Sprintf("target=\"%s\",host=\"%s\"", escLabel(r.Target), escLabel(r.Host))
		fmt.Fprintf(&b, "netlens_tls_duration_seconds{%s} %.6f\n", labels, r.TLS.DurationMs/1000.0)
		if r.TLS.Error == "" {
			fmt.Fprintf(&b, "netlens_tls_cert_expiry_days{%s} %d\n", labels, r.TLS.DaysRemaining)
		}
	}

	b.WriteString("# HELP netlens_http_status_code Final HTTP status code returned by target.\n")
	b.WriteString("# TYPE netlens_http_status_code gauge\n")
	b.WriteString("# HELP netlens_http_duration_seconds Total HTTP probe duration in seconds.\n")
	b.WriteString("# TYPE netlens_http_duration_seconds gauge\n")
	b.WriteString("# HELP netlens_http_ttfb_seconds HTTP time to first byte in seconds.\n")
	b.WriteString("# TYPE netlens_http_ttfb_seconds gauge\n")
	b.WriteString("# HELP netlens_http_redirects_total Number of HTTP redirects followed.\n")
	b.WriteString("# TYPE netlens_http_redirects_total gauge\n")
	for _, r := range summary.Results {
		if r.HTTP == nil {
			continue
		}
		labels := fmt.Sprintf("target=\"%s\",host=\"%s\"", escLabel(r.Target), escLabel(r.Host))
		fmt.Fprintf(&b, "netlens_http_status_code{%s} %d\n", labels, r.HTTP.StatusCode)
		fmt.Fprintf(&b, "netlens_http_duration_seconds{%s} %.6f\n", labels, r.HTTP.Timings.TotalMs/1000.0)
		fmt.Fprintf(&b, "netlens_http_ttfb_seconds{%s} %.6f\n", labels, r.HTTP.Timings.TTFBMs/1000.0)
		fmt.Fprintf(&b, "netlens_http_redirects_total{%s} %d\n", labels, len(r.HTTP.Redirects))
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func escLabel(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	return s
}
