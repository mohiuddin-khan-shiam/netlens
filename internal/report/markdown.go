package report

import (
	"fmt"
	"io"
	"strings"

	"netlens/internal/probe"
)

// WriteMarkdown renders summary as a GitHub-flavored Markdown report.
func WriteMarkdown(w io.Writer, summary probe.Summary) error {
	var b strings.Builder
	fmt.Fprintf(&b, "## netlens Diagnostic Report\n\n")
	fmt.Fprintf(&b, "**Overall Status:** `%s` | **Total:** %d | **OK:** %d | **Warn:** %d | **Critical:** %d\n\n",
		strings.ToUpper(string(summary.Status)), summary.Total, summary.OK, summary.Warn, summary.Critical)
	b.WriteString("| Target | Status | DNS (ms) | TLS Expiry | HTTP Status | TTFB (ms) | Total (ms) | Redirects | Notes |\n")
	b.WriteString("| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |\n")

	for _, r := range summary.Results {
		dnsCol := "-"
		if r.DNS != nil {
			dnsCol = fmt.Sprintf("%.1f", r.DNS.DurationMs)
		}
		tlsCol := "-"
		if r.TLS != nil {
			if r.TLS.Error != "" {
				tlsCol = "error"
			} else {
				tlsCol = fmt.Sprintf("%dd (%s)", r.TLS.DaysRemaining, r.TLS.Version)
			}
		}
		httpCol := "-"
		ttfbCol := "-"
		totalCol := "-"
		redirCol := "0"
		if r.HTTP != nil {
			if r.HTTP.StatusCode > 0 {
				httpCol = fmt.Sprintf("%d", r.HTTP.StatusCode)
			} else if r.HTTP.Error != "" {
				httpCol = "error"
			}
			ttfbCol = fmt.Sprintf("%.1f", r.HTTP.Timings.TTFBMs)
			totalCol = fmt.Sprintf("%.1f", r.HTTP.Timings.TotalMs)
			redirCol = fmt.Sprintf("%d", len(r.HTTP.Redirects))
		}
		notes := strings.ReplaceAll(strings.Join(r.Messages, "; "), "|", "\\|")
		target := strings.ReplaceAll(r.Target, "|", "\\|")
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s | %s | %s | %s | %s |\n",
			target, strings.ToUpper(string(r.Status)), dnsCol, tlsCol, httpCol, ttfbCol, totalCol, redirCol, notes)
	}

	_, err := io.WriteString(w, b.String())
	return err
}
