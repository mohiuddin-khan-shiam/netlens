package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"netlens/internal/probe"
)

// WriteTable writes an aligned human-readable diagnostic table to w.
func WriteTable(w io.Writer, summary probe.Summary) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "TARGET\tSTATUS\tDNS(ms)\tTLS\tHTTP\tTOTAL(ms)\tDETAIL"); err != nil {
		return err
	}
	for _, r := range summary.Results {
		dnsCol := "-"
		if r.DNS != nil {
			dnsCol = fmt.Sprintf("%.1f", r.DNS.DurationMs)
		}
		tlsCol := "-"
		if r.TLS != nil {
			if r.TLS.Error != "" {
				tlsCol = "ERR"
			} else {
				tlsCol = fmt.Sprintf("%dd (%s)", r.TLS.DaysRemaining, r.TLS.Version)
			}
		}
		httpCol := "-"
		totalCol := "-"
		if r.HTTP != nil {
			if r.HTTP.StatusCode > 0 {
				httpCol = fmt.Sprintf("%d", r.HTTP.StatusCode)
			} else if r.HTTP.Error != "" {
				httpCol = "ERR"
			}
			totalCol = fmt.Sprintf("%.1f", r.HTTP.Timings.TotalMs)
		}
		detail := strings.Join(r.Messages, "; ")
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Target, strings.ToUpper(string(r.Status)), dnsCol, tlsCol, httpCol, totalCol, detail); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\nSummary: total=%d ok=%d warn=%d critical=%d status=%s\n",
		summary.Total, summary.OK, summary.Warn, summary.Critical, strings.ToUpper(string(summary.Status)))
	return err
}
