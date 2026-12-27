package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netlens/internal/exitcode"
	"netlens/internal/probe"
)

func sampleSummary() probe.Summary {
	return probe.Summary{
		Total:    1,
		OK:       0,
		Warn:     1,
		Critical: 0,
		Status:   exitcode.StatusWarn,
		Results: []probe.Result{
			{
				Target:    `web "edge"\1`,
				Host:      "edge.example.com",
				URL:       "https://edge.example.com",
				Timestamp: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
				Status:    exitcode.StatusWarn,
				Messages:  []string{"tls: expires in 14 days"},
				DNS: &probe.DNSResult{
					Host:       "edge.example.com",
					DurationMs: 12.5,
					Records:    map[string][]string{"A": {"93.184.216.34"}},
					Status:     exitcode.StatusOK,
				},
				TLS: &probe.TLSResult{
					Version:       "TLS 1.3",
					DurationMs:    28.4,
					DaysRemaining: 14,
					Status:        exitcode.StatusWarn,
				},
				HTTP: &probe.HTTPResult{
					StatusCode: 200,
					Timings:    probe.PhaseTimings{TTFBMs: 42.1, TotalMs: 85.0},
					Redirects:  []probe.RedirectHop{{StatusCode: 301}},
					Status:     exitcode.StatusOK,
				},
			},
		},
	}
}

func TestWriteTable(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleSummary(), FormatTable); err != nil {
		t.Fatalf("Write table: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"TARGET", "WARN", "14d (TLS 1.3)", "200", "Summary: total=1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("table output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleSummary(), FormatJSON); err != nil {
		t.Fatalf("Write json: %v", err)
	}
	var decoded probe.Summary
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Warn != 1 || decoded.Status != exitcode.StatusWarn {
		t.Fatalf("unexpected decoded summary: %+v", decoded)
	}
}

func TestWriteMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleSummary(), FormatMarkdown); err != nil {
		t.Fatalf("Write markdown: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "## netlens Diagnostic Report") || !strings.Contains(out, "| Target |") {
		t.Fatalf("unexpected markdown:\n%s", out)
	}
}

func TestWritePrometheusEscaping(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleSummary(), FormatPrometheus); err != nil {
		t.Fatalf("Write prometheus: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"# TYPE netlens_probe_status gauge",
		`netlens_probe_status{target="web \"edge\"\\1",host="edge.example.com"} 1`,
		"netlens_tls_cert_expiry_days",
		"netlens_http_status_code",
		"netlens_http_redirects_total",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("prometheus output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteUnsupportedFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sampleSummary(), Format("xml")); err == nil {
		t.Fatalf("expected error for unsupported format")
	}
}
