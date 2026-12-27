// Package report renders probe summaries as terminal tables, JSON, Markdown, or Prometheus text exposition.
package report

import (
	"fmt"
	"io"
	"strings"

	"netlens/internal/probe"
)

// Format identifies a supported output renderer.
type Format string

const (
	FormatTable      Format = "table"
	FormatJSON       Format = "json"
	FormatMarkdown   Format = "markdown"
	FormatPrometheus Format = "prometheus"
)

// Write formats summary according to format and writes the output to w.
func Write(w io.Writer, summary probe.Summary, format Format) error {
	switch Format(strings.ToLower(strings.TrimSpace(string(format)))) {
	case "", FormatTable:
		return WriteTable(w, summary)
	case FormatJSON:
		return WriteJSON(w, summary)
	case FormatMarkdown:
		return WriteMarkdown(w, summary)
	case FormatPrometheus:
		return WritePrometheus(w, summary)
	default:
		return fmt.Errorf("unsupported format %q (expected table, json, markdown, or prometheus)", format)
	}
}
