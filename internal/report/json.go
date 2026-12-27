package report

import (
	"encoding/json"
	"io"

	"netlens/internal/probe"
)

// WriteJSON encodes summary as pretty-printed JSON.
func WriteJSON(w io.Writer, summary probe.Summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}
