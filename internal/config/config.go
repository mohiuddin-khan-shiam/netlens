// Package config loads and validates batch target configurations in JSON or a documented YAML subset.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netlens/internal/probe"
)

// Defaults specifies shared defaults applied to every target unless overridden.
type Defaults struct {
	TimeoutMs    int      `json:"timeout_ms,omitempty"`
	TLSWarnDays  int      `json:"tls_warn_days,omitempty"`
	TLSCritDays  int      `json:"tls_crit_days,omitempty"`
	HTTPWarnMs   int64    `json:"http_warn_ms,omitempty"`
	HTTPCritMs   int64    `json:"http_crit_ms,omitempty"`
	MaxRedirects int      `json:"max_redirects,omitempty"`
	DNSTypes     []string `json:"dns_types,omitempty"`
	Concurrency  int      `json:"concurrency,omitempty"`
	Insecure     bool     `json:"insecure,omitempty"`
}

// TargetSpec is the serializable representation of a single probe target.
type TargetSpec struct {
	Name           string   `json:"name,omitempty"`
	URL            string   `json:"url,omitempty"`
	Host           string   `json:"host,omitempty"`
	Port           int      `json:"port,omitempty"`
	Checks         []string `json:"checks,omitempty"`
	DNSTypes       []string `json:"dns_types,omitempty"`
	ExpectedStatus int      `json:"expected_status,omitempty"`
	MaxRedirects   int      `json:"max_redirects,omitempty"`
	TimeoutMs      int      `json:"timeout_ms,omitempty"`
	TLSWarnDays    int      `json:"tls_warn_days,omitempty"`
	TLSCritDays    int      `json:"tls_crit_days,omitempty"`
	HTTPWarnMs     int64    `json:"http_warn_ms,omitempty"`
	HTTPCritMs     int64    `json:"http_crit_ms,omitempty"`
	Insecure       *bool    `json:"insecure,omitempty"`
}

// BatchConfig represents a parsed batch probe configuration file.
type BatchConfig struct {
	Defaults Defaults     `json:"defaults"`
	Targets  []TargetSpec `json:"targets"`
}

// LoadFile reads and parses a JSON or YAML-subset batch configuration file.
func LoadFile(path string) (BatchConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return BatchConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json":
		return ParseJSON(data)
	case ".yaml", ".yml":
		return ParseYAMLSubset(data)
	default:
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			return ParseJSON(data)
		}
		return ParseYAMLSubset(data)
	}
}

// ParseJSON decodes a strict BatchConfig JSON document.
func ParseJSON(data []byte) (BatchConfig, error) {
	var cfg BatchConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return BatchConfig{}, fmt.Errorf("parse JSON config: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return BatchConfig{}, fmt.Errorf("parse JSON config: unexpected trailing content")
	}
	if err := cfg.Validate(); err != nil {
		return BatchConfig{}, err
	}
	return cfg, nil
}

// ParseYAMLSubset parses a zero-dependency YAML subset supporting defaults and targets lists.
func ParseYAMLSubset(data []byte) (BatchConfig, error) {
	var cfg BatchConfig
	lines := strings.Split(string(data), "\n")
	section := ""
	currentTarget := -1

	for idx, rawLine := range lines {
		lineNo := idx + 1
		cleaned := stripYAMLComment(rawLine)
		if strings.TrimSpace(cleaned) == "" {
			continue
		}
		indent := countLeadingSpaces(cleaned)
		trimmed := strings.TrimSpace(cleaned)

		if indent == 0 {
			switch trimmed {
			case "defaults:":
				section = "defaults"
				continue
			case "targets:":
				section = "targets"
				continue
			default:
				return BatchConfig{}, fmt.Errorf("line %d: unexpected top-level entry %q", lineNo, trimmed)
			}
		}

		switch section {
		case "defaults":
			key, val, err := splitKeyVal(trimmed, lineNo)
			if err != nil {
				return BatchConfig{}, err
			}
			if err := applyDefaultField(&cfg.Defaults, key, val, lineNo); err != nil {
				return BatchConfig{}, err
			}
		case "targets":
			if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
				cfg.Targets = append(cfg.Targets, TargetSpec{})
				currentTarget = len(cfg.Targets) - 1
				rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
				if rest != "" {
					key, val, err := splitKeyVal(rest, lineNo)
					if err != nil {
						return BatchConfig{}, err
					}
					if err := applyTargetField(&cfg.Targets[currentTarget], key, val, lineNo); err != nil {
						return BatchConfig{}, err
					}
				}
				continue
			}
			if currentTarget < 0 {
				return BatchConfig{}, fmt.Errorf("line %d: target property before list item", lineNo)
			}
			key, val, err := splitKeyVal(trimmed, lineNo)
			if err != nil {
				return BatchConfig{}, err
			}
			if err := applyTargetField(&cfg.Targets[currentTarget], key, val, lineNo); err != nil {
				return BatchConfig{}, err
			}
		default:
			return BatchConfig{}, fmt.Errorf("line %d: indented line outside defaults/targets section", lineNo)
		}
	}

	if err := cfg.Validate(); err != nil {
		return BatchConfig{}, err
	}
	return cfg, nil
}

// Validate checks that the configuration contains at least one well-formed target.
func (c BatchConfig) Validate() error {
	if len(c.Targets) == 0 {
		return fmt.Errorf("config must contain at least one target")
	}
	for i, t := range c.Targets {
		if strings.TrimSpace(t.URL) == "" && strings.TrimSpace(t.Host) == "" {
			return fmt.Errorf("target[%d]: either url or host is required", i)
		}
		if t.Port < 0 || t.Port > 65535 {
			return fmt.Errorf("target[%d]: port %d out of range 1..65535", i, t.Port)
		}
		if t.TimeoutMs < 0 {
			return fmt.Errorf("target[%d]: timeout_ms cannot be negative", i)
		}
		if t.ExpectedStatus != 0 && (t.ExpectedStatus < 100 || t.ExpectedStatus > 599) {
			return fmt.Errorf("target[%d]: expected_status %d out of range 100..599", i, t.ExpectedStatus)
		}
	}
	if c.Defaults.Concurrency < 0 {
		return fmt.Errorf("defaults.concurrency cannot be negative")
	}
	if c.Defaults.TimeoutMs < 0 {
		return fmt.Errorf("defaults.timeout_ms cannot be negative")
	}
	return nil
}

// ToProbeTargets expands defaults onto each TargetSpec to produce executable probe.Target values.
func (c BatchConfig) ToProbeTargets() ([]probe.Target, int) {
	concurrency := c.Defaults.Concurrency
	if concurrency <= 0 {
		concurrency = probe.DefaultConcurrency
	}
	baseTimeout := probe.DefaultTimeout
	if c.Defaults.TimeoutMs > 0 {
		baseTimeout = time.Duration(c.Defaults.TimeoutMs) * time.Millisecond
	}
	baseTh := probe.Thresholds{
		TLSWarnDays: c.Defaults.TLSWarnDays,
		TLSCritDays: c.Defaults.TLSCritDays,
		HTTPWarnMs:  c.Defaults.HTTPWarnMs,
		HTTPCritMs:  c.Defaults.HTTPCritMs,
	}.Normalized()

	out := make([]probe.Target, 0, len(c.Targets))
	for _, s := range c.Targets {
		th := baseTh
		if s.TLSWarnDays > 0 {
			th.TLSWarnDays = s.TLSWarnDays
		}
		if s.TLSCritDays > 0 {
			th.TLSCritDays = s.TLSCritDays
		}
		if s.HTTPWarnMs > 0 {
			th.HTTPWarnMs = s.HTTPWarnMs
		}
		if s.HTTPCritMs > 0 {
			th.HTTPCritMs = s.HTTPCritMs
		}
		timeout := baseTimeout
		if s.TimeoutMs > 0 {
			timeout = time.Duration(s.TimeoutMs) * time.Millisecond
		}
		maxRedirects := c.Defaults.MaxRedirects
		if s.MaxRedirects > 0 {
			maxRedirects = s.MaxRedirects
		}
		dnsTypes := c.Defaults.DNSTypes
		if len(s.DNSTypes) > 0 {
			dnsTypes = s.DNSTypes
		}
		insecure := c.Defaults.Insecure
		if s.Insecure != nil {
			insecure = *s.Insecure
		}
		out = append(out, probe.Target{
			Name:           s.Name,
			URL:            s.URL,
			Host:           s.Host,
			Port:           s.Port,
			Checks:         s.Checks,
			DNSTypes:       dnsTypes,
			ExpectedStatus: s.ExpectedStatus,
			MaxRedirects:   maxRedirects,
			Timeout:        timeout,
			Insecure:       insecure,
			Thresholds:     th,
		})
	}
	return out, concurrency
}

func applyDefaultField(d *Defaults, key, val string, lineNo int) error {
	switch key {
	case "timeout_ms":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		d.TimeoutMs = n
	case "tls_warn_days":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		d.TLSWarnDays = n
	case "tls_crit_days":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		d.TLSCritDays = n
	case "http_warn_ms":
		n, err := parseInt64(val, lineNo, key)
		if err != nil {
			return err
		}
		d.HTTPWarnMs = n
	case "http_crit_ms":
		n, err := parseInt64(val, lineNo, key)
		if err != nil {
			return err
		}
		d.HTTPCritMs = n
	case "max_redirects":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		d.MaxRedirects = n
	case "concurrency":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		d.Concurrency = n
	case "insecure":
		b, err := parseBool(val, lineNo, key)
		if err != nil {
			return err
		}
		d.Insecure = b
	case "dns_types":
		d.DNSTypes = parseInlineList(val)
	default:
		return fmt.Errorf("line %d: unknown defaults field %q", lineNo, key)
	}
	return nil
}

func applyTargetField(t *TargetSpec, key, val string, lineNo int) error {
	switch key {
	case "name":
		t.Name = unquote(val)
	case "url":
		t.URL = unquote(val)
	case "host":
		t.Host = unquote(val)
	case "port":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		t.Port = n
	case "checks":
		t.Checks = parseInlineList(val)
	case "dns_types":
		t.DNSTypes = parseInlineList(val)
	case "expected_status":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		t.ExpectedStatus = n
	case "max_redirects":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		t.MaxRedirects = n
	case "timeout_ms":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		t.TimeoutMs = n
	case "tls_warn_days":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		t.TLSWarnDays = n
	case "tls_crit_days":
		n, err := parseInt(val, lineNo, key)
		if err != nil {
			return err
		}
		t.TLSCritDays = n
	case "http_warn_ms":
		n, err := parseInt64(val, lineNo, key)
		if err != nil {
			return err
		}
		t.HTTPWarnMs = n
	case "http_crit_ms":
		n, err := parseInt64(val, lineNo, key)
		if err != nil {
			return err
		}
		t.HTTPCritMs = n
	case "insecure":
		b, err := parseBool(val, lineNo, key)
		if err != nil {
			return err
		}
		t.Insecure = &b
	default:
		return fmt.Errorf("line %d: unknown target field %q", lineNo, key)
	}
	return nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else {
			break
		}
	}
	return n
}

func splitKeyVal(s string, lineNo int) (string, string, error) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", fmt.Errorf("line %d: expected key: value, got %q", lineNo, s)
	}
	key := strings.TrimSpace(s[:idx])
	val := strings.TrimSpace(s[idx+1:])
	return key, val, nil
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseInlineList(s string) []string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := unquote(p)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func parseInt(val string, lineNo int, key string) (int, error) {
	n, err := strconv.Atoi(unquote(val))
	if err != nil {
		return 0, fmt.Errorf("line %d: invalid integer for %s: %q", lineNo, key, val)
	}
	return n, nil
}

func parseInt64(val string, lineNo int, key string) (int64, error) {
	n, err := strconv.ParseInt(unquote(val), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("line %d: invalid integer for %s: %q", lineNo, key, val)
	}
	return n, nil
}

func parseBool(val string, lineNo int, key string) (bool, error) {
	b, err := strconv.ParseBool(strings.ToLower(unquote(val)))
	if err != nil {
		return false, fmt.Errorf("line %d: invalid boolean for %s: %q", lineNo, key, val)
	}
	return b, nil
}
