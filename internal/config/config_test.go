package config

import (
	"testing"
)

func TestParseJSONValid(t *testing.T) {
	raw := []byte(`{
		"defaults": {
			"timeout_ms": 5000,
			"tls_warn_days": 21,
			"tls_crit_days": 7,
			"concurrency": 2
		},
		"targets": [
			{
				"name": "Example HTTPS",
				"url": "https://example.com",
				"checks": ["dns", "tls", "http"],
				"expected_status": 200
			}
		]
	}`)

	cfg, err := ParseJSON(raw)
	if err != nil {
		t.Fatalf("ParseJSON error: %v", err)
	}
	targets, conc := cfg.ToProbeTargets()
	if conc != 2 {
		t.Fatalf("concurrency = %d, want 2", conc)
	}
	if len(targets) != 1 || targets[0].Thresholds.TLSWarnDays != 21 {
		t.Fatalf("unexpected expanded targets: %+v", targets)
	}
}

func TestParseJSONRejectsUnknownField(t *testing.T) {
	raw := []byte(`{"targets":[{"url":"https://example.com","bogus":true}]}`)
	if _, err := ParseJSON(raw); err == nil {
		t.Fatalf("expected error for unknown JSON field")
	}
}

func TestParseYAMLSubsetValid(t *testing.T) {
	raw := []byte(`
# Sample batch config
defaults:
  timeout_ms: 4000
  tls_warn_days: 30
  tls_crit_days: 10
  concurrency: 3
  dns_types: [A, AAAA]

targets:
  - name: "API Gateway"
    url: "https://api.example.com/health"
    checks: [dns, tls, http]
    expected_status: 200
  - name: Internal Host # trailing comment
    host: internal.local
    port: 8443
    checks: [tls]
    insecure: true
`)

	cfg, err := ParseYAMLSubset(raw)
	if err != nil {
		t.Fatalf("ParseYAMLSubset error: %v", err)
	}
	if len(cfg.Targets) != 2 {
		t.Fatalf("len(targets) = %d, want 2", len(cfg.Targets))
	}
	targets, conc := cfg.ToProbeTargets()
	if conc != 3 {
		t.Fatalf("concurrency = %d, want 3", conc)
	}
	if !targets[1].Insecure {
		t.Fatalf("expected target[1].Insecure = true")
	}
	if len(targets[0].DNSTypes) != 2 || targets[0].DNSTypes[0] != "A" {
		t.Fatalf("unexpected dns_types: %v", targets[0].DNSTypes)
	}
}

func TestValidateErrors(t *testing.T) {
	if _, err := ParseJSON([]byte(`{"targets":[]}`)); err == nil {
		t.Fatalf("expected error for empty targets")
	}
	if _, err := ParseJSON([]byte(`{"targets":[{"name":"missing"}]}`)); err == nil {
		t.Fatalf("expected error for missing url and host")
	}
	if _, err := ParseJSON([]byte(`{"targets":[{"host":"a.b","port":70000}]}`)); err == nil {
		t.Fatalf("expected error for out-of-range port")
	}
}
