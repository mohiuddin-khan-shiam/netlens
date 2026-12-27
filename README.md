# netlens

Single-binary DNS, TLS, and HTTP diagnostic probe CLI written in pure Go 1.22+ standard library with **zero external dependencies**.

> **Verification Status:** `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)` — Go is not installed on the authoring machine. Compilation, `gofmt`, `go vet`, race-enabled unit tests, and cross-platform builds are configured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Features

- **DNS diagnostics:** Resolves `A`, `AAAA`, `CNAME`, `MX`, `TXT`, and `NS` records with total lookup timing and partial-error reporting.
- **TLS inspection:** Checks negotiated protocol version, cipher suite, peer certificate chain, SAN/hostname verification, validity window, and expiry thresholds.
- **HTTP tracing:** Manual redirect-hop tracing (relative and absolute `Location` resolution, loop guard) and `net/http/httptrace` latency phase breakdown (DNS, TCP, TLS, TTFB, total).
- **Batch runner:** Concurrent worker-pool execution from JSON or zero-dependency YAML-subset config files (`examples/targets.json`, `examples/targets.yaml`).
- **Multiple output formats:**
  - `table` — aligned terminal summary table
  - `json` — structured pretty-printed JSON
  - `markdown` — GitHub-flavored Markdown report
  - `prometheus` — Prometheus text exposition format (`0.0.4`) with proper label escaping
- **Deterministic exit codes:**
  - `0` — OK (all checks within thresholds)
  - `1` — Warning (warning threshold breached, no critical)
  - `2` — Critical (critical threshold breached or probe failure)
  - `3` — Usage or configuration error

## Quick Start

Requires Go 1.22+.

```bash
go build -o netlens ./cmd/netlens
```

### Single target probe

```bash
./netlens probe --format table https://example.com
./netlens probe --checks dns,tls --format json example.com
./netlens probe --format prometheus --tls-warn-days 30 --tls-crit-days 7 https://example.com
```

### Batch probe

```bash
./netlens batch -f examples/targets.json --format markdown
./netlens batch -f examples/targets.yaml --concurrency 4 --format json
```

## Architecture

- `cmd/netlens/` — CLI entry point, flag parsing, OS signal handling, and offline CLI tests.
- `internal/exitcode/` — Deterministic status/severity ordering and exit-code mapping.
- `internal/probe/` — Injectable `DNSResolver` and `TLSDialer` interfaces, TLS inspector, `httptrace`-instrumented HTTP probe with redirect tracing, and bounded worker-pool runner.
- `internal/config/` — Strict JSON decoder and documented YAML-subset parser with validation and default expansion.
- `internal/report/` — Renderers for `table`, `json`, `markdown`, and `prometheus`.

### YAML Subset Notes

To stay strictly zero-dependency, `netlens` parses a focused YAML subset supporting:
- `#` comments (outside quotes)
- Top-level `defaults:` and `targets:` sections
- Scalar values (strings, integers, booleans) and inline lists (`[dns, tls, http]`)

Use JSON for complex or multi-line structures.

## Development & Testing

```bash
gofmt -l .
go vet ./...
go test -race -v ./...
```

All tests run 100% offline using mock resolvers/dialers and `httptest.NewTLSServer`.

## License

MIT — Copyright (c) 2026 S. M. Mohiuddin Khan Shiam. See [LICENSE](LICENSE).
