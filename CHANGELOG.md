# Changelog

All notable changes to `netlens` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-27

### Added
- Pure Go 1.22+ standard-library DNS (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`), TLS, and HTTP diagnostic probe CLI.
- `httptrace`-based HTTP phase latency breakdown (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `total_ms`) and manual redirect-chain tracing.
- TLS certificate chain, SAN/hostname verification, protocol version, cipher suite, and expiry-threshold checks.
- Strict JSON and zero-dependency YAML-subset batch configuration loader with bounded worker-pool concurrency.
- Output formatters: `table`, `json`, `markdown`, and `prometheus` (`0.0.4`).
- Deterministic exit codes (`0` OK, `1` warn, `2` critical, `3` usage/config error).
- Offline unit and CLI tests plus cross-platform GitHub Actions CI workflow.
- Status note: `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)`.
