# Roadmap

## v0.2.0
- Optional DNS-over-HTTPS (DoH) and custom nameserver selection (`--resolver`).
- HTTP/2 ALPN negotiation reporting and response header policy assertions.
- Per-hop DNS/TCP/TLS timing display in Markdown and table verbose mode.

## v0.3.0
- Baseline comparison mode (`netlens diff`) for regression monitoring in CI.
- Continuous watch mode with bounded jittered intervals.
- Optional OpenTelemetry / SARIF summary export if needed without adding dependencies.
