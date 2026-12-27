# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open a public issue for suspected security vulnerabilities.

Instead, report privately via GitHub Security Advisories once this repository is published, including:
- Affected version and command/flags
- Minimal reproduction steps
- Expected vs. actual behavior and potential impact

## Security Notes

- TLS certificate verification is **enabled by default**; `--insecure` / `insecure: true` is strictly opt-in.
- HTTP response draining is bounded to 1 MiB per hop to limit memory/bandwidth exposure.
- Redirect tracing rejects non-`http`/`https` schemes and enforces `max_redirects`.
- `netlens` runs purely in userspace with zero third-party dependencies.
