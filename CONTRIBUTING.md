# Contributing to netlens

Thank you for helping improve `netlens`.

## Guidelines

1. Keep the module **zero-dependency** (Go 1.22+ standard library only) unless a major design decision is agreed upon in an issue.
2. Keep unit tests 100% offline using `httptest`, mock resolvers, and mock TLS dialers.
3. Run formatting, vetting, and race tests before opening a pull request:
   ```bash
   gofmt -l .
   go vet ./...
   go test -race ./...
   ```
4. Preserve deterministic exit codes (`0` OK, `1` warn, `2` critical, `3` usage/config error).
5. Include clear doc comments on exported types, functions, and CLI flags.
