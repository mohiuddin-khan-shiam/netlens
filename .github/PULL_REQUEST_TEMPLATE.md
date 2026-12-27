## Summary

- What changed and why?

## Checklist

- [ ] Keeps `go.mod` zero-dependency (Go 1.22+ stdlib only)
- [ ] `gofmt -l .` produces no output
- [ ] `go vet ./...` passes
- [ ] `go test -race ./...` passes (offline tests)
- [ ] Documentation/examples updated if CLI flags or output formats changed
