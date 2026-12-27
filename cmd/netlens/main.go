// Command netlens runs DNS, TLS, and HTTP diagnostic probes from a single dependency-free binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"netlens/internal/config"
	"netlens/internal/exitcode"
	"netlens/internal/probe"
	"netlens/internal/report"
)

const version = "0.1.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, probe.NewRunner()))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, runner *probe.Runner) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitcode.UsageErr
	}
	if runner == nil {
		runner = probe.NewRunner()
	}

	switch args[0] {
	case "probe":
		return runProbe(ctx, args[1:], stdout, stderr, runner)
	case "batch":
		return runBatch(ctx, args[1:], stdout, stderr, runner)
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "netlens %s\n", version)
		return exitcode.OK
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitcode.OK
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return exitcode.UsageErr
	}
}

func runProbe(ctx context.Context, args []string, stdout, stderr io.Writer, runner *probe.Runner) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, markdown, prometheus")
	checks := fs.String("checks", "", "Comma-separated checks (dns,tls,http)")
	dnsTypes := fs.String("dns-types", "A,AAAA,CNAME,MX,TXT,NS", "Comma-separated DNS record types")
	timeout := fs.Duration("timeout", probe.DefaultTimeout, "Per-target timeout")
	expectedStatus := fs.Int("expected-status", 0, "Expected HTTP status code (0 uses 2xx/3xx policy)")
	maxRedirects := fs.Int("max-redirects", probe.DefaultMaxRedirects, "Maximum HTTP redirects to follow")
	tlsWarnDays := fs.Int("tls-warn-days", probe.DefaultTLSWarnDays, "TLS expiry warning threshold (days)")
	tlsCritDays := fs.Int("tls-crit-days", probe.DefaultTLSCritDays, "TLS expiry critical threshold (days)")
	httpWarnMs := fs.Int64("http-warn-ms", probe.DefaultHTTPWarnMs, "HTTP latency warning threshold (ms)")
	httpCritMs := fs.Int64("http-crit-ms", probe.DefaultHTTPCritMs, "HTTP latency critical threshold (ms)")
	insecure := fs.Bool("insecure", false, "Skip TLS certificate chain verification")

	if err := fs.Parse(args); err != nil {
		return exitcode.UsageErr
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: netlens probe [flags] <url-or-host>")
		return exitcode.UsageErr
	}

	rawTarget := fs.Arg(0)
	target := probe.Target{
		Name:           rawTarget,
		DNSTypes:       splitCSV(*dnsTypes),
		Checks:         splitCSV(*checks),
		Timeout:        *timeout,
		ExpectedStatus: *expectedStatus,
		MaxRedirects:   *maxRedirects,
		Insecure:       *insecure,
		Thresholds: probe.Thresholds{
			TLSWarnDays: *tlsWarnDays,
			TLSCritDays: *tlsCritDays,
			HTTPWarnMs:  *httpWarnMs,
			HTTPCritMs:  *httpCritMs,
		},
	}
	if strings.HasPrefix(rawTarget, "http://") || strings.HasPrefix(rawTarget, "https://") {
		target.URL = rawTarget
	} else {
		target.Host = rawTarget
	}

	summary := runner.RunBatch(ctx, []probe.Target{target}, 1)
	if err := report.Write(stdout, summary, report.Format(*format)); err != nil {
		_, _ = fmt.Fprintf(stderr, "render report: %s\n", err)
		return exitcode.UsageErr
	}
	return exitcode.Code(summary.Status)
}

func runBatch(ctx context.Context, args []string, stdout, stderr io.Writer, runner *probe.Runner) int {
	fs := flag.NewFlagSet("batch", flag.ContinueOnError)
	fs.SetOutput(stderr)

	configPath := fs.String("f", "", "Path to JSON or YAML target config file")
	format := fs.String("format", "table", "Output format: table, json, markdown, prometheus")
	concurrency := fs.Int("concurrency", 0, "Override worker pool concurrency")
	timeout := fs.Duration("timeout", 0, "Override per-target timeout")

	if err := fs.Parse(args); err != nil {
		return exitcode.UsageErr
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(stderr, "usage: netlens batch -f <targets.json|targets.yaml> [--format table|json|markdown|prometheus]")
		return exitcode.UsageErr
	}

	cfg, err := config.LoadFile(*configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "load config: %s\n", err)
		return exitcode.UsageErr
	}

	targets, cfgConcurrency := cfg.ToProbeTargets()
	if *concurrency > 0 {
		cfgConcurrency = *concurrency
	}
	if *timeout > 0 {
		for i := range targets {
			targets[i].Timeout = *timeout
		}
	}

	summary := runner.RunBatch(ctx, targets, cfgConcurrency)
	if err := report.Write(stdout, summary, report.Format(*format)); err != nil {
		_, _ = fmt.Fprintf(stderr, "render report: %s\n", err)
		return exitcode.UsageErr
	}
	return exitcode.Code(summary.Status)
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, `netlens %s - single-binary DNS/TLS/HTTP diagnostic probe CLI

Usage:
  netlens probe [flags] <url-or-host>
  netlens batch -f <targets.json|targets.yaml> [flags]
  netlens version
  netlens help

Exit codes:
  0  All checks OK
  1  Warning threshold breached (no critical)
  2  Critical threshold breached or probe failed
  3  Usage or configuration error
`, version)
}
