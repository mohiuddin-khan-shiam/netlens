package probe

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"netlens/internal/exitcode"
)

// Runner coordinates DNS, TLS, and HTTP probes with injectable dependencies.
type Runner struct {
	Resolver  DNSResolver
	TLSDialer TLSDialer
	Now       func() time.Time
}

// NewRunner creates a Runner backed by standard library network implementations.
func NewRunner() *Runner {
	return &Runner{
		Resolver:  SystemResolver{},
		TLSDialer: SystemTLSDialer{},
		Now:       time.Now,
	}
}

// Run executes all configured checks for a single target.
func (r *Runner) Run(ctx context.Context, target Target) Result {
	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	normalized := normalizeTarget(target)
	res := Result{
		Target:    normalized.Name,
		Host:      normalized.Host,
		URL:       normalized.URL,
		Timestamp: nowFn().UTC(),
		Status:    exitcode.StatusOK,
	}

	timeout := normalized.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	for _, raw := range normalized.Checks {
		check := strings.ToLower(strings.TrimSpace(raw))
		switch check {
		case "dns":
			dnsRes := ProbeDNS(ctx, r.Resolver, normalized.Host, normalized.DNSTypes)
			res.DNS = dnsRes
			res.Status = exitcode.Combine(res.Status, dnsRes.Status)
			res.Messages = append(res.Messages, "dns: "+dnsRes.Message)
		case "tls":
			tlsRes := ProbeTLS(ctx, r.TLSDialer, normalized.Host, normalized.Port, TLSOptions{
				Timeout:    timeout,
				Insecure:   normalized.Insecure,
				RootCAs:    normalized.RootCAs,
				Thresholds: normalized.Thresholds,
				Now:        nowFn,
			})
			res.TLS = tlsRes
			res.Status = exitcode.Combine(res.Status, tlsRes.Status)
			res.Messages = append(res.Messages, "tls: "+tlsRes.Message)
		case "http":
			httpRes := ProbeHTTP(ctx, normalized.URL, HTTPOptions{
				Timeout:        timeout,
				MaxRedirects:   normalized.MaxRedirects,
				ExpectedStatus: normalized.ExpectedStatus,
				Insecure:       normalized.Insecure,
				RootCAs:        normalized.RootCAs,
				Thresholds:     normalized.Thresholds,
			})
			res.HTTP = httpRes
			res.Status = exitcode.Combine(res.Status, httpRes.Status)
			res.Messages = append(res.Messages, "http: "+httpRes.Message)
		default:
			res.Status = exitcode.Combine(res.Status, exitcode.StatusWarn)
			res.Messages = append(res.Messages, fmt.Sprintf("unknown check %q ignored", check))
		}
	}

	return res
}

// RunBatch runs all targets concurrently using a bounded worker pool and preserves input order.
func (r *Runner) RunBatch(ctx context.Context, targets []Target, concurrency int) Summary {
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	if concurrency > len(targets) && len(targets) > 0 {
		concurrency = len(targets)
	}

	results := make([]Result, len(targets))
	if len(targets) > 0 {
		jobs := make(chan int, len(targets))
		for i := range targets {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		for w := 0; w < concurrency; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					results[idx] = r.Run(ctx, targets[idx])
				}
			}()
		}
		wg.Wait()
	}

	summary := Summary{
		Total:   len(results),
		Status:  exitcode.StatusOK,
		Results: results,
	}
	for _, res := range results {
		summary.Status = exitcode.Combine(summary.Status, res.Status)
		switch res.Status {
		case exitcode.StatusCritical:
			summary.Critical++
		case exitcode.StatusWarn:
			summary.Warn++
		default:
			summary.OK++
		}
	}
	return summary
}

func normalizeTarget(t Target) Target {
	out := t
	out.Thresholds = t.Thresholds.Normalized()
	if out.URL != "" {
		if parsed, err := url.Parse(out.URL); err == nil {
			if out.Host == "" {
				out.Host = parsed.Hostname()
			}
			if out.Port == 0 {
				if p := parsed.Port(); p != "" {
					if n, convErr := strconv.Atoi(p); convErr == nil {
						out.Port = n
					}
				} else if parsed.Scheme == "https" {
					out.Port = 443
				} else if parsed.Scheme == "http" {
					out.Port = 80
				}
			}
		}
	} else if out.Host != "" {
		port := out.Port
		if port == 0 {
			port = 443
		}
		out.Port = port
		if port == 80 {
			out.URL = "http://" + out.Host
		} else if port == 443 {
			out.URL = "https://" + out.Host
		} else {
			out.URL = fmt.Sprintf("https://%s:%d", out.Host, port)
		}
	}
	if out.Name == "" {
		if out.URL != "" {
			out.Name = out.URL
		} else {
			out.Name = out.Host
		}
	}
	if len(out.Checks) == 0 {
		if strings.HasPrefix(out.URL, "http://") {
			out.Checks = []string{"dns", "http"}
		} else {
			out.Checks = []string{"dns", "tls", "http"}
		}
	}
	return out
}
