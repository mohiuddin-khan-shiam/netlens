package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"time"

	"netlens/internal/exitcode"
)

const maxBodyDrainBytes = 1 << 20 // 1 MiB cap per hop

// HTTPOptions configures an HTTP diagnostic probe.
type HTTPOptions struct {
	Timeout        time.Duration
	MaxRedirects   int
	ExpectedStatus int
	Insecure       bool
	RootCAs        *x509.CertPool
	UserAgent      string
	Thresholds     Thresholds
}

type traceCollector struct {
	mu           sync.Mutex
	start        time.Time
	dnsStart     time.Time
	dnsDone      time.Time
	connectStart time.Time
	connectDone  time.Time
	tlsStart     time.Time
	tlsDone      time.Time
	ttfb         time.Time
	reused       bool
}

func newTraceCollector(start time.Time) (*traceCollector, *httptrace.ClientTrace) {
	tc := &traceCollector{start: start}
	ct := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			tc.mu.Lock()
			tc.dnsStart = time.Now()
			tc.mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			tc.mu.Lock()
			tc.dnsDone = time.Now()
			tc.mu.Unlock()
		},
		ConnectStart: func(_, _ string) {
			tc.mu.Lock()
			if tc.connectStart.IsZero() {
				tc.connectStart = time.Now()
			}
			tc.mu.Unlock()
		},
		ConnectDone: func(_, _ string, _ error) {
			tc.mu.Lock()
			tc.connectDone = time.Now()
			tc.mu.Unlock()
		},
		TLSHandshakeStart: func() {
			tc.mu.Lock()
			tc.tlsStart = time.Now()
			tc.mu.Unlock()
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			tc.mu.Lock()
			tc.tlsDone = time.Now()
			tc.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			tc.mu.Lock()
			tc.reused = info.Reused
			tc.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			tc.mu.Lock()
			if tc.ttfb.IsZero() {
				tc.ttfb = time.Now()
			}
			tc.mu.Unlock()
		},
	}
	return tc, ct
}

func (tc *traceCollector) timings(end time.Time) PhaseTimings {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	var p PhaseTimings
	if !tc.dnsStart.IsZero() && !tc.dnsDone.IsZero() && !tc.dnsDone.Before(tc.dnsStart) {
		p.DNSMs = ms(tc.dnsDone.Sub(tc.dnsStart))
	}
	if !tc.connectStart.IsZero() && !tc.connectDone.IsZero() && !tc.connectDone.Before(tc.connectStart) {
		p.TCPMs = ms(tc.connectDone.Sub(tc.connectStart))
	}
	if !tc.tlsStart.IsZero() && !tc.tlsDone.IsZero() && !tc.tlsDone.Before(tc.tlsStart) {
		p.TLSMs = ms(tc.tlsDone.Sub(tc.tlsStart))
	}
	if !tc.ttfb.IsZero() && !tc.ttfb.Before(tc.start) {
		p.TTFBMs = ms(tc.ttfb.Sub(tc.start))
	}
	if !end.Before(tc.start) {
		p.TotalMs = ms(end.Sub(tc.start))
	}
	p.Reused = tc.reused
	return p
}

// ProbeHTTP executes an HTTP GET request, traces redirects manually, and records phase timings.
func ProbeHTTP(ctx context.Context, targetURL string, opts HTTPOptions) *HTTPResult {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "netlens/1.0"
	}
	th := opts.Thresholds.Normalized()

	res := &HTTPResult{
		URL:            targetURL,
		ExpectedStatus: opts.ExpectedStatus,
		Status:         exitcode.StatusOK,
	}

	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		res.Error = fmt.Sprintf("invalid HTTP target URL %q", targetURL)
		res.Status = exitcode.StatusCritical
		res.Message = res.Error
		return res
	}

	transport := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.Insecure, //nolint:gosec // Explicitly controlled by caller --insecure flag.
			RootCAs:            opts.RootCAs,
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	currentURL := targetURL
	var aggregate PhaseTimings
	overallStart := time.Now()

	for hop := 0; hop <= maxRedirects; hop++ {
		hopStart := time.Now()
		tc, ct := newTraceCollector(hopStart)
		reqCtx := httptrace.WithClientTrace(ctx, ct)

		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, currentURL, nil)
		if err != nil {
			res.Error = err.Error()
			res.Status = exitcode.StatusCritical
			res.Message = fmt.Sprintf("failed to build request: %s", err)
			return res
		}
		req.Header.Set("User-Agent", ua)

		resp, err := client.Do(req)
		if err != nil {
			res.Timings = aggregate
			res.Timings.TotalMs = ms(time.Since(overallStart))
			res.Error = err.Error()
			res.Status = exitcode.StatusCritical
			res.Message = fmt.Sprintf("HTTP request failed: %s", err)
			return res
		}

		n, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyDrainBytes))
		_ = resp.Body.Close()
		hopEnd := time.Now()

		hopTimings := tc.timings(hopEnd)
		aggregate.DNSMs += hopTimings.DNSMs
		aggregate.TCPMs += hopTimings.TCPMs
		aggregate.TLSMs += hopTimings.TLSMs
		if hop == 0 {
			aggregate.TTFBMs = hopTimings.TTFBMs
		}

		res.FinalURL = currentURL
		res.StatusCode = resp.StatusCode
		res.Proto = resp.Proto
		res.BytesRead += n

		loc := resp.Header.Get("Location")
		if isRedirectStatus(resp.StatusCode) && loc != "" {
			res.Redirects = append(res.Redirects, RedirectHop{
				URL:        currentURL,
				StatusCode: resp.StatusCode,
				Location:   loc,
				Timings:    hopTimings,
			})
			if hop == maxRedirects {
				res.Timings = aggregate
				res.Timings.TotalMs = ms(time.Since(overallStart))
				res.Error = fmt.Sprintf("exceeded max redirects (%d)", maxRedirects)
				res.Status = exitcode.StatusCritical
				res.Message = res.Error
				return res
			}
			base, err := url.Parse(currentURL)
			if err != nil {
				res.Error = err.Error()
				res.Status = exitcode.StatusCritical
				res.Message = fmt.Sprintf("invalid redirect base URL: %s", err)
				return res
			}
			nextURL, err := base.Parse(loc)
			if err != nil || (nextURL.Scheme != "http" && nextURL.Scheme != "https") {
				res.Error = fmt.Sprintf("unsupported redirect target %q", loc)
				res.Status = exitcode.StatusCritical
				res.Message = res.Error
				return res
			}
			currentURL = nextURL.String()
			continue
		}

		if copyErr != nil {
			res.Error = copyErr.Error()
			res.Status = exitcode.StatusWarn
		}
		break
	}

	aggregate.TotalMs = ms(time.Since(overallStart))
	res.Timings = aggregate

	// Evaluate HTTP status code.
	if opts.ExpectedStatus > 0 {
		if res.StatusCode != opts.ExpectedStatus {
			res.Status = exitcode.StatusCritical
			res.Message = fmt.Sprintf("status %d != expected %d", res.StatusCode, opts.ExpectedStatus)
			return res
		}
	} else {
		switch {
		case res.StatusCode >= 500:
			res.Status = exitcode.StatusCritical
			res.Message = fmt.Sprintf("server error HTTP %d", res.StatusCode)
			return res
		case res.StatusCode >= 400:
			res.Status = exitcode.Combine(res.Status, exitcode.StatusWarn)
			res.Message = fmt.Sprintf("client error HTTP %d", res.StatusCode)
		}
	}

	// Evaluate latency thresholds.
	totalMs := int64(res.Timings.TotalMs)
	switch {
	case totalMs >= th.HTTPCritMs:
		res.Status = exitcode.StatusCritical
		res.Message = fmt.Sprintf("HTTP %d in %.1fms (>= %dms critical threshold)", res.StatusCode, res.Timings.TotalMs, th.HTTPCritMs)
	case totalMs >= th.HTTPWarnMs:
		res.Status = exitcode.Combine(res.Status, exitcode.StatusWarn)
		if res.Message == "" {
			res.Message = fmt.Sprintf("HTTP %d in %.1fms (>= %dms warn threshold)", res.StatusCode, res.Timings.TotalMs, th.HTTPWarnMs)
		}
	default:
		if res.Message == "" {
			res.Message = fmt.Sprintf("HTTP %d in %.1fms", res.StatusCode, res.Timings.TotalMs)
		}
	}

	return res
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}
