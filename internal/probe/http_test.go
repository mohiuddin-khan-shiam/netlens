package probe

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"netlens/internal/exitcode"
)

func TestProbeHTTPRedirectChainAndPhases(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mid", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/mid", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello netlens"))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	res := ProbeHTTP(context.Background(), srv.URL+"/start", HTTPOptions{
		Timeout:      5 * time.Second,
		MaxRedirects: 5,
		RootCAs:      pool,
		Thresholds:   DefaultThresholds(),
	})
	if res.Status != exitcode.StatusOK {
		t.Fatalf("status = %s, want ok (msg=%s, err=%s)", res.Status, res.Message, res.Error)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200", res.StatusCode)
	}
	if len(res.Redirects) != 2 {
		t.Fatalf("len(Redirects) = %d, want 2", len(res.Redirects))
	}
	if res.Redirects[0].StatusCode != http.StatusMovedPermanently {
		t.Fatalf("hop 0 status = %d, want 301", res.Redirects[0].StatusCode)
	}
	if res.Redirects[1].StatusCode != http.StatusFound {
		t.Fatalf("hop 1 status = %d, want 302", res.Redirects[1].StatusCode)
	}
	if res.BytesRead != int64(len("hello netlens")) {
		t.Fatalf("BytesRead = %d, want %d", res.BytesRead, len("hello netlens"))
	}
	if res.Timings.TotalMs < 0 {
		t.Fatalf("negative TotalMs: %f", res.Timings.TotalMs)
	}
}

func TestProbeHTTPMaxRedirectsExceeded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer srv.Close()

	res := ProbeHTTP(context.Background(), srv.URL+"/loop", HTTPOptions{
		Timeout:      5 * time.Second,
		MaxRedirects: 2,
		Thresholds:   DefaultThresholds(),
	})
	if res.Status != exitcode.StatusCritical {
		t.Fatalf("status = %s, want critical", res.Status)
	}
	if res.Error == "" {
		t.Fatalf("expected max redirect error")
	}
}

func TestProbeHTTPStatusEvaluation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/404":
			w.WriteHeader(http.StatusNotFound)
		case "/503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/201":
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	r404 := ProbeHTTP(context.Background(), srv.URL+"/404", HTTPOptions{Timeout: 5 * time.Second})
	if r404.Status != exitcode.StatusWarn {
		t.Fatalf("404 status = %s, want warn", r404.Status)
	}

	r503 := ProbeHTTP(context.Background(), srv.URL+"/503", HTTPOptions{Timeout: 5 * time.Second})
	if r503.Status != exitcode.StatusCritical {
		t.Fatalf("503 status = %s, want critical", r503.Status)
	}

	rMismatch := ProbeHTTP(context.Background(), srv.URL+"/201", HTTPOptions{
		Timeout:        5 * time.Second,
		ExpectedStatus: http.StatusOK,
	})
	if rMismatch.Status != exitcode.StatusCritical {
		t.Fatalf("expected status mismatch = %s, want critical", rMismatch.Status)
	}
}

func TestProbeHTTPInvalidURL(t *testing.T) {
	res := ProbeHTTP(context.Background(), "ftp://example.com", HTTPOptions{})
	if res.Status != exitcode.StatusCritical {
		t.Fatalf("invalid URL status = %s, want critical", res.Status)
	}
}
