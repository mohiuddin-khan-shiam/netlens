package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netlens/internal/exitcode"
	"netlens/internal/probe"
)

type stubResolver struct{}

func (stubResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
}
func (stubResolver) LookupCNAME(context.Context, string) (string, error) { return "", nil }
func (stubResolver) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, nil }
func (stubResolver) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }
func (stubResolver) LookupNS(context.Context, string) ([]*net.NS, error) { return nil, nil }

func TestRunVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &out, &errBuf, nil); code != exitcode.OK {
		t.Fatalf("version exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "netlens") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if code := run(context.Background(), []string{"help"}, &out, &errBuf, nil); code != exitcode.OK {
		t.Fatalf("help exit = %d, want 0", code)
	}

	if code := run(context.Background(), []string{"unknown"}, &out, &errBuf, nil); code != exitcode.UsageErr {
		t.Fatalf("unknown cmd exit = %d, want %d", code, exitcode.UsageErr)
	}
}

func TestRunProbeAndBatchOffline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/warn" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy"))
	}))
	defer srv.Close()

	runner := &probe.Runner{Resolver: stubResolver{}}

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"probe", "-format", "json", "-checks", "dns,http", srv.URL}, &out, &errBuf, runner)
	if code != exitcode.OK {
		t.Fatalf("probe ok exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"status": "ok"`) {
		t.Fatalf("expected ok json output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"probe", "-format", "prometheus", "-checks", "http", srv.URL + "/warn"}, &out, &errBuf, runner)
	if code != exitcode.Warn {
		t.Fatalf("probe warn exit = %d, want 1 (stderr=%s)", code, errBuf.String())
	}

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "targets.json")
	cfg := `{"targets":[{"name":"local","url":"` + srv.URL + `","checks":["dns","http"],"expected_status":200}]}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"batch", "-f", cfgPath, "-format", "markdown"}, &out, &errBuf, runner)
	if code != exitcode.OK {
		t.Fatalf("batch exit = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "## netlens Diagnostic Report") {
		t.Fatalf("expected markdown header:\n%s", out.String())
	}
}
