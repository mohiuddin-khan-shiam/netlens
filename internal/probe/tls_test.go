package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"netlens/internal/exitcode"
)

type mockTLSDialer struct {
	sess *TLSSession
	err  error
}

func (m mockTLSDialer) DialTLS(context.Context, string, string, TLSOptions) (*TLSSession, error) {
	return m.sess, m.err
}

func makeTestCert(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestProbeTLSThresholds(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		host      string
		dnsNames  []string
		notAfter  time.Time
		version   uint16
		verified  bool
		dialErr   error
		wantState exitcode.Status
	}{
		{
			name:      "valid 90 days",
			host:      "app.example.com",
			dnsNames:  []string{"app.example.com"},
			notAfter:  now.Add(90 * 24 * time.Hour),
			version:   tls.VersionTLS13,
			verified:  true,
			wantState: exitcode.StatusOK,
		},
		{
			name:      "warn 15 days",
			host:      "app.example.com",
			dnsNames:  []string{"app.example.com"},
			notAfter:  now.Add(15 * 24 * time.Hour),
			version:   tls.VersionTLS13,
			verified:  true,
			wantState: exitcode.StatusWarn,
		},
		{
			name:      "critical 3 days",
			host:      "app.example.com",
			dnsNames:  []string{"app.example.com"},
			notAfter:  now.Add(3 * 24 * time.Hour),
			version:   tls.VersionTLS13,
			verified:  true,
			wantState: exitcode.StatusCritical,
		},
		{
			name:      "expired",
			host:      "app.example.com",
			dnsNames:  []string{"app.example.com"},
			notAfter:  now.Add(-2 * 24 * time.Hour),
			version:   tls.VersionTLS13,
			verified:  true,
			wantState: exitcode.StatusCritical,
		},
		{
			name:      "hostname mismatch",
			host:      "other.example.com",
			dnsNames:  []string{"app.example.com"},
			notAfter:  now.Add(90 * 24 * time.Hour),
			version:   tls.VersionTLS13,
			verified:  true,
			wantState: exitcode.StatusCritical,
		},
		{
			name:      "unverified warns",
			host:      "app.example.com",
			dnsNames:  []string{"app.example.com"},
			notAfter:  now.Add(90 * 24 * time.Hour),
			version:   tls.VersionTLS13,
			verified:  false,
			wantState: exitcode.StatusWarn,
		},
		{
			name:      "dial error critical",
			host:      "app.example.com",
			dialErr:   errors.New("connection refused"),
			wantState: exitcode.StatusCritical,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var dialer TLSDialer
			if tc.dialErr != nil {
				dialer = mockTLSDialer{err: tc.dialErr}
			} else {
				cert := makeTestCert(t, tc.dnsNames, now.Add(-24*time.Hour), tc.notAfter)
				dialer = mockTLSDialer{
					sess: &TLSSession{
						Version:          tc.version,
						CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
						PeerCertificates: []*x509.Certificate{cert},
						Verified:         tc.verified,
					},
				}
			}

			res := ProbeTLS(context.Background(), dialer, tc.host, 443, TLSOptions{
				Thresholds: DefaultThresholds(),
				Now:        func() time.Time { return now },
			})
			if res.Status != tc.wantState {
				t.Fatalf("status = %s, want %s (msg=%s)", res.Status, tc.wantState, res.Message)
			}
		})
	}
}

func TestProbeTLSWithHTTPTestServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	res := ProbeTLS(context.Background(), SystemTLSDialer{}, u.Hostname(), port, TLSOptions{
		RootCAs:    pool,
		Timeout:    5 * time.Second,
		Thresholds: Thresholds{TLSWarnDays: 1, TLSCritDays: 0},
	})
	if res.Error != "" {
		t.Fatalf("unexpected TLS error: %s", res.Error)
	}
	if !res.Verified {
		t.Fatalf("expected verified TLS session with server RootCAs")
	}
	if len(res.Chain) == 0 {
		t.Fatalf("expected non-empty peer certificate chain")
	}
}
