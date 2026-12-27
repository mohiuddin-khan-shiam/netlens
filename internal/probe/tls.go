package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math"
	"net"
	"strconv"
	"time"

	"netlens/internal/exitcode"
)

// TLSSession captures the handshake metadata returned by a TLSDialer.
type TLSSession struct {
	Version          uint16
	CipherSuite      uint16
	PeerCertificates []*x509.Certificate
	Verified         bool
}

// TLSDialer abstracts TLS dialing for offline unit testing.
type TLSDialer interface {
	DialTLS(ctx context.Context, addr string, serverName string, cfg TLSOptions) (*TLSSession, error)
}

// TLSOptions configures a single TLS diagnostic handshake.
type TLSOptions struct {
	Timeout    time.Duration
	Insecure   bool
	RootCAs    *x509.CertPool
	Thresholds Thresholds
	Now        func() time.Time
}

// SystemTLSDialer performs real TLS handshakes using crypto/tls.
type SystemTLSDialer struct{}

// DialTLS establishes a TCP+TLS connection, extracts peer certificates, and immediately closes it.
func (SystemTLSDialer) DialTLS(ctx context.Context, addr string, serverName string, opts TLSOptions) (*TLSSession, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.Insecure, //nolint:gosec // Explicitly controlled by caller --insecure flag.
		RootCAs:            opts.RootCAs,
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    tlsCfg,
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("unexpected connection type %T", conn)
	}
	state := tlsConn.ConnectionState()
	return &TLSSession{
		Version:          state.Version,
		CipherSuite:      state.CipherSuite,
		PeerCertificates: state.PeerCertificates,
		Verified:         !opts.Insecure,
	}, nil
}

// TLSVersionName maps a crypto/tls protocol constant to a human-readable string.
func TLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%04x)", v)
	}
}

// ProbeTLS inspects the TLS protocol version, cipher suite, certificate chain, SAN match, and expiry.
func ProbeTLS(ctx context.Context, dialer TLSDialer, host string, port int, opts TLSOptions) *TLSResult {
	if dialer == nil {
		dialer = SystemTLSDialer{}
	}
	if port <= 0 {
		port = 443
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	th := opts.Thresholds.Normalized()
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	start := time.Now()
	sess, err := dialer.DialTLS(ctx, addr, host, opts)
	elapsed := time.Since(start)

	res := &TLSResult{
		Address:    addr,
		ServerName: host,
		DurationMs: ms(elapsed),
		Status:     exitcode.StatusOK,
	}
	if err != nil {
		res.Error = err.Error()
		res.Status = exitcode.StatusCritical
		res.Message = fmt.Sprintf("TLS handshake failed: %s", err)
		return res
	}

	res.Version = TLSVersionName(sess.Version)
	res.CipherSuite = tls.CipherSuiteName(sess.CipherSuite)
	res.Verified = sess.Verified

	if sess.Version < tls.VersionTLS12 {
		res.Status = exitcode.Combine(res.Status, exitcode.StatusWarn)
		res.Message = fmt.Sprintf("legacy protocol %s negotiated", res.Version)
	}

	now := opts.Now()
	if len(sess.PeerCertificates) == 0 {
		res.Status = exitcode.StatusCritical
		res.Message = "server presented no peer certificates"
		return res
	}

	res.Chain = make([]CertInfo, 0, len(sess.PeerCertificates))
	for _, cert := range sess.PeerCertificates {
		days := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24.0))
		res.Chain = append(res.Chain, CertInfo{
			Subject:       cert.Subject.String(),
			Issuer:        cert.Issuer.String(),
			SerialNumber:  cert.SerialNumber.Text(16),
			NotBefore:     cert.NotBefore,
			NotAfter:      cert.NotAfter,
			DaysRemaining: days,
			DNSNames:      cert.DNSNames,
			IsCA:          cert.IsCA,
		})
	}

	leaf := sess.PeerCertificates[0]
	res.DaysRemaining = res.Chain[0].DaysRemaining
	if hostErr := leaf.VerifyHostname(host); hostErr == nil {
		res.HostnameMatch = true
	} else {
		res.HostnameMatch = false
		res.Status = exitcode.StatusCritical
		res.Message = fmt.Sprintf("hostname mismatch: %s", hostErr)
		return res
	}

	if now.Before(leaf.NotBefore) {
		res.Status = exitcode.StatusCritical
		res.Message = fmt.Sprintf("certificate not yet valid until %s", leaf.NotBefore.UTC().Format(time.RFC3339))
		return res
	}

	switch {
	case res.DaysRemaining < 0:
		res.Status = exitcode.StatusCritical
		res.Message = fmt.Sprintf("certificate expired %d day(s) ago", -res.DaysRemaining)
	case res.DaysRemaining <= th.TLSCritDays:
		res.Status = exitcode.StatusCritical
		res.Message = fmt.Sprintf("certificate expires in %d day(s) (<= %d critical threshold)", res.DaysRemaining, th.TLSCritDays)
	case res.DaysRemaining <= th.TLSWarnDays:
		res.Status = exitcode.Combine(res.Status, exitcode.StatusWarn)
		res.Message = fmt.Sprintf("certificate expires in %d day(s) (<= %d warn threshold)", res.DaysRemaining, th.TLSWarnDays)
	case !res.Verified:
		res.Status = exitcode.Combine(res.Status, exitcode.StatusWarn)
		res.Message = fmt.Sprintf("%s valid (%d days left, verification skipped)", res.Version, res.DaysRemaining)
	default:
		if res.Message == "" {
			res.Message = fmt.Sprintf("%s valid (%d days left)", res.Version, res.DaysRemaining)
		}
	}

	return res
}
