package probe

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"

	"netlens/internal/exitcode"
)

type mockResolver struct {
	ips      []net.IPAddr
	ipErr    error
	cname    string
	cnameErr error
	mxs      []*net.MX
	mxErr    error
	txts     []string
	txtErr   error
	nss      []*net.NS
	nsErr    error
}

func (m mockResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return m.ips, m.ipErr
}

func (m mockResolver) LookupCNAME(context.Context, string) (string, error) {
	return m.cname, m.cnameErr
}

func (m mockResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return m.mxs, m.mxErr
}

func (m mockResolver) LookupTXT(context.Context, string) ([]string, error) {
	return m.txts, m.txtErr
}

func (m mockResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	return m.nss, m.nsErr
}

func TestProbeDNSAllRecordsOK(t *testing.T) {
	resolver := mockResolver{
		ips: []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
		},
		cname: "example.com.",
		mxs: []*net.MX{
			{Pref: 10, Host: "mail.example.com."},
		},
		txts: []string{"v=spf1 -all"},
		nss:  []*net.NS{{Host: "ns1.example.com."}},
	}

	res := ProbeDNS(context.Background(), resolver, "example.com", nil)
	if res.Status != exitcode.StatusOK {
		t.Fatalf("status = %s, want ok (msg=%s)", res.Status, res.Message)
	}
	if !reflect.DeepEqual(res.Records["A"], []string{"93.184.216.34"}) {
		t.Fatalf("A records = %v", res.Records["A"])
	}
	if !reflect.DeepEqual(res.Records["AAAA"], []string{"2606:2800:220:1:248:1893:25c8:1946"}) {
		t.Fatalf("AAAA records = %v", res.Records["AAAA"])
	}
	if !reflect.DeepEqual(res.Records["MX"], []string{"10 mail.example.com."}) {
		t.Fatalf("MX records = %v", res.Records["MX"])
	}
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", res.Errors)
	}
}

func TestProbeDNSPartialErrorWarns(t *testing.T) {
	resolver := mockResolver{
		ips:    []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}},
		txtErr: errors.New("servfail"),
	}

	res := ProbeDNS(context.Background(), resolver, "example.test", []string{"A", "TXT"})
	if res.Status != exitcode.StatusWarn {
		t.Fatalf("status = %s, want warn", res.Status)
	}
	if _, ok := res.Errors["TXT"]; !ok {
		t.Fatalf("expected TXT error in %v", res.Errors)
	}
}

func TestProbeDNSAllFailCritical(t *testing.T) {
	resolver := mockResolver{
		ipErr: errors.New("nxdomain"),
	}

	res := ProbeDNS(context.Background(), resolver, "missing.invalid", []string{"A"})
	if res.Status != exitcode.StatusCritical {
		t.Fatalf("status = %s, want critical", res.Status)
	}
}

func TestProbeDNSUnsupportedRecordWarns(t *testing.T) {
	resolver := mockResolver{
		ips: []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}},
	}
	res := ProbeDNS(context.Background(), resolver, "localhost", []string{"A", "BOGUS"})
	if res.Status != exitcode.StatusWarn {
		t.Fatalf("status = %s, want warn", res.Status)
	}
	if _, ok := res.Errors["BOGUS"]; !ok {
		t.Fatalf("expected unsupported record error for BOGUS")
	}
}
