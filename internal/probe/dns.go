package probe

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"netlens/internal/exitcode"
)

// DefaultDNSTypes lists the record types queried when none are specified.
var DefaultDNSTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS"}

// DNSResolver abstracts net.Resolver for deterministic offline unit testing.
type DNSResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// SystemResolver wraps net.DefaultResolver.
type SystemResolver struct {
	Resolver *net.Resolver
}

func (r SystemResolver) base() *net.Resolver {
	if r.Resolver != nil {
		return r.Resolver
	}
	return net.DefaultResolver
}

func (r SystemResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return r.base().LookupIPAddr(ctx, host)
}

func (r SystemResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return r.base().LookupCNAME(ctx, host)
}

func (r SystemResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return r.base().LookupMX(ctx, name)
}

func (r SystemResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.base().LookupTXT(ctx, name)
}

func (r SystemResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	return r.base().LookupNS(ctx, name)
}

// ProbeDNS resolves the requested DNS record types for host and measures total latency.
func ProbeDNS(ctx context.Context, resolver DNSResolver, host string, types []string) *DNSResult {
	if resolver == nil {
		resolver = SystemResolver{}
	}
	if len(types) == 0 {
		types = DefaultDNSTypes
	}

	start := time.Now()
	res := &DNSResult{
		Host:    host,
		Records: make(map[string][]string),
		Status:  exitcode.StatusOK,
	}

	var wantA, wantAAAA bool
	var other []string
	seen := make(map[string]bool)
	for _, raw := range types {
		rt := strings.ToUpper(strings.TrimSpace(raw))
		if rt == "" || seen[rt] {
			continue
		}
		seen[rt] = true
		switch rt {
		case "A":
			wantA = true
		case "AAAA":
			wantAAAA = true
		default:
			other = append(other, rt)
		}
	}

	if wantA || wantAAAA {
		addrs, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			res.recordError("A/AAAA", err)
		} else {
			var v4, v6 []string
			for _, addr := range addrs {
				if ip4 := addr.IP.To4(); ip4 != nil {
					v4 = append(v4, ip4.String())
				} else if addr.IP != nil {
					v6 = append(v6, addr.IP.String())
				}
			}
			sort.Strings(v4)
			sort.Strings(v6)
			if wantA && len(v4) > 0 {
				res.Records["A"] = v4
			}
			if wantAAAA && len(v6) > 0 {
				res.Records["AAAA"] = v6
			}
		}
	}

	for _, rt := range other {
		switch rt {
		case "CNAME":
			cname, err := resolver.LookupCNAME(ctx, host)
			if err != nil {
				res.recordError(rt, err)
			} else if cname != "" {
				res.Records[rt] = []string{cname}
			}
		case "MX":
			mxs, err := resolver.LookupMX(ctx, host)
			if err != nil {
				res.recordError(rt, err)
			} else if len(mxs) > 0 {
				vals := make([]string, 0, len(mxs))
				for _, mx := range mxs {
					vals = append(vals, fmt.Sprintf("%d %s", mx.Pref, mx.Host))
				}
				sort.Strings(vals)
				res.Records[rt] = vals
			}
		case "TXT":
			txts, err := resolver.LookupTXT(ctx, host)
			if err != nil {
				res.recordError(rt, err)
			} else if len(txts) > 0 {
				cp := make([]string, len(txts))
				copy(cp, txts)
				sort.Strings(cp)
				res.Records[rt] = cp
			}
		case "NS":
			nss, err := resolver.LookupNS(ctx, host)
			if err != nil {
				res.recordError(rt, err)
			} else if len(nss) > 0 {
				vals := make([]string, 0, len(nss))
				for _, ns := range nss {
					vals = append(vals, ns.Host)
				}
				sort.Strings(vals)
				res.Records[rt] = vals
			}
		default:
			res.recordError(rt, fmt.Errorf("unsupported DNS record type %q", rt))
		}
	}

	res.DurationMs = ms(time.Since(start))

	totalRecords := 0
	for _, vals := range res.Records {
		totalRecords += len(vals)
	}

	switch {
	case totalRecords == 0 && len(res.Errors) > 0:
		res.Status = exitcode.StatusCritical
		res.Message = fmt.Sprintf("no DNS records resolved for %s (%d lookup errors)", host, len(res.Errors))
	case totalRecords == 0:
		res.Status = exitcode.StatusWarn
		res.Message = fmt.Sprintf("no DNS records returned for %s", host)
	case len(res.Errors) > 0:
		res.Status = exitcode.StatusWarn
		res.Message = fmt.Sprintf("resolved %d record(s) with %d partial error(s)", totalRecords, len(res.Errors))
	default:
		res.Message = fmt.Sprintf("resolved %d record(s)", totalRecords)
	}

	return res
}

func (r *DNSResult) recordError(rt string, err error) {
	if r.Errors == nil {
		r.Errors = make(map[string]string)
	}
	r.Errors[rt] = err.Error()
}
