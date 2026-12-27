package exitcode

import "testing"

func TestStatusRankAndCode(t *testing.T) {
	tests := []struct {
		name   string
		status Status
		want   int
	}{
		{name: "ok", status: StatusOK, want: OK},
		{name: "warn", status: StatusWarn, want: Warn},
		{name: "critical", status: StatusCritical, want: Critical},
		{name: "unknown defaults ok", status: Status("other"), want: OK},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.status.Rank(); got != tc.want {
				t.Fatalf("Rank() = %d, want %d", got, tc.want)
			}
			if got := Code(tc.status); got != tc.want {
				t.Fatalf("Code() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCombine(t *testing.T) {
	if got := Combine(StatusOK, StatusOK); got != StatusOK {
		t.Fatalf("Combine(ok, ok) = %q, want ok", got)
	}
	if got := Combine(StatusOK, StatusWarn); got != StatusWarn {
		t.Fatalf("Combine(ok, warn) = %q, want warn", got)
	}
	if got := Combine(StatusWarn, StatusOK); got != StatusWarn {
		t.Fatalf("Combine(warn, ok) = %q, want warn", got)
	}
	if got := Combine(StatusWarn, StatusCritical); got != StatusCritical {
		t.Fatalf("Combine(warn, critical) = %q, want critical", got)
	}
	if got := Combine(StatusCritical, StatusOK); got != StatusCritical {
		t.Fatalf("Combine(critical, ok) = %q, want critical", got)
	}
}
