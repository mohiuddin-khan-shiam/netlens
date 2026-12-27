// Package exitcode defines deterministic diagnostic exit codes and severities.
package exitcode

// Exit codes returned by the netlens CLI.
const (
	OK       = 0 // All checks passed within configured thresholds.
	Warn     = 1 // At least one warning threshold was breached (no critical).
	Critical = 2 // At least one critical threshold was breached or a probe failed.
	UsageErr = 3 // Invalid CLI flags, arguments, or configuration file.
)

// Status represents the evaluated health state of a single check or probe.
type Status string

const (
	StatusOK       Status = "ok"
	StatusWarn     Status = "warn"
	StatusCritical Status = "critical"
)

// Rank returns the numeric severity ordering of a Status.
func (s Status) Rank() int {
	switch s {
	case StatusCritical:
		return Critical
	case StatusWarn:
		return Warn
	default:
		return OK
	}
}

// Combine returns the more severe of two statuses.
func Combine(a, b Status) Status {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// Code maps a Status to its deterministic process exit code.
func Code(s Status) int {
	return s.Rank()
}
