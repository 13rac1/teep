package proxy

import (
	"context"
	"log/slog"
	"maps"
	"sync"

	"github.com/13rac1/teep/internal/attestation"
)

// Counts cover completed checks across authorization generations. Only
// teep's factor names index this map. No request identifiers are retained.
type exchangeStats struct {
	mu     sync.Mutex
	counts map[string]exchangeCounts
}

type exchangeCounts struct {
	Passed           int64 `json:"passed"`
	AllowedFailures  int64 `json:"allowed_failures"`
	EnforcedFailures int64 `json:"enforced_failures"`
}

func (e *exchangeStats) snapshot() map[string]exchangeCounts {
	e.mu.Lock()
	defer e.mu.Unlock()
	return maps.Clone(e.counts)
}

func (e *exchangeStats) record(factor string, passed, enforced bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.counts == nil {
		e.counts = make(map[string]exchangeCounts)
	}
	c := e.counts[factor]
	switch {
	case passed:
		c.Passed++
	case enforced:
		c.EnforcedFailures++
	default:
		c.AllowedFailures++
	}
	e.counts[factor] = c
}

// Use the policy of the report selected for this request, even if a
// different publication now occupies the cache.
func exchangeEnforced(report *attestation.VerificationReport, factor string) bool {
	if report != nil {
		for _, f := range report.Factors {
			if f.Name == factor {
				return f.Enforced
			}
		}
	}
	return true
}

func (ms *modelStats) exchangeFailure(ctx context.Context, logger *slog.Logger, provider, model, factor string, enforced bool) {
	if ms != nil {
		ms.exchange.record(factor, false, enforced)
	}
	logger.WarnContext(ctx, "response factor failed", "provider", provider, "model", model, "factor", factor, "enforced", enforced)
}

func (s *Server) authorizedStats(input *authorizedRequest) *modelStats {
	return s.stats.getModelStats(input.key.ProviderName(), input.key.Model()+"@"+input.key.Authority())
}

func (ms *modelStats) compatibilityResponse(ctx context.Context, logger *slog.Logger, report *attestation.VerificationReport) {
	if report == nil || report.ACI == nil || !report.ACI.Compatibility {
		return
	}
	for _, name := range []string{attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified} {
		ms.exchangeFailure(ctx, logger, report.Provider, report.Model, name, exchangeEnforced(report, name))
	}
}
