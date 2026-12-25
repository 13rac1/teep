package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
)

// Close cancels shared verification, closes idle inference connections, and
// closes all attestation and provider discovery connections. Active inference
// streams may finish. Active attestation and discovery fetches end, and their
// clients are not usable after Close.
// Callers that serve Server through another HTTP server must call Close.
func (s *Server) Close() {
	if s.authorizations != nil {
		s.authorizations.close()
	}
	if s.upstreamClient != nil {
		s.upstreamClient.CloseIdleConnections()
	}
	if s.attestClient != nil {
		s.attestClient.CloseIdleConnections()
	}
	for _, prov := range s.providers {
		for _, owner := range []any{prov.Attester, prov.ModelLister, prov.E2EEMaterialFetcher} {
			if stopper, ok := owner.(interface{ StopResolution() }); ok {
				stopper.StopResolution()
			}
			if closer, ok := owner.(interface{ CloseIdleConnections() }); ok {
				closer.CloseIdleConnections()
			}
		}
	}
	if s.pinnedUpstreams != nil {
		s.pinnedUpstreams.mu.Lock()
		defer s.pinnedUpstreams.mu.Unlock()
		for _, entry := range s.pinnedUpstreams.entries {
			entry.transport.CloseIdleConnections()
		}
		clear(s.pinnedUpstreams.entries)
	}
}

func providerForRoute(prov *provider.Provider, route provider.ResolvedRoute) (*provider.Provider, error) {
	scoped := *prov
	scoped.StaticRoute = route
	scoped.BaseURL = route.BaseURL()
	if attester, ok := prov.Attester.(provider.RouteAttester); ok {
		var err error
		scoped.Attester, err = provider.AttesterForRoute(attester, route)
		if err != nil {
			return nil, err
		}
	} else if prov.ResolveRoute != nil {
		return nil, errors.New("dynamic TLS-binding provider has no route-aware attester")
	} else if prov.StaticRoute.Authority() != route.Authority() {
		return nil, errors.New("static attester authority differs from request route")
	}
	return &scoped, nil
}

func (s *Server) recordAuthorizationCooldown(key provider.AuthorizationKey) {
	scope := key.EvidenceScope()
	model := scope.Model()
	if model == "" {
		model = "router"
	}
	s.negCache.RecordScope(scope.ProviderName(), scope.SingleflightKey(), model+"@"+scope.Authority())
}

func (s *Server) loadAuthorization(ctx context.Context, prov *provider.Provider, route provider.ResolvedRoute, key provider.AuthorizationKey) (*authorization, *attestation.VerificationReport, error) {
	derived, err := route.AuthorizationKey(prov, key.Model())
	if err != nil || derived != key {
		return nil, nil, errors.New("authorization route and key differ")
	}
	negative := func() error {
		if _, blocked := s.negCache.ActiveInfo(key.ProviderName(), key.EvidenceScope().SingleflightKey()); blocked {
			return &httpError{503, "neg_cached", errors.New("attestation recently failed for this route")}
		}
		return nil
	}
	observe := func(hit bool) {
		s.authorizations.log().DebugContext(ctx, "authorization cache lookup", "provider", key.ProviderName(), "model", key.Model(), "authority", key.Authority(), "authorization_cache_hit", hit)
		if hit {
			s.stats.cacheHits.Add(1)
		} else {
			s.stats.cacheMisses.Add(1)
		}
	}

	value, blocked, loadErr := s.authorizations.load(ctx, key, negative, observe, func(verifyCtx context.Context) (authorizationVerification, error) {
		scoped, err := providerForRoute(prov, route)
		if err != nil {
			return authorizationVerification{}, err
		}
		recordFailure := func(action string, err error) {
			if verifyCtx.Err() != nil {
				return
			}
			if !errors.Is(err, tlsct.ErrConnectionCapacity) {
				s.recordAuthorizationCooldown(key)
			}
			slog.WarnContext(verifyCtx, "route attestation failed", "provider", key.ProviderName(), "model", key.Model(), "action", action, "err", err)
		}
		report, raw, admission, err := s.fetchVerified(withCacheModel(verifyCtx, key.Model()+"@"+key.Authority()), scoped, key.Model(), recordFailure)
		if err != nil {
			return authorizationVerification{}, err
		}
		s.logReportAllowedFailures(verifyCtx, report, scoped, key.Model())
		if report.Blocked() && !s.cfg.Force {
			recordFailure("factor_failed", errors.New("enforced attestation factor failed"))
			return authorizationVerification{blocked: report}, nil
		}
		candidate, err := newAuthorization(key, report, raw.SigningKey, scoped.E2EE, s.cfg.Force, keyPolicyOf(scoped))
		if err != nil {
			recordFailure("invalid_authorization", err)
			return authorizationVerification{}, fmt.Errorf("construct authorization: %w", err)
		}
		return authorizationVerification{candidate: candidate, admission: admission}, nil
	})
	if blocked != nil {
		blocked.Model = key.Model()
	}
	return value, blocked, loadErr
}

func (s *authorizationStore) snapshots() []*authorization {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	values := make([]*authorization, 0, len(s.entries))
	now := s.now()
	for key, record := range s.entries {
		if s.closed {
			delete(s.entries, key)
			continue
		}
		// An authorization past its ACI/1 keyset not_after is not shown.
		// The next acquire removes it (lookupLocked); a snapshot does not
		// change the store.
		if record.value.report.ACIKeysetExpired(now) {
			continue
		}
		if len(record.models) != 0 {
			for model, detail := range record.models {
				values = append(values, authorizationForModel(record.value, model, detail))
			}
		} else {
			values = append(values, authorizationForModel(record.value, record.value.key, ""))
		}
	}
	return values
}

type cachedReportSnapshot struct {
	info   attestation.CacheInfo
	report *attestation.VerificationReport
}

func (s *Server) cachedReportSnapshots() []cachedReportSnapshot {
	var values []cachedReportSnapshot
	for _, info := range s.cache.Models() {
		if report, ok := s.cache.Get(info.Provider, info.Model); ok {
			values = append(values, cachedReportSnapshot{info, report})
		}
	}
	for _, value := range s.authorizations.snapshots() {
		info := attestation.CacheInfo{Provider: value.key.ProviderName(), Model: value.key.Model() + "@" + value.key.Authority(), FetchedAt: value.report.Timestamp}
		values = append(values, cachedReportSnapshot{info, value.report})
	}
	return values
}

// reportSnapshot reads diagnostic state without acquiring authorization or
// changing cache recency and the set of models observed during inference.
// An authorization past its ACI/1 keyset not_after is absent, as for an
// acquire.
func (s *authorizationStore) reportSnapshot(key provider.AuthorizationKey) (*attestation.VerificationReport, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.entries[key.EvidenceScope()]
	if s.closed || !ok || record.value.report.ACIKeysetExpired(s.now()) {
		return nil, false
	}
	return authorizationForModel(record.value, key, record.models[key]).report, true
}
