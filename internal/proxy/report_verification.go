package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"syscall"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/reqid"
	"github.com/13rac1/teep/internal/tlsct"
)

// errReportInvalidated fails a shared verification whose provider and model
// had their cached report invalidated while the verification ran.
var errReportInvalidated = errors.New("attestation cache was invalidated during verification")

// sharedReport is the result of one shared report verification. The raw
// attestation can contain single-use E2EE material, so only one waiter
// receives it. Other waiters continue as after a report cache hit.
// publication is the number that the report cache assigned to the report.
type sharedReport struct {
	report      *attestation.VerificationReport
	raw         *attestation.RawAttestation
	publication uint64
	claimed     atomic.Bool
}

// reportFlightKey returns the singleflight key for a provider and model.
// Each name is quoted, so no two pairs produce the same key.
func reportFlightKey(key providerModelKey) string {
	return strconv.Quote(key.provider) + strconv.Quote(key.model)
}

// loadReport starts or joins the report verification for a provider and
// model that miss in the report cache, and returns the report, the raw
// attestation for one waiter, and the report's publication number. The caller's
// context limits only its wait for the result.
//
// An invalidation can end the publication after the verification published it
// and before this waiter resumes. The waiter then must not acquire the ended
// publication or its raw attestation: for Chutes no E2EE failure flag stops a
// request later. loadReport checks under reportMu that the publication is
// still current, and otherwise starts or joins one new verification. A second
// ended publication fails the request.
func (s *Server) loadReport(ctx context.Context, prov *provider.Provider, upstreamModel string) (*attestation.VerificationReport, *attestation.RawAttestation, uint64, error) {
	key := providerModelKey{prov.Name, cacheModelFor(ctx, upstreamModel)}
	for attempt := 0; ; attempt++ {
		shared, err := s.awaitSharedReport(ctx, prov, upstreamModel, key)
		if err != nil {
			return nil, nil, 0, err
		}
		if s.reportPublicationCurrent(key, shared.publication) {
			if shared.claimed.CompareAndSwap(false, true) {
				return shared.report, shared.raw, shared.publication, nil
			}
			return shared.report, nil, shared.publication, nil
		}
		if attempt > 0 {
			slog.WarnContext(ctx, "attestation cache was invalidated again before the request used the verification; request blocked",
				"provider", prov.Name, "model", upstreamModel)
			return nil, nil, 0, errReportInvalidated
		}
		slog.WarnContext(ctx, "attestation cache was invalidated before the request used the verification; verifying again",
			"provider", prov.Name, "model", upstreamModel)
	}
}

// awaitSharedReport starts or joins the shared verification for key and waits
// for its result or the end of the caller's context.
func (s *Server) awaitSharedReport(ctx context.Context, prov *provider.Provider, upstreamModel string, key providerModelKey) (*sharedReport, error) {
	leader := reqid.FromContext(ctx)
	// Waiters share the leader's upstreamModel: the key's cache model scopes the cached report and key.
	result := s.reportFlight.DoChan(reportFlightKey(key), func() (any, error) { //nolint:contextcheck // The server owns the shared verification context, independent of each waiter.
		return s.verifyReportShared(prov, upstreamModel, key, leader)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case completed := <-result:
		if completed.Err != nil {
			return nil, completed.Err
		}
		shared, ok := completed.Val.(*sharedReport)
		if !ok {
			return nil, errors.New("invalid shared report result")
		}
		return shared, nil
	}
}

// reportPublicationCurrent reports whether publication is the current
// publication for key. An invalidation ends the current publication under
// reportMu, so a publication that is current here was not invalidated before
// the request acquired it.
func (s *Server) reportPublicationCurrent(key providerModelKey, publication uint64) bool {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	current, ok := s.reportPubs[key]
	return ok && current == publication
}

// verifyReportShared runs one report verification under a server-owned
// context with the authorization store's time limit. It checks the report and
// negative caches again because a verification that completed after the
// caller's lookup can have populated them. A cached report that requires a
// signing key that is not cached is a cache miss. A panic becomes an error for the
// waiters, because the verification does not run in a request goroutine.
func (s *Server) verifyReportShared(prov *provider.Provider, upstreamModel string, key providerModelKey, leader string) (shared *sharedReport, err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("shared attestation verification panicked", "provider", prov.Name, "model", upstreamModel, "panic", r)
			shared, err = nil, fmt.Errorf("shared attestation verification panicked: %v", r)
		}
	}()
	slog.Info("shared attestation verification started", "provider", prov.Name, "model", upstreamModel, "leader_req", leader)
	if report, publication, ok := s.cache.GetPublication(key.provider, key.model); ok && s.cachedReportComplete(prov, key, report) {
		return &sharedReport{report: report, publication: publication}, nil
	}
	if s.negCache.IsBlocked(key.provider, key.model) {
		slog.Warn("attestation recently failed; shared verification not started", "provider", prov.Name, "model", upstreamModel)
		return nil, errors.New("attestation recently failed")
	}
	select {
	case s.reportAdmission <- struct{}{}:
		defer func() { <-s.reportAdmission }()
	default:
		return nil, &verificationOverloadError{}
	}
	epoch := s.reportEpoch(key)
	ctx, cancel := s.authorizations.verificationContext()
	defer cancel()
	ctx = withCacheModel(ctx, key.model)
	report, raw, admission, err := s.fetchVerified(ctx, prov, upstreamModel, func(action string, err error) {
		s.recordNegativeCache(ctx, prov, upstreamModel, action, nil, err)
	})
	if report == nil {
		// fetchVerified logs the cause, and the callback records the negative cache entry.
		return nil, fmt.Errorf("attestation fetch failed: %w", err)
	}
	if raw == nil {
		slog.ErrorContext(ctx, "attestation verification returned a report without raw attestation", "provider", prov.Name, "model", upstreamModel)
		return nil, errors.New("attestation verification returned no raw attestation")
	}
	s.logReportAllowedFailures(ctx, report, prov, upstreamModel)
	publication, err := s.publishReport(ctx, prov, upstreamModel, key, epoch, admission, report, raw)
	if err != nil {
		return nil, err
	}
	return &sharedReport{report: report, raw: raw, publication: publication}, nil
}

// cachedReportComplete reports whether a cached report needs no signing key or
// has its signing key in the signing key cache. A report that a request can use
// for E2EE needs its key, because the report and the key are one authorization.
// The condition is the one under which publishReport caches the key.
func (s *Server) cachedReportComplete(prov *provider.Provider, key providerModelKey, report *attestation.VerificationReport) bool {
	if !prov.E2EE || !report.ReportDataBindingPassed() || (report.Blocked() && !s.cfg.Force) {
		return true
	}
	_, ok := s.signingKeyCache.Get(key.provider, key.model)
	return ok
}

// keyPublication is a signing key with the report publication that the key
// belongs to. A request that encrypts to the key records its outcome on that
// publication.
type keyPublication struct {
	signingKey  string
	report      *attestation.VerificationReport
	publication uint64
}

// currentSigningKey returns the signing key of the current report publication
// for key, with the publication number and the report. publishReport writes the
// key and the report under reportMu, and every deletion of either holds
// reportMu, so a read of both under reportMu gives a key and the publication
// that it belongs to. It returns false if no report is cached, the report does
// not pass enforcement, its REPORTDATA binding did not pass, or no key is
// cached. The binding check reads the report that the key pairs with, a check
// of a different kind from the publishReport condition.
func (s *Server) currentSigningKey(key providerModelKey) (keyPublication, bool) {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	report, publication, ok := s.cache.GetPublication(key.provider, key.model)
	if !ok || (report.Blocked() && !s.cfg.Force) || !report.ReportDataBindingPassed() {
		return keyPublication{}, false
	}
	signingKey, ok := s.signingKeyCache.Get(key.provider, key.model)
	if !ok {
		return keyPublication{}, false
	}
	return keyPublication{signingKey: signingKey, report: report, publication: publication}, true
}

// loadSigningKey starts or joins the full verification for a provider and
// model whose cached report has no usable signing key, and returns the
// attestation material for the request and the publication that its key
// belongs to. stale is a cached key that the request cannot use, with the
// publication that the request read it with. It is deleted only if that
// publication is still current and the cache still holds the key, so a key
// that a later verification published stays, also when it has the same bytes.
// The verification publishes a key only if its report passes,
// so the request uses only a key that the signing key cache holds after the
// verification, with the current publication. A provider with a nonce pool
// needs the instance and nonce of the verified attestation. A request that did
// not receive them fails, and its retry takes them from the nonce pool.
func (s *Server) loadSigningKey(ctx context.Context, prov *provider.Provider, upstreamModel string, stale keyPublication) (*attestation.RawAttestation, keyPublication, error) {
	key := providerModelKey{prov.Name, cacheModelFor(ctx, upstreamModel)}
	if stale.signingKey != "" {
		s.reportMu.Lock()
		if current, ok := s.reportPubs[key]; ok && current == stale.publication {
			if cached, ok := s.signingKeyCache.Get(key.provider, key.model); ok && subtle.ConstantTimeCompare([]byte(cached), []byte(stale.signingKey)) == 1 {
				s.signingKeyCache.Delete(key.provider, key.model)
			}
		}
		s.reportMu.Unlock()
	}
	slog.InfoContext(ctx, "E2EE key exchange: no usable cached signing key; starting full verification", "provider", prov.Name, "model", upstreamModel)
	_, raw, rawPublication, err := s.loadReport(ctx, prov, upstreamModel)
	if err != nil {
		// This warning is the WARN+ block record for the request.
		slog.WarnContext(ctx, "E2EE key exchange: verification for the signing key failed; request blocked",
			"provider", prov.Name, "model", upstreamModel, "err", err)
		return nil, keyPublication{}, fmt.Errorf("verify signing key: %w", err)
	}
	current, ok := s.currentSigningKey(key)
	if !ok {
		slog.WarnContext(ctx, "E2EE key exchange: no verified signing key after verification; request blocked",
			"provider", prov.Name, "model", upstreamModel)
		return nil, keyPublication{}, errors.New("no verified signing key after attestation verification")
	}
	// The raw attestation belongs to the publication that loadReport returned.
	// A replacement can publish between loadReport and currentSigningKey, also
	// with the same key bytes; the request then must not use the raw material
	// of the ended publication under the number of the replacement.
	if raw != nil && current.publication == rawPublication && subtle.ConstantTimeCompare([]byte(raw.SigningKey), []byte(current.signingKey)) == 1 {
		return raw, current, nil
	}
	if prov.SkipSigningKeyCache {
		slog.WarnContext(ctx, "E2EE key exchange: verified E2EE material went to another request; request blocked",
			"provider", prov.Name, "model", upstreamModel)
		return nil, keyPublication{}, errors.New("verified E2EE material went to another request")
	}
	return current.raw(), current, nil
}

// raw returns the attestation material of a cached signing key: the key and
// the attestation format of the report that published it.
func (k keyPublication) raw() *attestation.RawAttestation {
	return &attestation.RawAttestation{SigningKey: k.signingKey, BackendFormat: k.report.BackendFormat}
}

// reportEpoch returns the number of invalidations of the cached report for a
// provider and model. A verification publishes only if the epoch that it read
// before its fetch is still current.
func (s *Server) reportEpoch(key providerModelKey) uint64 {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	return s.reportEpochs[key]
}

// invalidateReportLocked makes a shared verification that read an earlier
// epoch fail instead of publishing, ends the current publication, and makes
// the next cache miss start a new verification. The caller holds reportMu.
func (s *Server) invalidateReportLocked(key providerModelKey) {
	s.reportEpochs[key]++
	delete(s.reportPubs, key)
	s.reportFlight.Forget(reportFlightKey(key))
}

// storeReportLocked writes report to the report cache and records its
// publication number as the current publication for key, which stays current
// after the cache entry expires until the next publication or invalidation.
// The caller holds reportMu.
func (s *Server) storeReportLocked(key providerModelKey, report *attestation.VerificationReport) uint64 {
	publication := s.cache.Put(key.provider, key.model, report)
	s.reportPubs[key] = publication
	return publication
}

// publishReport writes the signing key and then the report of a shared
// verification, unless the verification context ended, the verified NRAS
// evidence is not time eligible now, or the cached report was invalidated
// after the verification read epoch, and returns the report's publication
// number.
// It caches the signing key only if the report passes enforceReport and its
// REPORTDATA binding passed: a key from a failed attestation, or a key that
// REPORTDATA does not bind because allow_fail excuses the binding factor, must
// not be reused on a cache hit. Waiters without the raw attestation then use
// this key instead of fetching attestation again. Any other publication
// deletes the cached key, so that a cache hit on this publication finds no
// key instead of the key of an earlier publication. The key is written first,
// so that a request that finds the report also finds its key. A passing report
// is the fresh re-attestation for every waiter, so it clears a prior E2EE
// failure.
func (s *Server) publishReport(ctx context.Context, prov *provider.Provider, upstreamModel string, key providerModelKey, epoch uint64,
	admission attestation.AdmissionTime, report *attestation.VerificationReport, raw *attestation.RawAttestation,
) (uint64, error) {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	// A verification can complete and then wait for reportMu while its time
	// limit passes or the server closes. It must not publish after its
	// context ended, as the authorization store does not.
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "shared attestation verification ended before publication; result not published", "provider", prov.Name, "model", upstreamModel, "err", err)
		return 0, err
	}
	if err := admission.Check(s.authorizations.now()); err != nil {
		slog.WarnContext(ctx, "verified NRAS evidence is not time eligible; result not published", "provider", prov.Name, "model", upstreamModel, "err", err)
		return 0, err
	}
	if s.reportEpochs[key] != epoch {
		slog.WarnContext(ctx, "attestation cache was invalidated during verification; result not published", "provider", prov.Name, "model", upstreamModel)
		return 0, errReportInvalidated
	}
	passed := !report.Blocked() || s.cfg.Force
	// ACI/1 §3.1: nothing is sent under a keyset from its not_after on. The
	// leader request encrypts to this verification's key without a cache
	// lookup, so a passing report is checked here, as in the authorization
	// store. A blocked report authorizes nothing and is stored as before.
	if passed && report.ACIKeysetExpired(s.authorizations.now()) {
		slog.WarnContext(ctx, "ACI/1 keyset is not usable at publication; result not published", "provider", prov.Name, "model", upstreamModel,
			"keyset_not_after", report.ACIKeysetNotAfter)
		if report.ACIKeysetNotAfter <= 0 {
			return 0, errors.New("the ACI/1 keyset has no valid not_after")
		}
		return 0, fmt.Errorf("the ACI/1 keyset not_after %d passed before publication", report.ACIKeysetNotAfter)
	}
	if passed && report.ReportDataBindingPassed() && raw.SigningKey != "" {
		if prev, ok := s.signingKeyCache.Get(key.provider, key.model); ok && subtle.ConstantTimeCompare([]byte(prev), []byte(raw.SigningKey)) == 0 {
			slog.WarnContext(ctx, "signing key rotated (VM restart?)", "provider", prov.Name, "model", upstreamModel)
		}
		s.signingKeyCache.Put(key.provider, key.model, raw.SigningKey)
	} else {
		// A key of an earlier publication must not pair with this one.
		s.signingKeyCache.Delete(key.provider, key.model)
	}
	publication := s.storeReportLocked(key, report)
	if !passed {
		return publication, nil
	}
	if _, failed := s.e2eeFailed.LoadAndDelete(key); failed {
		slog.InfoContext(ctx, "Cleared prior E2EE failure after successful re-attestation", "provider", prov.Name, "model", upstreamModel)
	}
	return publication, nil
}

// markReportE2EEUsable records a successful E2EE round trip in a copy of
// report, the report that the request used. It changes the cache only if the
// cache still holds that report's publication, and keeps the entry's
// publication number and fetch time. A request outcome must not restore an
// invalidated or expired report, overwrite a replacement, or extend the
// lifetime of the report.
func (s *Server) markReportE2EEUsable(key providerModelKey, publication uint64, report *attestation.VerificationReport) {
	cloned := report.Clone()
	cloned.MarkE2EEUsable("E2EE roundtrip succeeded via proxy")
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	s.cache.Replace(key.provider, key.model, publication, cloned)
}

// writeReportLoadError writes the response for a failed report load and
// returns the request status.
func writeReportLoadError(ctx context.Context, w http.ResponseWriter, prov *provider.Provider, upstreamModel string, err error) string {
	var overload *verificationOverloadError
	switch {
	case errors.As(err, &overload):
		slog.WarnContext(ctx, "attestation verification capacity is exhausted",
			"provider", prov.Name, "model", upstreamModel, "limit", maxAuthorizationVerifications, "err", err)
		http.Error(w, "attestation verification capacity is exhausted; try again later", http.StatusServiceUnavailable)
		return "attest_overloaded"
	case ctx.Err() != nil && errors.Is(err, ctx.Err()):
		// Only this caller stopped waiting. The shared verification continues.
		slog.WarnContext(ctx, "request ended before shared attestation verification completed",
			"provider", prov.Name, "model", upstreamModel, "err", err)
		http.Error(w, "request ended before attestation completed", http.StatusBadGateway)
		return "canceled"
	default:
		http.Error(w, "attestation fetch failed: "+attestationErrorText(err), http.StatusBadGateway)
		return "attest_failed"
	}
}

// attestationErrorText returns the text of a failed attestation fetch for
// the client, chosen by the class of the error and never copied from it: the
// text of an error can hold provider response bodies, a redirect target or a
// panic message. A transport error (*url.Error) gives a short reason and the
// scheme, host and path of its parsed URL, without the query, which carries
// the client nonce. Every other error gives a fixed text; the server log
// holds the full error.
func attestationErrorText(err error) string {
	const fixed = "see server logs"
	ue, ok := errors.AsType[*url.Error](err)
	if !ok {
		return fixed
	}
	u, perr := url.Parse(ue.URL)
	if perr != nil || u.Host == "" {
		return fixed
	}
	return transportReason(ue) + " (" + u.Scheme + "://" + u.Host + u.EscapedPath() + ")"
}

// transportReason names the class of a transport error.
func transportReason(ue *url.Error) string {
	var dnsErr *net.DNSError
	switch {
	case ue.Timeout():
		return "timeout"
	case errors.Is(ue, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(ue, &dnsErr):
		return "DNS lookup failed"
	case tlsct.IsTrustFailure(ue):
		return "TLS certificate not trusted"
	}
	return "connection failed"
}
