package proxy

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
	"golang.org/x/sync/singleflight"
)

const (
	maxAuthorizations                = 1000
	maxAuthorizationVerifications    = 16
	authorizationVerificationTimeout = 2 * time.Minute
)

// authorizationGeneration is an opaque equality token, not a key ordering.
type authorizationGeneration uint64

// authorization contains only immutable, verified authorization material.
// Callers must clone its report before modifying it or returning it to a client.
type authorization struct {
	key               provider.AuthorizationKey
	report            *attestation.VerificationReport
	signingKey        string
	chuteID           string
	modelKey          e2ee.NearModelKey
	identity          tlsct.TransportIdentity
	usesTLSBinding    bool
	stickyE2EEFailure bool
	generation        authorizationGeneration
	publishedAt       time.Time
	// initialMaterial holds single-use provider E2EE material (Chutes instance
	// and nonce) claimed by at most one caller from a fresh verification. It is
	// never stored in authorizationStore.entries.
	initialMaterial *provider.E2EEMaterial
}

// singleUseMaterial delivers one-time E2EE material from a fresh shared
// verification to at most one caller that acquires the matching generation.
type singleUseMaterial struct {
	material   provider.E2EEMaterial
	signingKey string
	generation authorizationGeneration
	claimed    atomic.Bool
}

// keyPolicy is how an authorization of a provider checks its E2EE key.
type keyPolicy struct {
	kind              provider.AuthorizationKeyKind
	formats           map[attestation.BackendFormat]provider.AuthorizationKeyKind
	routesByModelKey  bool
	usesTLSBinding    bool
	keyOnly           bool
	aciSessions       bool
	stickyE2EEFailure bool
}

func (p keyPolicy) kindFor(format attestation.BackendFormat) provider.AuthorizationKeyKind {
	if p.kind == provider.AuthorizationKeyByFormat {
		return p.formats[format]
	}
	return p.kind
}

// keyPolicyOf returns the key policy that construction set for p.
func keyPolicyOf(p *provider.Provider) keyPolicy {
	return keyPolicy{
		kind:              p.AuthorizationKey,
		formats:           p.AuthorizationKeyFormats,
		usesTLSBinding:    p.UsesTLSBinding,
		keyOnly:           !p.UsesTLSBinding && p.KeyOnlyAuthorization,
		routesByModelKey:  p.RoutesByModelKey,
		aciSessions:       p.ACISessions,
		stickyE2EEFailure: p.StickyE2EEFailure,
	}
}

func newAuthorization(key provider.AuthorizationKey, report *attestation.VerificationReport, signingKey string, requireE2EE, force bool, policy keyPolicy) (*authorization, error) {
	if err := attestation.Admit(report, attestation.AdmissionTime{}, attestation.AdmissionPolicy{
		Force:              force,
		RequireE2EE:        requireE2EE,
		RequireKeyBinding:  requireE2EE || policy.routesByModelKey,
		RequireACISuite:    requireE2EE && policy.aciSessions,
		RequireTLSIdentity: policy.usesTLSBinding,
		ExpectedProvider:   key.ProviderName(),
		ExpectedModel:      key.Model(),
		ExpectedAuthority:  key.Authority(),
	}, time.Time{}); err != nil {
		return nil, err
	}
	var identity tlsct.TransportIdentity
	var err error
	if policy.usesTLSBinding {
		identity, err = report.TransportIdentity()
		if err != nil {
			return nil, err
		}
	}
	var modelKey e2ee.NearModelKey
	if requireE2EE || policy.routesByModelKey {
		if policy.keyOnly && key.UsesNearV4() != (report.BackendFormat == attestation.FormatNear) {
			return nil, errors.New("authorization protocol differs from attestation")
		}
		kind := policy.kindFor(report.BackendFormat)
		modelKey, err = validateAuthorizationKey(kind, signingKey)
		if err != nil {
			return nil, err
		}
	} else {
		signingKey = ""
	}
	return &authorization{
		key:               key,
		report:            report.Clone(),
		signingKey:        signingKey,
		modelKey:          modelKey,
		identity:          identity,
		usesTLSBinding:    policy.usesTLSBinding,
		stickyE2EEFailure: policy.stickyE2EEFailure,
	}, nil
}

func validateAuthorizationKey(kind provider.AuthorizationKeyKind, key string) (e2ee.NearModelKey, error) {
	switch kind {
	case provider.AuthorizationKeyNearModel:
		return e2ee.ParseNearModelKey(key)
	case provider.AuthorizationKeyEHBP:
		decoded, err := hex.DecodeString(key)
		if err != nil {
			return e2ee.NearModelKey{}, fmt.Errorf("invalid EHBP public key: %w", err)
		}
		// Exercise the production key agreement to reject low-order public keys.
		session, err := e2ee.NewEHBPSession(decoded)
		if err != nil {
			return e2ee.NearModelKey{}, err
		}
		session.Zero()
		return e2ee.NearModelKey{}, nil
	case provider.AuthorizationKeySecp256k1:
		var session e2ee.VeniceSession
		if err := session.SetModelKey(key); err != nil {
			return e2ee.NearModelKey{}, errors.New("invalid secp256k1 public key")
		}
		return e2ee.NearModelKey{}, nil
	case provider.AuthorizationKeyACIv2:
		// Open a production E2EE v2 session to reject a key that is not an
		// uncompressed secp256k1 point.
		session, err := e2ee.NewACIv2Session(key, "model", time.Now())
		if err != nil {
			return e2ee.NearModelKey{}, err
		}
		session.Zero()
		return e2ee.NearModelKey{}, nil
	case provider.AuthorizationKeyMLKEM768:
		var session e2ee.ChutesSession
		if err := session.SetModelKeyMLKEM(key); err != nil {
			return e2ee.NearModelKey{}, errors.New("invalid ML-KEM-768 public key")
		}
		return e2ee.NearModelKey{}, nil
	default:
		return e2ee.NearModelKey{}, errors.New("unsupported authorization key type")
	}
}

type authorizationRecord struct {
	value    *authorization
	lastUsed time.Time
	models   map[provider.AuthorizationKey]string // Bounded model-specific E2EE outcomes for a shared router.
}

type authorizationOperation struct {
	ctx    context.Context //nolint:containedctx // Shared operation owns a bounded context independent of request callers.
	cancel context.CancelFunc
}

// verificationOverloadError identifies fail-fast verification admission failure.
type verificationOverloadError struct{}

func (*verificationOverloadError) Error() string {
	return "authorization verification capacity is exhausted"
}

type authorizationStore struct {
	logger         *slog.Logger // Optional test logger. Nil uses slog.Default at call time.
	mu             sync.Mutex
	entries        map[provider.AuthorizationKey]authorizationRecord
	stickyFailed   map[provider.AuthorizationKey]struct{}
	active         map[provider.AuthorizationKey]*authorizationOperation
	flight         singleflight.Group
	capacity       int
	admission      chan struct{}
	timeout        time.Duration
	lifecycle      context.Context //nolint:containedctx // Store lifetime cancels detached verification on server shutdown.
	cancel         context.CancelFunc
	closed         bool
	nextGeneration authorizationGeneration
	now            func() time.Time
}

func newAuthorizationStore(capacity, verifications int, timeout time.Duration) *authorizationStore {
	if capacity <= 0 || verifications <= 0 || timeout <= 0 {
		panic("authorization store requires finite positive limits")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &authorizationStore{
		entries:      make(map[provider.AuthorizationKey]authorizationRecord),
		stickyFailed: make(map[provider.AuthorizationKey]struct{}),
		active:       make(map[provider.AuthorizationKey]*authorizationOperation),
		capacity:     capacity,
		admission:    make(chan struct{}, verifications),
		timeout:      timeout,
		lifecycle:    ctx,
		cancel:       cancel,
		now:          time.Now,
	}
}

// log returns the configured test logger or the current default logger.
func (s *authorizationStore) log() *slog.Logger {
	if s.logger != nil {
		return s.logger
	}
	return slog.Default()
}

// acquire is the attempt boundary: deletion prevents subsequent acquisitions,
// while callers that already acquired immutable material may finish naturally.
func (s *authorizationStore) acquire(key provider.AuthorizationKey) (*authorization, bool) {
	s.mu.Lock()
	record, ok := s.lookupLocked(key)
	if !ok {
		s.mu.Unlock()
		return nil, false
	}
	detail := ""
	if key.EvidenceScope() != key {
		record.observeModel(key, s.capacity)
		detail = record.models[key]
		s.entries[key.EvidenceScope()] = record
	}
	s.mu.Unlock()
	return authorizationForModel(record.value, key, detail), true
}

func authorizationForModel(value *authorization, key provider.AuthorizationKey, detail string) *authorization {
	snapshot := *value
	snapshot.key = key
	snapshot.report = value.report.Clone()
	snapshot.report.Model = key.Model()
	if detail != "" {
		snapshot.report.MarkE2EEUsable(detail)
	}
	return &snapshot
}

func (r *authorizationRecord) observeModel(key provider.AuthorizationKey, limit int) {
	if r.models == nil {
		r.models = make(map[provider.AuthorizationKey]string)
	}
	if _, exists := r.models[key]; exists {
		return
	}
	if len(r.models) >= limit {
		for previous := range r.models {
			delete(r.models, previous)
			break
		}
	}
	r.models[key] = ""
}

// has reports whether a usable authorization is published for key.
func (s *authorizationStore) has(key provider.AuthorizationKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.lookupLocked(key)
	return ok
}

// expired limits unpinned reuse even when the provider supplies a later
// expiry. The compatibility quote does not bind the keyset lifetime.
func (a *authorization) expired(now time.Time) bool {
	return a.report.ACIKeysetExpired(now) || (!a.usesTLSBinding && !now.Before(a.publishedAt.Add(attestation.AttestationCacheTTL)))
}

// lookupLocked removes expired records and marks live records used.
// The caller holds s.mu. Acquired attempts may finish after expiration.
func (s *authorizationStore) lookupLocked(key provider.AuthorizationKey) (authorizationRecord, bool) {
	key = key.EvidenceScope()
	if s.closed {
		return authorizationRecord{}, false
	}
	record, ok := s.entries[key]
	if !ok {
		return authorizationRecord{}, false
	}
	now := s.now()
	if record.value.expired(now) {
		delete(s.entries, key)
		s.log().Info("authorization expired", "provider", key.ProviderName(), "model", key.Model(), "authority", key.Authority(), "authorization_generation", uint64(record.value.generation))
		return authorizationRecord{}, false
	}
	record.lastUsed = now
	s.entries[key] = record
	return record, true
}

// authorizationVerification returns a validated candidate or a blocked report.
// It must never retain raw attestation or request-specific state in the store.
type authorizationVerification struct {
	candidate       *authorization
	blocked         *attestation.VerificationReport
	admission       attestation.AdmissionTime
	initialMaterial *provider.E2EEMaterial
	initial         *singleUseMaterial
}

type authorizationVerifyFunc func(context.Context) (authorizationVerification, error)

// load collapses verification while allowing each caller to cancel its wait.
// Verification failures are recorded by the shared callback, once per run.
func (s *authorizationStore) load(ctx context.Context, key provider.AuthorizationKey, negative func() error, observe func(bool), verify authorizationVerifyFunc) (*authorization, *attestation.VerificationReport, error) {
	var initial *singleUseMaterial
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		value, hit := s.acquire(key)
		if observe != nil {
			observe(hit)
			observe = nil // Count only the initial lookup, not acquisition after verification.
		}
		if hit {
			if initial != nil && value.generation == initial.generation &&
				subtle.ConstantTimeCompare([]byte(initial.signingKey), []byte(value.signingKey)) == 1 &&
				initial.claimed.CompareAndSwap(false, true) {
				mat := initial.material
				value.initialMaterial = &mat
			}
			return value, nil, nil
		}
		if negative != nil {
			if err := negative(); err != nil {
				return nil, nil, err
			}
		}
		result := s.flight.DoChan(key.EvidenceScope().SingleflightKey(), func() (any, error) {
			return s.verifyShared(key, negative, verify)
		})
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case completed := <-result:
			s.log().DebugContext(ctx, "authorization verification result received", "provider", key.ProviderName(), "model", key.Model(), "authority", key.Authority(), "authorization_verification_shared", completed.Shared)
			if completed.Err != nil {
				return nil, nil, completed.Err
			}
			verified, ok := completed.Val.(authorizationVerification)
			if !ok {
				return nil, nil, errors.New("invalid shared authorization result")
			}
			if verified.blocked != nil {
				return nil, verified.blocked.Clone(), nil
			}
			initial = verified.initial
			// Receiving a shared result is not acquisition. Recheck the current
			// generation under the state lock before preparing an attempt.
		}
	}
}

// verifyShared runs one shared verification. It runs in the singleflight
// goroutine, not in a request goroutine, so a panic in verify would end the
// process. The panic becomes an error for the waiters, with a warning, and the
// deferred finish releases the operation and its admission slot.
func (s *authorizationStore) verifyShared(key provider.AuthorizationKey, negative func() error, verify authorizationVerifyFunc) (shared authorizationVerification, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.log().Warn("authorization verification panicked", "provider", key.ProviderName(), "model", key.Model(), "authority", key.Authority(), "panic", r)
			shared, err = authorizationVerification{}, fmt.Errorf("authorization verification panicked: %v", r)
		}
	}()
	if s.has(key) {
		return authorizationVerification{}, nil
	}
	if negative != nil {
		if err := negative(); err != nil {
			return authorizationVerification{}, err
		}
	}
	op, err := s.begin(key)
	if err != nil {
		return authorizationVerification{}, err
	}
	defer s.finish(key, op)
	s.log().DebugContext(op.ctx, "authorization verification started", "provider", key.ProviderName(), "model", key.Model(), "authority", key.Authority())
	result, err := verify(op.ctx)
	if err != nil {
		return authorizationVerification{}, err
	}
	if result.blocked != nil {
		return authorizationVerification{blocked: result.blocked.Clone()}, nil
	}
	if result.candidate == nil {
		return authorizationVerification{}, errors.New("verification did not produce authorization")
	}
	published, err := s.publish(key, op, result.candidate, result.admission)
	if err != nil {
		s.log().WarnContext(op.ctx, "authorization publication failed", "provider", key.ProviderName(), "model", key.Model(), "authority", key.Authority(), "err", err)
		return authorizationVerification{}, err
	}
	if result.initialMaterial != nil {
		return authorizationVerification{
			initial: &singleUseMaterial{
				material:   *result.initialMaterial,
				signingKey: published.signingKey,
				generation: published.generation,
			},
		}, nil
	}
	return authorizationVerification{}, nil
}

func (s *authorizationStore) begin(key provider.AuthorizationKey) (*authorizationOperation, error) {
	key = key.EvidenceScope()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("authorization store is closed")
	}
	select {
	case s.admission <- struct{}{}:
	default:
		return nil, &verificationOverloadError{}
	}
	ctx, cancel := s.verificationContext()
	op := &authorizationOperation{ctx: ctx, cancel: cancel}
	s.active[key] = op
	return op, nil
}

// verificationContext returns the context for one shared verification. Server
// shutdown or the store's verification time limit ends it, not a request.
func (s *authorizationStore) verificationContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(s.lifecycle, s.timeout)
}

func (s *authorizationStore) finish(key provider.AuthorizationKey, op *authorizationOperation) {
	key = key.EvidenceScope()
	op.cancel()
	s.mu.Lock()
	if s.active[key] == op {
		delete(s.active, key)
	}
	s.mu.Unlock()
	<-s.admission
}

func (s *authorizationStore) publish(key provider.AuthorizationKey, op *authorizationOperation, candidate *authorization, admission attestation.AdmissionTime) (*authorization, error) {
	value, err := s.publishValue(key, op, candidate, admission)
	if err != nil {
		return nil, err
	}
	key = key.EvidenceScope()
	attrs := authorizationIdentityDiagnostics(value)
	attrs = append(attrs, slog.String("provider", key.ProviderName()), slog.String("model", key.Model()))
	if value.usesTLSBinding {
		attrs = append(attrs, slog.String("spki", value.identity.Fingerprint()))
	}
	s.log().LogAttrs(op.ctx, slog.LevelInfo, "authorization published", attrs...)
	return value, nil
}

func (s *authorizationStore) publishValue(key provider.AuthorizationKey, op *authorizationOperation, candidate *authorization, admission attestation.AdmissionTime) (*authorization, error) {
	key = key.EvidenceScope()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active[key] != op || op.ctx.Err() != nil {
		return nil, errors.New("authorization verification was invalidated")
	}
	if candidate.key.EvidenceScope() != key {
		return nil, errors.New("authorization candidate does not match publication key")
	}
	if err := attestation.Admit(candidate.report, admission, attestation.AdmissionPolicy{Force: true}, s.now()); err != nil {
		return nil, err
	}
	if s.nextGeneration == ^authorizationGeneration(0) {
		panic("authorization generation exhausted")
	}
	s.nextGeneration++
	value := *candidate
	value.report = candidate.report.Clone()
	value.generation = s.nextGeneration
	value.publishedAt = s.now()
	value.initialMaterial = nil
	s.entries[key] = authorizationRecord{value: &value, lastUsed: s.now()}
	if _, failed := s.stickyFailed[key]; failed {
		delete(s.stickyFailed, key)
		s.log().InfoContext(op.ctx, "Cleared prior E2EE failure after successful re-attestation", "provider", key.ProviderName(), "model", key.Model())
	}
	s.evictLocked(key)
	return &value, nil
}

func (s *authorizationStore) evictLocked(keep provider.AuthorizationKey) {
	if len(s.entries) <= s.capacity {
		return
	}
	var oldest provider.AuthorizationKey
	var at time.Time
	for key, record := range s.entries {
		if key != keep && (at.IsZero() || record.lastUsed.Before(at)) {
			oldest, at = key, record.lastUsed
		}
	}
	if len(s.entries) > s.capacity {
		delete(s.entries, oldest)
	}
}

func (s *authorizationStore) deleteGeneration(key provider.AuthorizationKey, generation authorizationGeneration) bool {
	key = key.EvidenceScope()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.entries[key]
	if !ok || record.value.generation != generation {
		return false
	}
	delete(s.entries, key)
	return true
}

func (s *authorizationStore) promote(key provider.AuthorizationKey, generation authorizationGeneration, detail string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.entries[key.EvidenceScope()]
	if !ok || record.value.generation != generation {
		return false
	}
	if key.EvidenceScope() != key {
		record.observeModel(key, s.capacity)
		record.models[key] = detail
		s.entries[key.EvidenceScope()] = record
		return true
	}
	for _, factor := range record.value.report.Factors {
		if factor.Name != attestation.FactorE2EEUsable {
			continue
		}
		if factor.Status != attestation.Skip {
			return true
		}
		value := *record.value
		value.report = value.report.Clone()
		value.report.MarkE2EEUsable(detail)
		record.value = &value
		s.entries[key] = record
		break
	}
	return true
}

func (s *authorizationStore) invalidate(key provider.AuthorizationKey) {
	key = key.EvidenceScope()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, key)
	if op := s.active[key]; op != nil {
		op.cancel()
	}
}

func (s *authorizationStore) hasStickyFailure(key provider.AuthorizationKey) bool {
	if s == nil {
		return false
	}
	key = key.EvidenceScope()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	_, failed := s.stickyFailed[key]
	return failed
}

func (s *authorizationStore) stickyFailures() []provider.AuthorizationKey {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.stickyFailed) == 0 {
		return nil
	}
	out := make([]provider.AuthorizationKey, 0, len(s.stickyFailed))
	for k := range s.stickyFailed {
		out = append(out, k)
	}
	return out
}

func (s *authorizationStore) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.cancel()
	clear(s.entries)
	clear(s.stickyFailed)
}

// counts returns retained authorizations and model keys, including expired
// entries until lookup or eviction removes them, without
// copying reports or changing cache recency.
func (s *authorizationStore) counts() (entries, signingKeys int) {
	if s == nil {
		return 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, 0
	}
	for _, record := range s.entries {
		entries++
		if record.value.signingKey != "" {
			signingKeys++
		}
	}
	return entries, signingKeys
}
