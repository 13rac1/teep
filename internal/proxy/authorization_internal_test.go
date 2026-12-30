package proxy

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee/aciv2test"
	"github.com/13rac1/teep/internal/provider"
)

func testAuthorizationCandidate(t *testing.T, model string) (provider.AuthorizationKey, *authorization) {
	t.Helper()
	route, err := provider.NewResolvedRoute("https://a.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	key, err := route.AuthorizationKey(testCapabilityProvider("neardirect"), model)
	if err != nil {
		t.Fatal(err)
	}
	report := &attestation.VerificationReport{Provider: "neardirect", Model: model, TLSAuthority: route.Authority(), TLSKeyFP: strings.Repeat("ab", 32), Metadata: map[string]string{"model": model}}
	value, err := newAuthorization(key, report, "", false, false, testKeyPolicy(key.ProviderName()))
	if err != nil {
		t.Fatal(err)
	}
	return key, value
}

func loadTestAuthorization(t *testing.T, store *authorizationStore, key provider.AuthorizationKey, candidate *authorization) *authorization {
	t.Helper()
	value, blocked, err := store.load(context.Background(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
		return authorizationVerification{candidate: candidate}, nil
	})
	if err != nil || blocked != nil || value == nil {
		t.Fatalf("load authorization: %v", err)
	}
	return value
}

func TestAuthorizationCounts(t *testing.T) {
	store := newAuthorizationStore(10, 2, time.Second)
	defer store.close()
	now := time.Now()
	key, candidate := testAuthorizationCandidate(t, "encrypted")
	candidate.signingKey = "retained public key"
	value := loadTestAuthorization(t, store, key, candidate)
	plainKey, plain := testAuthorizationCandidate(t, "tls-only")
	loadTestAuthorization(t, store, plainKey, plain)
	thirdKey, third := testAuthorizationCandidate(t, "third")
	loadTestAuthorization(t, store, thirdKey, third)
	store.now = func() time.Time { return now.Add(time.Hour) }
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				if entries, keys := store.counts(); entries != 3 || keys != 1 {
					t.Errorf("entries=%d keys=%d, want 3 and 1", entries, keys)
				}
				store.promote(key, value.generation, "verified response")
			}
		})
	}
	wg.Wait()
	store.close()
	if entries, keys := store.counts(); entries != 0 || keys != 0 {
		t.Fatal("closed store reported authorizations")
	}
}

func TestAuthorizationSameKeySingleflight(t *testing.T) {
	store := newAuthorizationStore(maxAuthorizations, maxAuthorizationVerifications, authorizationVerificationTimeout)
	defer store.close()
	logs := captureAuthorizationDiagnostics(t, store)
	key, candidate := testAuthorizationCandidate(t, "model")
	var calls atomic.Int32
	var wg sync.WaitGroup
	results := make(chan *authorization, 32)
	for range 32 {
		wg.Go(func() {
			value, _, err := store.load(context.Background(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
				calls.Add(1)
				return authorizationVerification{candidate: candidate}, nil
			})
			if err != nil {
				t.Error(err)
				return
			}
			results <- value
		})
	}
	wg.Wait()
	close(results)
	var generation authorizationGeneration
	for value := range results {
		if generation == 0 {
			generation = value.generation
		}
		if value.generation != generation {
			t.Error("joiners received different authorization generations")
		}
		value.report.Metadata["model"] = "caller mutation"
	}
	if calls.Load() != 1 {
		t.Fatalf("verification calls = %d", calls.Load())
	}
	if strings.Count(logs.String(), "authorization verification started") != 1 || !strings.Contains(logs.String(), "authorization verification result received") {
		t.Fatalf("incorrect shared verification diagnostics: %s", logs.String())
	}
	value, ok := store.acquire(key)
	if !ok || value.report.Metadata["model"] != "model" {
		t.Fatal("caller mutated cached report")
	}
}

func TestAuthorizationStaleGenerationCannotChangeReplacement(t *testing.T) {
	store := newAuthorizationStore(2, 1, time.Second)
	defer store.close()
	key, candidate := testAuthorizationCandidate(t, "model")
	a := loadTestAuthorization(t, store, key, candidate)
	store.invalidate(key)
	b := loadTestAuthorization(t, store, key, candidate)
	if a.generation == b.generation {
		t.Fatal("replacement reused generation")
	}
	if store.deleteGeneration(key, a.generation) || store.promote(key, a.generation, "late result") {
		t.Fatal("old result changed replacement authorization")
	}
	if !store.promote(key, b.generation, "E2EE succeeded") {
		t.Fatal("current result was not promoted")
	}
	current, ok := store.acquire(key)
	if !ok || current.generation != b.generation {
		t.Fatal("promotion changed authorization lifetime or generation")
	}
}

func TestAuthorizationLifetimeAndAcquisition(t *testing.T) {
	store := newAuthorizationStore(2, 1, time.Second)
	defer store.close()
	key, candidate := testAuthorizationCandidate(t, "model")
	a := loadTestAuthorization(t, store, key, candidate)
	store.now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	if _, ok := store.acquire(key); !ok {
		t.Fatal("invented local authorization TTL")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store.deleteGeneration(key, a.generation)
	if _, ok := store.acquire(key); ok {
		t.Fatal("acquired deleted generation")
	}
	if ctx.Err() != nil {
		t.Fatal("deletion canceled an already acquired attempt")
	}
}

func TestAuthorizationInvalidationPreventsLatePublication(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		store := newAuthorizationStore(2, 1, time.Second)
		key, candidate := testAuthorizationCandidate(t, "model")
		started := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, _, err := store.load(context.Background(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
				close(started)
				<-release // Simulate verification that completes after cancellation.
				return authorizationVerification{candidate: candidate}, nil
			})
			done <- err
		}()
		<-started
		if shutdown {
			store.close()
		} else {
			store.invalidate(key)
		}
		close(release)
		if err := <-done; err == nil {
			t.Fatal("invalidated verification published authorization")
		}
		if _, ok := store.acquire(key); ok {
			t.Fatal("late publication survived invalidation")
		}
		store.close()
	}
}

// TestAuthorizationVerificationAdmissionAndCancellation runs in a bubble that
// ends only when each goroutine in it has ended, so the shared verification
// cannot log during a later test.
func TestAuthorizationVerificationAdmissionAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newAuthorizationStore(2, 1, time.Second)
		defer store.close()
		key, candidate := testAuthorizationCandidate(t, "model")
		other, _ := testAuthorizationCandidate(t, "other")
		started := make(chan struct{})
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock() // A blocked verification would make a failed test panic.
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		var calls atomic.Int32
		verify := func(verifyCtx context.Context) (authorizationVerification, error) {
			calls.Add(1)
			close(started)
			<-release
			return authorizationVerification{candidate: candidate}, verifyCtx.Err()
		}
		go func() { _, _, err := store.load(ctx, key, nil, nil, verify); done <- err }()
		<-started
		_, _, err := store.load(context.Background(), other, nil, nil, verify)
		if _, ok := errors.AsType[*verificationOverloadError](err); !ok {
			t.Fatalf("distinct key did not fail fast: %v", err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("caller cancellation: %v", err)
		}
		joined := make(chan error, 1)
		var hit atomic.Bool
		go func() {
			_, _, err := store.load(context.Background(), key, nil, hit.Store, verify)
			joined <- err
		}()
		synctest.Wait() // The load waits for the running verification.
		unblock()
		if err := <-joined; err != nil {
			t.Fatal(err)
		}
		if hit.Load() {
			t.Fatal("load used a published authorization, want it to join the running verification")
		}
		if calls.Load() != 1 {
			t.Fatal("cancellation restarted shared verification")
		}
	})
}

func TestAuthorizationAgeAndEviction(t *testing.T) {
	store := newAuthorizationStore(1, 1, time.Second)
	defer store.close()
	later := time.Now().Add(time.Hour)
	key, candidate := testAuthorizationCandidate(t, "model")
	_, _, err := store.load(context.Background(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
		store.now = func() time.Time { return later }
		return authorizationVerification{candidate: candidate}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	store.now = time.Now
	a := loadTestAuthorization(t, store, key, candidate)
	other, replacement := testAuthorizationCandidate(t, "other")
	loadTestAuthorization(t, store, other, replacement)
	if _, ok := store.acquire(key); ok {
		t.Fatal("capacity eviction did not prevent acquisition")
	}
	if a.identity.Authority() != key.Authority() {
		t.Fatal("eviction changed an acquired snapshot")
	}
}

func TestAuthorizationBlockedReportNotCached(t *testing.T) {
	store := newAuthorizationStore(1, 1, time.Second)
	defer store.close()
	key, candidate := testAuthorizationCandidate(t, "model")
	blocked := candidate.report.Clone()
	blocked.Factors = []attestation.FactorResult{{Name: attestation.FactorGWComposeBinding, Status: attestation.Fail, Enforced: true}}
	if value, err := newAuthorization(key, blocked, "", false, false, testKeyPolicy(key.ProviderName())); err == nil || value != nil {
		t.Fatal("gateway refusal became authorization")
	}
	value, report, err := store.load(context.Background(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
		return authorizationVerification{blocked: blocked}, nil
	})
	if err != nil || value != nil || report == nil || !report.Blocked() {
		t.Fatal("blocked report was not returned for diagnostics")
	}
	if _, ok := store.acquire(key); ok {
		t.Fatal("blocked report became authorization")
	}
}

func TestAuthorizationNegativeRecheck(t *testing.T) {
	store := newAuthorizationStore(1, 1, time.Second)
	defer store.close()
	key, _ := testAuthorizationCandidate(t, "model")
	failure := errors.New("recent attestation failure")
	var checks atomic.Int32
	negative := func() error {
		if checks.Add(1) > 1 {
			return failure
		}
		return nil
	}
	_, _, err := store.load(context.Background(), key, negative, nil, func(context.Context) (authorizationVerification, error) {
		t.Error("verification started despite negative cache")
		return authorizationVerification{}, errors.New("unexpected verification")
	})
	if !errors.Is(err, failure) {
		t.Fatalf("negative recheck: %v", err)
	}
}

func TestAuthorizationConstructorRejectsIncompleteMaterial(t *testing.T) {
	key, candidate := testAuthorizationCandidate(t, "model")
	for _, tc := range []struct {
		name       string
		change     func(*attestation.VerificationReport)
		signingKey string
		encrypt    bool
	}{
		{"wrong model", func(r *attestation.VerificationReport) { r.Model = "other" }, "", false},
		{"missing TLS identity", func(r *attestation.VerificationReport) { r.TLSKeyFP = "" }, "", false},
		{"wrong authority", func(r *attestation.VerificationReport) { r.TLSAuthority = "b.near.ai" }, "", false},
		{"unbound key", func(*attestation.VerificationReport) {}, strings.Repeat("ab", 32), true},
		{"empty bound key", func(r *attestation.VerificationReport) {
			r.Factors = []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}}
		}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := candidate.report.Clone()
			tc.change(report)
			if _, err := newAuthorization(key, report, tc.signingKey, tc.encrypt, false, testKeyPolicy(key.ProviderName())); err == nil {
				t.Fatal("incomplete authorization accepted")
			}
		})
	}
}

// A Phala Cloud authorization requires the gateway E2EE key to be an
// uncompressed secp256k1 point.
func TestAuthorizationValidatesPhalaCloudKey(t *testing.T) {
	gw := aciv2test.New(t)
	if _, err := validateAuthorizationKey(provider.AuthorizationKeyACIv2, gw.PubKeyHex()); err != nil {
		t.Fatalf("gateway key refused: %v", err)
	}
	for _, bad := range []string{"", strings.Repeat("ab", 32), "04" + strings.Repeat("00", 64), "zz"} {
		if _, err := validateAuthorizationKey(provider.AuthorizationKeyACIv2, bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
}

func TestAuthorizationLookupObservation(t *testing.T) {
	store := newAuthorizationStore(2, 1, time.Second)
	defer store.close()
	key, candidate := testAuthorizationCandidate(t, "model")
	var observations []bool
	observe := func(hit bool) { observations = append(observations, hit) }
	verify := func(context.Context) (authorizationVerification, error) {
		return authorizationVerification{candidate: candidate}, nil
	}
	for range 2 {
		if _, _, err := store.load(t.Context(), key, nil, observe, verify); err != nil {
			t.Fatal(err)
		}
	}
	if len(observations) != 2 || observations[0] || !observations[1] {
		t.Fatalf("initial lookups=%v, want [false true]", observations)
	}
}

func TestAuthorizationStoreUsesCurrentDefaultLogger(t *testing.T) {
	store := newAuthorizationStore(1, 1, time.Second)
	defer store.close()
	previous := slog.Default()
	logger := slog.New(slog.DiscardHandler)
	slog.SetDefault(logger)
	defer slog.SetDefault(previous)
	// Other tests can leave verification logs in progress. Check logger
	// selection without capturing those concurrent writes.
	if store.log() != logger {
		t.Fatal("store did not use the current default logger")
	}
}

// A panic in a shared verification runs in the singleflight goroutine, not in
// a request goroutine. It must fail every waiter with an error and a warning,
// and the store must continue: the next verification of the key publishes.
func TestAuthorizationVerificationPanicFailsWaiters(t *testing.T) {
	const waiters = 8
	store := newAuthorizationStore(10, waiters, time.Second)
	defer store.close()
	key, candidate := testAuthorizationCandidate(t, "model")
	var calls atomic.Int32
	errs := make(chan error, waiters)
	logs := captureSlog(t, func() {
		var wg sync.WaitGroup
		for range waiters {
			wg.Go(func() {
				_, _, err := store.load(context.Background(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
					calls.Add(1)
					panic("verifier failure")
				})
				errs <- err
			})
		}
		wg.Wait()
	})
	close(errs)
	for err := range errs {
		if err == nil || !strings.Contains(err.Error(), "authorization verification panicked: verifier failure") {
			t.Fatalf("waiter err = %v, want the verification panic error", err)
		}
	}
	if got := strings.Count(logs, "level=WARN"); got == 0 || got != int(calls.Load()) || !strings.Contains(logs, "authorization verification panicked") {
		t.Fatalf("warnings = %d for %d panics:\n%s", got, calls.Load(), logs)
	}
	if _, ok := store.acquire(key); ok {
		t.Fatal("panicked verification published an authorization")
	}
	// The panic released its operation and admission slot.
	if value := loadTestAuthorization(t, store, key, candidate); value == nil {
		t.Fatal("store did not publish after a panicked verification")
	}
}

func TestAuthorizationRequiresACISuite(t *testing.T) {
	prov := testCapabilityProvider("phalacloud")
	route, err := provider.NewResolvedRoute("https://tee.redpill.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	key, err := route.AuthorizationKey(prov, "model")
	if err != nil {
		t.Fatal(err)
	}
	report := &attestation.VerificationReport{Provider: prov.Name, Model: "model", TLSAuthority: route.Authority(), TLSKeyFP: strings.Repeat("ab", 32), BackendFormat: attestation.FormatACI1, Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}}}
	for _, force := range []bool{true, false} {
		got, err := newAuthorization(key, report, aciv2test.New(t).PubKeyHex(), true, force, keyPolicyOf(prov))
		if err == nil || got != nil {
			t.Error("encrypted authorization without eligible ACI suite")
		}
	}
	if _, err := newAuthorization(key, report, "", false, false, keyPolicyOf(prov)); err != nil {
		t.Fatalf("explicit TLS only: %v", err)
	}
}
