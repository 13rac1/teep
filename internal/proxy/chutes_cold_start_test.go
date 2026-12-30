package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// countingPool is a nonce pool that gives a new instance and nonce for each
// fetch, all with the same E2EE key.
type countingPool struct {
	key     string
	fetches atomic.Int32
}

func (p *countingPool) FetchE2EEMaterial(context.Context, string) (*provider.E2EEMaterial, error) {
	n := p.fetches.Add(1)
	return &provider.E2EEMaterial{
		E2EPubKey:  p.key,
		InstanceID: fmt.Sprintf("inst-%d", n),
		E2ENonce:   fmt.Sprintf("nonce-%d", n),
		ChuteID:    "chute-1",
	}, nil
}

func (p *countingPool) MarkFailed(_, _ string) {}
func (p *countingPool) Invalidate(string)      {}

// Concurrent Chutes requests that miss the authorization cache share one full
// verification. One caller claims the verified single-use material directly;
// all other callers fetch material from the nonce pool and verify its key
// against the published signing key before encrypting.
func TestChutesConcurrentMissUsesLeaderMaterialAndNoncePool(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		const n = 8
		model, err := e2ee.NewChutesSession()
		if err != nil {
			t.Fatal(err)
		}
		defer model.Zero()
		attestedKey := model.MLKEMClientPubKeyBase64()

		var upstreamRequests atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamRequests.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"model\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"))
		}))

		attester := newHeldReportAttester(nil)
		attester.signingKey = attestedKey
		attester.chuteMat = &provider.E2EEMaterial{
			InstanceID: "leader-inst",
			E2EPubKey:  attestedKey,
			E2ENonce:   "leader-nonce",
			ChuteID:    "chute-1",
		}
		pool := &countingPool{key: attestedKey}
		s, prov, _ := newChutesAuthTestServer(t, upstream.URL, attester, pool, "")
		bindTestEvidence(s, prov)
		enc := &recordingEncryptor{newSession: func() e2ee.Decryptor { return &noopDecryptor{} }}
		prov.Encryptor = enc

		route, key, err := resolveRequestRoute(t.Context(), prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		input := &authorizedRequest{
			provider: prov, route: route, key: key,
			body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model",
			path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
		}

		var wg sync.WaitGroup
		codes := make(chan int, n)
		for range n {
			wg.Go(func() {
				rec := newInferenceRecorder()
				s.handleAuthorizedEndpoint(t.Context(), rec, input)
				codes <- rec.Code
			})
		}
		waitForCondition(t, "shared verification started", func() bool {
			return attester.calls.Load() == 1
		})
		close(attester.release)
		wg.Wait()
		close(codes)

		for code := range codes {
			if code != http.StatusOK {
				t.Errorf("request status = %d, want 200", code)
			}
		}
		if got := attester.calls.Load(); got != 1 {
			t.Errorf("attestation fetches = %d, want 1", got)
		}
		if got := upstreamRequests.Load(); got != n {
			t.Errorf("upstream requests = %d, want %d", got, n)
		}
		if got := pool.fetches.Load(); got != n-1 {
			t.Errorf("nonce pool fetches = %d, want %d", got, n-1)
		}
		keys := enc.encrypted()
		if len(keys) != n {
			t.Fatalf("encrypted requests = %d, want %d", len(keys), n)
		}
		for _, k := range keys {
			if k != attestedKey {
				t.Fatalf("request used key %q, want the published key", k)
			}
		}
		mats := enc.materials()
		if len(mats) != n {
			t.Fatalf("material count = %d, want %d", len(mats), n)
		}
		seenMat := make(map[string]bool, len(mats))
		for _, m := range mats {
			if seenMat[m] {
				t.Fatalf("duplicate single-use Chutes material %q across concurrent callers", m)
			}
			seenMat[m] = true
		}
		if !seenMat["leader-inst/leader-nonce"] {
			t.Fatalf("leader material not used; got %v", mats)
		}
	})
}

// A nonce pool key mismatch or fetch failure deletes the cached authorization
// and starts full verification. A key mismatch also invalidates the pool.
func TestChutesPoolFailureStartsVerification(t *testing.T) {
	model, err := e2ee.NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer model.Zero()
	cachedKey := model.MLKEMClientPubKeyBase64()

	tests := []struct {
		name           string
		fetcher        *mockE2EEMaterialFetcher
		wantInvalidate bool
	}{
		{
			name:           "key mismatch",
			fetcher:        &mockE2EEMaterialFetcher{material: &provider.E2EEMaterial{E2EPubKey: "different-key", InstanceID: "inst-1", E2ENonce: "nonce", ChuteID: "chute-1"}},
			wantInvalidate: true,
		},
		{
			name:           "fetch failure",
			fetcher:        &mockE2EEMaterialFetcher{err: errors.New("pool fetch failed")},
			wantInvalidate: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attester := newHeldReportAttester(nil)
			close(attester.release)
			s, prov, first := newChutesAuthTestServer(t, "https://chutes.test", attester, tt.fetcher, cachedKey)
			input := &authorizedRequest{provider: prov, route: prov.StaticRoute, key: first.key, model: "model"}
			mat, _, blocked, err := s.acquireMaterialPoolEntry(t.Context(), input, first, false)
			if mat != nil || (blocked == nil && err == nil) {
				t.Fatalf("expected blocked report or error on pool failure, got mat=%v blocked=%v err=%v", mat, blocked != nil, err)
			}
			if attester.calls.Load() != 1 {
				t.Fatalf("attestation fetches = %d, want 1", attester.calls.Load())
			}
			if s.authorizations.has(first.key) {
				t.Fatal("stale authorization survived pool failure")
			}
			if tt.wantInvalidate && (len(tt.fetcher.invalidated) != 1 || tt.fetcher.invalidated[0] != "chute-1") {
				t.Fatalf("invalidated = %v, want [chute-1]", tt.fetcher.invalidated)
			}
			if !tt.wantInvalidate && len(tt.fetcher.invalidated) != 0 {
				t.Fatalf("unexpected invalidation: %v", tt.fetcher.invalidated)
			}
			if blocked != nil && !strings.Contains(blocked.Provider, "chutes") {
				t.Errorf("blocked report provider = %q, want chutes", blocked.Provider)
			}
		})
	}
}

func TestChutesPoolCancelOrCapacityPreservesSharedAuthorization(t *testing.T) {
	model, err := e2ee.NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer model.Zero()
	cachedKey := model.MLKEMClientPubKeyBase64()

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"caller canceled", context.Canceled},
		{"deadline exceeded", context.DeadlineExceeded},
		{"connection capacity", fmt.Errorf("pool: %w", tlsct.ErrConnectionCapacity)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attester := newHeldReportAttester(nil)
			close(attester.release)
			fetcher := &mockE2EEMaterialFetcher{err: tc.err}
			s, prov, first := newChutesAuthTestServer(t, "https://chutes.test", attester, fetcher, cachedKey)
			input := &authorizedRequest{provider: prov, route: prov.StaticRoute, key: first.key, model: "model"}

			_, _, _, gotErr := s.acquireMaterialPoolEntry(t.Context(), input, first, false)
			if !errors.Is(gotErr, tc.err) {
				t.Fatalf("err = %v, want %v", gotErr, tc.err)
			}
			if !s.authorizations.has(first.key) {
				t.Fatal("shared authorization was deleted on cancel or capacity error")
			}
			if attester.calls.Load() != 0 {
				t.Fatalf("attestation calls = %d, want 0", attester.calls.Load())
			}
		})
	}
}

func TestChutesStaleGenerationDoesNotInvalidateReplacementPool(t *testing.T) {
	model, err := e2ee.NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer model.Zero()
	cachedKey := model.MLKEMClientPubKeyBase64()

	attester := newHeldReportAttester(nil)
	close(attester.release)
	fetcher := &mockE2EEMaterialFetcher{}
	s, prov, replacement := newChutesAuthTestServer(t, "https://chutes.test", attester, fetcher, cachedKey)

	stale := *replacement
	stale.generation = replacement.generation - 1
	input := &authorizedRequest{provider: prov, route: prov.StaticRoute, key: replacement.key, model: "model"}
	res := &authorizedResponse{
		authorization: &stale,
		upstream:      &upstreamResult{Meta: &e2ee.ChutesE2EE{ChuteID: "chute-1"}},
	}
	s.invalidateAuthorizedResponse(t.Context(), input, res, "response_decryption")
	if len(fetcher.invalidated) != 0 {
		t.Fatalf("stale generation invalidated replacement pool: %v", fetcher.invalidated)
	}
	if !s.authorizations.has(replacement.key) {
		t.Fatal("stale generation deleted replacement authorization")
	}
}

func TestChutesMalformedRedirectDoesNotRetryOrLogLocation(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		const secretLocation = "http://[::1]:bad/secret-location-token"
		model, err := e2ee.NewChutesSession()
		if err != nil {
			t.Fatal(err)
		}
		defer model.Zero()
		attestedKey := model.MLKEMClientPubKeyBase64()

		var upstreamCalls atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamCalls.Add(1)
			w.Header().Set("Location", secretLocation)
			w.WriteHeader(http.StatusFound)
		}))

		attester := newHeldReportAttester(nil)
		close(attester.release)
		pool := &countingPool{key: attestedKey}
		s, prov, auth := newChutesAuthTestServer(t, upstream.URL, attester, pool, attestedKey)
		bindTestEvidence(s, prov)
		prov.Encryptor = &recordingEncryptor{newSession: func() e2ee.Decryptor { return &noopDecryptor{} }}
		logs := captureAuthorizationDiagnostics(t, s.authorizations)

		input := &authorizedRequest{
			provider: prov, route: prov.StaticRoute, key: auth.key,
			body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model",
			path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
		}
		rec := newInferenceRecorder()
		s.handleAuthorizedEndpoint(t.Context(), rec, input)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if got := upstreamCalls.Load(); got != 1 {
			t.Fatalf("upstream POST attempts = %d, want 1 (must not retry malformed redirect)", got)
		}
		if strings.Contains(logs.String(), secretLocation) {
			t.Fatalf("logs leaked raw malformed Location header: %s", logs.String())
		}
	})
}

func TestChutesRetryableErrorRejectsTrustAndProxyFailures(t *testing.T) {
	proxyErr := &url.Error{Op: "Post", Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: errors.New("refused")}}
	if chutesRetryableError(proxyErr, nil) {
		t.Error("proxyconnect failure must not retry Chutes POST")
	}
	if chutesRetryableError(tlsct.ErrSPKIMismatch, nil) {
		t.Error("origin trust failure must not retry Chutes POST")
	}
	if chutesRetryableError(context.DeadlineExceeded, nil) {
		t.Error("deadline exceeded must not retry Chutes POST")
	}
}

type deadlineTrackingWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineTrackingWriter) SetWriteDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return nil
}

func TestDownstreamWriterEndAttemptResetsStateAndDeadline(t *testing.T) {
	base := &deadlineTrackingWriter{ResponseRecorder: httptest.NewRecorder()}
	dw, w := newDownstreamWriter(base)

	attemptCtx, cancel := context.WithDeadline(t.Context(), time.Now().Add(time.Minute))
	called := false
	if err := dw.startAttempt(t.Context(), attemptCtx, func() { called = true }); err != nil {
		t.Fatal(err)
	}
	dw.stageUpstreamHeaders(http.Header{"X-Staged": []string{"upstream"}})
	cancel() // Simulates cleanupAuthorized canceling the completed attempt context.
	dw.endAttempt()

	if len(base.deadlines) != 2 || base.deadlines[0].IsZero() || !base.deadlines[1].IsZero() {
		t.Fatalf("write deadlines = %v, want [non-zero, zero]", base.deadlines)
	}
	if w.Header().Get("X-Staged") != "" {
		t.Fatalf("staged upstream header survived endAttempt: %q", w.Header().Get("X-Staged"))
	}
	w.WriteHeader(http.StatusBadGateway)
	n, err := w.Write([]byte(`{"error":"attestation_blocked"}`))
	if err != nil || n == 0 {
		t.Fatalf("Write after endAttempt = (%d, %v), want full write", n, err)
	}
	if called {
		t.Fatal("stale onFirstWrite callback fired after endAttempt")
	}
	if base.Code != http.StatusBadGateway || base.Body.String() != `{"error":"attestation_blocked"}` {
		t.Fatalf("response = (%d, %q), want 502 with blocked JSON", base.Code, base.Body.String())
	}
}

type rotatingPool struct {
	mu    sync.Mutex
	calls int
	keys  []string
}

func (p *rotatingPool) FetchE2EEMaterial(_ context.Context, _ string) (*provider.E2EEMaterial, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	idx := min(p.calls, len(p.keys)-1)
	p.calls++
	return &provider.E2EEMaterial{ChuteID: "chute-1", InstanceID: "inst-1", E2EPubKey: p.keys[idx], E2ENonce: "n1"}, nil
}
func (*rotatingPool) MarkFailed(string, string) {}
func (*rotatingPool) Invalidate(string)         {}

func TestChutesPreHeaderFailoverThenBlockedReportWritesFull502(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Upstream-Staged", "leak")
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"e2e_init\":\"corrupt\"}\n\n"))
		}))

		model, err := e2ee.NewChutesSession()
		if err != nil {
			t.Fatal(err)
		}
		defer model.Zero()
		attestedKey := model.MLKEMClientPubKeyBase64()

		attester := newHeldReportAttester(nil)
		close(attester.release)
		pool := &rotatingPool{keys: []string{attestedKey, "rotated-key-triggers-reattest"}}
		s, prov, auth := newChutesAuthTestServer(t, upstream.URL, attester, pool, attestedKey)

		input := &authorizedRequest{
			provider: prov, route: prov.StaticRoute, key: auth.key,
			body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model", stream: true,
			path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
		}
		rec := &deadlineTrackingWriter{ResponseRecorder: httptest.NewRecorder()}
		out := s.handleAuthorizedEndpoint(t.Context(), rec, input)

		if out.status != "attestation_blocked" {
			t.Fatalf("outcome status = %q, want attestation_blocked", out.status)
		}
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if rec.Header().Get("X-Upstream-Staged") != "" {
			t.Fatalf("staged upstream header leaked onto blocked 502: %q", rec.Header().Get("X-Upstream-Staged"))
		}
		if !strings.Contains(rec.Body.String(), `"enforced_failed"`) {
			t.Fatalf("blocked 502 body missing report JSON: %q", rec.Body.String())
		}
	})
}

func TestInferMaterialPoolSharedDiagnosticsAndTimeoutBudget(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		model, err := e2ee.NewChutesSession()
		if err != nil {
			t.Fatal(err)
		}
		defer model.Zero()
		attestedKey := model.MLKEMClientPubKeyBase64()

		var calls atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				// Attempt 0: retryable 503 with small delay.
				time.Sleep(60 * time.Millisecond)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			// Attempt 1: non-retryable 400.
			w.WriteHeader(http.StatusBadRequest)
		}))

		attester := newHeldReportAttester(nil)
		close(attester.release)
		pool := &countingPool{key: attestedKey}
		s, prov, auth := newChutesAuthTestServer(t, upstream.URL, attester, pool, attestedKey)
		s.attemptTimeouts.nonStream = 5 * time.Second
		bindTestEvidence(s, prov)

		input := &authorizedRequest{
			provider: prov, route: prov.StaticRoute, key: auth.key,
			body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model",
			path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
		}
		rec := newInferenceRecorder()
		out := s.handleAuthorizedEndpoint(t.Context(), rec, input)

		if got := calls.Load(); got != 2 {
			t.Fatalf("upstream calls = %d, want 2", got)
		}
		var budgetCount, statusCount, attemptsVal int
		var lastStatus int64
		var budgetDur time.Duration
		for _, attr := range out.summary {
			switch attr.Key {
			case "inference_timeout_budget":
				budgetCount++
				budgetDur = attr.Value.Duration()
			case "upstream_status_code":
				statusCount++
				lastStatus = attr.Value.Int64()
			case "inference_attempts":
				attemptsVal = int(attr.Value.Int64())
			}
		}
		if budgetCount != 1 || budgetDur <= 0 || budgetDur > 5*time.Second {
			t.Fatalf("inference_timeout_budget count=%d dur=%v, want 1 in (0, 5s]", budgetCount, budgetDur)
		}
		if statusCount != 1 || lastStatus != http.StatusBadRequest {
			t.Fatalf("upstream_status_code count=%d value=%d, want 1 with 400", statusCount, lastStatus)
		}
		if attemptsVal != 2 {
			t.Fatalf("inference_attempts = %d, want 2", attemptsVal)
		}

		// Verify shared logical timeout budget prevents resetting timeout per attempt.
		var slowCalls atomic.Int32
		slowUpstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if slowCalls.Add(1) == 1 {
				time.Sleep(80 * time.Millisecond)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			select {
			case <-time.After(200 * time.Millisecond):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		}))
		s2, prov2, auth2 := newChutesAuthTestServer(t, slowUpstream.URL, attester, &countingPool{key: attestedKey}, attestedKey)
		s2.attemptTimeouts.nonStream = 120 * time.Millisecond
		bindTestEvidence(s2, prov2)

		start := time.Now()
		rec2 := newInferenceRecorder()
		s2.handleAuthorizedEndpoint(t.Context(), rec2, &authorizedRequest{
			provider: prov2, route: prov2.StaticRoute, key: auth2.key,
			body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model",
			path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
		})
		elapsed := time.Since(start)
		if rec2.Code != http.StatusBadGateway {
			t.Fatalf("timed-out failover status = %d, want 502", rec2.Code)
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("shared timeout budget exceeded: elapsed=%v, want <200ms", elapsed)
		}
	})
}

type hookPool struct {
	key          string
	onMarkFailed func()
	mu           sync.Mutex
	invalidated  []string
}

func (p *hookPool) FetchE2EEMaterial(context.Context, string) (*provider.E2EEMaterial, error) {
	return &provider.E2EEMaterial{ChuteID: "chute-1", InstanceID: "inst-1", E2EPubKey: p.key, E2ENonce: "n1"}, nil
}

func (p *hookPool) MarkFailed(string, string) {
	if p.onMarkFailed != nil {
		p.onMarkFailed()
	}
}

func (p *hookPool) Invalidate(chuteID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.invalidated = append(p.invalidated, chuteID)
}

func TestInferMaterialPoolFailClosedWhenLogicalExpiresOnRetryableError(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		model, err := e2ee.NewChutesSession()
		if err != nil {
			t.Fatal(err)
		}
		defer model.Zero()
		attestedKey := model.MLKEMClientPubKeyBase64()

		t.Run("503 during logical expiration returns 502 not 200", func(t *testing.T) {
			var calls atomic.Int32
			upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
			}))

			reqCtx, cancelReq := context.WithCancel(t.Context())
			defer cancelReq()
			// End the logical context synchronously after the 503 response arrives
			// (before canRetry is checked) so slow TLS handshakes cannot expire
			// the context before the upstream receives the request.
			pool := &hookPool{key: attestedKey, onMarkFailed: cancelReq}
			attester := newHeldReportAttester(nil)
			close(attester.release)
			s, prov, auth := newChutesAuthTestServer(t, upstream.URL, attester, pool, attestedKey)
			bindTestEvidence(s, prov)

			rec := newInferenceRecorder()
			out := s.handleAuthorizedEndpoint(reqCtx, rec, &authorizedRequest{
				provider: prov, route: prov.StaticRoute, key: auth.key,
				body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model",
				path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
			})
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502 (never fail-open 200)", rec.Code)
			}
			if out.status == "" || out.status == "ok" {
				t.Fatalf("out.status = %q, want failure status", out.status)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("upstream calls = %d, want 1", got)
			}
			var attemptsVal, statusCode int64
			for _, attr := range out.summary {
				switch attr.Key {
				case "inference_attempts":
					attemptsVal = attr.Value.Int64()
				case "upstream_status_code":
					statusCode = attr.Value.Int64()
				}
			}
			if attemptsVal != 1 || statusCode != http.StatusServiceUnavailable {
				t.Fatalf("summary attempts=%d status=%d, want 1 and 503", attemptsVal, statusCode)
			}
		})

		t.Run("pre-header decryption failure when logical ends invalidates authorization and pool", func(t *testing.T) {
			var calls atomic.Int32
			upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"e2e_init\":\"corrupt\"}\n\n"))
			}))

			reqCtx, cancelReq := context.WithCancel(t.Context())
			defer cancelReq()
			pool := &hookPool{key: attestedKey, onMarkFailed: cancelReq}
			attester := newHeldReportAttester(nil)
			close(attester.release)
			s, prov, auth := newChutesAuthTestServer(t, upstream.URL, attester, pool, attestedKey)
			bindTestEvidence(s, prov)

			rec := newInferenceRecorder()
			out := s.handleAuthorizedEndpoint(reqCtx, rec, &authorizedRequest{
				provider: prov, route: prov.StaticRoute, key: auth.key,
				body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model", stream: true,
				path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
			})
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", rec.Code)
			}
			if out.status == "" || out.status == "ok" {
				t.Fatalf("out.status = %q, want failure status", out.status)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("upstream calls = %d, want 1 (must not retry after logical end)", got)
			}
			if s.authorizations.has(auth.key) {
				t.Fatal("terminal pre-header decryption failure left authorization cached")
			}
			pool.mu.Lock()
			invalidated := append([]string(nil), pool.invalidated...)
			pool.mu.Unlock()
			if len(invalidated) != 1 || invalidated[0] != "chute-1" {
				t.Fatalf("invalidated chutes = %v, want [chute-1]", invalidated)
			}
		})

		t.Run("chute ID change with identical signing key forces fresh attestation", func(t *testing.T) {
			attester := newHeldReportAttester(nil)
			attester.signingKey = attestedKey
			attester.chuteMat = &provider.E2EEMaterial{
				InstanceID: "inst-2",
				E2EPubKey:  attestedKey,
				E2ENonce:   "nonce-2",
				ChuteID:    "chute-2",
			}
			close(attester.release)
			pool := &hookPool{key: attestedKey}
			// Return a different chute ID with the exact same E2EE signing key.
			fetcher := &chuteOverrideFetcher{hookPool: pool, chuteID: "chute-2"}
			s, prov, auth := newChutesAuthTestServer(t, "https://chutes.test", attester, fetcher, attestedKey)
			auth.chuteID = "chute-1"
			bindTestEvidence(s, prov)

			input := &authorizedRequest{provider: prov, route: prov.StaticRoute, key: auth.key}
			mat, refreshed, blocked, err := s.acquireMaterialPoolEntry(t.Context(), input, auth, true)
			if err != nil || blocked != nil {
				t.Fatalf("acquireMaterialPoolEntry: err=%v blocked=%v", err, blocked)
			}
			if attester.calls.Load() != 1 {
				t.Fatalf("attester calls = %d, want 1 (chute_id change must re-attest)", attester.calls.Load())
			}
			if mat == nil || mat.ChuteID != "chute-2" || refreshed.chuteID != "chute-2" {
				t.Fatalf("refreshed material=%+v chuteID=%q, want chute-2", mat, refreshed.chuteID)
			}
			pool.mu.Lock()
			invalidated := append([]string(nil), pool.invalidated...)
			pool.mu.Unlock()
			if len(invalidated) != 2 || invalidated[0] != "chute-1" || invalidated[1] != "chute-2" {
				t.Fatalf("invalidated chutes = %v, want [chute-1 chute-2]", invalidated)
			}
		})
	})
}

type chuteOverrideFetcher struct {
	*hookPool
	chuteID string
}

func (f *chuteOverrideFetcher) FetchE2EEMaterial(_ context.Context, _ string) (*provider.E2EEMaterial, error) {
	return &provider.E2EEMaterial{
		InstanceID: "inst-remapped",
		E2EPubKey:  f.key,
		E2ENonce:   "nonce-remapped",
		ChuteID:    f.chuteID,
	}, nil
}
