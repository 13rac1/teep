package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/attestpipeline"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/registry"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

// ---------------------------------------------------------------------------
// downstreamWriter
// ---------------------------------------------------------------------------

func TestDownstreamWriter_HeaderSent(t *testing.T) {
	rec := httptest.NewRecorder()
	dw, _ := newDownstreamWriter(rec)

	if dw.headerSent {
		t.Fatal("headerSent should be false before any writes")
	}

	dw.WriteHeader(http.StatusOK)
	if !dw.headerSent {
		t.Error("headerSent should be true after WriteHeader")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestDownstreamWriter_WriteSetsSent(t *testing.T) {
	rec := httptest.NewRecorder()
	dw, _ := newDownstreamWriter(rec)

	n, err := dw.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 5 {
		t.Errorf("n = %d, want 5", n)
	}
	if !dw.headerSent {
		t.Error("headerSent should be true after Write")
	}
}

func TestDownstreamWriter_Flush(t *testing.T) {
	rec := httptest.NewRecorder()
	_, dwWriter := newDownstreamWriter(rec)

	// httptest.Recorder implements http.Flusher, so dwWriter should too.
	flusher, ok := dwWriter.(http.Flusher)
	if !ok {
		t.Fatal("dwWriter should satisfy http.Flusher when underlying writer does")
	}
	flusher.Flush()
}

func TestDownstreamWriter_NoFlusher(t *testing.T) {
	// A writer that does not implement http.Flusher.
	_, dwWriter := newDownstreamWriter(nonFlushWriter{})
	if _, ok := dwWriter.(http.Flusher); ok {
		t.Fatal("dwWriter should NOT satisfy http.Flusher when underlying writer doesn't")
	}
}

func TestDownstreamWriter_RollbackUpstreamHeadersOnError(t *testing.T) {
	rec := httptest.NewRecorder()
	dw, writer := newDownstreamWriter(rec)
	dw.stageUpstreamHeaders(http.Header{"X-Upstream": {"val"}, "Content-Type": {"audio/mpeg"}})
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(http.StatusBadGateway)
	if rec.Header().Get("X-Upstream") != "" {
		t.Errorf("unchanged upstream header leaked on 502: %q", rec.Header().Get("X-Upstream"))
	}
	if rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("caller-overridden header removed on 502: %q", rec.Header().Get("Content-Type"))
	}
}

// nonFlushWriter is an http.ResponseWriter that does not implement http.Flusher.
type nonFlushWriter struct{}

func (nonFlushWriter) Header() http.Header         { return http.Header{} }
func (nonFlushWriter) Write(b []byte) (int, error) { return len(b), nil }
func (nonFlushWriter) WriteHeader(int)             {}

// httpError.Unwrap
// ---------------------------------------------------------------------------

func TestHTTPError_Unwrap(t *testing.T) {
	cause := errors.New("underlying cause")
	he := &httpError{code: 502, status: "test_status", err: cause}
	// Verify Unwrap allows errors.Is to see the wrapped error.
	if !errors.Is(he, cause) {
		t.Error("errors.Is(httpError, cause) = false, want true")
	}
	if he.Error() != cause.Error() {
		t.Errorf("Error() = %q, want %q", he.Error(), cause.Error())
	}
}

// ---------------------------------------------------------------------------
// zeroE2EE
// ---------------------------------------------------------------------------

type noopDecryptor struct{ zeroed bool }

func (n *noopDecryptor) IsEncryptedChunk(string) bool                            { return false }
func (n *noopDecryptor) Decrypt(string) ([]byte, error)                          { return nil, nil }
func (n *noopDecryptor) IsRequestFieldEncrypted(string) bool                     { return false }
func (n *noopDecryptor) IsResponseFieldEncrypted(string, e2ee.EndpointType) bool { return false }
func (n *noopDecryptor) Zero()                                                   { n.zeroed = true }

func TestZeroE2EE_WithSession(t *testing.T) {
	dec := &noopDecryptor{}
	e2ee.ZeroSessions(nil, dec, nil, nil)
	if !dec.zeroed {
		t.Error("Zero() not called on non-nil session")
	}
}

func TestZeroE2EE_WithMeta(t *testing.T) {
	sess, err := e2ee.NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	meta := &e2ee.ChutesE2EE{Session: sess}
	e2ee.ZeroSessions(nil, nil, meta, nil)
	t.Log("zeroE2EE with meta.Session completed without panic")
}

// ---------------------------------------------------------------------------
// verifyNVIDIA
// ---------------------------------------------------------------------------

func TestVerifyNVIDIA_EmptyPayload(t *testing.T) {
	ctx := context.Background()
	raw := &attestation.RawAttestation{} // no NvidiaPayload, no GPUEvidence
	result, nras := attestpipeline.VerifyNVIDIA(ctx, raw, attestation.Nonce{}, nil, true, attestation.DefaultNVIDIAVerifier())
	if result != nil {
		t.Errorf("expected nil result for empty raw, got %v", result)
	}
	if nras != nil {
		t.Errorf("expected nil NRAS for empty raw, got %v", nras)
	}
}

// ---------------------------------------------------------------------------
// Relay error classification
// ---------------------------------------------------------------------------

// newMinimalServer builds a Server with only the fields needed for internal unit tests.
func newMinimalServer() *Server {
	return &Server{
		cfg:            &config.Config{},
		negCache:       attestation.NewNegativeCache(time.Minute),
		stats:          stats{startTime: time.Now(), models: make(map[string]*modelStats)},
		composeSources: attestation.NewComposeSources(nil, true),
	}
}

// ---------------------------------------------------------------------------
// Relay error classification
// ---------------------------------------------------------------------------

func TestRelayError_DecryptionVsRelay(t *testing.T) {
	// Verify that errors.Is correctly distinguishes the two relay sentinels.
	decErr := e2ee.ErrDecryptionFailed
	relayErr := e2ee.ErrRelayFailed

	if errors.Is(decErr, relayErr) {
		t.Error("ErrDecryptionFailed should not match ErrRelayFailed")
	}
	if errors.Is(relayErr, decErr) {
		t.Error("ErrRelayFailed should not match ErrDecryptionFailed")
	}

	// A wrapped decryption error should match ErrDecryptionFailed but not ErrRelayFailed.
	wrapped := errors.Join(decErr, errors.New("bad crypto"))
	if !errors.Is(wrapped, decErr) {
		t.Error("wrapped decryption error should match ErrDecryptionFailed")
	}
	if errors.Is(wrapped, relayErr) {
		t.Error("wrapped decryption error should NOT match ErrRelayFailed")
	}
}

// ---------------------------------------------------------------------------
// resolveModel
// ---------------------------------------------------------------------------

func TestResolveModel_NoProviders(t *testing.T) {
	s := newMinimalServer()
	s.providers = map[string]*provider.Provider{}
	prov, model, ok := s.resolveModel("venice:qwen3-122b")
	t.Logf("resolveModel(no providers): prov=%v model=%q ok=%v", prov, model, ok)
	if ok {
		t.Error("expected ok=false when no providers configured")
	}
}

func TestResolveModel_Valid(t *testing.T) {
	s := newMinimalServer()
	s.providers = map[string]*provider.Provider{
		"venice": {Name: "venice"},
	}
	prov, model, ok := s.resolveModel("venice:qwen3-122b")
	t.Logf("resolveModel(valid): prov=%v model=%q ok=%v", prov, model, ok)
	if !ok {
		t.Error("expected ok=true for valid provider:model")
	}
	if model != "qwen3-122b" {
		t.Errorf("model = %q, want %q", model, "qwen3-122b")
	}
	if prov == nil {
		t.Fatal("prov = nil, want non-nil provider named 'venice'")
	}
	if prov.Name != "venice" {
		t.Errorf("prov.Name = %q, want 'venice'", prov.Name)
	}
}

func TestResolveModel_UnknownProvider(t *testing.T) {
	s := newMinimalServer()
	s.providers = map[string]*provider.Provider{
		"venice": {Name: "venice"},
	}
	prov, model, ok := s.resolveModel("bogus:qwen3-122b")
	t.Logf("resolveModel(unknown provider): prov=%v model=%q ok=%v", prov, model, ok)
	if ok {
		t.Error("expected ok=false for unknown provider")
	}
}

func TestResolveModel_MissingSeparator(t *testing.T) {
	s := newMinimalServer()
	s.providers = map[string]*provider.Provider{
		"venice": {Name: "venice"},
	}
	prov, model, ok := s.resolveModel("qwen3-122b")
	t.Logf("resolveModel(no separator): prov=%v model=%q ok=%v", prov, model, ok)
	if ok {
		t.Error("expected ok=false for model without provider: prefix")
	}
}

func TestResolveModel_EmptySegments(t *testing.T) {
	s := newMinimalServer()
	s.providers = map[string]*provider.Provider{
		"venice": {Name: "venice"},
	}
	cases := []string{":qwen3-122b", "venice:", ":", ""}
	for _, c := range cases {
		prov, model, ok := s.resolveModel(c)
		t.Logf("resolveModel(%q): prov=%v model=%q ok=%v", c, prov, model, ok)
		if ok {
			t.Errorf("resolveModel(%q): expected ok=false for empty segment", c)
		}
	}
}

// ---------------------------------------------------------------------------
// enforceReport
// ---------------------------------------------------------------------------

// blockedReport returns a VerificationReport with one enforced-fail factor.
func blockedReport() *attestation.VerificationReport {
	return &attestation.VerificationReport{
		Factors: []attestation.FactorResult{
			{Tier: "model", Name: "tee_quote_present", Status: attestation.Fail, Enforced: true, Detail: "no quote"},
		},
	}
}

func captureSlog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	fn()
	return buf.String()
}

func TestEnforceReport_NilReport(t *testing.T) {
	s := newMinimalServer()
	s.cfg = &config.Config{}
	w := httptest.NewRecorder()
	prov := &provider.Provider{Name: "venice"}
	proceed := s.enforceReport(context.Background(), w, nil, prov, "model")
	if !proceed {
		t.Error("expected proceed=true for nil report")
	}
}

func TestEnforceReport_NotBlocked(t *testing.T) {
	s := newMinimalServer()
	s.cfg = &config.Config{}
	w := httptest.NewRecorder()
	prov := &provider.Provider{Name: "venice"}
	report := &attestation.VerificationReport{} // no blocked factors
	proceed := s.enforceReport(context.Background(), w, report, prov, "model")
	if !proceed {
		t.Error("expected proceed=true for non-blocked report")
	}
}

func TestEnforceReport_BlockedWithForce(t *testing.T) {
	s := newMinimalServer()
	s.cfg = &config.Config{Force: true}
	w := httptest.NewRecorder()
	prov := &provider.Provider{Name: "venice"}
	proceed := s.enforceReport(context.Background(), w, blockedReport(), prov, "model")
	if !proceed {
		t.Error("expected proceed=true when Force=true bypasses blocked report")
	}
}

func TestEnforceReport_BlockedWithoutForce(t *testing.T) {
	s := newMinimalServer()
	s.cfg = &config.Config{Force: false}
	w := httptest.NewRecorder()
	prov := &provider.Provider{Name: "venice"}
	proceed := s.enforceReport(context.Background(), w, blockedReport(), prov, "model")
	if proceed {
		t.Error("expected proceed=false when blocked report and Force=false")
	}
	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadGateway)
	}
}

func TestEnforceReport_BlockedLogsFailingFactor(t *testing.T) {
	s := newMinimalServer()
	s.cfg = &config.Config{Force: false}
	w := httptest.NewRecorder()
	prov := &provider.Provider{Name: "venice"}
	logs := captureSlog(t, func() {
		_ = s.enforceReport(t.Context(), w, blockedReport(), prov, "model")
	})

	for _, want := range []string{
		"enforced verification factor failed",
		"action=block_inference",
		"provider=venice",
		"model=model",
		"factor=tee_quote_present",
		"tier=model",
		"detail=\"no quote\"",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log output missing %q:\n%s", want, logs)
		}
	}
}

// ---------------------------------------------------------------------------
// extractMultipartField — missing branches
// ---------------------------------------------------------------------------

func TestExtractMultipartField_NotMultipart(t *testing.T) {
	_, err := extractMultipartField("application/json", []byte(`{}`), "model")
	if err == nil {
		t.Error("expected error for non-multipart content-type")
	}
	if !strings.Contains(err.Error(), "not multipart") {
		t.Errorf("error = %q, should mention 'not multipart'", err)
	}
}

func TestExtractMultipartField_MissingBoundary(t *testing.T) {
	// multipart/form-data without boundary parameter.
	_, err := extractMultipartField("multipart/form-data", []byte{}, "model")
	if err == nil {
		t.Error("expected error for missing boundary")
	}
	if !strings.Contains(err.Error(), "missing boundary") {
		t.Errorf("error = %q, should mention 'missing boundary'", err)
	}
}

func TestExtractMultipartField_FieldNotFound(t *testing.T) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, _ := w.CreateFormField("other_field")
	fmt.Fprint(fw, "value")
	w.Close()
	_, err := extractMultipartField(w.FormDataContentType(), buf.Bytes(), "missing_field")
	if err == nil {
		t.Error("expected error when field not found")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("error = %q, should mention 'not found'", err)
	}
}

func TestExtractMultipartField_Success(t *testing.T) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, _ := w.CreateFormField("model")
	fmt.Fprint(fw, "deepseek-v3")
	w.Close()
	val, err := extractMultipartField(w.FormDataContentType(), buf.Bytes(), "model")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "deepseek-v3" {
		t.Errorf("val = %q, want %q", val, "deepseek-v3")
	}
}

// ---------------------------------------------------------------------------
// verifyTDX — empty IntelQuote early return
// ---------------------------------------------------------------------------

func TestVerifyTDX_EmptyIntelQuote(t *testing.T) {
	raw := &attestation.RawAttestation{} // IntelQuote == ""
	result := attestpipeline.VerifyTDX(context.Background(), raw, attestation.Nonce{}, nil, nil)
	t.Logf("verifyTDX(empty IntelQuote): result=%v", result)
	if result != nil {
		t.Error("expected nil result for empty IntelQuote")
	}
}

func TestVerifyTDX_WithFakeQuote(t *testing.T) {
	// Use offline TDX verifier — parses the quote without network calls.
	verifyQuote := attestation.NewTDXVerifier(true, nil, time.Time{})
	// Non-empty but invalid hex quote: verifyQuote parses and returns ParseErr.
	raw := &attestation.RawAttestation{IntelQuote: "deadbeef"}
	// nil ReportDataVerifier: skip the binding check.
	result := attestpipeline.VerifyTDX(context.Background(), raw, attestation.Nonce{}, nil, verifyQuote)
	if result == nil {
		t.Fatal("expected non-nil result for non-empty IntelQuote")
	}
	t.Logf("verifyTDX(fake quote): result.ParseErr=%v", result.ParseErr)
	// ParseErr is expected since the quote is invalid.
	if result.ParseErr == nil {
		t.Error("expected ParseErr for fake quote")
	}
}

// ---------------------------------------------------------------------------
// verifyNVIDIA — NvidiaPayload and GPUEvidence paths
// ---------------------------------------------------------------------------

func TestVerifyNVIDIA_WithPayload(t *testing.T) {
	ctx := context.Background()
	raw := &attestation.RawAttestation{NvidiaPayload: "not-a-real-nvidia-payload"}
	result, _ := attestpipeline.VerifyNVIDIA(ctx, raw, attestation.Nonce{}, nil, true, attestation.DefaultNVIDIAVerifier())
	t.Logf("verifyNVIDIA(payload): result=%v", result)
	if result == nil {
		t.Error("expected non-nil result when NvidiaPayload is set")
	}
}

func TestVerifyNVIDIA_GPUEvidence_BadNonce(t *testing.T) {
	ctx := context.Background()
	raw := &attestation.RawAttestation{
		GPUEvidence: []attestation.GPUEvidence{{Certificate: "test", Evidence: "test", Arch: "HOPPER"}},
		Nonce:       "not-valid-hex-nonce",
	}
	result, _ := attestpipeline.VerifyNVIDIA(ctx, raw, attestation.Nonce{}, nil, true, attestation.DefaultNVIDIAVerifier())
	if result == nil {
		t.Fatal("expected non-nil result for GPUEvidence with bad nonce")
	}
	t.Logf("verifyNVIDIA(GPUEvidence bad nonce): result=%v", result)
	if result.SignatureErr == nil {
		t.Error("expected SignatureErr for bad nonce")
	}
}

// ---------------------------------------------------------------------------
// verifyNVIDIAOnline — offline flag, empty, JSON payload, GPUEvidence paths
// ---------------------------------------------------------------------------

func TestVerifyNVIDIAOnline_Offline(t *testing.T) {
	raw := &attestation.RawAttestation{NvidiaPayload: `{"test": true}`}
	_, result := attestpipeline.VerifyNVIDIA(context.Background(), raw, attestation.NewNonce(), nil, true, attestation.DefaultNVIDIAVerifier())
	t.Logf("verifyNVIDIAOnline(offline): result=%v", result)
	if result != nil {
		t.Error("expected nil result in offline mode")
	}
}

func TestVerifyNVIDIAOnline_Empty(t *testing.T) {
	nv := attestation.NewNVIDIAVerifier("http://nras.example.com", "http://jwks.example.com")
	raw := &attestation.RawAttestation{} // no payload, no GPUEvidence
	_, result := attestpipeline.VerifyNVIDIA(context.Background(), raw, attestation.NewNonce(), http.DefaultClient, false, nv)
	t.Logf("verifyNVIDIAOnline(empty): result=%v", result)
	if result != nil {
		t.Error("expected nil result for empty raw")
	}
}

func TestVerifyNVIDIAOnline_JSONPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	}))
	defer srv.Close()

	nv := attestation.NewNVIDIAVerifier(srv.URL, srv.URL)
	raw := &attestation.RawAttestation{NvidiaPayload: `{"test": true}`}
	_, result := attestpipeline.VerifyNVIDIA(context.Background(), raw, attestation.NewNonce(), srv.Client(), false, nv)
	t.Logf("verifyNVIDIAOnline(JSON payload): result=%v", result)
	if result == nil {
		t.Error("expected non-nil result when JSON payload is set")
	}
}

func TestVerifyNVIDIAOnline_GPUEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"forbidden"}`))
	}))
	defer srv.Close()

	nv := attestation.NewNVIDIAVerifier(srv.URL, srv.URL)
	raw := &attestation.RawAttestation{
		GPUEvidence: []attestation.GPUEvidence{{Certificate: "cert", Evidence: "ev", Arch: "HOPPER"}},
		Nonce:       strings.Repeat("aa", 32),
		SigningKey:  "test-e2e-pubkey",
	}
	_, result := attestpipeline.VerifyNVIDIA(context.Background(), raw, attestation.NewNonce(), srv.Client(), false, nv)
	t.Logf("verifyNVIDIAOnline(GPUEvidence): result=%v", result)
	if result == nil {
		t.Error("expected non-nil result when GPUEvidence is set")
	}
}

// ---------------------------------------------------------------------------
// verifySupplyChain — nil policy entry-point guard (GH #118 / commit 766cb3f
// regression: a nil SupplyChainPolicy must never bypass compose validation
// without an error).
// ---------------------------------------------------------------------------

func TestVerifySupplyChain_NilPolicyPanics(t *testing.T) {
	raw := &attestation.RawAttestation{AppCompose: "version: '3'\nservices:\n  app:\n    image: ubuntu:latest\n"}

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic for nil SupplyChainPolicy, got none")
		}
		msg, ok := r.(string)
		if !ok || !strings.Contains(msg, "nil SupplyChainPolicy") {
			t.Errorf("panic value = %v, want message mentioning nil SupplyChainPolicy", r)
		}
	}()
	attestpipeline.VerifySupplyChain(context.Background(), raw, nil, nil, nil, nil, nil, true, attestation.NewSupplyChainMemo())
}

// ---------------------------------------------------------------------------
// verifySupplyChain — skip paths
// ---------------------------------------------------------------------------

func TestVerifySupplyChain_EmptyAppCompose(t *testing.T) {
	raw := &attestation.RawAttestation{} // AppCompose == ""
	sc := attestpipeline.VerifySupplyChain(context.Background(), raw, nil, nil, attestation.NoSupplyChainPolicy(), nil, nil, true, attestation.NewSupplyChainMemo())
	t.Logf("verifySupplyChain(empty AppCompose): compose=%v", sc.Compose)
	if sc.Compose != nil {
		t.Error("expected empty supplyChainResult for empty AppCompose")
	}
	if sc.Sigstore != nil || sc.Rekor != nil || sc.Inventory.Batches != nil {
		t.Errorf("expected no supply chain work with no compose data: %+v", sc)
	}
}

func TestVerifySupplyChain_TDXParseErr(t *testing.T) {
	raw := &attestation.RawAttestation{AppCompose: "version: '3'\nservices:\n  app:\n    image: ubuntu:latest\n"}
	tdxResult := &attestation.TDXVerifyResult{ParseErr: errors.New("parse failed")}
	sc := attestpipeline.VerifySupplyChain(context.Background(), raw, tdxResult, nil, attestation.NoSupplyChainPolicy(), nil, nil, true, attestation.NewSupplyChainMemo())
	t.Logf("verifySupplyChain(TDX ParseErr): compose=%v", sc.Compose)
	if sc.Compose != nil {
		t.Error("expected empty result when TDX ParseErr is set")
	}
}

func TestVerifySupplyChain_WithAppCompose(t *testing.T) {
	raw := &attestation.RawAttestation{AppCompose: `{"docker_compose_file":"version: '3'\n"}`}
	// TDXVerifyResult with no ParseErr but empty MRConfigID — VerifyComposeBinding returns error.
	tdxResult := &attestation.TDXVerifyResult{}
	sc := attestpipeline.VerifySupplyChain(context.Background(), raw, tdxResult, nil, attestation.NoSupplyChainPolicy(), nil, nil, true, attestation.NewSupplyChainMemo())
	t.Logf("verifySupplyChain(AppCompose): compose=%v", sc.Compose)
	if sc.Compose == nil {
		t.Error("expected non-nil Compose result when AppCompose is set")
	}
	if !sc.Compose.Checked {
		t.Error("Compose.Checked should be true")
	}
	// VerifyComposeBinding fails (empty MRConfigID), so Err should be non-nil.
	if sc.Compose.Err == nil {
		t.Error("expected Compose.Err for empty MRConfigID")
	} else {
		t.Logf("Compose.Err: %v", sc.Compose.Err)
	}
}

// ---------------------------------------------------------------------------
// registry.New — the disabled provider
// ---------------------------------------------------------------------------

// The disabled tinfoil_v3_direct provider is refused with its message before
// anything is constructed.
func TestFromConfig_TinfoilDirectDisabled(t *testing.T) {
	cp := &config.Provider{Name: "tinfoil_v3_direct", APIKey: "test-key", BaseURL: "https://inference.tinfoil.sh"}
	p, err := registry.New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if p != nil || err == nil || err.Error() != tinfoil.DirectDisabledMessage {
		t.Fatalf("registry.New(tinfoil_v3_direct) = %v, %v; want the disabled message", p, err)
	}
	if _, err := New(&config.Config{Providers: map[string]*config.Provider{cp.Name: cp}}); err == nil ||
		!strings.Contains(err.Error(), tinfoil.DirectDisabledMessage) {
		t.Fatalf("New with tinfoil_v3_direct err = %v; want startup refused with the disabled message", err)
	}
}

// ---------------------------------------------------------------------------
// relayResponse — Chutes session paths
// ---------------------------------------------------------------------------

func TestRelayResponse_ChutesStream(t *testing.T) {
	ctx := context.Background()
	session, err := e2ee.NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	defer session.Zero()
	meta := &e2ee.ChutesE2EE{Session: session}

	rec := httptest.NewRecorder()
	body := strings.NewReader(chutesRecoveryStream(t, session.MLKEMClientPubKeyBase64()))
	ss, relayErr := relayResponse(ctx, rec, body, nil, meta, true /* stream */, e2ee.EndpointChat)
	t.Logf("relayResponse(chutes stream): ss=%v err=%v status=%d", ss, relayErr, rec.Code)
	if relayErr != nil {
		t.Errorf("unexpected error: %v", relayErr)
	}
	if ss.Chunks != 1 || !ss.EndMarkerSeen {
		t.Errorf("stats = %+v, want 1 chunk and EndMarkerSeen", ss)
	}

	// Empty stream without e2e_init must fail closed.
	emptyRec := httptest.NewRecorder()
	if _, err := relayResponse(ctx, emptyRec, strings.NewReader(""), nil, meta, true /* stream */, e2ee.EndpointChat); !errors.Is(err, e2ee.ErrRelayFailed) {
		t.Errorf("empty Chutes stream err = %v, want ErrRelayFailed", err)
	}
}

func TestRelayResponse_ChutesNonStream(t *testing.T) {
	ctx := context.Background()
	rec := httptest.NewRecorder()
	session, err := e2ee.NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	meta := &e2ee.ChutesE2EE{Session: session}
	// Non-encrypted body causes DecryptResponseBlobChutes to fail.
	body := strings.NewReader(`{"choices":[]}`)
	ss, relayErr := relayResponse(ctx, rec, body, nil, meta, false /* non-stream */, e2ee.EndpointChat)
	t.Logf("relayResponse(chutes non-stream): ss=%v err=%v", ss, relayErr)
	// Decryption failure is expected with an uninitialized session.
	if relayErr == nil {
		t.Error("expected decryption error for non-encrypted body")
	}
}

// ---------------------------------------------------------------------------
// mock types for unit testing
// ---------------------------------------------------------------------------

type mockReportDataVerifier struct{ err error }

func (m *mockReportDataVerifier) VerifyReportData(_ [64]byte, _ *attestation.RawAttestation, _ attestation.Nonce) (string, error) {
	return "mock-detail", m.err
}

type mockAttester struct{ err error }

func (m *mockAttester) FetchAttestation(_ context.Context, _ string, _ attestation.Nonce) (*attestation.RawAttestation, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &attestation.RawAttestation{SigningKey: "attested-key"}, nil
}

type mockE2EEMaterialFetcher struct {
	material    *provider.E2EEMaterial
	err         error
	invalidated []string
}

func (m *mockE2EEMaterialFetcher) FetchE2EEMaterial(_ context.Context, _ string) (*provider.E2EEMaterial, error) {
	return m.material, m.err
}
func (m *mockE2EEMaterialFetcher) MarkFailed(_, _ string) {}
func (m *mockE2EEMaterialFetcher) Invalidate(chuteID string) {
	m.invalidated = append(m.invalidated, chuteID)
}

// ---------------------------------------------------------------------------
// verifyTDX — ReportDataVerifier paths
// ---------------------------------------------------------------------------

// TestVerifyTDX_WithReportDataVerifier_ErrNoVerifier verifies that when
// verifyQuote returns ParseErr==nil and the ReportDataVerifier returns
// multi.ErrNoVerifier, the debug-log branch is taken and ReportDataBindingErr
// remains nil.
func TestVerifyTDX_WithReportDataVerifier_ErrNoVerifier(t *testing.T) {
	verifyQuote := func(_ context.Context, _ string) *attestation.TDXVerifyResult {
		return &attestation.TDXVerifyResult{} // ParseErr == nil
	}
	rd := &mockReportDataVerifier{err: fmt.Errorf("%w %q", multi.ErrNoVerifier, "test-format")}
	raw := &attestation.RawAttestation{IntelQuote: "fakequote"}
	result := attestpipeline.VerifyTDX(context.Background(), raw, attestation.Nonce{}, rd, verifyQuote)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	t.Logf("verifyTDX(ErrNoVerifier): result.ReportDataBindingErr=%v", result.ReportDataBindingErr)
	// ErrNoVerifier → debug log; ReportDataBindingErr must stay nil.
	if result.ReportDataBindingErr != nil {
		t.Errorf("ReportDataBindingErr should be nil for ErrNoVerifier, got: %v", result.ReportDataBindingErr)
	}
}

// TestVerifyTDX_WithReportDataVerifier_OtherError verifies that a non-ErrNoVerifier
// error from ReportDataVerifier is stored in result.ReportDataBindingErr.
func TestVerifyTDX_WithReportDataVerifier_OtherError(t *testing.T) {
	verifyQuote := func(_ context.Context, _ string) *attestation.TDXVerifyResult {
		return &attestation.TDXVerifyResult{} // ParseErr == nil
	}
	bindingErr := errors.New("reportdata binding mismatch")
	rd := &mockReportDataVerifier{err: bindingErr}
	raw := &attestation.RawAttestation{IntelQuote: "fakequote"}
	result := attestpipeline.VerifyTDX(context.Background(), raw, attestation.Nonce{}, rd, verifyQuote)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	t.Logf("verifyTDX(binding error): result.ReportDataBindingErr=%v", result.ReportDataBindingErr)
	if !errors.Is(result.ReportDataBindingErr, bindingErr) {
		t.Errorf("ReportDataBindingErr = %v, want %v", result.ReportDataBindingErr, bindingErr)
	}
}

// ---------------------------------------------------------------------------
// verifySupplyChain — success path (Compose.Err == nil)
// ---------------------------------------------------------------------------

// TestVerifySupplyChain_SuccessPath verifies that a valid AppCompose with a
// correctly computed MRConfigID passes VerifyComposeBinding, covering the
// sc.Compose.Err == nil branch and the ExtractComposeDigests call.
func TestVerifySupplyChain_SuccessPath(t *testing.T) {
	appCompose := `{"docker_compose_file":"services:\n  app:\n    image: myapp:latest\n"}`

	// MRConfigID = 0x01 || sha256(appCompose), zero-padded to 48 bytes.
	hash := sha256.Sum256([]byte(appCompose))
	mrConfigID := make([]byte, 48)
	mrConfigID[0] = 0x01
	copy(mrConfigID[1:], hash[:])

	raw := &attestation.RawAttestation{AppCompose: appCompose}
	tdxResult := &attestation.TDXVerifyResult{MRConfigID: mrConfigID}

	sc := attestpipeline.VerifySupplyChain(context.Background(), raw, tdxResult, nil, attestation.NoSupplyChainPolicy(), nil, nil, true, attestation.NewSupplyChainMemo())
	t.Logf("verifySupplyChain(success): compose=%+v", sc.Compose)
	if sc.Compose == nil {
		t.Fatal("expected non-nil Compose result")
	}
	if !sc.Compose.Checked {
		t.Error("Compose.Checked should be true")
	}
	if sc.Compose.Err != nil {
		t.Errorf("Compose.Err should be nil for valid binding, got: %v", sc.Compose.Err)
	}
}

func TestVerifySupplyChain_UsesPolicyAwareRekorSelection(t *testing.T) {
	const (
		digest          = "1111111111111111111111111111111111111111111111111111111111111111"
		nonMatchingUUID = "24296fb24b8ad77a" + digest
		matchingUUID    = "24296fb24b8ad77b" + digest
		repo            = "example/secure-app"
	)

	rekor := newProxyRekorSigner(t)
	nonMatchingKey := testPublicKeyMaterial(t)
	matchingKey := testPublicKeyMaterial(t)

	entries := map[string][]byte{
		nonMatchingUUID: rekor.entryResponse(t, nonMatchingUUID, proxyDSSEBody(nonMatchingKey.pem)),
		matchingUUID:    rekor.entryResponse(t, matchingUUID, proxyDSSEBody(matchingKey.pem)),
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/index/retrieve":
			var payload map[string]string
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode index payload: %v", err)
			}
			if payload["hash"] != "sha256:"+digest {
				t.Fatalf("unexpected digest lookup: %q", payload["hash"])
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]string{nonMatchingUUID, matchingUUID})
		case "/api/v1/log/entries/retrieve":
			var payload struct {
				EntryUUIDs []string `json:"entryUUIDs"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode entries payload: %v", err)
			}
			if len(payload.EntryUUIDs) != 1 {
				t.Fatalf("entryUUIDs = %v, want one", payload.EntryUUIDs)
			}
			entry, ok := entries[payload.EntryUUIDs[0]]
			if !ok {
				t.Fatalf("unexpected uuid lookup: %q", payload.EntryUUIDs[0])
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(entry)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	dockerCompose := fmt.Sprintf("services:\n  app:\n    image: %s@sha256:%s\n", repo, digest)
	appCompose := mustAppComposeJSON(t, dockerCompose)
	rc := attestation.NewRekorClientWithKey(ts.URL, rekor.pubPEM, ts.Client())
	policy := &attestation.SupplyChainPolicy{Images: []attestation.ImageProvenance{{
		Repo:           repo,
		ModelTier:      true,
		Provenance:     attestation.SigstorePresent,
		KeyFingerprint: matchingKey.fingerprint,
	}}}

	sc := attestpipeline.VerifySupplyChain(
		context.Background(),
		&attestation.RawAttestation{AppCompose: appCompose},
		&attestation.TDXVerifyResult{MRConfigID: mrConfigIDForAppCompose(appCompose)},
		nil,
		policy,
		rc,
		nil,
		false,
		attestation.NewSupplyChainMemo(),
	)
	if len(sc.Rekor) != 1 {
		t.Fatalf("len(Rekor) = %d, want 1", len(sc.Rekor))
	}
	if sc.Rekor[0].Err != nil {
		t.Fatalf("Rekor error: %v", sc.Rekor[0].Err)
	}
	if sc.Rekor[0].KeyFingerprint != matchingKey.fingerprint {
		t.Fatalf("KeyFingerprint = %q, want policy match %q", sc.Rekor[0].KeyFingerprint, matchingKey.fingerprint)
	}
	if sc.Rekor[0].KeyFingerprint == nonMatchingKey.fingerprint {
		t.Fatal("selected first Rekor entry instead of policy-matching entry")
	}
}

type testKeyMaterial struct {
	pem         string
	fingerprint string
}

func testPublicKeyMaterial(t *testing.T) testKeyMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	sum := sha256.Sum256(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if pemBytes == nil {
		t.Fatal("encode public key PEM")
	}
	return testKeyMaterial{
		pem:         string(pemBytes),
		fingerprint: hex.EncodeToString(sum[:]),
	}
}

func proxyDSSEBody(verifierPEM string) string {
	verifierB64 := base64.StdEncoding.EncodeToString([]byte(verifierPEM))
	dsse := map[string]any{
		"apiVersion": "0.0.1",
		"kind":       "dsse",
		"spec": map[string]any{
			"signatures": []map[string]any{{"verifier": verifierB64}},
		},
	}
	raw, _ := json.Marshal(dsse)
	return base64.StdEncoding.EncodeToString(raw)
}

type proxyRekorSigner struct {
	key    *ecdsa.PrivateKey
	pubPEM string
}

func newProxyRekorSigner(t *testing.T) *proxyRekorSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate Rekor ECDSA key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal Rekor public key: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if pubPEM == nil {
		t.Fatal("encode Rekor public key PEM")
	}
	return &proxyRekorSigner{key: key, pubPEM: string(pubPEM)}
}

func (s *proxyRekorSigner) entryResponse(t *testing.T, uuid, dsseBodyB64 string) []byte {
	t.Helper()
	const (
		integratedTime = int64(1700000000)
		logID          = "c0d23d6ad406973f9559f3ba2d1ca5f0e0c7f5e8b0c5a2e6d3b1e4f7a8b9c0d1"
	)
	bodyBytes, err := base64.StdEncoding.DecodeString(dsseBodyB64)
	if err != nil {
		t.Fatalf("decode DSSE body: %v", err)
	}
	leafPreimage := append([]byte{0x00}, bodyBytes...)
	rootHash := fmt.Sprintf("%x", sha256.Sum256(leafPreimage))
	canonicalPayload := fmt.Sprintf(`{"body":%q,"integratedTime":%d,"logID":%q,"logIndex":0}`, dsseBodyB64, integratedTime, logID)
	payloadHash := sha256.Sum256([]byte(canonicalPayload))
	setSig, err := ecdsa.SignASN1(rand.Reader, s.key, payloadHash[:])
	if err != nil {
		t.Fatalf("sign Rekor SET: %v", err)
	}
	raw, err := json.Marshal([]map[string]any{{
		uuid: map[string]any{
			"body":           dsseBodyB64,
			"integratedTime": integratedTime,
			"logID":          logID,
			"logIndex":       0,
			"verification": map[string]any{
				"signedEntryTimestamp": base64.StdEncoding.EncodeToString(setSig),
				"inclusionProof": map[string]any{
					"logIndex": 0,
					"treeSize": 1,
					"hashes":   []string{},
					"rootHash": rootHash,
				},
			},
		},
	}})
	if err != nil {
		t.Fatalf("marshal Rekor entry: %v", err)
	}
	return raw
}

func mustAppComposeJSON(t *testing.T, dockerCompose string) string {
	t.Helper()
	raw, err := json.Marshal(struct {
		DockerComposeFile string `json:"docker_compose_file"`
	}{DockerComposeFile: dockerCompose})
	if err != nil {
		t.Fatalf("marshal app compose: %v", err)
	}
	return string(raw)
}

func mrConfigIDForAppCompose(appCompose string) []byte {
	hash := sha256.Sum256([]byte(appCompose))
	mrConfigID := make([]byte, 48)
	mrConfigID[0] = 0x01
	copy(mrConfigID[1:], hash[:])
	return mrConfigID
}

// ---------------------------------------------------------------------------
// handleEvents tests
// ---------------------------------------------------------------------------

// noFlushWriter is an http.ResponseWriter that does NOT implement http.Flusher.
// Used to exercise the "streaming not supported" path in handleEvents.
type noFlushWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func newNoFlushWriter() *noFlushWriter {
	return &noFlushWriter{header: make(http.Header)}
}

func (w *noFlushWriter) Header() http.Header         { return w.header }
func (w *noFlushWriter) WriteHeader(code int)        { w.status = code }
func (w *noFlushWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

// TestHandleEvents_TooManyConns verifies that handleEvents returns 503 when
// the SSE connection limit is already at maxSSEConns.
func TestHandleEvents_TooManyConns(t *testing.T) {
	s := newMinimalServer()
	s.sseConns.Store(maxSSEConns)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancelled so the handler exits quickly if it gets past the guard

	req := httptest.NewRequest(http.MethodGet, "/events", http.NoBody).WithContext(ctx)
	rec := httptest.NewRecorder()

	s.handleEvents(rec, req)

	t.Logf("handleEvents(too many conns): status=%d body=%q", rec.Code, rec.Body.String())
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	// Counter must be restored to maxSSEConns (the guard decrements it back).
	if got := s.sseConns.Load(); got != maxSSEConns {
		t.Errorf("sseConns after rejection = %d, want %d", got, maxSSEConns)
	}
}

// TestHandleEvents_FlusherNotSupported verifies that handleEvents returns 500
// when the ResponseWriter does not implement http.Flusher.
func TestHandleEvents_FlusherNotSupported(t *testing.T) {
	s := newMinimalServer()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	req := httptest.NewRequest(http.MethodGet, "/events", http.NoBody).WithContext(ctx)
	w := newNoFlushWriter()

	s.handleEvents(w, req)

	t.Logf("handleEvents(no flusher): status=%d body=%q", w.status, w.body.String())
	if w.status != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", w.status, http.StatusInternalServerError)
	}
	// sseConns must be back to 0 after the early return.
	if got := s.sseConns.Load(); got != 0 {
		t.Errorf("sseConns after no-flusher return = %d, want 0", got)
	}
}

// ---------------------------------------------------------------------------
// rewriteModelInBody tests
// ---------------------------------------------------------------------------

func TestRewriteModelInBody_Chat(t *testing.T) {
	body := []byte(`{"model":"venice:qwen3-5b","messages":[{"role":"user","content":"hello"}],"stream":false}`)

	got, err := rewriteModelInBody("application/json", body, "application/json", "qwen3-5b")
	if err != nil {
		t.Fatalf("rewriteModelInBody: %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if m["model"] != "qwen3-5b" {
		t.Errorf("model = %q, want %q", m["model"], "qwen3-5b")
	}
	t.Logf("rewritten body: %s", got)
}

func TestRewriteModelInBody_PreservesOtherFields(t *testing.T) {
	body := []byte(`{"model":"venice:qwen3-5b","messages":[{"role":"user","content":"hi"}],"stream":true,"temperature":0.7}`)

	got, err := rewriteModelInBody("application/json", body, "application/json", "qwen3-5b")
	if err != nil {
		t.Fatalf("rewriteModelInBody: %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if m["model"] != "qwen3-5b" {
		t.Errorf("model = %q, want qwen3-5b", m["model"])
	}
	if m["stream"] != true {
		t.Errorf("stream = %v, want true", m["stream"])
	}
	if m["temperature"] != 0.7 {
		t.Errorf("temperature = %v, want 0.7", m["temperature"])
	}
	msgs, ok := m["messages"].([]any)
	if !ok || len(msgs) != 1 {
		t.Errorf("messages field not preserved: %v", m["messages"])
	}
	t.Logf("rewritten body: %s", got)
}

func TestRewriteModelInBody_Audio(t *testing.T) {
	const boundary = "testboundary"
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.SetBoundary(boundary); err != nil {
		t.Fatalf("SetBoundary: %v", err)
	}
	if err := mw.WriteField("model", "neardirect:whisper-large-v3"); err != nil {
		t.Fatalf("WriteField model: %v", err)
	}
	if err := mw.WriteField("language", "en"); err != nil {
		t.Fatalf("WriteField language: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	body := buf.Bytes()
	contentType := "multipart/form-data; boundary=" + boundary
	got, err := rewriteModelInBody(contentType, body, "", "whisper-large-v3")
	if err != nil {
		t.Fatalf("rewriteModelInBody: %v", err)
	}
	t.Logf("rewritten body length: %d", len(got))

	// Extract model field from rebuilt body.
	model, err := extractMultipartField(contentType, got, "model")
	if err != nil {
		t.Fatalf("extractMultipartField model: %v", err)
	}
	if model != "whisper-large-v3" {
		t.Errorf("model = %q, want %q", model, "whisper-large-v3")
	}

	// Verify other field is preserved.
	lang, err := extractMultipartField(contentType, got, "language")
	if err != nil {
		t.Fatalf("extractMultipartField language: %v", err)
	}
	if lang != "en" {
		t.Errorf("language = %q, want %q", lang, "en")
	}
}

func TestRewriteModelInBody_Audio_WithBinaryFile(t *testing.T) {
	const boundary = "testboundary"
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.SetBoundary(boundary); err != nil {
		t.Fatalf("SetBoundary: %v", err)
	}
	if err := mw.WriteField("model", "neardirect:whisper-large-v3"); err != nil {
		t.Fatalf("WriteField model: %v", err)
	}
	fw, err := mw.CreateFormFile("file", "test.wav")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	fileContent := []byte{0x52, 0x49, 0x46, 0x46, 0x00, 0xff, 0x00, 0xfe, 0x57, 0x41, 0x56, 0x45} // fake WAV header
	if _, err := fw.Write(fileContent); err != nil {
		t.Fatalf("Write file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	body := buf.Bytes()
	contentType := "multipart/form-data; boundary=" + boundary
	got, err := rewriteModelInBody(contentType, body, "", "whisper-large-v3")
	if err != nil {
		t.Fatalf("rewriteModelInBody: %v", err)
	}
	t.Logf("rewritten body length: %d", len(got))

	// Verify model was rewritten.
	model, err := extractMultipartField(contentType, got, "model")
	if err != nil {
		t.Fatalf("extractMultipartField model: %v", err)
	}
	if model != "whisper-large-v3" {
		t.Errorf("model = %q, want %q", model, "whisper-large-v3")
	}

	// Verify binary file part survived intact.
	mr := multipart.NewReader(bytes.NewReader(got), boundary)
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("NextPart: %v", err)
		}
		if p.FileName() != "test.wav" {
			_ = p.Close()
			continue
		}
		data, readErr := io.ReadAll(p)
		_ = p.Close()
		if readErr != nil {
			t.Fatalf("ReadAll file part: %v", readErr)
		}
		if !bytes.Equal(data, fileContent) {
			t.Errorf("file content corrupted: got %x, want %x", data, fileContent)
		}
		t.Logf("binary file part verified: %d bytes intact", len(data))
		return
	}
	t.Error("file part not found in rewritten body")
}

func TestRewriteModelInBody_Audio_InvalidBoundaryIsBadRequest(t *testing.T) {
	body := []byte("--bad\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nfoo\r\n--bad--\r\n")
	_, err := rewriteModelInBody("multipart/form-data; boundary=bad space", body, "", "whisper-large-v3")
	if err == nil {
		t.Fatal("expected error for invalid multipart boundary")
	}
	if got := normalizationStatusCode(err); got != http.StatusBadRequest {
		t.Fatalf("normalizationStatusCode(err) = %d, want %d", got, http.StatusBadRequest)
	}
	t.Logf("invalid boundary error: %v", err)
}

// ---------------------------------------------------------------------------
// requestNormalizationError.Unwrap
// ---------------------------------------------------------------------------

func TestRequestNormalizationError_Unwrap(t *testing.T) {
	inner := errors.New("bad input")
	e := requestNormalizationError{statusCode: http.StatusBadRequest, err: inner}
	if got := e.Unwrap(); !errors.Is(got, inner) {
		t.Errorf("Unwrap() = %v, want %v", got, inner)
	}
}

func TestRequestNormalizationError_Error(t *testing.T) {
	inner := errors.New("bad input")
	e := requestNormalizationError{statusCode: http.StatusBadRequest, err: inner}
	if e.Error() != "bad input" {
		t.Errorf("Error() = %q, want %q", e.Error(), "bad input")
	}
}

// ---------------------------------------------------------------------------
// normalizationStatusCode — non-matching error fallthrough
// ---------------------------------------------------------------------------

func TestNormalizationStatusCode_NonMatchingError(t *testing.T) {
	code := normalizationStatusCode(errors.New("random error"))
	if code != http.StatusInternalServerError {
		t.Errorf("normalizationStatusCode(random) = %d, want %d", code, http.StatusInternalServerError)
	}
}

// ---------------------------------------------------------------------------
// verifyNVIDIA — GPUEvidence with valid nonce
// ---------------------------------------------------------------------------

func TestVerifyNVIDIA_GPUEvidence_ValidNonce(t *testing.T) {
	ctx := context.Background()
	raw := &attestation.RawAttestation{
		GPUEvidence: []attestation.GPUEvidence{{Certificate: "test-cert", Evidence: "test-ev", Arch: "HOPPER"}},
		Nonce:       strings.Repeat("ab", 32), // valid 64 hex chars
	}
	result, _ := attestpipeline.VerifyNVIDIA(ctx, raw, attestation.Nonce{}, nil, true, attestation.DefaultNVIDIAVerifier())
	if result == nil {
		t.Fatal("expected non-nil result for GPUEvidence with valid nonce")
	}
	t.Logf("verifyNVIDIA(GPUEvidence valid nonce): result=%v", result)
}

// ---------------------------------------------------------------------------
// verifySEV — ReportDataVerifier paths
// ---------------------------------------------------------------------------

func TestVerifySEV_WithReportDataVerifier_ErrNoVerifier(t *testing.T) {
	sevVerifier := func(_ context.Context, _ []byte) *attestation.SEVVerifyResult {
		return &attestation.SEVVerifyResult{} // ParseErr == nil
	}
	rd := &mockReportDataVerifier{err: fmt.Errorf("%w %q", multi.ErrNoVerifier, "test-format")}
	raw := &attestation.RawAttestation{SEVReportBytes: make([]byte, 100)}
	result := attestpipeline.VerifySEV(context.Background(), raw, attestation.Nonce{}, rd, sevVerifier)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	t.Logf("verifySEV(ErrNoVerifier): result.ReportDataBindingErr=%v", result.ReportDataBindingErr)
	if result.ReportDataBindingErr != nil {
		t.Errorf("ReportDataBindingErr should be nil for ErrNoVerifier, got: %v", result.ReportDataBindingErr)
	}
}

func TestVerifySEV_WithReportDataVerifier_OtherError(t *testing.T) {
	sevVerifier := func(_ context.Context, _ []byte) *attestation.SEVVerifyResult {
		return &attestation.SEVVerifyResult{} // ParseErr == nil
	}
	bindingErr := errors.New("sev reportdata binding mismatch")
	rd := &mockReportDataVerifier{err: bindingErr}
	raw := &attestation.RawAttestation{SEVReportBytes: make([]byte, 100)}
	result := attestpipeline.VerifySEV(context.Background(), raw, attestation.Nonce{}, rd, sevVerifier)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if !errors.Is(result.ReportDataBindingErr, bindingErr) {
		t.Errorf("ReportDataBindingErr = %v, want %v", result.ReportDataBindingErr, bindingErr)
	}
	if result.ReportDataBindingDetail != "mock-detail" {
		t.Errorf("ReportDataBindingDetail = %q, want %q", result.ReportDataBindingDetail, "mock-detail")
	}
}

func TestVerifySEV_WithReportDataVerifier_Success(t *testing.T) {
	sevVerifier := func(_ context.Context, _ []byte) *attestation.SEVVerifyResult {
		return &attestation.SEVVerifyResult{} // ParseErr == nil
	}
	rd := &mockReportDataVerifier{err: nil}
	raw := &attestation.RawAttestation{SEVReportBytes: make([]byte, 100)}
	result := attestpipeline.VerifySEV(context.Background(), raw, attestation.Nonce{}, rd, sevVerifier)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.ReportDataBindingErr != nil {
		t.Errorf("ReportDataBindingErr = %v, want nil", result.ReportDataBindingErr)
	}
}

// ---------------------------------------------------------------------------
// mockAttesterWithRaw
// ---------------------------------------------------------------------------

// mockAttesterWithRaw returns a specific RawAttestation.
type mockAttesterWithRaw struct {
	raw *attestation.RawAttestation
	err error
}

func (m *mockAttesterWithRaw) FetchAttestation(_ context.Context, _ string, _ attestation.Nonce) (*attestation.RawAttestation, error) {
	return m.raw, m.err
}

// ---------------------------------------------------------------------------
// verifySupplyChain — gateway compose digests
// ---------------------------------------------------------------------------

// A shared digest requires independent repository policy checks.
func TestVerifySupplyChain_GatewayDigestsMerged(t *testing.T) {
	const sharedDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const gatewayDigest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	modelCompose := mustAppComposeJSON(t,
		"services:\n  app:\n    image: modelrepo/app@sha256:"+sharedDigest+"\n")
	gatewayCompose := mustAppComposeJSON(t,
		"services:\n  ingress:\n    image: gatewayrepo/ingress@sha256:"+gatewayDigest+
			"\n  shared:\n    image: gatewayrepo/other@sha256:"+sharedDigest+"\n")

	raw := &attestation.RawAttestation{
		AppCompose:        modelCompose,
		GatewayAppCompose: gatewayCompose,
	}
	sc := attestpipeline.VerifySupplyChain(
		context.Background(),
		raw,
		&attestation.TDXVerifyResult{MRConfigID: mrConfigIDForAppCompose(modelCompose)},
		&attestation.ComposeBindingResult{Checked: true},
		attestation.NoSupplyChainPolicy(),
		nil,
		nil,
		true,
		attestation.NewSupplyChainMemo(),
	)

	modelRepos := sc.Inventory.Repos(false)
	if len(modelRepos) != 1 || modelRepos[0] != "modelrepo/app" {
		t.Errorf("model repos = %v, want [modelrepo/app]", modelRepos)
	}
	wantGW := map[string]bool{"gatewayrepo/ingress": true, "gatewayrepo/other": true}
	gwRepos := sc.Inventory.Repos(true)
	if len(gwRepos) != 2 || !wantGW[gwRepos[0]] || !wantGW[gwRepos[1]] {
		t.Errorf("gateway repos = %v, want the two gateway repos", gwRepos)
	}
	groups := sc.Inventory.Batches
	if len(groups) != 2 || groups[0].Repositories[sharedDigest] != "modelrepo/app" || groups[0].Repositories[gatewayDigest] != "gatewayrepo/ingress" || groups[1].Repositories[sharedDigest] != "gatewayrepo/other" {
		t.Fatal("lost a repository for the shared digest")
	}
}

// TestVerifySupplyChain_GatewayDigestsRequireVerifiedBinding: an unverified
// gateway compose contributes nothing.
func TestVerifySupplyChain_GatewayDigestsRequireVerifiedBinding(t *testing.T) {
	gatewayCompose := mustAppComposeJSON(t,
		"services:\n  ingress:\n    image: gatewayrepo/ingress@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n")
	raw := &attestation.RawAttestation{GatewayAppCompose: gatewayCompose}

	tests := []struct {
		name    string
		compose *attestation.ComposeBindingResult
	}{
		{"nil result", nil},
		{"binding failed", &attestation.ComposeBindingResult{Checked: true, Err: errors.New("mismatch")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc := attestpipeline.VerifySupplyChain(context.Background(), raw, nil, tt.compose, attestation.NoSupplyChainPolicy(), nil, nil, true, attestation.NewSupplyChainMemo())
			if len(sc.Inventory.Repos(true)) != 0 || len(sc.Inventory.Batches) != 0 {
				t.Errorf("unverified gateway compose contributed digests: %+v", sc)
			}
		})
	}
}

// CoversE2EE covers every endpoint, so the test reaches EncryptRequest.

// verifySupplyChain looks for a signed image index when Rekor has no entry
// for a pinned digest, and the provenance of the index counts for the digest.
func TestVerifySupplyChain_ResolvesSignedIndex(t *testing.T) {
	const (
		repo     = "example/secure-app"
		manifest = "1111111111111111111111111111111111111111111111111111111111111111"
	)
	rekor := newProxyRekorSigner(t)
	key := testPublicKeyMaterial(t)
	index := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` +
		`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + manifest + `","size":1,"platform":{"architecture":"amd64","os":"linux"}}]}`)
	indexDigest := fmt.Sprintf("%x", sha256.Sum256(index))
	indexEntry := rekor.entryResponse(t, indexDigest, proxyDSSEBody(key.pem))
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/index/retrieve":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), indexDigest) {
				_ = json.NewEncoder(w).Encode([]string{indexDigest})
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case "/api/v1/log/entries/retrieve":
			_, _ = w.Write(indexEntry)
		case "/v2/repositories/" + repo + "/tags":
			fmt.Fprintf(w, `{"next":null,"results":[{"digest":"sha256:%s","images":[{"digest":"sha256:%s"}]}]}`, indexDigest, manifest)
		case "/token":
			_, _ = w.Write([]byte(`{"token":"t"}`))
		case "/v2/" + repo + "/manifests/sha256:" + indexDigest:
			_, _ = w.Write(index)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	appCompose := mustAppComposeJSON(t, fmt.Sprintf("services:\n  app:\n    image: %s@sha256:%s\n", repo, manifest))
	rc := attestation.NewRekorClientWithKey(ts.URL, rekor.pubPEM, ts.Client())
	reg := attestation.NewRegistryClientWithBase(ts.URL, ts.URL, ts.URL+"/token", ts.Client())
	policy := &attestation.SupplyChainPolicy{Images: []attestation.ImageProvenance{{
		Repo: repo, ModelTier: true, Provenance: attestation.SigstorePresent, KeyFingerprint: key.fingerprint,
	}}}
	sc := attestpipeline.VerifySupplyChain(t.Context(), &attestation.RawAttestation{AppCompose: appCompose},
		&attestation.TDXVerifyResult{MRConfigID: mrConfigIDForAppCompose(appCompose)}, nil, policy, rc, reg, false, attestation.NewSupplyChainMemo())
	if len(sc.Sigstore) != 1 || !sc.Sigstore[0].OK || sc.Sigstore[0].Index != indexDigest {
		t.Fatalf("Sigstore = %+v, want a pass through index %s", sc.Sigstore, indexDigest)
	}
	if len(sc.Rekor) != 1 || sc.Rekor[0].Digest != manifest || sc.Rekor[0].KeyFingerprint != key.fingerprint {
		t.Fatalf("Rekor = %+v, want the provenance of the index under the pinned digest", sc.Rekor)
	}
}
