package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
)

func dialAndClose(addr string) <-chan error {
	errCh := make(chan error, 1)
	go func() {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			errCh <- err
			return
		}
		errCh <- c.Close()
	}()
	return errCh
}

func waitDialResult(t *testing.T, errCh <-chan error) {
	t.Helper()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("dial helper: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dial helper timed out")
	}
}

func TestMonitoredConn_CloseIdempotent(t *testing.T) {
	base, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer base.Close()

	errCh := dialAndClose(base.Addr().String())
	_ = base.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))

	raw, err := base.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	waitDialResult(t, errCh)

	var active atomic.Int64
	active.Store(1)

	mc := &monitoredConn{Conn: raw, active: &active}

	t.Log("first Close")
	if err := mc.Close(); err != nil {
		t.Errorf("first Close: %v", err)
	}
	if active.Load() != 0 {
		t.Errorf("active should be 0 after Close, got %d", active.Load())
	}

	t.Log("second Close (idempotent — decrements active only once)")
	_ = mc.Close()
	if active.Load() != 0 {
		t.Errorf("active should still be 0 after second Close, got %d", active.Load())
	}
}

func TestMonitoredListener_ThrottleLog(t *testing.T) {
	base, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer base.Close()

	ml := &monitoredListener{
		Listener: base,
		maxConns: 1,
	}
	// Simulate active == maxConns so each Accept evaluates the throttle check.
	ml.active.Store(1)
	now := time.Now().Unix()
	ml.lastWarn.Store(now)

	// First Accept is inside the 60-second throttle window, so lastWarn should
	// not be updated.
	errCh := dialAndClose(base.Addr().String())
	_ = base.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))

	conn, err := ml.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	waitDialResult(t, errCh)
	if got := ml.lastWarn.Load(); got != now {
		t.Errorf("lastWarn updated within throttle window: got %d, want %d", got, now)
	}
	conn.Close()
	if got := ml.active.Load(); got != 1 {
		t.Errorf("active = %d after Close, want 1", got)
	}

	// Move lastWarn outside the throttle window; next Accept should update it.
	ml.lastWarn.Store(now - 61)
	errCh2 := dialAndClose(base.Addr().String())
	_ = base.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))

	conn2, err := ml.Accept()
	if err != nil {
		t.Fatalf("second Accept: %v", err)
	}
	waitDialResult(t, errCh2)
	if got := ml.lastWarn.Load(); got < now {
		t.Errorf("lastWarn was not updated after throttle window: got %d, want >= %d", got, now)
	}
	conn2.Close()
	if got := ml.active.Load(); got != 1 {
		t.Errorf("active = %d after second Close, want 1", got)
	}
}

// --------------------------------------------------------------------------
// truncTo
// --------------------------------------------------------------------------

func TestTruncTo(t *testing.T) {
	if got := truncTo("abcdef", 4); got != "abcd" {
		t.Errorf("truncTo(abcdef,4) = %q, want abcd", got)
	}
	if got := truncTo("ab", 10); got != "ab" {
		t.Errorf("truncTo(ab,10) = %q, want ab", got)
	}
	if got := truncTo("", 5); got != "" {
		t.Errorf("truncTo('',5) = %q, want ''", got)
	}
}

// --------------------------------------------------------------------------
// verifyTinfoilSupplyChain — nil guard
// --------------------------------------------------------------------------

func TestVerifyTinfoilSupplyChain_NonTinfoilFormat(t *testing.T) {
	s := &Server{}
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatDstack}
	result, _ := s.verifyTinfoilSupplyChain(t.Context(), raw, nil, nil, nil, "model")
	if result != nil {
		t.Errorf("expected nil for non-Tinfoil format, got %v", result)
	}
}

// offlineCountTransport counts requests and answers none of them.
type offlineCountTransport struct{ n *atomic.Int64 }

func (c offlineCountTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("offline test: no network")
}

// With --offline, the proxy sends no Sigstore request for Tinfoil, as
// teep verify --offline does. The checks that need no network, the REPORTDATA
// binding flags and the TDX policy, still run before it returns.
func TestVerifyTinfoilSupplyChain_OfflineSendsNoRequest(t *testing.T) {
	var requests atomic.Int64
	s := &Server{
		cfg:          &config.Config{Offline: true},
		attestClient: &http.Client{Transport: offlineCountTransport{n: &requests}},
	}
	route, err := provider.NewResolvedRoute("https://inference.tinfoil.test", "tinfoilsh/confidential-model")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{Name: "tinfoil", StaticRoute: route}
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil}
	tdx := &attestation.TDXVerifyResult{ReportDataBindingDetail: "gpu_bound=true"}
	result, _ := s.verifyTinfoilSupplyChain(t.Context(), raw, tdx, nil, prov, "model")
	if n := requests.Load(); n != 0 {
		t.Fatalf("offline supply chain check sent %d requests, want 0", n)
	}
	if result == nil || result.SigstoreVerified || result.SigstoreErr != nil {
		t.Fatalf("result = %+v, want a result with no Sigstore verdict", result)
	}
	// The TDX result holds no measurements, so the policy fails.
	if !result.GPUHashBound || result.TDXPolicyErr == nil || result.TDXPolicyDetail == "" {
		t.Fatalf("GPUHashBound %v, TDX policy %v %q; want the binding flag and the policy result", result.GPUHashBound, result.TDXPolicyErr, result.TDXPolicyDetail)
	}
}

// --------------------------------------------------------------------------
// annotateModel
// --------------------------------------------------------------------------

func TestAnnotateModel(t *testing.T) {
	teep := json.RawMessage(`{"e2ee_enabled":false,"e2ee_covers":[],"e2ee_does_not_cover":[]}`)
	tests := []struct {
		provName string
		model    json.RawMessage
		wantID   string
	}{
		{"venice", json.RawMessage(`{"id":"qwen3-32b","object":"model"}`), "venice:qwen3-32b"},
		{"tinfoil_v3_cloud", json.RawMessage(`{"id":"llama3-3-70b"}`), "tinfoil_v3_cloud:llama3-3-70b"},
		// An upstream "teep" member is replaced: only teep states the coverage.
		{"venice", json.RawMessage(`{"id":"m","teep":{"e2ee_enabled":true}}`), "venice:m"},
	}
	for _, tc := range tests {
		result, err := annotateModel(tc.provName, teep, tc.model)
		if err != nil {
			t.Errorf("annotateModel(%q, %s): %v", tc.provName, tc.model, err)
			continue
		}
		var obj struct {
			ID   string          `json:"id"`
			Teep json.RawMessage `json:"teep"`
		}
		if err := json.Unmarshal(result, &obj); err != nil {
			t.Errorf("unmarshal result: %v", err)
			continue
		}
		if obj.ID != tc.wantID || string(obj.Teep) != string(teep) {
			t.Errorf("annotateModel(%q, %s) = id %q teep %s, want %q %s", tc.provName, tc.model, obj.ID, obj.Teep, tc.wantID, teep)
		}
	}
}

func TestAnnotateModel_MissingID(t *testing.T) {
	_, err := annotateModel("test", json.RawMessage(`{}`), json.RawMessage(`{"object":"model"}`))
	if err == nil {
		t.Error("expected error for missing id field")
	}
}

func TestAnnotateModel_InvalidJSON(t *testing.T) {
	_, err := annotateModel("test", json.RawMessage(`{}`), json.RawMessage(`not json`))
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

// The "teep" member holds the provider's E2EE setting and the same coverage
// lists as the dashboard; with E2EE off both lists are empty arrays.
func TestModelTeepMember(t *testing.T) {
	s := newCoverageServer(t, "neardirect")
	prov := s.providers["neardirect"]
	var on teepModelInfo
	if err := json.Unmarshal(modelTeepMember(prov), &on); err != nil {
		t.Fatal(err)
	}
	dash := s.buildDashboardData().Providers["neardirect"]
	if !on.E2EEEnabled {
		t.Error("E2EE on: e2ee_enabled is false")
	}
	if len(on.E2EECovers) == 0 || !slices.Equal(on.E2EECovers, dash.E2EECovers) {
		t.Errorf("E2EE on: e2ee_covers = %v, dashboard = %v", on.E2EECovers, dash.E2EECovers)
	}
	if len(on.E2EEDoesNotCover) == 0 || !slices.Equal(on.E2EEDoesNotCover, dash.E2EEDoesNotCover) {
		t.Errorf("E2EE on: e2ee_does_not_cover = %v, dashboard = %v", on.E2EEDoesNotCover, dash.E2EEDoesNotCover)
	}
	off := *prov
	off.E2EE = false
	if got := string(modelTeepMember(&off)); got != `{"e2ee_enabled":false,"e2ee_covers":[],"e2ee_does_not_cover":[]}` {
		t.Errorf("E2EE off: teep = %s", got)
	}
}

// --------------------------------------------------------------------------
// extractMultipartField — new branches not covered by relay_internal_test.go
// --------------------------------------------------------------------------

func buildMultipart(t *testing.T, fields map[string]string) (contentType string, body []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("WriteField %q: %v", k, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return mw.FormDataContentType(), buf.Bytes()
}

func TestExtractMultipartField_OversizedField(t *testing.T) {
	ct, body := buildMultipart(t, map[string]string{"model": strings.Repeat("x", 1025)})
	_, err := extractMultipartField(ct, body, "model")
	if err == nil {
		t.Fatal("expected error for oversized field")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error should mention exceeds: %v", err)
	}
}

// --------------------------------------------------------------------------
// rewriteMultipartModel
// --------------------------------------------------------------------------

func TestRewriteMultipartModel_Success(t *testing.T) {
	ct, body := buildMultipart(t, map[string]string{"model": "old-model", "file": "data"})
	result, err := rewriteMultipartModel(ct, body, "new-model")
	if err != nil {
		t.Fatalf("rewriteMultipartModel: %v", err)
	}
	// Read back the model field from the result.
	got, err := extractMultipartField(ct, result, "model")
	if err != nil {
		t.Fatalf("extract from rewritten: %v", err)
	}
	if got != "new-model" {
		t.Errorf("model = %q, want new-model", got)
	}
	// The file field should still be present.
	gotFile, err := extractMultipartField(ct, result, "file")
	if err != nil {
		t.Fatalf("extract file from rewritten: %v", err)
	}
	if gotFile != "data" {
		t.Errorf("file = %q, want data", gotFile)
	}
}

// A body cut at a part boundary has no final boundary. It is refused with
// HTTP 400, also when a whole part is missing. A body with text before its
// first boundary or after its final boundary is refused too, because the rewrite
// would drop that text.
func TestRewriteMultipartModel_RefusesBodyOutsideItsBoundaries(t *testing.T) {
	const ct = "multipart/form-data; boundary=b"
	modelPart := "--b\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nold\r\n"
	filePart := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\ndata\r\n"
	complete := modelPart + filePart + "--b--\r\n"
	noLineEnd := strings.TrimSuffix(complete, "\r\n")
	large := modelPart + strings.Replace(filePart, "\r\ndata\r\n", "\r\n"+strings.Repeat("0123456789\r\n--", 4<<10)+"\r\n", 1) + "--b--\r\n"
	for _, body := range []string{
		complete, noLineEnd, noLineEnd + " \t", noLineEnd + " \t\r\n",
		"\r\n" + complete, strings.Replace(complete, "--b\r\n", "--b \t\r\n", 1),
		strings.ReplaceAll(complete, "\r\n", "\n"), large,
		// In a CRLF body, a bare LF before the close delimiter is part
		// content, as mime/multipart reads it.
		strings.Replace(complete, "\r\ndata\r\n", "\r\nx\n--b--y\r\n", 1),
	} {
		if _, err := rewriteMultipartModel(ct, []byte(body), "new"); err != nil {
			t.Fatalf("complete body of %d bytes, start %.40q: %v", len(body), body, err)
		}
	}
	for _, tc := range []struct{ name, body string }{
		{"cut after the last part", modelPart + filePart + "--b\r\n"},
		{"cut before the file part", modelPart + "--b\r\n"},
		{"cut after the last part, no line end", modelPart + filePart},
		{"cut inside the final boundary", modelPart + filePart + "--b-"},
		{"text after the final boundary", complete + "epilogue\r\n"},
		{"text and a second final boundary", complete + "epilogue\r\n--b--\r\n"},
		{"two final boundaries", complete + "--b--\r\n"},
		{"a part after the final boundary", complete + complete},
		{"blank line after the final boundary", complete + "\r\n"},
		{"text before the first boundary", "preamble\r\n" + complete},
		{"text that starts as the first boundary", "--bc\r\n" + complete},
		{"two final boundaries, LF", strings.ReplaceAll(complete+"--b--\r\n", "\r\n", "\n")},
		// mime/multipart reads a header block that ends at a bare LF also
		// in a CRLF body, and ends the body at the close delimiter after it.
		{"final boundary after part headers that end at an LF", modelPart + "--b\r\n\n--b--\r\nhidden\r\n--b--\r\n"},
		{"final boundary after a header line that ends at an LF", modelPart + "--b\r\nContent-Disposition: form-data; name=\"file\"\n\n--b--\r\n" + filePart + "--b--\r\n"},
		{"final boundary in a line of an LF body", strings.ReplaceAll(strings.Replace(complete, "\r\ndata\r\n", "\r\nx\r\n--b--y\r\n", 1), "\r\n", "\n")},
		// The framing check accepts this body; mime/multipart then refuses
		// a close delimiter that is the first line.
		{"no part, final boundary with an LF line end", "--b--\n"},
		{"empty", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rewriteMultipartModel(ct, []byte(tc.body), "new")
			if err == nil || got != nil {
				t.Fatalf("got %q, %v; want an error and no body", got, err)
			}
			if status := normalizationStatusCode(err); status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", status)
			}
		})
	}
}

func TestRewriteMultipartModel_InvalidContentType(t *testing.T) {
	_, err := rewriteMultipartModel("application/json", []byte("{}"), "model")
	if err == nil {
		t.Fatal("expected error for non-multipart content type")
	}
}

func TestRewriteMultipartModel_MissingBoundary(t *testing.T) {
	_, err := rewriteMultipartModel("multipart/form-data", []byte("data"), "model")
	if err == nil {
		t.Fatal("expected error for missing boundary")
	}
}

// --------------------------------------------------------------------------
// rewriteModelInBody
// --------------------------------------------------------------------------

func TestRewriteModelInBody_JSON(t *testing.T) {
	body := []byte(`{"model":"old","messages":[]}`)
	result, err := rewriteModelInBody("application/json", body, "application/json", "new-model")
	if err != nil {
		t.Fatalf("rewriteModelInBody: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(result, &m); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	var got string
	if err := json.Unmarshal(m["model"], &got); err != nil {
		t.Fatalf("unmarshal model: %v", err)
	}
	if got != "new-model" {
		t.Errorf("model = %q, want new-model", got)
	}
}

func TestRewriteModelInBody_InvalidJSON(t *testing.T) {
	_, err := rewriteModelInBody("application/json", []byte("not json"), "application/json", "model")
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestRewriteModelInBody_Multipart(t *testing.T) {
	ct, body := buildMultipart(t, map[string]string{"model": "old", "file": "data"})
	result, err := rewriteModelInBody(ct, body, ct, "new-model")
	if err != nil {
		t.Fatalf("rewriteModelInBody multipart: %v", err)
	}
	got, err := extractMultipartField(ct, result, "model")
	if err != nil {
		t.Fatalf("extract model: %v", err)
	}
	if got != "new-model" {
		t.Errorf("model = %q, want new-model", got)
	}
}

// --------------------------------------------------------------------------
// fetchAndVerify — nil Attester
// --------------------------------------------------------------------------

func TestFetchAndVerify_NilAttester(t *testing.T) {
	s := newTestServer(t)
	s.signingKeyCache = attestation.NewSigningKeyCache(0)

	prov := &provider.Provider{Name: "test"}
	var report *attestation.VerificationReport
	var raw *attestation.RawAttestation
	logs := captureSlog(t, func() {
		report, raw = s.fetchAndVerify(t.Context(), prov, "model")
	})
	if report != nil {
		t.Errorf("expected nil report, got %v", report)
	}
	if raw != nil {
		t.Errorf("expected nil raw, got %v", raw)
	}
	for _, want := range []string{
		"msg=\"provider has no Attester\"",
		"provider=test",
		"model=model",
		"err=\"provider has no Attester\"",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("log output missing %q:\n%s", want, logs)
		}
	}
}

// --------------------------------------------------------------------------
// pinnedPreDispatchE2EE
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// parseAudioModelRequest
// --------------------------------------------------------------------------

func TestParseAudioModelRequest_Success(t *testing.T) {
	ct, body := buildMultipart(t, map[string]string{"model": "whisper-1", "file": "audio"})
	r := httptest.NewRequest(http.MethodPost, "/v1/audio/transcriptions", bytes.NewReader(body))
	r.Header.Set("Content-Type", ct)

	model, stream, err := parseAudioModelRequest(r, body)
	if err != nil {
		t.Fatalf("parseAudioModelRequest: %v", err)
	}
	if model != "whisper-1" {
		t.Errorf("model = %q, want whisper-1", model)
	}
	if stream {
		t.Error("stream should be false for audio")
	}
}

func TestParseAudioModelRequest_EmptyModel(t *testing.T) {
	ct, body := buildMultipart(t, map[string]string{"model": "", "file": "audio"})
	r := httptest.NewRequest(http.MethodPost, "/v1/audio/transcriptions", bytes.NewReader(body))
	r.Header.Set("Content-Type", ct)

	_, _, err := parseAudioModelRequest(r, body)
	if err == nil {
		t.Fatal("expected error for empty model")
	}
}

// --------------------------------------------------------------------------
// normalizationStatusCode
// --------------------------------------------------------------------------

func TestNormalizationStatusCode_Regular(t *testing.T) {
	code := normalizationStatusCode(errors.New("regular error"))
	if code != http.StatusInternalServerError {
		t.Errorf("normalizationStatusCode(regular) = %d, want 500", code)
	}
}

func TestNormalizationStatusCode_RequestError(t *testing.T) {
	code := normalizationStatusCode(newRequestNormalizationError(errors.New("bad request")))
	if code != http.StatusBadRequest {
		t.Errorf("normalizationStatusCode(request) = %d, want 400", code)
	}
}

// --------------------------------------------------------------------------
// recordTokPerSec
// --------------------------------------------------------------------------

func TestRecordTokPerSec_Positive(t *testing.T) {
	ms := &modelStats{}
	ss := e2ee.StreamStats{Duration: 2 * time.Second, Chunks: 10}
	recordTokPerSec(ms, ss)
	if ms.lastTokDurMs.Load() != 2000 {
		t.Errorf("lastTokDurMs = %d, want 2000", ms.lastTokDurMs.Load())
	}
}

func TestRecordTokPerSec_ZeroDuration(t *testing.T) {
	ms := &modelStats{}
	ss := e2ee.StreamStats{Duration: 0, Chunks: 10}
	recordTokPerSec(ms, ss)
	if ms.lastTokDurMs.Load() != 0 {
		t.Errorf("lastTokDurMs should be 0 for zero duration, got %d", ms.lastTokDurMs.Load())
	}
}

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// enforceReport — blocked writes JSON body
// --------------------------------------------------------------------------

func TestEnforceReport_BlockedWritesJSONBody(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	report := &attestation.VerificationReport{
		Provider: "test",
		Model:    "model",
		Factors: []attestation.FactorResult{
			{Name: "nonce_match", Status: attestation.Fail, Enforced: true, Detail: "nonce did not match"},
		},
	}
	rec := httptest.NewRecorder()
	prov := &provider.Provider{Name: "test"}
	if s.enforceReport(t.Context(), rec, report, prov, "model") {
		t.Error("expected false for blocked report without force")
	}
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	// Response should be valid JSON containing the report.
	var decoded attestation.VerificationReport
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("response body is not valid JSON: %v", err)
	}
	if decoded.Provider != "test" {
		t.Errorf("decoded.Provider = %q, want test", decoded.Provider)
	}
}

// --------------------------------------------------------------------------
// attestAndCache — cache hit
// --------------------------------------------------------------------------

func TestAttestAndCache_CacheHit(t *testing.T) {
	s := &Server{
		cfg:             &config.Config{},
		cache:           attestation.NewCache(time.Minute),
		negCache:        attestation.NewNegativeCache(time.Minute),
		signingKeyCache: attestation.NewSigningKeyCache(time.Minute),
		stats:           stats{startTime: time.Now(), models: make(map[string]*modelStats)},
	}

	report := &attestation.VerificationReport{
		Provider: "test",
		Model:    "model",
		Factors:  []attestation.FactorResult{{Name: "nonce_match", Status: attestation.Pass}},
	}
	s.cache.Put("test", "model", report)

	prov := &provider.Provider{Name: "test", E2EE: false}
	ms := &modelStats{}
	rec := httptest.NewRecorder()

	result, failStatus := s.attestAndCache(t.Context(), rec, prov, "model", ms)
	if failStatus != "" {
		t.Errorf("failStatus = %q, want empty", failStatus)
	}
	if result.Report == nil {
		t.Fatal("expected non-nil report")
	}
	if result.E2EEActive {
		t.Error("E2EE should not be active without binding")
	}
	if s.stats.cacheHits.Load() != 1 {
		t.Errorf("cacheHits = %d, want 1", s.stats.cacheHits.Load())
	}
}

// --------------------------------------------------------------------------
// attestAndCache — cache miss, attestation fails
// --------------------------------------------------------------------------

func TestAttestAndCache_AttestFailed(t *testing.T) {
	s := &Server{
		cfg:             &config.Config{},
		cache:           attestation.NewCache(time.Minute),
		negCache:        attestation.NewNegativeCache(time.Minute),
		signingKeyCache: attestation.NewSigningKeyCache(time.Minute),
		authorizations:  newAuthorizationStore(maxAuthorizations, maxAuthorizationVerifications, authorizationVerificationTimeout),
		reportAdmission: make(chan struct{}, maxAuthorizationVerifications),
		stats:           stats{startTime: time.Now(), models: make(map[string]*modelStats)},
	}
	defer s.Close()

	// Provider with nil Attester → fetchAndVerify returns nil.
	prov := &provider.Provider{Name: "test"}
	ms := &modelStats{}
	rec := httptest.NewRecorder()

	result, failStatus := s.attestAndCache(t.Context(), rec, prov, "model", ms)
	if failStatus != "attest_failed" {
		t.Errorf("failStatus = %q, want attest_failed", failStatus)
	}
	if result == nil {
		t.Fatal("expected non-nil result even on failure")
	}
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
}

// --------------------------------------------------------------------------
// attestAndCache — cache miss, report blocked
// --------------------------------------------------------------------------

func TestAttestAndCache_ReportBlocked(t *testing.T) {
	s := &Server{
		cfg:             &config.Config{},
		cache:           attestation.NewCache(time.Minute),
		negCache:        attestation.NewNegativeCache(time.Minute),
		signingKeyCache: attestation.NewSigningKeyCache(time.Minute),
		stats:           stats{startTime: time.Now(), models: make(map[string]*modelStats)},
	}

	// Use a provider with a mock attester that returns a report.
	// fetchAndVerify will run, but we need it to produce a blocked report.
	// The easiest approach: pre-populate the cache with a blocked report (cache hit)
	// and then call enforceReport which returns false.
	blockedReport := &attestation.VerificationReport{
		Provider: "test",
		Model:    "model",
		Factors: []attestation.FactorResult{
			{Name: "nonce_match", Status: attestation.Fail, Enforced: true},
		},
	}
	s.cache.Put("test", "model", blockedReport)

	prov := &provider.Provider{Name: "test"}
	ms := &modelStats{}
	rec := httptest.NewRecorder()

	result, failStatus := s.attestAndCache(t.Context(), rec, prov, "model", ms)
	if failStatus != "blocked" {
		t.Errorf("failStatus = %q, want blocked", failStatus)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
}

// --------------------------------------------------------------------------
// attestAndCache — cache hit with E2EE active
// --------------------------------------------------------------------------

func TestAttestAndCache_E2EEActive(t *testing.T) {
	s := &Server{
		cfg:             &config.Config{},
		cache:           attestation.NewCache(time.Minute),
		negCache:        attestation.NewNegativeCache(time.Minute),
		signingKeyCache: attestation.NewSigningKeyCache(time.Minute),
		stats:           stats{startTime: time.Now(), models: make(map[string]*modelStats)},
	}

	report := &attestation.VerificationReport{
		Provider: "test",
		Model:    "model",
		Factors: []attestation.FactorResult{
			{Name: "tee_reportdata_binding", Status: attestation.Pass},
		},
	}
	s.cache.Put("test", "model", report)

	prov := &provider.Provider{Name: "test", E2EE: true}
	ms := &modelStats{}
	rec := httptest.NewRecorder()

	result, failStatus := s.attestAndCache(t.Context(), rec, prov, "model", ms)
	if failStatus != "" {
		t.Errorf("failStatus = %q, want empty", failStatus)
	}
	if !result.E2EEActive {
		t.Error("E2EE should be active with passing binding and E2EE enabled")
	}
	if s.stats.e2ee.Load() != 1 {
		t.Errorf("e2ee stat = %d, want 1", s.stats.e2ee.Load())
	}
}

// --------------------------------------------------------------------------
// buildDashboardData — blocked factors path
// --------------------------------------------------------------------------

// The tier bar draws passed/failed/warned as widths out of Total. A skip
// counts toward Total, so leaving it out of all three drew the remainder as
// background and a tier teep could not check looked fully covered.
func TestBuildDashboardData_SkipsCountAsWarned(t *testing.T) {
	s := &Server{
		cfg:             &config.Config{ListenAddr: "127.0.0.1:8337"},
		cache:           attestation.NewCache(time.Minute),
		negCache:        attestation.NewNegativeCache(time.Minute),
		signingKeyCache: attestation.NewSigningKeyCache(time.Minute),
		providers:       map[string]*provider.Provider{"test": {Name: "test"}},
		stats:           stats{startTime: time.Now(), models: make(map[string]*modelStats)},
	}

	tier := attestation.TierCore
	s.cache.Put("test", "model", &attestation.VerificationReport{
		Provider: "test",
		Model:    "model",
		Factors: []attestation.FactorResult{
			{Name: "tee_quote_present", Tier: tier, Status: attestation.Pass},
			{Name: "tee_measurement", Tier: tier, Status: attestation.Skip},
			{Name: "tee_boot_config", Tier: tier, Status: attestation.Skip},
			{Name: "tee_reportdata_binding", Tier: tier, Status: attestation.Fail},
			// N/A stays out of the denominator entirely.
			{Name: "compose_binding", Tier: tier, Status: attestation.NotApplicable},
		},
	})

	data := s.buildDashboardData()
	if len(data.Attestations) == 0 {
		t.Fatal("expected attestations in dashboard data")
	}
	var got *dashTier
	for i := range data.Attestations[0].Tiers {
		if data.Attestations[0].Tiers[i].Name == tier {
			got = &data.Attestations[0].Tiers[i]
		}
	}
	if got == nil {
		t.Fatalf("no %q tier in dashboard data", tier)
	}
	if got.Total != 4 {
		t.Errorf("Total = %d, want 4 (the N/A factor is not scored)", got.Total)
	}
	if sum := got.Passed + got.Failed + got.Warned; sum != got.Total {
		t.Errorf("passed+failed+warned = %d, want %d: the bar leaves %d factors uncoloured",
			sum, got.Total, got.Total-sum)
	}
	if got.Warned != 3 {
		t.Errorf("Warned = %d, want 3 (two skips and one allowed failure)", got.Warned)
	}
}

func TestBuildDashboardData_BlockedFactors(t *testing.T) {
	s := &Server{
		cfg:             &config.Config{ListenAddr: "127.0.0.1:8337"},
		cache:           attestation.NewCache(time.Minute),
		negCache:        attestation.NewNegativeCache(time.Minute),
		signingKeyCache: attestation.NewSigningKeyCache(time.Minute),
		providers: map[string]*provider.Provider{
			"test": {Name: "test"},
		},
		stats: stats{startTime: time.Now(), models: make(map[string]*modelStats)},
	}

	// Put a report with a blocked factor.
	report := &attestation.VerificationReport{
		Provider: "test",
		Model:    "model",
		Factors: []attestation.FactorResult{
			{Name: "nonce_match", Status: attestation.Fail, Enforced: true},
			{Name: attestation.FactorE2EECapable, Status: attestation.Pass},
		},
	}
	s.cache.Put("test", "model", report)

	data := s.buildDashboardData()

	if len(data.Attestations) == 0 {
		t.Fatal("expected attestations in dashboard data")
	}
	att := data.Attestations[0]
	if !att.Blocked {
		t.Error("expected Blocked=true")
	}
	if len(att.BlockedFactors) == 0 {
		t.Error("expected non-empty BlockedFactors")
	}
	if att.BlockedFactors[0] != "nonce_match" {
		t.Errorf("BlockedFactors[0] = %q, want nonce_match", att.BlockedFactors[0])
	}
	if att.E2EE != "capable" {
		t.Errorf("E2EE = %q, want capable", att.E2EE)
	}
}
