package capture

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRecordingTransport(t *testing.T) {
	want := []byte(`{"attestation":"data","nonce":"abc123"}`)
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Proto:      "HTTP/2.0",
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(want)),
		}, nil
	})

	rec := WrapRecording(base)
	reqBody := []byte(`{"nonce":"abc123"}`)
	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/attest", bytes.NewReader(reqBody))
	resp, err := rec.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	// Response body should still be readable by the caller.
	got, _ := io.ReadAll(resp.Body)
	t.Logf("response body: %s", got)
	if !bytes.Equal(got, want) {
		t.Errorf("response body = %q, want %q", got, want)
	}

	// Verify recorded entry.
	if len(rec.Snapshot()) != 1 {
		t.Fatalf("entries = %d, want 1", len(rec.Snapshot()))
	}
	e := rec.Snapshot()[0]
	t.Logf("entry: method=%s url=%s status=%d proto=%s duration=%dms", e.Method, e.URL, e.Status, e.Proto, e.DurationMS)
	if e.DurationMS < 0 {
		t.Error("DurationMS should be >= 0")
	}
	if e.Method != http.MethodPost {
		t.Errorf("method = %q, want POST", e.Method)
	}
	if e.URL != "https://api.example.com/attest" {
		t.Errorf("url = %q, want https://api.example.com/attest", e.URL)
	}
	if e.Status != http.StatusOK {
		t.Errorf("status = %d, want 200", e.Status)
	}
	if !bytes.Equal(e.Body, want) {
		t.Errorf("recorded body = %q, want %q", e.Body, want)
	}
	if !bytes.Equal(e.ReqBody, reqBody) {
		t.Errorf("recorded req body = %q, want %q", e.ReqBody, reqBody)
	}
}

func TestReplayTransport_Match(t *testing.T) {
	entries := []RecordedEntry{
		{
			Method:  http.MethodGet,
			URL:     "https://api.example.com/collateral",
			Status:  200,
			Proto:   "HTTP/1.1",
			Headers: http.Header{"Content-Type": {"application/json"}},
			Body:    []byte(`{"collateral":"data"}`),
		},
		{
			Method:  http.MethodPost,
			URL:     "https://api.example.com/attest",
			Status:  200,
			Proto:   "HTTP/2.0",
			Headers: http.Header{"Content-Type": {"application/json"}},
			ReqBody: []byte(`{"nonce":"abc"}`),
			Body:    []byte(`{"attestation":"result"}`),
		},
	}

	rt := NewReplayTransport(entries)

	// GET match.
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/collateral", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("GET response: status=%d body=%s", resp.StatusCode, body)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET status = %d, want 200", resp.StatusCode)
	}
	if string(body) != `{"collateral":"data"}` {
		t.Errorf("GET body = %q", body)
	}

	// POST match with matching body.
	req, _ = http.NewRequest(http.MethodPost, "https://api.example.com/attest", bytes.NewReader([]byte(`{"nonce":"abc"}`)))
	resp, err = rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("POST response: status=%d body=%s", resp.StatusCode, body)
	if string(body) != `{"attestation":"result"}` {
		t.Errorf("POST body = %q", body)
	}
}

func TestReplayTransport_NoMatch(t *testing.T) {
	rt := NewReplayTransport([]RecordedEntry{
		{
			Method: http.MethodGet,
			URL:    "https://api.example.com/known",
			Status: http.StatusOK,
			Body:   []byte("ok"),
		},
	})

	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/unknown", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("unmatched request error: %v", err)
	if err == nil {
		t.Fatal("expected error for unmatched request")
	}
	if !strings.Contains(err.Error(), "no matching entry") {
		t.Errorf("error = %q, want 'no matching entry'", err)
	}
}

func TestReplayTransport_PostBodyMismatch(t *testing.T) {
	rt := NewReplayTransport([]RecordedEntry{
		{
			Method:  http.MethodPost,
			URL:     "https://api.example.com/attest",
			Status:  http.StatusOK,
			ReqBody: []byte(`{"nonce":"aaa"}`),
			Body:    []byte("response"),
		},
	})

	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/attest", bytes.NewReader([]byte(`{"nonce":"bbb"}`)))
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("POST body mismatch error: %v", err)
	if err == nil {
		t.Fatal("expected error for POST body mismatch")
	}
}

func TestReplayTransport_PostAsymmetricBody(t *testing.T) {
	// Recorded entry has a body, but replay request has none — must not match.
	rt := NewReplayTransport([]RecordedEntry{
		{
			Method:  http.MethodPost,
			URL:     "https://api.example.com/attest",
			Status:  http.StatusOK,
			ReqBody: []byte(`{"nonce":"abc"}`),
			Body:    []byte("response"),
		},
	})

	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/attest", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("asymmetric body (recorded has body, request empty) error: %v", err)
	if err == nil {
		t.Fatal("expected error for POST with asymmetric body (recorded has body, request empty)")
	}
	if !strings.Contains(err.Error(), "no matching entry") {
		t.Errorf("error = %q, want 'no matching entry'", err)
	}

	// Opposite direction: recorded entry has no body, but replay request has one.
	rt = NewReplayTransport([]RecordedEntry{
		{
			Method: http.MethodPost,
			URL:    "https://api.example.com/attest",
			Status: http.StatusOK,
			Body:   []byte("response"),
		},
	})

	req, _ = http.NewRequest(http.MethodPost, "https://api.example.com/attest", bytes.NewReader([]byte(`{"nonce":"abc"}`)))
	resp, err = rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("asymmetric body (recorded empty, request has body) error: %v", err)
	if err == nil {
		t.Fatal("expected error for POST with asymmetric body (recorded empty, request has body)")
	}
	if !strings.Contains(err.Error(), "no matching entry") {
		t.Errorf("error = %q, want 'no matching entry'", err)
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()

	m := &Manifest{
		Provider:   "venice",
		Model:      "deepseek-r1-0528",
		NonceHex:   "abcdef0123456789",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
		DurationMS: 665,
		E2EE: &E2EEOutcome{
			Attempted: true,
			Detail:    "E2EE venice: 733 encrypted fields decrypted across 736 chunks",
		},
	}
	reportText := "=== Verification Report ===\nAll checks passed.\n"
	entries := []RecordedEntry{
		{
			Method:     http.MethodPost,
			URL:        "https://api.venice.ai/tee/attestation",
			Status:     200,
			Proto:      "HTTP/2.0",
			TLSVersion: "TLS 1.3",
			TLSCipher:  "TLS_AES_128_GCM_SHA256",
			Headers:    http.Header{"Content-Type": {"application/json"}},
			ReqBody:    []byte(`{"nonce":"abcdef0123456789"}`),
			Body:       []byte(`{"attestation":"raw-evidence-data","quote":"base64..."}`),
			DurationMS: 542,
		},
		{
			Method:     http.MethodGet,
			URL:        "https://api.trustedservices.intel.com/tcb",
			Status:     200,
			Proto:      "HTTP/1.1",
			Headers:    http.Header{"Content-Type": {"application/json"}},
			Body:       []byte(`{"tcbInfo":"collateral-data"}`),
			DurationMS: 123,
		},
	}

	subdir, err := Save(dir, m, reportText, entries)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("saved to: %s", subdir)

	// Verify directory name.
	if !strings.Contains(subdir, "venice_deepseek-r1-0528_20260404_120000") {
		t.Errorf("subdir = %q, expected venice_deepseek-r1-0528_20260404_120000 in path", subdir)
	}

	// Load it back.
	loadedM, loadedEntries, err := Load(subdir)
	if err != nil {
		t.Fatal(err)
	}

	// Verify manifest.
	t.Logf("loaded manifest: provider=%s model=%s nonce=%s", loadedM.Provider, loadedM.Model, loadedM.NonceHex)
	if loadedM.Provider != m.Provider {
		t.Errorf("provider = %q, want %q", loadedM.Provider, m.Provider)
	}
	if loadedM.Model != m.Model {
		t.Errorf("model = %q, want %q", loadedM.Model, m.Model)
	}
	if loadedM.NonceHex != m.NonceHex {
		t.Errorf("nonce = %q, want %q", loadedM.NonceHex, m.NonceHex)
	}
	if loadedM.E2EE == nil {
		t.Fatal("E2EE is nil after round-trip")
	}
	t.Logf("loaded E2EE: attempted=%v detail=%q", loadedM.E2EE.Attempted, loadedM.E2EE.Detail)
	if !loadedM.E2EE.Attempted {
		t.Error("E2EE.Attempted = false, want true")
	}
	if loadedM.E2EE.Detail != m.E2EE.Detail {
		t.Errorf("E2EE.Detail = %q, want %q", loadedM.E2EE.Detail, m.E2EE.Detail)
	}
	t.Logf("loaded DurationMS: %d", loadedM.DurationMS)
	if loadedM.DurationMS != m.DurationMS {
		t.Errorf("DurationMS = %d, want %d", loadedM.DurationMS, m.DurationMS)
	}

	// Verify entries.
	if len(loadedEntries) != len(entries) {
		t.Fatalf("entries = %d, want %d", len(loadedEntries), len(entries))
	}
	for i, got := range loadedEntries {
		want := entries[i]
		t.Logf("entry %d: method=%s url=%s status=%d bodyLen=%d duration=%dms", i, got.Method, got.URL, got.Status, len(got.Body), got.DurationMS)
		if got.Method != want.Method {
			t.Errorf("entry %d method = %q, want %q", i, got.Method, want.Method)
		}
		if got.URL != want.URL {
			t.Errorf("entry %d URL = %q, want %q", i, got.URL, want.URL)
		}
		if got.Status != want.Status {
			t.Errorf("entry %d status = %d, want %d", i, got.Status, want.Status)
		}
		if !bytes.Equal(got.Body, want.Body) {
			t.Errorf("entry %d body mismatch: got %q, want %q", i, got.Body, want.Body)
		}
		if !bytes.Equal(got.ReqBody, want.ReqBody) {
			t.Errorf("entry %d req body mismatch", i)
		}
		if got.TLSVersion != want.TLSVersion {
			t.Errorf("entry %d TLS version = %q, want %q", i, got.TLSVersion, want.TLSVersion)
		}
		if got.DurationMS != want.DurationMS {
			t.Errorf("entry %d duration = %dms, want %dms", i, got.DurationMS, want.DurationMS)
		}
	}
}

func TestSlugify(t *testing.T) {
	tests := []struct {
		input, want string
	}{
		{"deepseek-r1-0528", "deepseek-r1-0528"},
		{"Llama-3.1/70B", "llama-3.1_70b"},
		{"model with spaces", "model_with_spaces"},
	}
	for _, tt := range tests {
		got := slugify(tt.input)
		t.Logf("slugify(%q) = %q", tt.input, got)
		if got != tt.want {
			t.Errorf("slugify(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestHostSlug(t *testing.T) {
	tests := []struct {
		input, want string
	}{
		{"https://api.venice.ai/tee/attestation", "api.venice.ai_tee_attestation"},
		{"https://api.trustedservices.intel.com/tcb", "api.trustedservices.intel.com_tcb"},
		{"https://nras.attestation.nvidia.com/v3/attest/gpu", "nras.attestation.nvidia.com_v3_attest_gpu"},
		// URL parse error → sha256 fallback (control characters cause parse failure).
		{"\x00invalid-url\x01", ""},
		// Long slug truncation.
		{"https://" + strings.Repeat("x", 90) + ".example.com/path", ""},
	}
	for _, tt := range tests {
		got := hostSlug(tt.input)
		t.Logf("hostSlug(%q) = %q", tt.input[:min(30, len(tt.input))]+"...", got)
		if tt.want != "" && got != tt.want {
			t.Errorf("hostSlug(%q) = %q, want %q", tt.input, got, tt.want)
		}
		// For truncation test, just verify length constraint.
		if tt.want == "" && len(tt.input) > 30 && len(got) > 80 {
			t.Errorf("hostSlug truncation failed: len=%d > 80", len(got))
		}
	}
}

func TestSaveAndLoad_NilE2EE(t *testing.T) {
	dir := t.TempDir()

	m := &Manifest{
		Provider:   "neardirect",
		Model:      "test-model",
		NonceHex:   "0123456789abcdef",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
		// E2EE nil — provider without E2EE (e.g. neardirect).
	}

	subdir, err := Save(dir, m, "report\n", nil)
	if err != nil {
		t.Fatal(err)
	}

	loaded, _, err := Load(subdir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded E2EE: %v", loaded.E2EE)
	if loaded.E2EE != nil {
		t.Errorf("E2EE should be nil for capture without E2EE, got %+v", loaded.E2EE)
	}
}

// A response body that stopped with an error replays with the same error
// after Save and Load, not as a complete body.
func TestSaveAndLoad_BodyErrorReplays(t *testing.T) {
	const url = "https://api.example.test/v1/attestation"
	entries := []RecordedEntry{{
		Method:  http.MethodGet,
		URL:     url,
		Status:  http.StatusOK,
		Headers: http.Header{},
		Body:    []byte(`{"a":1}`),
		BodyErr: "unexpected EOF",
	}}
	m := &Manifest{Provider: "venice", Model: "test-model", NonceHex: "0123456789abcdef",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC)}
	subdir, err := Save(t.TempDir(), m, "report\n", entries)
	if err != nil {
		t.Fatal(err)
	}
	_, loaded, err := Load(subdir)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := NewReplayTransport(loaded).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if string(body) != `{"a":1}` || err == nil || err.Error() != "unexpected EOF" {
		t.Fatalf("replayed body %q, error %v; want the stored body and the error \"unexpected EOF\"", body, err)
	}
}

func TestSaveAndLoad_E2EEFailed(t *testing.T) {
	dir := t.TempDir()

	m := &Manifest{
		Provider:   "venice",
		Model:      "test-model",
		NonceHex:   "0123456789abcdef",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
		E2EE: &E2EEOutcome{
			Attempted: true,
			Failed:    true,
			ErrMsg:    "HTTP 500: internal server error",
		},
	}

	subdir, err := Save(dir, m, "report\n", nil)
	if err != nil {
		t.Fatal(err)
	}

	loaded, _, err := Load(subdir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded E2EE: attempted=%v failed=%v err=%q", loaded.E2EE.Attempted, loaded.E2EE.Failed, loaded.E2EE.ErrMsg)
	if !loaded.E2EE.Failed {
		t.Error("E2EE.Failed = false, want true")
	}
	if loaded.E2EE.ErrMsg != m.E2EE.ErrMsg {
		t.Errorf("E2EE.ErrMsg = %q, want %q", loaded.E2EE.ErrMsg, m.E2EE.ErrMsg)
	}
}

func TestLoadReport(t *testing.T) {
	dir := t.TempDir()

	m := &Manifest{
		Provider:   "venice",
		Model:      "test-model",
		NonceHex:   "0123456789abcdef",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
	}
	reportText := "=== Report ===\nScore: 24/29 passed\n"

	subdir, err := Save(dir, m, reportText, nil)
	if err != nil {
		t.Fatal(err)
	}

	got, err := LoadReport(subdir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded report: %q", got)
	if got != reportText {
		t.Errorf("LoadReport = %q, want %q", got, reportText)
	}
}

func TestLoadReport_Missing(t *testing.T) {
	_, err := LoadReport(t.TempDir())
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for missing report.txt")
	}
}

func TestReplayTransport_PostBothBodiesEmpty(t *testing.T) {
	rt := NewReplayTransport([]RecordedEntry{
		{
			Method: http.MethodPost,
			URL:    "https://api.example.com/attest",
			Status: http.StatusOK,
			Body:   []byte(`{"result":"ok"}`),
		},
	})

	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/attest", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("expected match for both-empty POST bodies, got error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("both-empty POST: status=%d body=%s", resp.StatusCode, body)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func TestReadFileBounded_Oversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(path, make([]byte, maxCaptureFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readFileBounded(path)
	t.Logf("readFileBounded oversized error: %v", err)
	if err == nil {
		t.Fatal("expected error for oversized file")
	}
	if !strings.Contains(err.Error(), "limit") {
		t.Errorf("error = %q, want message containing 'limit'", err)
	}
}

func TestTLSVersionName(t *testing.T) {
	tests := []struct {
		version uint16
		want    string
	}{
		{tls.VersionTLS10, "TLS 1.0"},
		{tls.VersionTLS11, "TLS 1.1"},
		{tls.VersionTLS12, "TLS 1.2"},
		{tls.VersionTLS13, "TLS 1.3"},
		{0x9999, "0x9999"},
	}
	for _, tt := range tests {
		got := tlsVersionName(tt.version)
		t.Logf("tlsVersionName(0x%04x) = %q", tt.version, got)
		if got != tt.want {
			t.Errorf("tlsVersionName(0x%04x) = %q, want %q", tt.version, got, tt.want)
		}
	}
}

func TestRecordingTransport_TLS(t *testing.T) {
	// Use httptest.NewTLSServer so resp.TLS is populated.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	rec := WrapRecording(srv.Client().Transport)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/attest", http.NoBody)
	resp, err := rec.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if len(rec.Snapshot()) != 1 {
		t.Fatalf("entries = %d, want 1", len(rec.Snapshot()))
	}
	e := rec.Snapshot()[0]
	t.Logf("TLS version: %q, cipher: %q, duration: %dms", e.TLSVersion, e.TLSCipher, e.DurationMS)
	if e.TLSVersion == "" {
		t.Error("TLSVersion should be set for TLS connection")
	}
	if e.TLSCipher == "" {
		t.Error("TLSCipher should be set for TLS connection")
	}
	if e.DurationMS < 0 {
		t.Error("DurationMS should be >= 0")
	}
}

func TestLoad_BadManifest(t *testing.T) {
	dir := t.TempDir()
	// Write a non-JSON manifest.
	if err := os.MkdirAll(filepath.Join(dir, "responses"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(dir)
	if err == nil {
		t.Fatal("expected error for bad manifest")
	}
	t.Logf("bad manifest error: %v", err)
}

func TestLoad_BadReqBody(t *testing.T) {
	dir := t.TempDir()
	respDir := filepath.Join(dir, "responses")
	if err := os.MkdirAll(respDir, 0o750); err != nil {
		t.Fatal(err)
	}

	// Write a valid manifest.
	manifest := `{"provider":"test","model":"m","nonce_hex":"aabb","captured_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write an entry with invalid base64 in req_body_base64.
	entryJSON := `{"method":"GET","url":"https://example.com","status":200,"headers":{},"req_body_base64":"not!!!base64"}`
	if err := os.WriteFile(filepath.Join(respDir, "0001_example.com.json"), []byte(entryJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(respDir, "0001_example.com.body"), []byte("body"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := Load(dir)
	if err == nil {
		t.Fatal("expected error for bad req_body_base64")
	}
	t.Logf("bad req_body_base64 error: %v", err)
}

func TestLoad_MissingManifest(t *testing.T) {
	dir := t.TempDir()
	_, _, err := Load(dir)
	if err == nil {
		t.Fatal("expected error for missing manifest")
	}
	t.Logf("missing manifest error: %v", err)
}

func TestLoad_UnknownManifestFields(t *testing.T) {
	dir := t.TempDir()
	respDir := filepath.Join(dir, "responses")
	if err := os.MkdirAll(respDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := `{"provider":"test","model":"m","nonce_hex":"aabb","captured_at":"2026-01-01T00:00:00Z","future_field":"x"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	m, entries, err := Load(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Logf("loaded manifest with unknown field: provider=%s entries=%d", m.Provider, len(entries))
	if m.Provider != "test" {
		t.Errorf("provider = %q, want %q", m.Provider, "test")
	}
}

func TestLoad_UnknownEntryFields(t *testing.T) {
	dir := t.TempDir()
	respDir := filepath.Join(dir, "responses")
	if err := os.MkdirAll(respDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := `{"provider":"test","model":"m","nonce_hex":"aabb","captured_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	entryJSON := `{"method":"GET","url":"https://example.com","status":200,"headers":{},"future_field":"x"}`
	if err := os.WriteFile(filepath.Join(respDir, "0001_example.com.json"), []byte(entryJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(respDir, "0001_example.com.body"), []byte("body"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, entries, err := Load(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Logf("loaded %d entries with unknown field", len(entries))
	if len(entries) != 1 {
		t.Errorf("entries = %d, want 1", len(entries))
	}
}

func TestLoad_MissingBodyFile(t *testing.T) {
	dir := t.TempDir()
	respDir := filepath.Join(dir, "responses")
	if err := os.MkdirAll(respDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := `{"provider":"test","model":"m","nonce_hex":"aabb","captured_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	entryJSON := `{"method":"GET","url":"https://example.com","status":200,"headers":{}}`
	if err := os.WriteFile(filepath.Join(respDir, "0001_example.com.json"), []byte(entryJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	// No .body file written — Load should fail.
	_, _, err := Load(dir)
	t.Logf("missing body file error: %v", err)
	if err == nil {
		t.Fatal("expected error for missing body file")
	}
}

func TestLoad_BadEntryJSON(t *testing.T) {
	dir := t.TempDir()
	respDir := filepath.Join(dir, "responses")
	if err := os.MkdirAll(respDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := `{"provider":"test","model":"m","nonce_hex":"aabb","captured_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// Write invalid JSON as entry metadata.
	if err := os.WriteFile(filepath.Join(respDir, "0001_example.com.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(dir)
	if err == nil {
		t.Fatal("expected error for bad entry JSON")
	}
	t.Logf("bad entry JSON error: %v", err)
}

func TestSaveAndLoad_Error(t *testing.T) {
	dir := t.TempDir()

	errMsg := "fetch attestation: connection refused"
	m := &Manifest{
		Provider:   "venice",
		Model:      "test-model",
		NonceHex:   "0000000000000000",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
		Error:      errMsg,
	}

	subdir, err := Save(dir, m, "Error: "+errMsg+"\n", nil)
	if err != nil {
		t.Fatal(err)
	}

	loaded, _, err := Load(subdir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded Error: %q", loaded.Error)
	if loaded.Error != errMsg {
		t.Errorf("Error = %q, want %q", loaded.Error, errMsg)
	}
}

func TestSaveAndLoad_E2EEType(t *testing.T) {
	dir := t.TempDir()

	m := &Manifest{
		Provider:   "venice",
		Model:      "test-model",
		NonceHex:   "0000000000000000",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
		E2EE:       &E2EEOutcome{Attempted: true, KeyType: "ecdsa", Detail: "E2EE venice: 5 fields"},
	}

	subdir, err := Save(dir, m, "ok\n", nil)
	if err != nil {
		t.Fatal(err)
	}

	loaded, _, err := Load(subdir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded E2EE: %+v", loaded.E2EE)
	if loaded.E2EE == nil {
		t.Fatal("E2EE should not be nil")
	}
	if loaded.E2EE.KeyType != "ecdsa" {
		t.Errorf("E2EE.KeyType = %q, want %q", loaded.E2EE.KeyType, "ecdsa")
	}
}

func TestSaveAndLoad_ErrorOmittedWhenEmpty(t *testing.T) {
	// Manifests with no error should omit the field in JSON (omitempty),
	// so older teep versions that lack the field can still load them.
	dir := t.TempDir()

	m := &Manifest{
		Provider:   "venice",
		Model:      "test-model",
		NonceHex:   "0000000000000000",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC),
		// Error deliberately left empty.
	}

	subdir, err := Save(dir, m, "ok\n", nil)
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(subdir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("manifest JSON: %s", data)
	if strings.Contains(string(data), `"error"`) {
		t.Errorf("manifest JSON should omit 'error' field when empty, got: %s", data)
	}
}

func TestRecordingTransport_BaseError(t *testing.T) {
	t.Logf("testing RecordingTransport where base transport returns an error")
	base := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, errors.New("transport error")
	})

	rec := WrapRecording(base)
	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/data", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rec.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("base error result: resp=%v err=%v", resp, err)
	if err == nil {
		t.Fatal("expected error from base transport, got nil")
	}
	if !strings.Contains(err.Error(), "transport error") {
		t.Errorf("error = %q, want 'transport error'", err)
	}
}

// A transport failure is recorded, survives Save and Load, and replays as the
// same client error text. The text carries the time of the failure, as a TLS
// certificate error does, so replay must return the recorded text.
func TestRecordingTransport_FailedExchangeReplays(t *testing.T) {
	failure := "tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time " +
		time.Now().UTC().Format(time.RFC3339Nano) + " is after 2026-09-07T23:59:59Z"
	base := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, errors.New(failure)
	})
	rec := WrapRecording(base)
	const target = "https://trust-server.example.com/get_jwt"
	const reqBody = `{"quote":"00"}`
	post := func(rt http.RoundTripper) error {
		resp, err := (&http.Client{Transport: rt}).Post(target, "application/json", strings.NewReader(reqBody))
		if resp != nil {
			resp.Body.Close()
		}
		return err
	}
	liveErr := post(rec)
	if liveErr == nil {
		t.Fatal("live request succeeded, want the transport error")
	}

	entries := rec.Snapshot()
	if len(entries) != 1 {
		t.Fatalf("recorded %d entries, want 1", len(entries))
	}
	if entries[0].Err != failure || entries[0].Method != http.MethodPost || entries[0].URL != target || string(entries[0].ReqBody) != reqBody {
		t.Fatalf("recorded entry = %+v, want the failed POST with its error text", entries[0])
	}

	subdir, err := Save(t.TempDir(), &Manifest{Provider: "p", Model: "m", NonceHex: "00", CapturedAt: time.Now()}, "", entries)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	_, loaded, err := Load(subdir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Err != failure {
		t.Fatalf("loaded entries = %+v, want the recorded error text", loaded)
	}

	replayErr := post(NewReplayTransport(loaded))
	if replayErr == nil {
		t.Fatal("replayed request succeeded, want the recorded transport error")
	}
	if replayErr.Error() != liveErr.Error() {
		t.Errorf("replay error = %q, want the live error %q", replayErr, liveErr)
	}
}

// errReader is an io.Reader that always returns an error.
type errReader struct{ err error }

func (e errReader) Read(_ []byte) (int, error) { return 0, e.err }

// dataWithErrReader delivers all of data and returns err alongside the final chunk.
type dataWithErrReader struct {
	data []byte
	err  error
}

func (r *dataWithErrReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		return n, r.err
	}
	return n, nil
}

// A response body that stops with a read error is recorded with the bytes
// that arrived and the error. The caller reads the same bytes and then the
// error, live and in replay, so a reset stream is not turned into a request
// that failed before its response.
func TestRecordingTransport_ResponseBodyReadError(t *testing.T) {
	base := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(io.MultiReader(strings.NewReader("data: 1\n\n"), errReader{err: errors.New("stream reset")})),
		}, nil
	})

	rec := WrapRecording(base)
	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/data", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rec.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v; want the response and the error in its body", err)
	}
	got, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != "data: 1\n\n" || readErr == nil || readErr.Error() != "stream reset" {
		t.Fatalf("live body = %q, %v; want the bytes that arrived, then the error", got, readErr)
	}
	entries := rec.Snapshot()
	if len(entries) != 1 || string(entries[0].Body) != "data: 1\n\n" || entries[0].BodyErr != "stream reset" {
		t.Fatalf("recorded %+v", entries)
	}

	replay := NewReplayTransport(entries)
	resp, err = replay.RoundTrip(req)
	if err != nil {
		t.Fatalf("replay RoundTrip: %v", err)
	}
	got, readErr = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != "data: 1\n\n" || readErr == nil || readErr.Error() != "stream reset" {
		t.Fatalf("replay body = %q, %v; want the recorded bytes, then the error", got, readErr)
	}
}

func TestReplayTransport_GetQueryMismatch(t *testing.T) {
	t.Logf("testing ReplayTransport skips GET entries when query string doesn't match")
	rt := NewReplayTransport([]RecordedEntry{
		{
			Method: http.MethodGet,
			URL:    "https://api.example.com/data?foo=bar",
			Status: http.StatusOK,
			Body:   []byte(`{"result":"ok"}`),
		},
	})

	// Same path but different query string — should not match.
	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/data?foo=DIFFERENT", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("GET query mismatch error: %v", err)
	if err == nil {
		t.Fatal("expected error for GET query string mismatch")
	}
	if !strings.Contains(err.Error(), "no matching entry") {
		t.Errorf("error = %q, want 'no matching entry'", err)
	}
}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCaptureTransports_RejectOversizeBodies(t *testing.T) {
	t.Parallel()
	oversize := make([]byte, maxRecordBody+1)

	t.Run("RecordingTransport rejects oversize request body", func(t *testing.T) {
		t.Parallel()
		rec := WrapRecording(roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			t.Fatal("base RoundTrip must not be called for oversize request")
			return nil, errors.New("unexpected call")
		}))
		req, _ := http.NewRequest(http.MethodPost, "https://example.test/v1/chat", bytes.NewReader(oversize))
		resp, err := rec.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("err = %v, want oversize request error", err)
		}
	})

	t.Run("RecordingTransport rejects oversize response body", func(t *testing.T) {
		t.Parallel()
		rec := WrapRecording(roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(oversize)),
			}, nil
		}))
		req, _ := http.NewRequest(http.MethodGet, "https://example.test/v1/models", http.NoBody)
		resp, err := rec.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("err = %v, want oversize response error", err)
		}
	})

	t.Run("RecordingTransport rejects oversize response body even with trailing read error", func(t *testing.T) {
		t.Parallel()
		rec := WrapRecording(roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(&dataWithErrReader{data: oversize, err: errors.New("stream reset")}),
			}, nil
		}))
		req, _ := http.NewRequest(http.MethodGet, "https://example.test/v1/models", http.NoBody)
		resp, err := rec.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("err = %v, want oversize response error", err)
		}
	})

	t.Run("ReplayTransport rejects oversize request body", func(t *testing.T) {
		t.Parallel()
		rt := NewReplayTransport(nil)
		req, _ := http.NewRequest(http.MethodPost, "https://example.test/v1/chat", bytes.NewReader(oversize))
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("err = %v, want oversize request error", err)
		}
	})
}

// Save and Load write and read RecordedEntry itself, so each field with a JSON
// name, and Body, comes back from a capture. The test sets every field and
// requires each one back; a new field without a value here fails the test.
func TestSaveAndLoad_KeepsEveryEntryField(t *testing.T) {
	entry := RecordedEntry{
		Method:      http.MethodPost,
		URL:         "https://api.example.test/v1/chat",
		Status:      http.StatusOK,
		Proto:       "HTTP/2.0",
		TLSVersion:  "TLS 1.3",
		TLSCipher:   "TLS_AES_128_GCM_SHA256",
		PeerSPKIDER: []byte{0x30, 0x01},
		Headers:     http.Header{"Content-Type": {"application/json"}},
		ReqBody:     []byte(`{"q":1}`),
		Body:        []byte(`{"a":1}`),
		DurationMS:  1500,
		Err:         "dial failed",
		BodyErr:     "unexpected EOF",
	}
	v := reflect.ValueOf(entry)
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Fatalf("field %s has no value in this test", v.Type().Field(i).Name)
		}
	}
	m := &Manifest{Provider: "venice", Model: "test-model", NonceHex: "0123456789abcdef",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC)}
	subdir, err := Save(t.TempDir(), m, "report\n", []RecordedEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	_, loaded, err := Load(subdir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || !reflect.DeepEqual(loaded[0], entry) {
		t.Fatalf("loaded %+v, want %+v", loaded, entry)
	}
}

// Save writes the base64 members as strings. Load refuses any other JSON form
// of them, such as the array of numbers that encoding/json would take for a
// []byte, a string that is not base64 and a string with JSON escapes. It
// reads null as no value.
func TestLoad_RefusesBase64MemberNotAString(t *testing.T) {
	entry := RecordedEntry{Method: http.MethodGet, URL: "https://api.example.test/v1", Status: http.StatusOK,
		Headers: http.Header{}, PeerSPKIDER: []byte{0x30, 0x01}, ReqBody: []byte{0x30, 0x01}}
	m := &Manifest{Provider: "venice", Model: "test-model", NonceHex: "0123456789abcdef",
		CapturedAt: time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC)}
	for _, member := range []string{"peer_spki_der_base64", "req_body_base64"} {
		for name, value := range map[string]string{"array": `[48,1]`, "number": `48`, "not base64": `"MAE*"`, "escape": `"\u004dAE="`, "null": `null`} {
			t.Run(member+"/"+name, func(t *testing.T) {
				subdir, err := Save(t.TempDir(), m, "report\n", []RecordedEntry{entry})
				if err != nil {
					t.Fatal(err)
				}
				files, err := filepath.Glob(filepath.Join(subdir, "responses", "*.json"))
				if err != nil || len(files) != 1 {
					t.Fatalf("entry files %v, %v", files, err)
				}
				data, err := os.ReadFile(files[0])
				if err != nil {
					t.Fatal(err)
				}
				saved := `"` + member + `": "MAE="`
				if !bytes.Contains(data, []byte(saved)) {
					t.Fatalf("entry file has no %s: %s", saved, data)
				}
				data = bytes.Replace(data, []byte(saved), []byte(`"`+member+`": `+value), 1)
				if err := os.WriteFile(files[0], data, 0o600); err != nil {
					t.Fatal(err)
				}
				_, loaded, err := Load(subdir)
				if value == `null` {
					if err != nil || len(loaded) != 1 {
						t.Fatalf("Load of %s null: %+v, %v", member, loaded, err)
					}
					if got := map[string]base64Bytes{"peer_spki_der_base64": loaded[0].PeerSPKIDER, "req_body_base64": loaded[0].ReqBody}[member]; got != nil {
						t.Fatalf("%s null loaded as %v, want nil", member, got)
					}
					return
				}
				if err == nil {
					t.Fatalf("Load accepted %s %s: %+v", member, value, loaded)
				}
			})
		}
	}
}
