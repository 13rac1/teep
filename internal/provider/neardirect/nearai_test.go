package neardirect_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/nearroute"
	"github.com/13rac1/teep/internal/tlsct"
)

// makeAttestationEntry builds one JSON attestation entry with the given model name.
func makeAttestationEntry(modelName string) string {
	const key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	return fmt.Sprintf(
		`{"model_name":%q,"intel_quote":"dA==","nvidia_payload":"j","signing_public_key":%q}`,
		modelName,
		key,
	)
}

func makeServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(servedAttestationJSON(t, body, serverFingerprint(srv)))
	}))
	return srv
}

func TestAttester_FetchAttestation_ArrayResponse_Rejected(t *testing.T) {
	body := `{"model_attestations":[` + makeAttestationEntry("model") + `]}`
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()
	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	if raw, err := a.FetchAttestation(t.Context(), "model", attestation.NewNonce()); err == nil || raw != nil {
		t.Fatal("accepted an unsupported direct array envelope")
	}
}

func TestParseAttestationResponse_CurrentDirectSchema(t *testing.T) {
	const body = `{
		"model_name":"z-ai/glm-5.3-flash",
		"intel_quote":"quote",
		"nvidia_payload":"payload",
		"signing_public_key":"abcd",
		"signing_address":"abcd",
		"signing_algo":"ed25519",
		"tls_cert_fingerprint":"abcd",
		"request_nonce":"abcd",
		"event_log":[],
		"info":{"app_name":"app","compose_hash":"abcd","os_image_hash":"abcd","device_id":"abcd","tcb_info":{"app_compose":"services: {}"}},
		"all_attestations":[{
			"model_name":"z-ai/glm-5.3-flash",
			"intel_quote":"quote",
			"nvidia_payload":"payload",
			"signing_public_key":"abcd",
			"signing_address":"abcd",
			"signing_algo":"ed25519",
			"tls_cert_fingerprint":"abcd",
			"request_nonce":"abcd",
			"event_log":[],
			"info":{"app_name":"app","compose_hash":"abcd","os_image_hash":"abcd","device_id":"abcd","tcb_info":{"app_compose":"services: {}"}}
		}],
		"compose_manager_attestation":{"actions":[],"actions_hash":"hash","nonce":"abcd","nonce_source":"client","quote":"quote","event_log":"[]","report_data":"data","vm_config":"config"},
		"ohttp_key_config":"config",
		"ohttp_attestation":{"signing_algo":"ed25519","signing_key":"abcd","key_config":"config","signature":"signature"}
	}`

	raw, err := neardirect.ParseAttestationResponse(t.Context(), []byte(body), "z-ai/glm-5.3-flash")
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	if len(raw.UnknownFields) != 0 || len(raw.MissingFields) != 0 {
		t.Fatalf("schema fields: unknown=%v missing=%v", raw.UnknownFields, raw.MissingFields)
	}
}

func TestAttester_FetchAttestation_ArrayResponse_NoMatch(t *testing.T) {
	// Array response, but we request a model not in the list.
	// Should return an error instead of silently falling back.
	body := `{
		"verified": true,
		"model_attestations": [
			{
				"model_name": "llama-3.1-70b",
				"intel_quote": "cXVvdGUx",
				"nvidia_payload": "jwt1",
				"signing_public_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			}
		]
	}`
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	_, err := a.FetchAttestation(context.Background(), "unknown-model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for model not in attestation list")
	}
	t.Logf("got expected error: %v", err)
}

func TestAttester_FetchAttestation_FlatResponse(t *testing.T) {
	srv := makeServer(t, http.StatusOK, directTestResponse(t, "llama-3.1-70b", nil))
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	raw, err := a.FetchAttestation(context.Background(), "llama-3.1-70b", attestation.NewNonce())
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}

	if raw.Model != "llama-3.1-70b" {
		t.Errorf("Model = %q, want %q", raw.Model, "llama-3.1-70b")
	}
	if raw.IntelQuote != "dGVzdHF1b3Rl" {
		t.Errorf("IntelQuote = %q, want %q", raw.IntelQuote, "dGVzdHF1b3Rl")
	}
	if raw.TEEProvider != "TDX+NVIDIA" {
		t.Errorf("TEEProvider = %q, want %q", raw.TEEProvider, "TDX+NVIDIA")
	}
}

func TestAttester_FetchAttestation_SetsAuthHeaderAndQueryParams(t *testing.T) {
	var capturedAuth string
	var capturedQuery string
	var capturedPath string
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		capturedQuery = r.URL.RawQuery
		capturedPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(servedAttestationJSON(t, directTestResponse(t, "llama-3.1-70b", nil), serverFingerprint(srv)))
	}))
	defer srv.Close()

	nonce := attestation.NewNonce()
	a := neardirect.NewAttester(srv.URL, "nearai-secret")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	_, err := a.FetchAttestation(context.Background(), "llama-3.1-70b", nonce)
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}

	if capturedAuth != "Bearer nearai-secret" {
		t.Errorf("Authorization = %q, want %q", capturedAuth, "Bearer nearai-secret")
	}
	if capturedPath != "/v1/attestation/report" {
		t.Errorf("Path = %q, want %q", capturedPath, "/v1/attestation/report")
	}

	// Parse query params to verify each one is set correctly.
	params, err := url.ParseQuery(capturedQuery)
	if err != nil {
		t.Fatalf("ParseQuery(%q): %v", capturedQuery, err)
	}
	if got := params.Get("nonce"); got != nonce.Hex() {
		t.Errorf("nonce param = %q, want %q", got, nonce.Hex())
	}
	if got := params.Get("include_tls_fingerprint"); got != "true" {
		t.Errorf("include_tls_fingerprint param = %q, want %q", got, "true")
	}
	if got := params.Get("signing_algo"); got != "ed25519" {
		t.Errorf("signing_algo param = %q, want %q", got, "ed25519")
	}
}

func TestAttester_FetchAttestation_HTTP500(t *testing.T) {
	srv := makeServer(t, http.StatusInternalServerError, `{"error":"server error"}`)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	_, err := a.FetchAttestation(context.Background(), "model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for HTTP 500, got nil")
	}
}

func TestAttester_FetchAttestation_InvalidJSON(t *testing.T) {
	srv := makeServer(t, http.StatusOK, `not json`)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	_, err := a.FetchAttestation(context.Background(), "model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
}

func TestAttester_FetchAttestation_ContextCancelled(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := a.FetchAttestation(ctx, "model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for cancelled context, got nil")
	}
}

func TestAttester_FetchAttestation_TEEProviderIsSet(t *testing.T) {
	// Both array and flat responses should set TEEProvider = "TDX+NVIDIA".
	body := directTestResponse(t, "m", nil)
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	raw, err := a.FetchAttestation(context.Background(), "m", attestation.NewNonce())
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}
	if raw.TEEProvider != "TDX+NVIDIA" {
		t.Errorf("TEEProvider = %q, want %q", raw.TEEProvider, "TDX+NVIDIA")
	}
}

func TestAttester_FetchAttestation_NewFieldsPropagated(t *testing.T) {
	body := directTestResponse(t, "llama-3.1-70b", map[string]any{"signing_address": "0xdeadbeef01020304050607080910111213141516", "request_nonce": "abc123"})
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	raw, err := a.FetchAttestation(context.Background(), "llama-3.1-70b", attestation.NewNonce())
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}

	if raw.SigningAddress != "0xdeadbeef01020304050607080910111213141516" {
		t.Errorf("SigningAddress = %q, want 0xdeadbeef...", raw.SigningAddress)
	}
	if raw.SigningAlgo != "ed25519" {
		t.Errorf("SigningAlgo = %q, want %q", raw.SigningAlgo, "ed25519")
	}
	if !tlsct.SPKIFingerprintsEqual(raw.TLSFingerprint, serverFingerprint(srv)) {
		t.Errorf("TLSFingerprint = %q, want %q", raw.TLSFingerprint, "aabbccdd")
	}
	if raw.Nonce != "abc123" {
		t.Errorf("Nonce = %q, want %q", raw.Nonce, "abc123")
	}
}

func TestAttester_FetchAttestation_FlatResponse_NewFields(t *testing.T) {
	body := directTestResponse(t, "llama-3.1-70b", map[string]any{"signing_address": "0x1234", "request_nonce": "abcdef"})
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	raw, err := a.FetchAttestation(context.Background(), "llama-3.1-70b", attestation.NewNonce())
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}

	if raw.SigningAddress != "0x1234" {
		t.Errorf("SigningAddress = %q, want %q", raw.SigningAddress, "0x1234")
	}
	if !tlsct.SPKIFingerprintsEqual(raw.TLSFingerprint, serverFingerprint(srv)) {
		t.Errorf("TLSFingerprint = %q, want %q", raw.TLSFingerprint, "deadbeef")
	}
	if raw.Nonce != "abcdef" {
		t.Errorf("Nonce = %q, want %q", raw.Nonce, "abcdef")
	}
}

func TestAttester_FetchAttestation_AllAttestations_UsesNewFieldNames(t *testing.T) {
	body := directTestResponse(t, "openai/gpt-oss-120b", map[string]any{"request_nonce": "abc123"})
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	raw, err := a.FetchAttestation(context.Background(), "openai/gpt-oss-120b", attestation.NewNonce())
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}

	if raw.Model != "openai/gpt-oss-120b" {
		t.Errorf("Model = %q, want %q", raw.Model, "openai/gpt-oss-120b")
	}
	if raw.SigningKey == "" {
		t.Fatal("SigningKey should be populated from signing_public_key")
	}
	if raw.Nonce != "abc123" {
		t.Errorf("Nonce = %q, want %q", raw.Nonce, "abc123")
	}
}

func TestAttester_FetchAttestation_TooManyAttestations(t *testing.T) {
	// Build a response with more entries than maxAttestationEntries (256).
	var sb strings.Builder
	for i := range 257 {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"model_name":"m-%d","intel_quote":"q","signing_public_key":"%s"}`,
			i, "aa"+fmt.Sprintf("%062d", i))
	}
	body := fmt.Sprintf(`{"verified":true,"model_attestations":[%s]}`, sb.String())

	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	_, err := a.FetchAttestation(context.Background(), "m-0", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for too many attestation entries")
	}
	t.Logf("got expected error: %v", err)
}

func TestAttester_FetchAttestation_MalformedEventLogEntry(t *testing.T) {
	body := directTestResponse(t, "test-model", map[string]any{"event_log": []any{123}})
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	_, err := a.FetchAttestation(context.Background(), "test-model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for malformed event_log entry")
	}
	if !strings.Contains(err.Error(), "event_log") {
		t.Fatalf("error should mention event_log, got: %v", err)
	}
}

func TestAttester_FetchAttestation_Ed25519KeyPassedThrough(t *testing.T) {
	// Ed25519 signing keys are 64 hex chars and must be passed through as-is.
	ed25519Key := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	body := directTestResponse(t, "test-model", map[string]any{"signing_public_key": ed25519Key})
	srv := makeServer(t, http.StatusOK, body)
	defer srv.Close()

	a := neardirect.NewAttester(srv.URL, "key")
	a.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	raw, err := a.FetchAttestation(context.Background(), "test-model", attestation.NewNonce())
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}

	if raw.SigningKey != ed25519Key {
		t.Errorf("SigningKey = %q (len %d), want 64-char ed25519 key", raw.SigningKey, len(raw.SigningKey))
	}
}

// --- tcbInfo / appCompose tests ---

func TestExtractAppCompose(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"nil", nil, ""},
		{"empty", []byte(``), ""},
		{"non_json", []byte(`not json`), ""},
		{"object_with_app_compose", []byte(`{"app_compose":"version: '3'"}`), "version: '3'"},
		{"object_missing_app_compose", []byte(`{"other_field":"value"}`), ""},
		{
			"json_string_wrapping",
			[]byte(`"{\"app_compose\":\"wrapped content\"}"`),
			"wrapped content",
		},
		{"number", []byte(`42`), ""},
		{"array", []byte(`[1,2,3]`), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := neardirect.ExtractAppCompose(tc.data)
			if got != tc.want {
				t.Errorf("ExtractAppCompose(%s) = %q, want %q", tc.data, got, tc.want)
			}
		})
	}
}

// --- Preparer tests ---

func TestPreparer_PrepareRequest_SetsAuthHeader(t *testing.T) {
	p := neardirect.NewPreparer("nearai-key")
	req, _ := http.NewRequest(http.MethodPost, "https://api.near.ai/v1/chat/completions", http.NoBody)

	if err := p.PrepareRequest(req, nil, nil, false, "", provider.PreparationData{}); err != nil {
		t.Fatalf("PrepareRequest: %v", err)
	}

	if got := req.Header.Get("Authorization"); got != "Bearer nearai-key" {
		t.Errorf("Authorization = %q, want %q", got, "Bearer nearai-key")
	}
}

func TestPreparer_PrepareRequest_NoSessionRequired(t *testing.T) {
	// NEAR AI's PrepareRequest ignores session — should not error.
	p := neardirect.NewPreparer("key")
	req, _ := http.NewRequest(http.MethodPost, "https://api.near.ai/", http.NoBody)

	if err := p.PrepareRequest(req, nil, nil, false, "", provider.PreparationData{}); err != nil {
		t.Fatalf("PrepareRequest with nil session: %v", err)
	}
}

func TestAttester_SetClientFactory(t *testing.T) {
	a := neardirect.NewAttester("https://api.near.ai", "key")
	a.SetClientFactory(func() *http.Client { return &http.Client{} })
	t.Log("SetClient accepted non-nil client")
}

func TestParseAttestationResponse_TooManyAllAttestations(t *testing.T) {
	t.Logf("testing ParseAttestationResponse with more than maxAttestationEntries (256) all_attestations entries")
	// Build 257 entries to exceed maxAttestationEntries (256).
	var sb strings.Builder
	for i := range 257 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(makeAttestationEntry(fmt.Sprintf("model-%d", i)))
	}
	envelope := directFixture(t)
	envelope["all_attestations"] = json.RawMessage("[" + sb.String() + "]")
	body := encodeDirectFixture(t, envelope)

	_, err := neardirect.ParseAttestationResponse(context.Background(), body, "model-0")
	t.Logf("too-many-all_attestations error: %v", err)
	if err == nil {
		t.Fatal("expected error for too many all_attestations entries")
	}
	if !strings.Contains(err.Error(), "attestations") {
		t.Errorf("error = %q, want message containing 'all_attestations'", err)
	}
}

func TestParseAttestationResponse_TooManyModelAttestations(t *testing.T) {
	t.Logf("testing ParseAttestationResponse with more than maxAttestationEntries (256) model_attestations entries")
	// Build 257 entries to exceed maxAttestationEntries (256).
	var sb strings.Builder
	for i := range 257 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(makeAttestationEntry(fmt.Sprintf("model-%d", i)))
	}
	body := fmt.Sprintf(`{"verified":true,"model_attestations":[%s]}`, sb.String())

	_, err := neardirect.ParseAttestationResponse(context.Background(), []byte(body), "model-0")
	t.Logf("too-many-model_attestations error: %v", err)
	if err == nil {
		t.Fatal("expected error for too many model_attestations entries")
	}
}

func TestParseAttestationResponse_TooManyComposeManagerActions(t *testing.T) {
	var sb strings.Builder
	for i := range 10_001 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"timestamp":"time","action":"test"}`)
	}
	body := strings.TrimSuffix(directTestResponse(t, "model", nil), "}") + fmt.Sprintf(`,"compose_manager_attestation":{"actions":[%s],"actions_hash":"ab","nonce":"ab","nonce_source":"client","quote":"quote","event_log":"[]","report_data":"ab","vm_config":"{}"}}`, sb.String())

	_, err := neardirect.ParseAttestationResponse(context.Background(), []byte(body), "model")
	if err == nil {
		t.Fatal("expected error for too many compose-manager actions")
	}
	if !strings.Contains(err.Error(), "compose-manager actions") {
		t.Errorf("error = %q, want message containing 'compose_manager_attestation actions'", err)
	}
}

// mockResolver implements neardirect.DomainResolver for testing.
type mockResolver struct {
	calls  atomic.Int32
	domain string
	err    error
}

func (m *mockResolver) ResolveConfigured(_ context.Context, _ string, _ nearroute.Origin) (provider.ResolvedRoute, error) {
	m.calls.Add(1)
	if m.err != nil {
		return provider.ResolvedRoute{}, m.err
	}
	return provider.NewResolvedRoute("https://"+m.domain, "")
}

func TestAttester_FetchAttestation_ResolverError(t *testing.T) {
	// Default NEAR origins require successful model resolution.
	resolverErr := errors.New("resolver down")
	attester := neardirect.NewAttesterWithResolver(
		"https://api.near.ai", "test-key",
		&mockResolver{err: resolverErr},
	)
	_, err := attester.FetchAttestation(context.Background(), "some-model", attestation.NewNonce())
	t.Logf("ResolverError: %v", err)
	if !errors.Is(err, resolverErr) {
		t.Errorf("expected resolver error, got: %v", err)
	}
}

func TestAttester_FetchAttestation_ResolverSuccess(t *testing.T) {
	// Resolver returns a local test server domain — covering the success branch.
	srv := makeServer(t, http.StatusOK, directTestResponse(t, "some-model", nil))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "https://")
	resolver := &mockResolver{domain: host}
	attester := neardirect.NewAttesterWithResolver(
		"https://api.near.ai", "test-key",
		resolver,
	)
	attester.SetClientFactory(func() *http.Client {
		client := *srv.Client()
		client.Transport = client.Transport.(*http.Transport).Clone()
		return &client
	})
	_, err := attester.FetchAttestation(context.Background(), "some-model", attestation.NewNonce())
	if err != nil {
		t.Fatalf("resolved attestation: %v", err)
	}
	if resolver.calls.Load() != 1 {
		t.Fatalf("resolved %d times for one attestation", resolver.calls.Load())
	}
}

func serverFingerprint(srv *httptest.Server) string {
	fp := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	return hex.EncodeToString(fp[:])
}

// servedAttestationJSON binds the test server's evidence to its actual TLS key.
func servedAttestationJSON(t *testing.T, body, fp string) []byte {
	t.Helper()
	if !json.Valid([]byte(body)) {
		return []byte(body)
	}
	var wrapper struct {
		Value any `json:"value"`
	}
	if _, _, err := jsonstrict.UnmarshalWarn([]byte(`{"value":`+body+`}`), &wrapper, "test evidence"); err != nil {
		t.Fatal(err)
	}
	setServedFingerprint(wrapper.Value, fp)
	encoded, err := json.Marshal(wrapper.Value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func setServedFingerprint(value any, fp string) {
	switch v := value.(type) {
	case map[string]any:
		if _, ok := v["intel_quote"]; ok {
			v["tls_cert_fingerprint"] = fp
		}
		for _, child := range v {
			setServedFingerprint(child, fp)
		}
	case []any:
		for _, child := range v {
			setServedFingerprint(child, fp)
		}
	}
}

func TestPreparerPreservesCompleteE2EEHeaders(t *testing.T) {
	headers := http.Header{"X-Signing-Algo": {"ed25519"}, "X-Client-Pub-Key": {strings.Repeat("ab", 32)}, "X-Encryption-Version": {"3"}, "X-Encrypt-All-Fields": {"true"}, "X-Unrelated": {"ignored"}}
	preparer := neardirect.NewPreparer("test-key")
	request := httptest.NewRequest(http.MethodPost, "https://test.near.ai/v1/chat/completions", http.NoBody)
	if err := preparer.PrepareRequest(request, headers, nil, true, "/v1/chat/completions", provider.PreparationData{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"X-Signing-Algo", "X-Client-Pub-Key", "X-Encryption-Version", "X-Encrypt-All-Fields"} {
		if request.Header.Get(name) != headers.Get(name) {
			t.Errorf("missing %s", name)
		}
		incomplete := headers.Clone()
		incomplete.Del(name)
		if err := preparer.PrepareRequest(request, incomplete, nil, true, "/v1/chat/completions", provider.PreparationData{}); err == nil {
			t.Errorf("accepted missing %s", name)
		}
	}
	if request.Header.Get("X-Unrelated") != "" {
		t.Fatal("copied unrelated header")
	}
	// E2EE v2 does not bind the reply key, so the preparer refuses it.
	v2 := headers.Clone()
	v2.Set("X-Encryption-Version", "2")
	if err := preparer.PrepareRequest(request, v2, nil, true, "/v1/chat/completions", provider.PreparationData{}); err == nil {
		t.Error("accepted E2EE v2")
	}
}

func TestAttester_FetchAttestation_MissingResolver(t *testing.T) {
	for _, origin := range []string{"https://api.near.ai", "https://completions.near.ai"} {
		t.Run(origin, func(t *testing.T) {
			attester := neardirect.NewAttesterWithResolver(origin, "test-key", nil)
			defer attester.CloseIdleConnections()
			_, routeErr := attester.ResolveRoute(t.Context(), "model")
			_, fetchErr := attester.FetchAttestation(t.Context(), "model", attestation.NewNonce())
			if routeErr == nil || fetchErr == nil || fetchErr.Error() != routeErr.Error() {
				t.Fatalf("standalone fetch and route resolution must reject a missing resolver: route=%v fetch=%v", routeErr, fetchErr)
			}
		})
	}
}
