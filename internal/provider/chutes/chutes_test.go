package chutes_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/chutes"
)

func fakeQuoteBase64() string {
	return base64.StdEncoding.EncodeToString([]byte("fake-tdx-quote-bytes"))
}

func fakeQuoteHex() string {
	return hex.EncodeToString([]byte("fake-tdx-quote-bytes"))
}

// --- ParseAttestationResponse unit tests ---

func TestParseAttestationResponse_Success(t *testing.T) {
	quote := fakeQuoteBase64()
	nonce := attestation.NewNonce()

	instancesBody := []byte(`{
		"instances": [
			{"instance_id": "inst-001", "e2e_pubkey": "dGVzdC1wdWJrZXk=", "nonces": ["n1"]}
		]
	}`)
	evidenceBody := []byte(`{
		"evidence": [
			{
				"quote": "` + quote + `",
				"gpu_evidence": [
					{"certificate": "cert1", "evidence": "ev1", "arch": "HOPPER"}
				],
				"instance_id": "inst-001",
				"certificate": "dGxzLWNlcnQ="
			}
		],
		"failed_instance_ids": []
	}`)

	raw, err := chutes.ParseAttestationResponse(context.Background(), instancesBody, evidenceBody, nonce)
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	if raw.BackendFormat != attestation.FormatChutes {
		t.Errorf("BackendFormat = %q, want %q", raw.BackendFormat, attestation.FormatChutes)
	}
	if raw.IntelQuote != fakeQuoteHex() {
		t.Errorf("IntelQuote = %q, want %q", raw.IntelQuote, fakeQuoteHex())
	}
	if raw.SigningKey != "dGVzdC1wdWJrZXk=" {
		t.Errorf("SigningKey = %q, want e2e_pubkey", raw.SigningKey)
	}
	// The evidence response echoes no nonce.
	if raw.Nonce != "" {
		t.Errorf("Nonce = %q, want none", raw.Nonce)
	}
	if raw.NonceSource != attestation.NonceSourceNotEchoed {
		t.Errorf("NonceSource = %q, want %q", raw.NonceSource, attestation.NonceSourceNotEchoed)
	}
	if raw.SigningAlgo != "ml-kem-768" {
		t.Errorf("SigningAlgo = %q, want ml-kem-768", raw.SigningAlgo)
	}
	if raw.TEEProvider != "TDX+NVIDIA" {
		t.Errorf("TEEProvider = %q, want TDX+NVIDIA", raw.TEEProvider)
	}
	if raw.TEEHardware != "intel-tdx" {
		t.Errorf("TEEHardware = %q, want intel-tdx", raw.TEEHardware)
	}
	if len(raw.GPUEvidence) != 1 {
		t.Fatalf("GPUEvidence length = %d, want 1", len(raw.GPUEvidence))
	}
	if raw.GPUEvidence[0].Certificate != "cert1" {
		t.Errorf("GPUEvidence[0].Certificate = %q, want cert1", raw.GPUEvidence[0].Certificate)
	}
	if raw.GPUEvidence[0].Evidence != "ev1" {
		t.Errorf("GPUEvidence[0].Evidence = %q, want ev1", raw.GPUEvidence[0].Evidence)
	}
	if raw.GPUEvidence[0].Arch != "HOPPER" {
		t.Errorf("GPUEvidence[0].Arch = %q, want HOPPER", raw.GPUEvidence[0].Arch)
	}
}

func TestParseAttestationResponse_MultipleInstances(t *testing.T) {
	quote := fakeQuoteBase64()
	nonce := attestation.NewNonce()

	instancesBody := []byte(`{
		"instances": [
			{"instance_id": "inst-001", "e2e_pubkey": "key1", "nonces": ["n1"]},
			{"instance_id": "inst-002", "e2e_pubkey": "key2", "nonces": ["n2"]}
		]
	}`)
	evidenceBody := []byte(`{
		"evidence": [
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-001", "certificate": ""},
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-002", "certificate": ""}
		],
		"failed_instance_ids": []
	}`)

	raw, err := chutes.ParseAttestationResponse(context.Background(), instancesBody, evidenceBody, nonce)
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	if raw.CandidatesAvail != 2 {
		t.Errorf("CandidatesAvail = %d, want 2", raw.CandidatesAvail)
	}
	if raw.CandidatesEval != 1 {
		t.Errorf("CandidatesEval = %d, want 1", raw.CandidatesEval)
	}
	if raw.SigningKey != "key1" {
		t.Errorf("SigningKey = %q, want key1 (first instance)", raw.SigningKey)
	}
}

func TestParseAttestationResponse_NoInstances(t *testing.T) {
	nonce := attestation.NewNonce()
	_, err := chutes.ParseAttestationResponse(context.Background(),
		[]byte(`{"instances": []}`),
		[]byte(`{"evidence": [{"quote": "", "gpu_evidence": [], "instance_id": "i", "certificate": ""}]}`),
		nonce,
	)
	if err == nil {
		t.Fatal("expected error for no instances")
	}
	if !strings.Contains(err.Error(), "no instances") {
		t.Errorf("error should mention no instances, got: %v", err)
	}
}

func TestParseAttestationResponse_NoEvidence(t *testing.T) {
	nonce := attestation.NewNonce()
	_, err := chutes.ParseAttestationResponse(context.Background(),
		[]byte(`{"instances": [{"instance_id": "i", "e2e_pubkey": "k", "nonces": []}]}`),
		[]byte(`{"evidence": [], "failed_instance_ids": ["i"]}`),
		nonce,
	)
	if err == nil {
		t.Fatal("expected error for no evidence")
	}
	if !strings.Contains(err.Error(), "no evidence") {
		t.Errorf("error should mention no evidence, got: %v", err)
	}
}

func TestParseAttestationResponse_InstanceMismatch(t *testing.T) {
	nonce := attestation.NewNonce()
	_, err := chutes.ParseAttestationResponse(context.Background(),
		[]byte(`{"instances": [{"instance_id": "inst-AAA", "e2e_pubkey": "k", "nonces": []}]}`),
		[]byte(`{"evidence": [{"quote": "", "gpu_evidence": [], "instance_id": "inst-ZZZ", "certificate": ""}], "failed_instance_ids": []}`),
		nonce,
	)
	if err == nil {
		t.Fatal("expected error for instance mismatch")
	}
	if !strings.Contains(err.Error(), "none of") {
		t.Errorf("error should mention no matching entries, got: %v", err)
	}
}

func TestParseAttestationResponse_SkipUnknownInstance(t *testing.T) {
	quote := fakeQuoteBase64()
	nonce := attestation.NewNonce()

	// First evidence entry references an unknown instance, second matches.
	instancesBody := []byte(`{
		"instances": [
			{"instance_id": "inst-BBB", "e2e_pubkey": "keyB", "nonces": ["n1"]}
		]
	}`)
	evidenceBody := []byte(`{
		"evidence": [
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-UNKNOWN", "certificate": ""},
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-BBB", "certificate": ""}
		],
		"failed_instance_ids": []
	}`)

	raw, err := chutes.ParseAttestationResponse(context.Background(), instancesBody, evidenceBody, nonce)
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	if raw.InstanceID != "inst-BBB" {
		t.Errorf("InstanceID = %q, want inst-BBB", raw.InstanceID)
	}
	if raw.SigningKey != "keyB" {
		t.Errorf("SigningKey = %q, want keyB", raw.SigningKey)
	}
	if raw.CandidatesAvail != 2 {
		t.Errorf("CandidatesAvail = %d, want 2", raw.CandidatesAvail)
	}
}

func TestParseAttestationResponse_SkipInstanceNoNonces(t *testing.T) {
	quote := fakeQuoteBase64()
	nonce := attestation.NewNonce()

	// inst-A has no nonces — should be skipped. inst-B has nonces — selected.
	instancesBody := []byte(`{
		"instances": [
			{"instance_id": "inst-A", "e2e_pubkey": "keyA", "nonces": []},
			{"instance_id": "inst-B", "e2e_pubkey": "keyB", "nonces": ["n1"]}
		]
	}`)
	evidenceBody := []byte(`{
		"evidence": [
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-A", "certificate": ""},
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-B", "certificate": ""}
		],
		"failed_instance_ids": []
	}`)

	raw, err := chutes.ParseAttestationResponse(context.Background(), instancesBody, evidenceBody, nonce)
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	if raw.InstanceID != "inst-B" {
		t.Errorf("InstanceID = %q, want inst-B (inst-A skipped: no nonces)", raw.InstanceID)
	}
	if raw.CandidatesEval != 2 {
		t.Errorf("CandidatesEval = %d, want 2 (1 skipped + 1 matched)", raw.CandidatesEval)
	}
	if raw.SigningKey != "keyB" {
		t.Errorf("SigningKey = %q, want keyB", raw.SigningKey)
	}
	if raw.E2ENonce != "n1" {
		t.Errorf("E2ENonce = %q, want n1", raw.E2ENonce)
	}
}

func TestParseAttestationResponse_SkipInstanceEmptyPubKey(t *testing.T) {
	quote := fakeQuoteBase64()
	nonce := attestation.NewNonce()

	// inst-A has empty pubkey — should be skipped. inst-B is valid.
	instancesBody := []byte(`{
		"instances": [
			{"instance_id": "inst-A", "e2e_pubkey": "", "nonces": ["n1"]},
			{"instance_id": "inst-B", "e2e_pubkey": "keyB", "nonces": ["n2"]}
		]
	}`)
	evidenceBody := []byte(`{
		"evidence": [
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-A", "certificate": ""},
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-B", "certificate": ""}
		],
		"failed_instance_ids": []
	}`)

	raw, err := chutes.ParseAttestationResponse(context.Background(), instancesBody, evidenceBody, nonce)
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	if raw.InstanceID != "inst-B" {
		t.Errorf("InstanceID = %q, want inst-B (inst-A skipped: empty pubkey)", raw.InstanceID)
	}
	if raw.CandidatesEval != 2 {
		t.Errorf("CandidatesEval = %d, want 2 (1 skipped + 1 matched)", raw.CandidatesEval)
	}
	if raw.SigningKey != "keyB" {
		t.Errorf("SigningKey = %q, want keyB", raw.SigningKey)
	}
}

func TestParseAttestationResponse_AllInstancesIncomplete(t *testing.T) {
	quote := fakeQuoteBase64()
	nonce := attestation.NewNonce()

	// Both instances are incomplete — no valid match should be possible.
	instancesBody := []byte(`{
		"instances": [
			{"instance_id": "inst-A", "e2e_pubkey": "", "nonces": ["n1"]},
			{"instance_id": "inst-B", "e2e_pubkey": "keyB", "nonces": []}
		]
	}`)
	evidenceBody := []byte(`{
		"evidence": [
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-A", "certificate": ""},
			{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "inst-B", "certificate": ""}
		],
		"failed_instance_ids": []
	}`)

	_, err := chutes.ParseAttestationResponse(context.Background(), instancesBody, evidenceBody, nonce)
	if err == nil {
		t.Fatal("expected error when all instances have incomplete E2EE material")
	}
	if !strings.Contains(err.Error(), "valid E2EE material") {
		t.Errorf("error should mention valid E2EE material, got: %v", err)
	}
}

func TestParseAttestationResponse_InvalidBase64Quote(t *testing.T) {
	nonce := attestation.NewNonce()
	_, err := chutes.ParseAttestationResponse(context.Background(),
		[]byte(`{"instances": [{"instance_id": "i", "e2e_pubkey": "k", "nonces": ["n1"]}]}`),
		[]byte(`{"evidence": [{"quote": "!!!bad!!!", "gpu_evidence": [], "instance_id": "i", "certificate": ""}], "failed_instance_ids": []}`),
		nonce,
	)
	if err == nil {
		t.Fatal("expected error for invalid base64 quote")
	}
	if !strings.Contains(err.Error(), "base64") {
		t.Errorf("error should mention base64, got: %v", err)
	}
}

func TestParseAttestationResponse_EmptyQuote(t *testing.T) {
	nonce := attestation.NewNonce()
	raw, err := chutes.ParseAttestationResponse(context.Background(),
		[]byte(`{"instances": [{"instance_id": "i", "e2e_pubkey": "k", "nonces": ["n1"]}]}`),
		[]byte(`{"evidence": [{"quote": "", "gpu_evidence": [], "instance_id": "i", "certificate": ""}], "failed_instance_ids": []}`),
		nonce,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if raw.IntelQuote != "" {
		t.Errorf("IntelQuote should be empty, got %q", raw.IntelQuote)
	}
}

func TestParseAttestationResponse_InvalidJSON(t *testing.T) {
	nonce := attestation.NewNonce()
	_, err := chutes.ParseAttestationResponse(context.Background(), []byte(`not json`), []byte(`{}`), nonce)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

// --- FetchAttestation integration tests ---

// twoStepServer creates a test server that handles the /v1/models, /e2e/instances/,
// and /chutes/.../evidence endpoints.
func twoStepServer(t *testing.T, instancesResp, evidenceResp string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("request: %s %s", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/v1/models":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data": [{"id": "test/model", "chute_id": "00000000-0000-0000-0000-000000000001"}]}`))
		case strings.HasPrefix(r.URL.Path, "/e2e/instances/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(instancesResp))
		case strings.Contains(r.URL.Path, "/evidence"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(evidenceResp))
		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestFetchAttestation_Success(t *testing.T) {
	quote := fakeQuoteBase64()
	srv := twoStepServer(t,
		`{"instances": [{"instance_id": "inst-001", "e2e_pubkey": "dGVzdC1wdWJrZXk=", "nonces": ["n1"]}]}`,
		`{"evidence": [{"quote": "`+quote+`", "gpu_evidence": [{"certificate": "cert1", "evidence": "ev1", "arch": "HOPPER"}], "instance_id": "inst-001", "certificate": "dGxzLWNlcnQ="}], "failed_instance_ids": []}`,
	)
	defer srv.Close()

	a := chutes.NewAttester(srv.URL, "test-key")
	a.SetModelsBase(srv.URL)
	nonce := attestation.NewNonce()
	raw, err := a.FetchAttestation(context.Background(), "test/model", nonce)
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}
	if raw.IntelQuote != fakeQuoteHex() {
		t.Errorf("IntelQuote = %q, want %q", raw.IntelQuote, fakeQuoteHex())
	}
	if raw.SigningKey != "dGVzdC1wdWJrZXk=" {
		t.Errorf("SigningKey = %q, want e2e_pubkey", raw.SigningKey)
	}
	if raw.ChuteID != "00000000-0000-0000-0000-000000000001" {
		t.Errorf("ChuteID = %q, want resolved UUID", raw.ChuteID)
	}
}

// The evidence response of a chute carries every instance and exceeds 2 MiB.
// FetchAttestation accepts an evidence body up to the evidence bound and
// rejects a larger one.
func TestFetchAttestation_EvidenceBodySizeBound(t *testing.T) {
	quote := fakeQuoteBase64()
	instances := `{"instances": [{"instance_id": "inst-001", "e2e_pubkey": "dGVzdC1wdWJrZXk=", "nonces": ["n1"]}]}`
	evidence := func(gpuEvidenceBytes int) string {
		return `{"evidence": [{"quote": "` + quote + `", "gpu_evidence": [{"certificate": "cert1", "evidence": "` +
			strings.Repeat("e", gpuEvidenceBytes) + `", "arch": "HOPPER"}], "instance_id": "inst-001", "certificate": "dGxzLWNlcnQ="}], "failed_instance_ids": []}`
	}
	for _, tc := range []struct {
		name    string
		size    int
		wantErr bool
	}{
		{"3 MiB", 3 << 20, false},
		{"over 16 MiB", 16<<20 + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := twoStepServer(t, instances, evidence(tc.size))
			defer srv.Close()
			a := chutes.NewAttester(srv.URL, "test-key")
			a.SetModelsBase(srv.URL)
			raw, err := a.FetchAttestation(context.Background(), "test/model", attestation.NewNonce())
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
					t.Fatalf("err = %v, want the evidence size limit error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("FetchAttestation: %v", err)
			}
			if raw.IntelQuote != fakeQuoteHex() {
				t.Errorf("IntelQuote = %q, want %q", raw.IntelQuote, fakeQuoteHex())
			}
		})
	}
}

func TestFetchAttestation_InstancesHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data": [{"id": "test/model", "chute_id": "00000000-0000-0000-0000-000000000001"}]}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error": "server error"}`))
		}
	}))
	defer srv.Close()

	a := chutes.NewAttester(srv.URL, "test-key")
	a.SetModelsBase(srv.URL)
	_, err := a.FetchAttestation(context.Background(), "test/model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for HTTP 500")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error should mention HTTP status, got: %v", err)
	}
}

func TestFetchAttestation_SendsCorrectRequests(t *testing.T) {
	var requests []string
	var authHeaders []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.URL.Path == "/v1/models":
			_, _ = w.Write([]byte(`{"data": [{"id": "test/model", "chute_id": "00000000-0000-0000-0000-000000000001"}]}`))
		case strings.HasPrefix(r.URL.Path, "/e2e/instances/"):
			_, _ = w.Write([]byte(`{"instances": [{"instance_id": "i", "e2e_pubkey": "k", "nonces": ["n1"]}]}`))
		case strings.Contains(r.URL.Path, "/evidence"):
			quote := fakeQuoteBase64()
			_, _ = w.Write([]byte(`{"evidence": [{"quote": "` + quote + `", "gpu_evidence": [], "instance_id": "i", "certificate": ""}], "failed_instance_ids": []}`))
		}
	}))
	defer srv.Close()

	a := chutes.NewAttester(srv.URL, "sk-test-123")
	a.SetModelsBase(srv.URL)
	nonce := attestation.NewNonce()
	_, err := a.FetchAttestation(context.Background(), "test/model", nonce)
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}

	if len(requests) != 3 {
		t.Fatalf("expected 3 requests (models + instances + evidence), got %d: %v", len(requests), requests)
	}

	// Step 0: models resolution request
	if !strings.Contains(requests[0], "/v1/models") {
		t.Errorf("first request should be models, got: %s", requests[0])
	}

	// Step 1: instances request (uses resolved UUID)
	if !strings.Contains(requests[1], "/e2e/instances/") {
		t.Errorf("second request should be instances, got: %s", requests[1])
	}

	// Step 2: evidence request with nonce
	if !strings.Contains(requests[2], "/chutes/") || !strings.Contains(requests[2], "/evidence") {
		t.Errorf("third request should be evidence, got: %s", requests[2])
	}
	if !strings.Contains(requests[2], "nonce="+nonce.Hex()) {
		t.Errorf("evidence request should contain nonce, got: %s", requests[2])
	}

	// All requests should have auth
	for i, auth := range authHeaders {
		if auth != "Bearer sk-test-123" {
			t.Errorf("request %d Authorization = %q, want Bearer sk-test-123", i, auth)
		}
	}
}

func TestPreparer_SetsAuthHeader(t *testing.T) {
	p := chutes.NewPreparer("sk-test-123", "https://api.chutes.ai")
	req, _ := http.NewRequest(http.MethodPost, "https://llm.chutes.ai/v1/chat/completions", http.NoBody)

	if err := p.PrepareRequest(req, nil, nil, false, "", provider.PreparationData{}); err != nil {
		t.Fatalf("PrepareRequest: %v", err)
	}
	if req.Header.Get("Authorization") != "Bearer sk-test-123" {
		t.Errorf("Authorization = %q, want %q", req.Header.Get("Authorization"), "Bearer sk-test-123")
	}
}

func TestPreparer_RejectsInvalidAPIBaseURL(t *testing.T) {
	tests := []struct {
		name       string
		apiBaseURL string
	}{
		{"empty", ""},
		{"no_scheme", "api.chutes.ai"},
		{"path_only", "/e2e/invoke"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := chutes.NewPreparer("key", tc.apiBaseURL)
			req, _ := http.NewRequest(http.MethodPost, "https://llm.chutes.ai/v1/chat/completions", http.NoBody)
			meta := &e2ee.ChutesE2EE{
				ChuteID:    "chute-uuid",
				InstanceID: "inst-1",
				E2ENonce:   "nonce-1",
			}
			err := p.PrepareRequest(req, nil, meta, true, "/v1/chat/completions", provider.PreparationData{})
			if err == nil {
				t.Fatalf("expected error for apiBaseURL=%q", tc.apiBaseURL)
			}
			if !strings.Contains(err.Error(), "scheme and host") {
				t.Errorf("error should mention scheme and host, got: %v", err)
			}
		})
	}
}

func TestPreparer_E2EE_RejectsEmptyPath(t *testing.T) {
	p := chutes.NewPreparer("key", "https://api.chutes.ai")
	req, _ := http.NewRequest(http.MethodPost, "https://llm.chutes.ai/v1/chat/completions", http.NoBody)
	meta := &e2ee.ChutesE2EE{
		ChuteID:    "chute-uuid",
		InstanceID: "inst-1",
		E2ENonce:   "nonce-1",
	}
	err := p.PrepareRequest(req, nil, meta, true, "", provider.PreparationData{})
	if err == nil {
		t.Fatal("expected error for empty path with E2EE meta")
	}
	if !strings.Contains(err.Error(), "endpoint path is required but empty") {
		t.Errorf("error should mention empty path, got: %v", err)
	}
}

func TestPreparer_E2EE_RejectsPlaintextHTTPBaseURL(t *testing.T) {
	p := chutes.NewPreparer("key", "http://user-marker:secret-marker@api.chutes.ai/path-marker?token=query-marker#frag-marker")
	req, _ := http.NewRequest(http.MethodPost, "https://llm.chutes.ai/v1/chat/completions", http.NoBody)
	meta := &e2ee.ChutesE2EE{
		ChuteID:    "chute-uuid",
		InstanceID: "inst-1",
		E2ENonce:   "nonce-1",
	}
	err := p.PrepareRequest(req, nil, meta, true, "/v1/chat/completions", provider.PreparationData{})
	if err == nil {
		t.Fatal("expected error for plaintext http:// Chutes platform base URL")
	}
	if !strings.Contains(err.Error(), "https") {
		t.Errorf("error should require https, got: %v", err)
	}
	for _, secret := range []string{"user-marker", "secret-marker", "path-marker", "query-marker", "frag-marker"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaked URL component %q: %v", secret, err)
		}
	}
}

func TestPreparer_E2EE_MultiPath(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"chat", "/v1/chat/completions"},
		{"embeddings", "/v1/embeddings"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := chutes.NewPreparer("key", "https://api.chutes.ai")
			req, _ := http.NewRequest(http.MethodPost, "https://llm.chutes.ai"+tc.path, http.NoBody)
			meta := &e2ee.ChutesE2EE{
				ChuteID:    "chute-uuid",
				InstanceID: "inst-1",
				E2ENonce:   "nonce-1",
			}
			err := p.PrepareRequest(req, nil, meta, false, tc.path, provider.PreparationData{})
			if err != nil {
				t.Fatalf("PrepareRequest: %v", err)
			}
			if got := req.Header["X-E2E-Path"]; len(got) != 1 || got[0] != tc.path { //nolint:staticcheck // non-canonical header set intentionally by production code
				t.Errorf("X-E2E-Path = %q, want [%q]", got, tc.path)
			}
			if got := req.URL.Path; got != "/e2e/invoke" {
				t.Errorf("URL path = %q, want /e2e/invoke", got)
			}
		})
	}
}

func TestAttester_SetClient(t *testing.T) {
	a := chutes.NewAttester("https://llm.chutes.ai", "key")
	a.SetClient(&http.Client{})
	t.Log("SetClient accepted non-nil client")
}

// roundTripFunc serves requests in the test without opening a connection.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// SetClient also routes model-name resolution through the new client, so
// that capture records the /v1/models exchange and replay serves it. The
// models base is a closed local port: a request through any other client
// fails there and sends nothing off the host.
func TestAttester_SetClientRoutesModelResolution(t *testing.T) {
	a := chutes.NewAttester("https://api.chutes.ai", "key")
	a.SetModelsBase("http://127.0.0.1:1")
	shared := a.Resolver()

	var urls []string
	a.SetClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		urls = append(urls, r.Method+" "+r.URL.String())
		body := `{"object":"list","data":[{"id":"zai-org/GLM-5-TEE","chute_id":"0df3133d-c477-56d2-b4db-f2093bb150a1","object":"model"}]}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})})

	if a.Resolver() != shared {
		t.Fatal("SetClient replaced the resolver that other components share")
	}
	got, err := shared.Resolve(context.Background(), "zai-org/GLM-5-TEE")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got != "0df3133d-c477-56d2-b4db-f2093bb150a1" {
		t.Errorf("chute ID = %q", got)
	}
	if want := []string{"GET http://127.0.0.1:1/v1/models"}; !slices.Equal(urls, want) {
		t.Errorf("requests through the new client = %v, want %v", urls, want)
	}
}

func TestAttester_Resolver(t *testing.T) {
	a := chutes.NewAttester("https://llm.chutes.ai", "key")
	r := a.Resolver()
	if r == nil {
		t.Fatal("Resolver() returned nil")
	}
}

func TestParseAttestationResponse_TooManyInstances(t *testing.T) {
	t.Logf("testing ParseAttestationResponse with more than maxInstances (256) instances")
	// Build 257 instances to exceed the maxInstances limit.
	instances := make([]map[string]any, 257)
	for i := range instances {
		instances[i] = map[string]any{
			"instance_id": fmt.Sprintf("inst-%03d", i),
			"e2e_pubkey":  "dGVzdA==",
			"nonces":      []string{"n1"},
		}
	}
	instancesJSON, err := json.Marshal(map[string]any{"instances": instances})
	if err != nil {
		t.Fatal(err)
	}

	nonce := attestation.NewNonce()
	_, parseErr := chutes.ParseAttestationResponse(context.Background(), instancesJSON, []byte("{}"), nonce)
	t.Logf("too-many-instances error: %v", parseErr)
	if parseErr == nil {
		t.Fatal("expected error for too many instances")
	}
	if !strings.Contains(parseErr.Error(), "instances") {
		t.Errorf("error = %q, want message containing 'instances'", parseErr)
	}
}

func TestParseAttestationResponse_TooManyEvidence(t *testing.T) {
	t.Logf("testing ParseAttestationResponse with more than maxEvidence (256) evidence entries")
	// Valid instancesJSON with 1 instance.
	instancesJSON := []byte(`{"instances": [{"instance_id": "inst-001", "e2e_pubkey": "dGVzdA==", "nonces": ["n1"]}]}`)

	// Build 257 evidence entries to exceed the maxEvidence limit.
	evidence := make([]map[string]any, 257)
	for i := range evidence {
		evidence[i] = map[string]any{
			"instance_id":  "inst-001",
			"quote":        "dGVzdA==",
			"gpu_evidence": []any{},
			"certificate":  "",
		}
	}
	evidenceJSON, err := json.Marshal(map[string]any{
		"evidence":            evidence,
		"failed_instance_ids": []string{},
	})
	if err != nil {
		t.Fatal(err)
	}

	nonce := attestation.NewNonce()
	_, parseErr := chutes.ParseAttestationResponse(context.Background(), instancesJSON, evidenceJSON, nonce)
	t.Logf("too-many-evidence error: %v", parseErr)
	if parseErr == nil {
		t.Fatal("expected error for too many evidence entries")
	}
	if !strings.Contains(parseErr.Error(), "evidence") {
		t.Errorf("error = %q, want message containing 'evidence'", parseErr)
	}
}

func TestParseAttestationResponse_InvalidEvidenceJSON(t *testing.T) {
	t.Logf("testing ParseAttestationResponse with invalid evidence JSON body")
	// Valid instancesJSON with 1 instance.
	instancesJSON := []byte(`{"instances": [{"instance_id": "inst-001", "e2e_pubkey": "dGVzdA==", "nonces": ["n1"]}]}`)

	nonce := attestation.NewNonce()
	_, parseErr := chutes.ParseAttestationResponse(context.Background(), instancesJSON, []byte("not json"), nonce)
	t.Logf("invalid evidence JSON error: %v", parseErr)
	if parseErr == nil {
		t.Fatal("expected error for invalid evidence JSON")
	}
	if !strings.Contains(parseErr.Error(), "evidence") {
		t.Errorf("error = %q, want message containing 'evidence'", parseErr)
	}
}

func TestFetchAttestation_EvidenceError(t *testing.T) {
	t.Logf("testing FetchAttestation when the evidence endpoint returns HTTP 500")
	// Server where instances returns success but evidence returns 500.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("request: %s %s", r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/models":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data": [{"id": "test/model", "chute_id": "00000000-0000-0000-0000-000000000001"}]}`))
		case strings.HasPrefix(r.URL.Path, "/e2e/instances/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"instances": [{"instance_id": "inst-001", "e2e_pubkey": "dGVzdC1wdWJrZXk=", "nonces": ["n1"]}]}`))
		case strings.Contains(r.URL.Path, "/evidence"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error": "server error"}`))
		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	a := chutes.NewAttester(srv.URL, "test-key")
	a.SetModelsBase(srv.URL)
	_, err := a.FetchAttestation(context.Background(), "test/model", attestation.NewNonce())
	t.Logf("evidence HTTP 500 error: %v", err)
	if err == nil {
		t.Fatal("expected error for evidence HTTP 500")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error = %q, want message containing 'HTTP 500'", err)
	}
}
