package trustedrouter_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/trustedrouter"
	"github.com/golang-jwt/jwt/v5"
)

const (
	testDigestA = "sha256:2b0ce7ee1b2745e4494a82693d676da20f2f905054b494e853345df2dad0c24d"
	testDigestB = "sha256:4d3779abfc121270efbc96b94a43c9273850f4b6ee61e0f8b2b5b53663796ea4"
	testRefB    = trustedrouter.ExpectedImageRepoPrefix + ":gcp-release-96002b31"
)

func buildSignedTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	tok.Header["kid"] = "test-kid"
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return signed
}

func sampleClaims(nonceHex, certSHA256 string) map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"iss":                     attestation.DefaultGCPCSIssuer,
		"sub":                     "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy/zones/us-central1-a/instances/quill-enclave-1",
		"aud":                     trustedrouter.DefaultAudience,
		"iat":                     now.Add(-time.Minute).Unix(),
		"nbf":                     now.Add(-time.Minute).Unix(),
		"exp":                     now.Add(time.Hour).Unix(),
		"eat_nonce":               []string{certSHA256, nonceHex},
		"eat_profile":             "https://cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims",
		"secboot":                 true,
		"oemid":                   11129,
		"hwmodel":                 "GCP_INTEL_TDX",
		"swname":                  "CONFIDENTIAL_SPACE",
		"swversion":               []string{"261100"},
		"attester_tcb":            []string{"INTEL"},
		"dbgstat":                 "disabled-since-boot",
		"google_service_accounts": []string{"quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"},
		"submods": map[string]any{
			"confidential_space": map[string]any{
				"support_attributes": []string{"LATEST", "STABLE", "USABLE"},
				"monitoring_enabled": map[string]any{"memory": false},
			},
			"container": map[string]any{
				"image_reference": testRefB,
				"image_digest":    testDigestB,
				"restart_policy":  "Always",
				"image_id":        "sha256:" + strings.Repeat("aa", 32),
				"args":            []string{"/quill-enclave"},
				"env_override":    map[string]string{"QUILL_GCP_REGION": "us-central1"},
				"env":             map[string]string{"PORT": "8080"},
			},
			"gce": map[string]any{
				"zone":           "us-central1-a",
				"project_id":     "quill-cloud-proxy",
				"project_number": "44325983244",
				"instance_name":  "quill-enclave-1",
				"instance_id":    "1234567890",
			},
		},
		"tdx": map[string]any{
			"gcp_attester_tcb_status":    "UpToDate",
			"gcp_attester_tcb_date":      "2025-05-14T00:00:00Z",
			"tcb_evaluation_data_number": 19,
		},
	}
}

func TestParseAttestationResponse_Valid(t *testing.T) {
	nonce := attestation.NewNonce()
	certHash := strings.Repeat("ab", 32)
	tok := buildSignedTestJWT(t, sampleClaims(nonce.Hex(), certHash))

	raw, err := trustedrouter.ParseAttestationResponse([]byte(tok+"\n"), nonce)
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	if raw.BackendFormat != attestation.FormatGCPCS {
		t.Errorf("BackendFormat = %q, want %q", raw.BackendFormat, attestation.FormatGCPCS)
	}
	if raw.TEEHardware != "" {
		t.Errorf("TEEHardware = %q, want empty (gateway only)", raw.TEEHardware)
	}
	if subtle.ConstantTimeCompare([]byte(raw.Nonce), []byte(nonce.Hex())) != 1 {
		t.Errorf("Nonce = %q, want %q", raw.Nonce, nonce.Hex())
	}
	if subtle.ConstantTimeCompare([]byte(raw.GatewayNonceHex), []byte(nonce.Hex())) != 1 {
		t.Errorf("GatewayNonceHex = %q, want %q", raw.GatewayNonceHex, nonce.Hex())
	}
	if raw.GatewayCSImageDigest != testDigestB || raw.GatewayCSImageRef != testRefB {
		t.Errorf("unexpected container claims: digest=%q ref=%q", raw.GatewayCSImageDigest, raw.GatewayCSImageRef)
	}
	if raw.GatewayCSHWModel != "GCP_INTEL_TDX" || raw.GatewayCSInstanceName != "quill-enclave-1" || raw.GatewayCSZone != "us-central1-a" {
		t.Errorf("unexpected gateway metadata: hw=%q inst=%q zone=%q", raw.GatewayCSHWModel, raw.GatewayCSInstanceName, raw.GatewayCSZone)
	}
	if len(raw.UnknownFields) != 0 || len(raw.MissingFields) != 0 {
		t.Errorf("unexpected schema drift: unknown=%v missing=%v", raw.UnknownFields, raw.MissingFields)
	}
}

func TestParseAttestationResponse_ErrorsAndDrift(t *testing.T) {
	nonce := attestation.NewNonce()

	for _, bad := range []string{"", "not-a-jwt", "a.b", "!!!.bbb.ccc", "e30.!!!.ccc"} {
		if _, err := trustedrouter.ParseAttestationResponse([]byte(bad), nonce); err == nil {
			t.Errorf("expected error for malformed input %q", bad)
		}
	}

	// Unknown claim is surfaced for response_schema diagnostics.
	claims := sampleClaims(nonce.Hex(), strings.Repeat("ab", 32))
	claims["new_google_claim"] = "value"
	tok := buildSignedTestJWT(t, claims)
	raw, err := trustedrouter.ParseAttestationResponse([]byte(tok), nonce)
	if err != nil {
		t.Fatalf("ParseAttestationResponse with unknown claim: %v", err)
	}
	if len(raw.UnknownFields) != 1 || raw.UnknownFields[0] != "new_google_claim" {
		t.Errorf("UnknownFields = %v, want [new_google_claim]", raw.UnknownFields)
	}

	// Duplicate JSON key inside JWT payload is rejected by jsonstrict.
	dupPayload := `{"iss":"a","iss":"b"}`
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(dupPayload))
	if _, err := trustedrouter.ParseAttestationResponse([]byte(hdr+"."+pay+".sig"), nonce); err == nil {
		t.Fatal("expected error for duplicate JSON member in JWT payload")
	}
}

func TestAttester_FetchAttestation_TLSLeafBinding(t *testing.T) {
	var srv *httptest.Server
	var embedWrongCert bool
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/attestation" {
			http.NotFound(w, r)
			return
		}
		nonceHex := r.URL.Query().Get("nonce")
		leafSum := sha256.Sum256(srv.Certificate().Raw)
		certHash := hex.EncodeToString(leafSum[:])
		if embedWrongCert {
			certHash = strings.Repeat("00", 32)
		}
		tok := buildSignedTestJWT(t, sampleClaims(nonceHex, certHash))
		w.Header().Set("Content-Type", "application/cbor")
		_, _ = w.Write([]byte(tok))
	}))
	defer srv.Close()

	att := trustedrouter.NewAttester(srv.URL, "")
	att.SetClient(srv.Client())
	defer att.CloseIdleConnections()

	nonce := attestation.NewNonce()
	raw, err := att.FetchAttestation(t.Context(), "openai/gpt-4o-mini", nonce)
	if err != nil {
		t.Fatalf("FetchAttestation: %v", err)
	}
	leafSum := sha256.Sum256(srv.Certificate().Raw)
	wantCertHash := hex.EncodeToString(leafSum[:])
	spkiSum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	wantSPKI := hex.EncodeToString(spkiSum[:])

	if subtle.ConstantTimeCompare([]byte(raw.GatewayCSCertSHA256), []byte(wantCertHash)) != 1 {
		t.Errorf("GatewayCSCertSHA256 = %q, want %q", raw.GatewayCSCertSHA256, wantCertHash)
	}
	if subtle.ConstantTimeCompare([]byte(raw.TransportTLSFingerprint), []byte(wantSPKI)) != 1 {
		t.Errorf("TransportTLSFingerprint = %q, want %q", raw.TransportTLSFingerprint, wantSPKI)
	}
	if raw.TransportTLSAuthority == "" {
		t.Error("expected non-empty TransportTLSAuthority")
	}

	// When leaf cert SHA-256 is NOT committed in eat_nonce, TransportTLSFingerprint
	// stays empty so tls_key_binding and gateway_tee_reportdata_binding both fail closed.
	embedWrongCert = true
	rawMismatch, err := att.FetchAttestation(t.Context(), "openai/gpt-4o-mini", nonce)
	if err != nil {
		t.Fatalf("FetchAttestation (cert mismatch): %v", err)
	}
	if rawMismatch.TransportTLSFingerprint != "" {
		t.Errorf("expected empty TransportTLSFingerprint on cert mismatch, got %q", rawMismatch.TransportTLSFingerprint)
	}
	if subtle.ConstantTimeCompare([]byte(rawMismatch.GatewayCSCertSHA256), []byte(wantCertHash)) != 1 {
		t.Error("expected GatewayCSCertSHA256 to still record observed peer leaf hash")
	}
}

func TestReleasePolicy_FetchParseAndBuild(t *testing.T) {
	manifestJSON := `{
		"accepted_image_digests": ["` + testDigestA + `", "` + testDigestB + `"],
		"accepted_image_references": ["` + testRefB + `"],
		"api_base_url": "https://api.trustedrouter.com/v1",
		"attestation_audience": "quill-cloud",
		"attestation_issuer": "https://confidentialcomputing.googleapis.com",
		"commit": "96002b31",
		"compliance": {"legal_packet": "https://trustedrouter.com/legal"},
		"data_policy": {"prompt_output_storage": false, "control_plane_prompt_access": false},
		"image_digest": "` + testDigestB + `",
		"image_reference": "` + testRefB + `",
		"platform": "gcp-confidential-space",
		"receipts": {"spec": "inference-receipt/1", "algorithms": ["EdDSA"]},
		"release_state": "rolling",
		"released_by": "github-actions:deploy-enclave-gcp",
		"source_commit": "96002b31",
		"source_repo": "https://github.com/Lore-Hex/quill-cloud-proxy",
		"source_repositories": {"attested_gateway": "https://github.com/Lore-Hex/quill-cloud-proxy"},
		"tls": {"hostname": "api.trustedrouter.com", "mode": "acme-inside-confidential-space"}
	}`

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gcp-release.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(manifestJSON))
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	pol, err := trustedrouter.FetchReleasePolicy(t.Context(), srv.Client(), srv.URL+"/gcp-release.json")
	if err != nil {
		t.Fatalf("FetchReleasePolicy: %v", err)
	}
	if len(pol.ExpectedImageDigests) != 2 {
		t.Fatalf("ExpectedImageDigests len = %d, want 2: %v", len(pol.ExpectedImageDigests), pol.ExpectedImageDigests)
	}
	if pol.ExpectedAudience != "quill-cloud" {
		t.Errorf("ExpectedAudience = %q, want quill-cloud", pol.ExpectedAudience)
	}
	if !strings.Contains(pol.PolicySource, "not Sigstore-signed") {
		t.Errorf("PolicySource = %q, want honest non-Sigstore disclosure", pol.PolicySource)
	}

	// Non-HTTPS release URL must fail closed.
	if _, err := trustedrouter.FetchReleasePolicy(t.Context(), srv.Client(), "http://trust.trustedrouter.com/gcp-release.json"); err == nil {
		t.Fatal("expected error for non-HTTPS release URL")
	}

	// Operator gateway_image_digest_allow overrides remote manifest (and works offline).
	pinned := attestation.MeasurementPolicy{
		ImageDigestAllow: map[string]struct{}{testDigestA: {}},
	}
	builtPinned := trustedrouter.BuildPolicy(t.Context(), srv.Client(), srv.URL+"/503", pinned, true)
	if builtPinned.ReleaseFetchErr != nil || len(builtPinned.ExpectedImageDigests) != 1 || builtPinned.ExpectedImageDigests[0] != testDigestA {
		t.Fatalf("unexpected pinned policy: %+v", builtPinned)
	}

	// Online fetch error is preserved in ReleaseFetchErr so measurement fails closed.
	builtErr := trustedrouter.BuildPolicy(t.Context(), srv.Client(), srv.URL+"/503", attestation.MeasurementPolicy{}, false)
	if builtErr.ReleaseFetchErr == nil {
		t.Fatal("expected ReleaseFetchErr on HTTP 503")
	}

	// Offline without allowlist skips remote fetch cleanly.
	builtOffline := trustedrouter.BuildPolicy(t.Context(), srv.Client(), srv.URL+"/503", attestation.MeasurementPolicy{}, true)
	if builtOffline.ReleaseFetchErr != nil || len(builtOffline.ExpectedImageDigests) != 0 {
		t.Fatalf("unexpected offline policy: %+v", builtOffline)
	}
}

func TestModelLister_Preparer_Policy(t *testing.T) {
	// Verify >1 MiB model list succeeds (up to 4 MiB limit).
	entries := make([]map[string]any, 0, 2000)
	pad := strings.Repeat("x", 600)
	for range 2000 {
		entries = append(entries, map[string]any{"id": "openai/gpt-4o-mini", "object": "model", "description": pad})
	}
	bigPayload, err := json.Marshal(map[string]any{"object": "list", "data": entries})
	if err != nil {
		t.Fatal(err)
	}
	if len(bigPayload) <= 1<<20 {
		t.Fatalf("test fixture must exceed 1 MiB, got %d bytes", len(bigPayload))
	}

	var gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(bigPayload)
	}))
	defer srv.Close()

	lister := trustedrouter.NewModelLister(srv.URL, "sk-test-key", srv.Client())
	models, err := lister.ListModels(t.Context())
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if len(models) != 2000 {
		t.Fatalf("len(models) = %d, want 2000", len(models))
	}
	if gotAuth != "Bearer sk-test-key" {
		t.Errorf("Authorization = %q, want Bearer sk-test-key", gotAuth)
	}

	// Preparer sets Bearer header.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/v1/chat/completions", http.NoBody)
	if err := trustedrouter.NewPreparer("sk-prep").PrepareRequest(req, nil, nil, false, "/v1/chat/completions", provider.PreparationData{}); err != nil {
		t.Fatalf("PrepareRequest: %v", err)
	}
	if req.Header.Get("Authorization") != "Bearer sk-prep" {
		t.Errorf("Preparer Authorization = %q", req.Header.Get("Authorization"))
	}

	// SupplyChainPolicy validates cleanly as NoSupplyChainSurface.
	if err := trustedrouter.SupplyChainPolicy().Validate(); err != nil {
		t.Fatalf("SupplyChainPolicy.Validate: %v", err)
	}

	// ReportDataVerifier fails closed if mistakenly invoked.
	if _, err := trustedrouter.NewReportDataVerifier().VerifyReportData([64]byte{}, &attestation.RawAttestation{}, attestation.NewNonce()); err == nil {
		t.Fatal("expected ReportDataVerifier to fail closed")
	}
}
