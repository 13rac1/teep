package venice_test

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/venice"
)

// testVeniceSecp256k1Key is the uncompressed secp256k1 generator point G, used
// in synthetic Venice attestation fixtures so curve-point validation passes.
const testVeniceSecp256k1Key = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

const testVeniceNonceHex = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

func testVeniceNonce(t *testing.T) attestation.Nonce {
	t.Helper()
	n, err := attestation.ParseNonce(testVeniceNonceHex)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

var (
	testDstackRoute = config.VeniceRoute{Model: "e2ee-qwen3-5-122b-a10b", Upstream: "Qwen/Qwen3.5-122B-A10B", Protocol: "v1", Format: attestation.FormatDstack}
	testACI1Route   = config.VeniceRoute{Model: "e2ee-glm-5-2-p", Upstream: "z-ai/glm-5.2", Protocol: "v1", Format: attestation.FormatACI1}
)

// validAttestationJSON is a structurally complete Venice attestation response
// covering all 20 fields. The intel_quote is intentionally a short placeholder
// value — real quote verification happens in the attestation package.
const validAttestationJSON = `{
 "ohttp_attestation":{"signing_algo":"ed25519","signing_key":"89154a43a47684742c3d1753252bb6f49f61da9d8c84fc9b1def2df130cb2d93","key_config":"01002090058c10392d01f8ab34b923a16eb8f6b00a85fa54056d838770a1b8bdee2c4c00080001000100010003","signature":"3c3a6716e7897bed65539c6b2750c07a3d84cc6f61aa1e4d9982b4c35e3c831b19aa7a70e5107a2793b0902a6a50d8736935eb86b074272195c0e0f96ff6780e"},"ohttp_key_config":null,
 "gpu_evidence_omitted":false,
	"verified": true,
	"nonce": "` + testVeniceNonceHex + `",
	"model": "e2ee-qwen3-5-122b-a10b",
	"tee_provider": "TDX+NVIDIA",
	"signing_key": "` + testVeniceSecp256k1Key + `",
	"signing_address": "0xdeadbeef",
	"intel_quote": "dGVzdHF1b3Rl",
	"nvidia_payload": "eyJhbGciOiJSUzI1NiJ9.test.payload",
	"event_log": [
		{"digest": "d6d8d853b6454f838d98c5573d6a098c", "event": "", "event_payload": "095464785461626c65", "event_type": 2147483659, "imr": 0},
		{"digest": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "event": "", "event_payload": "0a1b2c3d4e5f", "event_type": 2147483649, "imr": 1}
	],
	"info": {
		"app_cert": "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
		"app_id": "test-app-id",
		"app_name": "dstack-nvidia-0.5.5",
		"compose_hash": "242a6272abcdef01",
		"device_id": "aa781567bbccddee",
		"instance_id": "inst-12345678",
		"key_provider_info": "kms",
		"mr_aggregated": "aabbccdd",
		"os_image_hash": "9b69bb16aabbccdd",
		"tcb_info": {"app_compose":"test"},
		"vm_config": "tdx-vm"
	},
	"server_verification": {"tdx": {"valid": true, "signatureValid": true, "certificateChainValid": true, "rootCaPinned": true, "attestationKeyMatch": true, "reportData": "", "measurements": {"mrtd": "", "mrconfigid": "", "mrowner": "", "mrownerconfig": "", "rtmr0": "", "rtmr1": "", "rtmr2": "", "rtmr3": "", "tdAttributes": "", "xfam": ""}, "crlCheck": {"checked": true, "revoked": false}}, "nvidia": {"valid": true, "signatureVerified": true, "certificateChainStatus": {"valid": true, "intermediatePinned": true, "leafCertExpiry": ""}}, "signingAddressBinding": {"bound": true, "reportDataAddress": ""}, "nonceBinding": {"bound": true, "method": "raw"}, "nvidiaNonceBinding": {"bound": true, "method": "nvidia_payload"}, "verifiedAt": "2026-03-22T13:41:02.018Z", "verificationDurationMs": 327},
	"model_name": "Qwen/Qwen3.5-122B-A10B",
	"upstream_model": "Qwen/Qwen3.5-122B-A10B",
	"signing_algo": "ecdsa",
	"tee_hardware": "intel-tdx",
	"nonce_source": "client",
	"candidates_available": 6,
	"candidates_evaluated": 1,
	"signing_public_key": "` + testVeniceSecp256k1Key + `",
	"request_nonce": "` + testVeniceNonceHex + `"
}`

// makeAttestationServer starts an httptest server that serves body as the
// attestation response with the given HTTP status code.
func makeAttestationServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func testAttester(t *testing.T, srv *httptest.Server, key string) *venice.Attester {
	t.Helper()
	a, err := venice.NewAttester(srv.URL, key, []config.VeniceRoute{{Model: "model", Upstream: "test/id", Protocol: "v1", Format: attestation.FormatDstack}, {Model: "e2ee-qwen3-8-27b", Upstream: "Qwen/Qwen3.8-27B", Protocol: "v1", Format: attestation.FormatDstack}}, true)
	if err != nil {
		t.Fatal(err)
	}
	a.SetClient(srv.Client())
	return a
}

func TestAttester_FetchAttestation_Success(t *testing.T) {
	body, err := os.ReadFile("../../integration/testdata/current/venice_dstack/responses/0001_api.venice.ai_api_v1_tee_attestation.body")
	if err != nil {
		t.Fatal(err)
	}
	var echo struct {
		Nonce string `json:"nonce"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &echo); err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(echo.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	const model = "e2ee-qwen3-8-27b"
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/tee/attestation" || q.Get("model") != model || subtle.ConstantTimeCompare([]byte(q.Get("nonce")), []byte(nonce.Hex())) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer test-key")) != 1 {
			t.Error("unexpected attestation request")
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	a := testAttester(t, srv, "test-key")
	if _, err := a.FetchAttestation(t.Context(), "unknown", nonce); err == nil || calls.Load() != 0 {
		t.Fatal("unlisted route sent an attestation request")
	}
	raw, err := a.FetchAttestation(t.Context(), model, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || raw.Model != model || raw.UpstreamModel != "Qwen/Qwen3.8-27B" || raw.SigningAlgo != "ecdsa" || raw.SigningKey == "" || raw.IntelQuote == "" || raw.NvidiaPayload == "" || raw.EventLogCount == 0 || raw.AppName == "" || raw.ComposeHash == "" || raw.DeviceID == "" || raw.OSImageHash == "" || raw.CandidatesAvail == 0 || raw.CandidatesEval == 0 {
		t.Error("incomplete dstack evidence")
	}
}

func TestParseAttestationResponse_EventLogString(t *testing.T) {
	// Venice sometimes returns event_log as a JSON-encoded string instead of
	// a direct array. Test that eventLogFlexible handles this.
	eventLogArray := `[{"digest":"d6d8d853","event":"","event_payload":"09","event_type":2147483659,"imr":0}]`
	body := strings.Replace(validAttestationJSON,
		`"event_log": [`+"\n"+
			"\t\t"+`{"digest": "d6d8d853b6454f838d98c5573d6a098c", "event": "", "event_payload": "095464785461626c65", "event_type": 2147483659, "imr": 0},`+"\n"+
			"\t\t"+`{"digest": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "event": "", "event_payload": "0a1b2c3d4e5f", "event_type": 2147483649, "imr": 1}`+"\n"+
			"\t"+`]`,
		`"event_log": `+mustMarshal(t, eventLogArray),
		1)

	raw, err := venice.ParseAttestationResponse(context.Background(), []byte(body), testDstackRoute, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse: %v", err)
	}
	t.Logf("EventLogCount = %d", raw.EventLogCount)
	if raw.EventLogCount != 1 {
		t.Errorf("EventLogCount = %d, want 1", raw.EventLogCount)
	}
}

func TestParseAttestationResponse_EventLogInvalid(t *testing.T) {
	// event_log that is neither an array nor a string should error.
	body := strings.Replace(validAttestationJSON,
		`"event_log": [`+"\n"+
			"\t\t"+`{"digest": "d6d8d853b6454f838d98c5573d6a098c", "event": "", "event_payload": "095464785461626c65", "event_type": 2147483659, "imr": 0},`+"\n"+
			"\t\t"+`{"digest": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "event": "", "event_payload": "0a1b2c3d4e5f", "event_type": 2147483649, "imr": 1}`+"\n"+
			"\t"+`]`,
		`"event_log": 42`,
		1)

	_, err := venice.ParseAttestationResponse(context.Background(), []byte(body), testDstackRoute, testVeniceNonce(t))
	if err == nil {
		t.Fatal("expected error for numeric event_log, got nil")
	}
	t.Logf("expected error: %v", err)
}

// mustMarshal JSON-encodes v, failing the test on error.
func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func TestAttester_FetchAttestation_HTTP500(t *testing.T) {
	srv := makeAttestationServer(t, http.StatusInternalServerError, `{"error":"internal server error"}`)
	defer srv.Close()

	a := testAttester(t, srv, "key")
	_, err := a.FetchAttestation(context.Background(), "model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for HTTP 500, got nil")
	}
}

func TestAttester_FetchAttestation_HTTP401(t *testing.T) {
	srv := makeAttestationServer(t, http.StatusUnauthorized, `{"error":"unauthorized"}`)
	defer srv.Close()

	a := testAttester(t, srv, "bad-key")
	_, err := a.FetchAttestation(context.Background(), "model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for HTTP 401, got nil")
	}
}

func TestAttester_FetchAttestation_InvalidJSON(t *testing.T) {
	srv := makeAttestationServer(t, http.StatusOK, `not json at all`)
	defer srv.Close()

	a := testAttester(t, srv, "key")
	_, err := a.FetchAttestation(context.Background(), "model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
}

func TestAttester_FetchAttestation_ContextCancelled(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Block indefinitely — the cancelled context should abort before this matters.
		<-r.Context().Done()
	}))
	defer srv.Close()

	a := testAttester(t, srv, "key")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	_, err := a.FetchAttestation(ctx, "model", attestation.NewNonce())
	if err == nil {
		t.Fatal("expected error for cancelled context, got nil")
	}
}

func TestAttester_FetchAttestation_InvalidBaseURL(t *testing.T) {
	// A base URL with a control character that makes url.Parse fail.
	_, err := venice.NewAttester("://bad url", "key", nil, true)
	if err == nil {
		t.Fatal("expected error for invalid base URL, got nil")
	}
}

// --- ACI/1 format tests ---
//
// validACI1JSON is synthetic — it matches the observed ACI/1 structure but
// is not a captured live response. Captured fixtures and end-to-end ACI/1
// replay coverage live in internal/integration; a live keyset/custody
// sample is pinned in keyset_test.go (testdata/aci_keyset_live.json).

const validACI1JSON = `{
	"api_version": "aci/1",
	"workload_keyset_digest": "sha256:abcdef0123456789",
	"attestation": {
		"tee_type": "tdx",
		"workload_keyset": {
			"subject": null,
			"not_after": 1790265204,
			"receipt_signing_keys": [{"key_id": "dstack-kms-receipt-ed25519-v1", "algo": "ed25519", "public_key": "110f3824"}],
			"e2ee_public_keys": [{"key_id": "dstack-kms-e2ee-v1", "algo": "secp256k1-aes-256-gcm-hkdf-sha256", "public_key": "` + testVeniceSecp256k1Key + `"}],
			"tls_public_keys": [{"spki_sha256": "aabbccdd", "domain": "test.example.com"}]
		},
		"report_data": "79a5061e00000000000000000000000000000000000000000000000000000000aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
		"source_provenance": {
			"repo_url": "https://github.com/Dstack-TEE/private-ai-gateway.git",
			"repo_commit": "ac7dd5fc0a95f21f86f75dacf812614656e9ae6a",
			"image_digest": null,
			"image_provenance": null
		},
		"evidence": {
			"quote": "dGVzdHF1b3Rl",
			"quote_report_data": "79a5061e00000000000000000000000000000000000000000000000000000000aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
			"event_log": "[{\"imr\":0,\"event_type\":2147483659,\"digest\":\"d6d8d853b6454f838d98c5573d6a098c\",\"event\":\"\",\"event_payload\":\"095464785461626c65\"},{\"imr\":3,\"event_type\":134217729,\"digest\":\"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4\",\"event\":\"app-id\",\"event_payload\":\"fdb7a14e5a6675f752e2cb69c9067a98ca402918\"}]",
			"vm_config": "{\"os_image_hash\":\"bd369a8c\",\"cpu_count\":16,\"memory_size\":34359738368,\"qemu_version\":\"8.2.2\",\"num_gpus\":0,\"num_nvswitches\":0,\"image\":\"dstack-dev-0.5.11\",\"spec_version\":1}",
			"app_compose": "{\"manifest_version\":2,\"name\":\"private-ai-gateway\",\"docker_compose_file\":\"services: {}\"}",
			"key_custody": {
				"provider": "dstack-kms",
				"keys": [{"role": "e2ee-secp256k1", "path": "aci/e2ee/v1", "purpose": "aci.e2ee.v1", "algo": "secp256k1-aes-256-gcm-hkdf-sha256", "public_key": "` + testVeniceSecp256k1Key + `", "kms_public_key": "03943cea0baaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "signature_chain": ["aabb", "ccdd"]}]
			},
			"downstream_tls_binding": {"domain": "test.example.com", "spki_sha256": "aabbccdd"}
		}
	},
	"service_capabilities": {"supported_e2ee_versions": ["2"], "serving": "aggregator"},
	"intel_quote": "dGVzdHF1b3Rl",
	"nvidia_payload": "eyJhbGciOiJSUzI1NiJ9.test.payload",
	"signing_public_key": "` + testVeniceSecp256k1Key + `",
	"signing_algo": "ecdsa",
	"signing_address": "0x79a5061ebbbbbbbb",
	"verified": true,
	"nonce": "` + testVeniceNonceHex + `",
	"model": "e2ee-glm-5-2-p",
	"tee_provider": "phala",
	"tee_hardware": "intel-tdx",
	"nonce_source": "client",
	"upstream_model": "z-ai/glm-5.2",
	"server_verification": {"tdx": {"valid": true, "signatureValid": true, "certificateChainValid": true, "rootCaPinned": true, "attestationKeyMatch": true, "reportData": "", "measurements": {"mrtd": "", "mrconfigid": "", "mrowner": "", "mrownerconfig": "", "rtmr0": "", "rtmr1": "", "rtmr2": "", "rtmr3": "", "tdAttributes": "", "xfam": ""}, "crlCheck": {"checked": true, "revoked": false}}, "nvidia": {"valid": true, "signatureVerified": true, "certificateChainStatus": {"valid": true, "intermediatePinned": true, "leafCertExpiry": ""}}, "signingAddressBinding": {"bound": true, "reportDataAddress": ""}, "nonceBinding": {"bound": true, "method": "raw"}, "nvidiaNonceBinding": {"bound": true, "method": "nvidia_payload"}, "verifiedAt": "2026-06-29T01:00:00.000Z", "verificationDurationMs": 300},
	"candidates_evaluated": 1,
	"candidates_available": 3
}`

func TestParseACI1_Success(t *testing.T) {
	raw, err := venice.ParseAttestationResponse(context.Background(), []byte(validACI1JSON), testACI1Route, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse(ACI/1): %v", err)
	}

	checks := []struct {
		name string
		got  string
		want string
	}{
		{"BackendFormat", string(raw.BackendFormat), string(attestation.FormatACI1)},
		{"TEEProvider", raw.TEEProvider, "phala"},
		{"SigningKey", raw.SigningKey, testVeniceSecp256k1Key},
		{"SigningAddress", raw.SigningAddress, "0x79a5061ebbbbbbbb"},
		{"SigningAlgo", raw.SigningAlgo, "ecdsa"},
		{"Nonce", raw.Nonce, testVeniceNonceHex},
		{"Model", raw.Model, "e2ee-glm-5-2-p"},
		{"NonceSource", raw.NonceSource, "client"},
		{"UpstreamModel", raw.UpstreamModel, "z-ai/glm-5.2"},
		{"ACIWorkloadKeysetDigest", raw.ACIWorkloadKeysetDigest, "sha256:abcdef0123456789"},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if !raw.Verified {
		t.Error("Verified = false, want true")
	}
	if raw.NvidiaPayload == "" {
		t.Error("NvidiaPayload is empty, want non-empty")
	}
	if raw.CandidatesAvail != 3 {
		t.Errorf("CandidatesAvail = %d, want 3", raw.CandidatesAvail)
	}
	if raw.CandidatesEval != 1 {
		t.Errorf("CandidatesEval = %d, want 1", raw.CandidatesEval)
	}
	if raw.ACISourceRepoURL != "https://github.com/Dstack-TEE/private-ai-gateway.git" {
		t.Errorf("ACISourceRepoURL = %q, want the private-ai-gateway repo", raw.ACISourceRepoURL)
	}
	if raw.ACIWorkloadKeyset == nil {
		t.Error("ACIWorkloadKeyset is nil, want populated for keyset verification")
	}
	if raw.ACIKeyCustody == nil {
		t.Error("ACIKeyCustody is nil, want populated for custody chain verification")
	}
}

// TestParseACI1_GatewayEvidence: the ACI/1 quote, event log, and compose
// manifest describe the private-ai-gateway CVM, not the inference host, so
// they populate the Gateway* fields; the core fields stay empty and
// TEEHardware is cleared so the report does not present the gateway's
// platform as the endpoint's.
func TestParseACI1_GatewayEvidence(t *testing.T) {
	raw, err := venice.ParseAttestationResponse(context.Background(), []byte(validACI1JSON), testACI1Route, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse(ACI/1): %v", err)
	}

	if raw.GatewayIntelQuote != "dGVzdHF1b3Rl" {
		t.Errorf("GatewayIntelQuote = %q, want the evidence quote", raw.GatewayIntelQuote)
	}
	if raw.IntelQuote != "" {
		t.Errorf("IntelQuote = %q, want empty — the quote describes the gateway", raw.IntelQuote)
	}
	if raw.TEEHardware != "" {
		t.Errorf("TEEHardware = %q, want cleared for a gateway-only attestation", raw.TEEHardware)
	}
	if raw.GatewayNonceHex != raw.Nonce {
		t.Errorf("GatewayNonceHex = %q, want the echoed client nonce %q", raw.GatewayNonceHex, raw.Nonce)
	}
	if raw.GatewayAppCompose == "" {
		t.Error("GatewayAppCompose is empty, want the gateway compose manifest")
	}
	if raw.ACIDownstreamTLSDomain != "test.example.com" || raw.ACIDownstreamTLSSPKI != "aabbccdd" {
		t.Errorf("downstream TLS binding = %q/%q, want test.example.com/aabbccdd",
			raw.ACIDownstreamTLSDomain, raw.ACIDownstreamTLSSPKI)
	}
}

func TestParseACI1_EventLog(t *testing.T) {
	raw, err := venice.ParseAttestationResponse(context.Background(), []byte(validACI1JSON), testACI1Route, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse(ACI/1): %v", err)
	}

	if len(raw.GatewayEventLog) != 2 {
		t.Fatalf("len(GatewayEventLog) = %d, want 2", len(raw.GatewayEventLog))
	}
	if raw.GatewayEventLog[0].IMR != 0 {
		t.Errorf("GatewayEventLog[0].IMR = %d, want 0", raw.GatewayEventLog[0].IMR)
	}
	if raw.GatewayEventLog[1].Event != "app-id" {
		t.Errorf("GatewayEventLog[1].Event = %q, want app-id", raw.GatewayEventLog[1].Event)
	}
	if len(raw.EventLog) != 0 || raw.EventLogCount != 0 {
		t.Errorf("core EventLog has %d entries (count %d), want 0 — the log describes the gateway",
			len(raw.EventLog), raw.EventLogCount)
	}
}

func TestParseACI1_NoModelComposeFields(t *testing.T) {
	raw, err := venice.ParseAttestationResponse(context.Background(), []byte(validACI1JSON), testACI1Route, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse(ACI/1): %v", err)
	}

	// ACI/1 publishes no manifest for the machine serving inference — the
	// model-tier compose fields stay empty, so the model-tier supply chain
	// factors evaluate to Fail (never NotApplicable). The gateway's own
	// manifest is in GatewayAppCompose.
	if raw.AppCompose != "" {
		t.Errorf("AppCompose = %q, want empty for ACI/1", raw.AppCompose)
	}
	if raw.ComposeHash != "" {
		t.Errorf("ComposeHash = %q, want empty for ACI/1", raw.ComposeHash)
	}
	if raw.AppName != "" {
		t.Errorf("AppName = %q, want empty for ACI/1", raw.AppName)
	}
}

func TestParseACI1_EmptyQuoteRejected(t *testing.T) {
	// A response with an empty attestation.evidence.quote would build no
	// gateway tier and leave the waived core factors unopposed. The parser
	// must reject it. SEE: docs/attestation_gaps/aci_gateway.md.
	body := strings.Replace(validACI1JSON, `"quote": "dGVzdHF1b3Rl",`, `"quote": "",`, 1)
	_, err := venice.ParseAttestationResponse(context.Background(), []byte(body), testACI1Route, testVeniceNonce(t))
	if err == nil {
		t.Fatal("expected an error for an empty evidence.quote, got nil")
	}
}

func TestParseACI1_InvalidJSON(t *testing.T) {
	body := `{"api_version": "aci/1", "attestation": {invalid}`
	_, err := venice.ParseAttestationResponse(context.Background(), []byte(body), testACI1Route, testVeniceNonce(t))
	if err == nil {
		t.Fatal("expected error for invalid ACI/1 JSON, got nil")
	}
}

func TestParseACI1_InvalidEventLog(t *testing.T) {
	body := strings.Replace(validACI1JSON,
		`"event_log": "[{`, `"event_log": "not-json[{`, 1)
	_, err := venice.ParseAttestationResponse(context.Background(), []byte(body), testACI1Route, testVeniceNonce(t))
	if err == nil {
		t.Fatal("expected error for an undecodable evidence.event_log, got nil")
	}
}

func TestParseACI1_UnknownAPIVersion(t *testing.T) {
	// A recognized-looking but unsupported api_version must fail loudly, not
	// silently fall back to dstack parsing (the body also has intel_quote).
	body := `{"api_version": "aci/2", "intel_quote": "dGVzdHF1b3Rl"}`
	_, err := venice.ParseAttestationResponse(context.Background(), []byte(body), testACI1Route, testVeniceNonce(t))
	if err == nil {
		t.Fatal("expected error for unrecognized api_version, got nil")
	}
}

func TestParseDstack_StillWorks(t *testing.T) {
	// Regression: dstack format must still parse correctly after adding ACI/1 detection.
	raw, err := venice.ParseAttestationResponse(context.Background(), []byte(validAttestationJSON), testDstackRoute, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse(dstack): %v", err)
	}

	if raw.BackendFormat != attestation.FormatDstack {
		t.Errorf("BackendFormat = %q, want %q", raw.BackendFormat, attestation.FormatDstack)
	}
	if !raw.Verified {
		t.Error("Verified = false, want true")
	}
	if raw.Model != "e2ee-qwen3-5-122b-a10b" {
		t.Errorf("Model = %q, want %q", raw.Model, "e2ee-qwen3-5-122b-a10b")
	}
}

// --- Preparer tests ---

func TestPreparer_PrepareRequest_SetsHeaders(t *testing.T) {
	p := venice.NewPreparer("test-api-key")

	e2eeHeaders := make(http.Header)
	e2eeHeaders.Set("X-Venice-Tee-Client-Pub-Key", "04abcdef")
	e2eeHeaders.Set("X-Venice-Tee-Model-Pub-Key", "04123456")
	e2eeHeaders.Set("X-Venice-Tee-Signing-Algo", "ecdsa")

	req, _ := http.NewRequest(http.MethodPost, "https://api.venice.ai/api/v1/chat/completions", http.NoBody)
	if err := p.PrepareRequest(req, e2eeHeaders, nil, false, "", provider.PreparationData{}); err != nil {
		t.Fatalf("PrepareRequest: %v", err)
	}

	if got := req.Header.Get("X-Venice-Tee-Client-Pub-Key"); got != "04abcdef" {
		t.Errorf("X-Venice-TEE-Client-Pub-Key = %q, want %q", got, "04abcdef")
	}
	if got := req.Header.Get("X-Venice-Tee-Model-Pub-Key"); got != "04123456" {
		t.Errorf("X-Venice-TEE-Model-Pub-Key = %q, want %q", got, "04123456")
	}
	if got := req.Header.Get("X-Venice-Tee-Signing-Algo"); got != "ecdsa" {
		t.Errorf("X-Venice-TEE-Signing-Algo = %q, want %q", got, "ecdsa")
	}
	if got := req.Header.Get("Authorization"); got != "Bearer test-api-key" {
		t.Errorf("Authorization = %q, want %q", got, "Bearer test-api-key")
	}
}

func TestPreparer_PrepareRequest_NilHeaders(t *testing.T) {
	p := venice.NewPreparer("test-api-key")

	req, _ := http.NewRequest(http.MethodPost, "https://api.venice.ai/", http.NoBody)
	if err := p.PrepareRequest(req, nil, nil, false, "", provider.PreparationData{}); err != nil {
		t.Fatalf("PrepareRequest with nil headers: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer test-api-key" {
		t.Errorf("Authorization = %q, want %q", got, "Bearer test-api-key")
	}
}

func TestAttester_SetClient(t *testing.T) {
	a, err := venice.NewAttester("https://api.venice.ai", "key", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	a.SetClient(&http.Client{})
	t.Log("SetClient accepted non-nil client")
}

// Detect returns "" for three different conditions. The parse error must say
// which one, so an operator can tell a malformed body from a version teep
// does not support.
func TestParseAttestationResponse_UnrecognizedFormatErrors(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"invalid json", `{"api_version":`, "not valid JSON"},
		{"unsupported version", `{"api_version":"aci/2","intel_quote":"aa"}`, `unsupported attestation api_version "aci/2"`},
		{"no known keys", `{"unrelated":"value"}`, "no known format keys found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := venice.ParseAttestationResponse(t.Context(), []byte(tt.body), testDstackRoute, testVeniceNonce(t))
			if err == nil {
				t.Fatalf("ParseAttestationResponse(%s) returned no error", tt.body)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestDstackEchoes(t *testing.T) {
	for _, tc := range []struct{ field, from, to string }{
		{"GPU omission", `"gpu_evidence_omitted":false`, `"gpu_evidence_omitted":true`},
		{"signing key", `"signing_key": "04`, `"signing_key": "03`},
		{"request nonce", `"request_nonce": "aa`, `"request_nonce": "bb`},
		{"VM configuration", `"vm_config": "tdx-vm"`, `"vm_config": ""`},
		{"quote", `"intel_quote":`, `"quote":"other","intel_quote":`},
		{"missing primary key", `"signing_public_key":`, `"other":`},
		{"null quote", `"intel_quote":`, `"quote":null,"intel_quote":`},
		{"malformed auxiliary key config", `"ohttp_key_config":null`, `"ohttp_key_config":7`},
	} {
		t.Run(tc.field, func(t *testing.T) {
			altered := strings.Replace(validAttestationJSON, tc.from, tc.to, 1)
			if !strings.Contains(validAttestationJSON, tc.from) {
				t.Fatal("missing test field")
			}
			if raw, err := venice.ParseAttestationResponse(t.Context(), []byte(altered), testDstackRoute, testVeniceNonce(t)); err == nil || raw != nil {
				t.Fatal("accepted inconsistent evidence")
			}
		})
	}
}

func TestDstackOptionalOHTTPAndUnknownFields(t *testing.T) {
	const ohttpPrefix = ` "ohttp_attestation":{"signing_algo":"ed25519","signing_key":"89154a43a47684742c3d1753252bb6f49f61da9d8c84fc9b1def2df130cb2d93","key_config":"01002090058c10392d01f8ab34b923a16eb8f6b00a85fa54056d838770a1b8bdee2c4c00080001000100010003","signature":"3c3a6716e7897bed65539c6b2750c07a3d84cc6f61aa1e4d9982b4c35e3c831b19aa7a70e5107a2793b0902a6a50d8736935eb86b074272195c0e0f96ff6780e"},"ohttp_key_config":null,` + "\n"
	if !strings.Contains(validAttestationJSON, ohttpPrefix) {
		t.Fatal("missing OHTTP prefix in validAttestationJSON")
	}
	omitted := strings.Replace(validAttestationJSON, ohttpPrefix, "", 1)
	raw, err := venice.ParseAttestationResponse(t.Context(), []byte(omitted), testDstackRoute, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse with omitted OHTTP fields: %v", err)
	}
	if len(raw.UnknownFields) != 0 {
		t.Fatalf("UnknownFields = %v, want empty", raw.UnknownFields)
	}
	withExtra := strings.Replace(validAttestationJSON, `"signature":"3c3a6716`, `"extra_ohttp":"val","signature":"3c3a6716`, 1)
	raw, err = venice.ParseAttestationResponse(t.Context(), []byte(withExtra), testDstackRoute, testVeniceNonce(t))
	if err != nil {
		t.Fatalf("ParseAttestationResponse with extra nested OHTTP field: %v", err)
	}
	want := "venice.ohttp_attestation.extra_ohttp"
	if len(raw.UnknownFields) != 1 || raw.UnknownFields[0] != want {
		t.Fatalf("UnknownFields = %v, want [%s]", raw.UnknownFields, want)
	}
}
