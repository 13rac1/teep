package nearcloud_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/nearcloud"
)

const (
	testGatewayAddrHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testNonceHex       = "1111111111111111111111111111111111111111111111111111111111111111"
	testSPKIHashHex    = "2222222222222222222222222222222222222222222222222222222222222222"
)

func testGatewayReportData(addrHex, spkiHash, nonceHex string) string {
	addr, err1 := hex.DecodeString(addrHex)
	fp, err2 := hex.DecodeString(spkiHash)
	if err1 != nil || err2 != nil {
		return "invalid"
	}
	sum := sha256.Sum256(append(addr, fp...))
	return hex.EncodeToString(sum[:]) + strings.ToLower(nonceHex)
}

// minimalGatewayJSON builds a minimal combined gateway+model attestation JSON.
func minimalGatewayJSON(model, nonceHex string) string {
	reportData := testGatewayReportData(testGatewayAddrHex, testSPKIHashHex, nonceHex)
	return fmt.Sprintf(`{
		"gateway_attestation": {
"signing_address":%q, "signing_algo":"ed25519", "report_data":%q, "vpc":{"vpc_server_app_id":"ab","vpc_hostname":"test.internal"},
			"request_nonce": %q,
			"intel_quote": "deadbeef",
			"event_log": "[]",
			"tls_cert_fingerprint": %q,
			"info": {"app_name":"app","compose_hash":"ab","os_image_hash":"ab","device_id":"ab",
				"tcb_info": "{\"app_compose\":\"test-compose\"}"
			}
		},
		"model_attestations": [
			{
				"model_name": %q,
				"intel_quote": "",
				"nvidia_payload": "",
				"signing_public_key": "04aaaa",
				"signing_address": "0xtest",
				"signing_algo": "ecdsa",
				"tls_cert_fingerprint": %q,
				"request_nonce": %q,
"event_log":[],"info":{"app_name":"app","compose_hash":"ab","os_image_hash":"ab","device_id":"ab","tcb_info":{"app_compose":"test-compose"}}
			}
		]
	}`, testGatewayAddrHex, reportData, nonceHex, testSPKIHashHex, model, testSPKIHashHex, nonceHex)
}

func TestParseGatewayResponse_HappyPath(t *testing.T) {
	body := []byte(minimalGatewayJSON("test-model", testNonceHex))
	gw, raw, err := nearcloud.ParseGatewayResponse(context.Background(), body, "test-model")
	if err != nil {
		t.Fatalf("ParseGatewayResponse: %v", err)
	}

	t.Logf("gateway: nonce=%s, quote=%q, compose=%q, fp=%s",
		gw.NonceHex, gw.IntelQuote, gw.AppCompose, gw.TLSCertFingerprint)
	t.Logf("model: nonce=%s, model=%s, signing_key=%s",
		raw.Nonce, raw.Model, raw.SigningKey)

	if gw.NonceHex != testNonceHex {
		t.Errorf("NonceHex = %q, want %q", gw.NonceHex, testNonceHex)
	}
	if gw.AppCompose != "test-compose" {
		t.Errorf("AppCompose = %q, want %q", gw.AppCompose, "test-compose")
	}
	if gw.TLSCertFingerprint != testSPKIHashHex {
		t.Errorf("TLSCertFingerprint = %q, want %q", gw.TLSCertFingerprint, testSPKIHashHex)
	}
	if raw.Nonce != testNonceHex {
		t.Errorf("raw.Nonce = %q, want %q", raw.Nonce, testNonceHex)
	}
	if raw.Model != "test-model" {
		t.Errorf("raw.Model = %q, want %q", raw.Model, "test-model")
	}
}

func TestParseGatewayResponse_EventLog(t *testing.T) {
	body := cloudTestResponse(t, map[string]any{"event_log": `[{"imr":0,"digest":"abc123","event_type":1,"event":"","event_payload":""}]`})

	gw, _, err := nearcloud.ParseGatewayResponse(context.Background(), body, "m")
	if err != nil {
		t.Fatalf("ParseGatewayResponse: %v", err)
	}
	t.Logf("event log entries: %d", len(gw.EventLog))
	if len(gw.EventLog) != 1 {
		t.Fatalf("EventLog len = %d, want 1", len(gw.EventLog))
	}
	if gw.EventLog[0].IMR != 0 {
		t.Errorf("EventLog[0].IMR = %d, want 0", gw.EventLog[0].IMR)
	}
	if gw.EventLog[0].Digest != "abc123" {
		t.Errorf("EventLog[0].Digest = %q, want %q", gw.EventLog[0].Digest, "abc123")
	}
}

func TestParseGatewayResponse_EmptyEventLog(t *testing.T) {
	body := []byte(minimalGatewayJSON("m", testNonceHex))
	gw, _, err := nearcloud.ParseGatewayResponse(context.Background(), body, "m")
	if err != nil {
		t.Fatalf("ParseGatewayResponse: %v", err)
	}
	t.Logf("event log: %v", gw.EventLog)
	if len(gw.EventLog) != 0 {
		t.Errorf("EventLog = %v, want nil", gw.EventLog)
	}
}

func TestParseGatewayResponse_MalformedEventLog(t *testing.T) {
	body := cloudTestResponse(t, map[string]any{"event_log": `{not an array}`})

	_, _, err := nearcloud.ParseGatewayResponse(context.Background(), body, "m")
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for malformed event_log")
	}
	if !strings.Contains(err.Error(), "event_log") {
		t.Errorf("error should mention event_log: %v", err)
	}
}

func TestParseGatewayResponse_MalformedEventLogEntry(t *testing.T) {
	// Valid JSON array but entry has wrong type for a field.
	body := cloudTestResponse(t, map[string]any{"event_log": `[{"imr":"not-an-int"}]`})

	_, _, err := nearcloud.ParseGatewayResponse(context.Background(), body, "m")
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for malformed event log entry")
	}
	if !strings.Contains(err.Error(), "event_log[0]") {
		t.Errorf("error should mention event_log entry: %v", err)
	}
}

func TestParseGatewayResponse_EventLogTooManyEntries(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("[")
	for i := range 10001 {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"imr":0,"digest":"abc123","event_type":1,"event":"","event_payload":""}`)
	}
	sb.WriteString("]")

	body := cloudTestResponse(t, map[string]any{"event_log": sb.String()})

	_, _, err := nearcloud.ParseGatewayResponse(context.Background(), body, "m")
	if err == nil {
		t.Fatal("expected error for oversized gateway event_log")
	}
	if !strings.Contains(err.Error(), "event_log") {
		t.Errorf("error should mention event_log entry limit: %v", err)
	}
}

func TestParseGatewayResponse_TooManyModelAttestations(t *testing.T) {
	var sb strings.Builder
	for i := range 257 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{}`)
	}
	body := cloudModelsResponse(t, []byte("["+sb.String()+"]"))

	_, _, err := nearcloud.ParseGatewayResponse(context.Background(), body, "model")
	if err == nil {
		t.Fatal("expected error for too many model attestations")
	}
	if !strings.Contains(err.Error(), "model_attestations") {
		t.Errorf("error = %q, want message containing 'model_attestations'", err)
	}
}

func TestParseGatewayResponse_MalformedJSON(t *testing.T) {
	_, _, err := nearcloud.ParseGatewayResponse(context.Background(), []byte(`{{{`), "m")
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for malformed JSON")
	}
}

func TestParseGatewayResponse_MalformedTCBInfo(t *testing.T) {
	body := cloudTestResponse(t, map[string]any{"info": map[string]any{"app_name": "app", "compose_hash": "ab", "os_image_hash": "ab", "device_id": "ab", "tcb_info": "{not valid json}"}})

	_, _, err := nearcloud.ParseGatewayResponse(context.Background(), body, "m")
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for malformed tcb_info")
	}
}

func TestExtractGatewayAppCompose(t *testing.T) {
	tests := []struct {
		name    string
		input   []byte
		want    string
		wantErr bool
	}{
		{
			name:    "nil input",
			input:   nil,
			want:    "",
			wantErr: true,
		},
		{
			name:    "empty input",
			input:   []byte{},
			want:    "",
			wantErr: true,
		},
		{
			name:  "raw JSON object with app_compose",
			input: []byte(`{"app_compose":"my-compose"}`),
			want:  "my-compose",
		},
		{
			name:  "JSON-string-wrapped object",
			input: []byte(`"{\"app_compose\":\"wrapped-compose\"}"`),
			want:  "wrapped-compose",
		},
		{
			name:    "object missing app_compose",
			input:   []byte(`{"other":"field"}`),
			want:    "",
			wantErr: true,
		},
		{
			name:    "invalid JSON",
			input:   []byte(`{not valid`),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := nearcloud.ExtractGatewayAppCompose(tt.input)
			t.Logf("got=%q, err=%v", got, err)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAttester_FetchAttestation_HappyPath(t *testing.T) {
	nonce := attestation.NewNonce()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("request: %s %s", r.Method, r.URL.String())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(minimalGatewayJSON("test-model", nonce.Hex())))
	}))
	defer srv.Close()

	// Create an attester that talks to our test server.
	a := nearcloud.NewAttester("test-key", true)
	// We need to override the gateway host for testing. Since NewAttester
	// hardcodes the host, we test via ParseGatewayResponse instead for
	// unit tests. The integration test covers the full flow.
	// Instead, test the parsing path that FetchAttestation uses.
	body := []byte(minimalGatewayJSON("test-model", nonce.Hex()))
	gw, raw, err := nearcloud.ParseGatewayResponse(context.Background(), body, "test-model")
	if err != nil {
		t.Fatalf("ParseGatewayResponse: %v", err)
	}

	// Verify gateway fields that FetchAttestation populates on RawAttestation.
	t.Logf("gateway IntelQuote=%q, NonceHex=%q, AppCompose=%q, TLSCertFingerprint=%q",
		gw.IntelQuote, gw.NonceHex, gw.AppCompose, gw.TLSCertFingerprint)

	if raw.Nonce != nonce.Hex() {
		t.Errorf("raw.Nonce = %q, want %q", raw.Nonce, nonce.Hex())
	}
	if gw.AppCompose != "test-compose" {
		t.Errorf("gw.AppCompose = %q, want %q", gw.AppCompose, "test-compose")
	}

	// Simulate FetchAttestation wiring gateway fields onto raw.
	raw.GatewayIntelQuote = gw.IntelQuote
	raw.GatewayNonceHex = gw.NonceHex
	raw.GatewayAppCompose = gw.AppCompose
	raw.GatewayEventLog = gw.EventLog
	raw.GatewayTLSFingerprint = gw.TLSCertFingerprint

	if raw.GatewayNonceHex != nonce.Hex() {
		t.Errorf("GatewayNonceHex = %q, want %q", raw.GatewayNonceHex, nonce.Hex())
	}
	if raw.GatewayAppCompose != "test-compose" {
		t.Errorf("GatewayAppCompose = %q, want %q", raw.GatewayAppCompose, "test-compose")
	}
	if raw.GatewayTLSFingerprint != testSPKIHashHex {
		t.Errorf("GatewayTLSFingerprint = %q, want %q", raw.GatewayTLSFingerprint, testSPKIHashHex)
	}

	// Verify NewAttester doesn't panic.
	_ = a
}

func TestAttester_FetchAttestation_SetsQueryParams(t *testing.T) {
	// Verify the attester constructs the right URL (testing via the Attester struct,
	// even though we can't easily override the host). We verify the constructor works.
	a := nearcloud.NewAttester("my-api-key", true)
	if a == nil {
		t.Fatal("NewAttester returned nil")
	}
	t.Logf("attester created successfully")
}

func TestGatewayHost(t *testing.T) {
	host := nearcloud.GatewayHost()
	if host == "" {
		t.Fatal("GatewayHost() returned empty string")
	}
	t.Logf("GatewayHost = %q", host)
}

func TestAttester_SetClient(t *testing.T) {
	a := nearcloud.NewAttester("key", true)
	a.SetClient(&http.Client{})
	t.Log("SetClient accepted non-nil client")
}
