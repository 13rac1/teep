package venice

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider/nearparse"
)

// Public attestation from api.venice.ai on 2026-12-25. No inference or credentials.
func relayFixture(t *testing.T) []byte {
	t.Helper()
	file, err := os.Open("testdata/near-v4.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	body, err := io.ReadAll(io.LimitReader(reader, nearparse.MaxGatewayBytes+1))
	if err != nil || len(body) > nearparse.MaxGatewayBytes {
		t.Fatal("invalid fixture")
	}
	return body
}

func TestNearV4Relay(t *testing.T) {
	body := relayFixture(t)
	route := config.VeniceRoute{Model: "e2ee-qwen3-8-27b", Upstream: "Qwen/Qwen3.8-27B", Protocol: "near-v4", Format: attestation.FormatNear}
	nonce, err := attestation.ParseNonce("99c3085f961f58202a21a18ae0b6fa5648ad2bf3d8caae8b13e9cc7bb0acf4e9")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := parseV4(body, route, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw.Replicas) != 1 || raw.ModelInstanceID == "" || raw.ModelInstanceID == raw.Replicas[0].ModelInstanceID {
		t.Fatal("missing distinct instances")
	}
	for _, r := range []*attestation.RawAttestation{raw, raw.Replicas[0]} {
		if r.Model != route.Model || r.BackendFormat != attestation.FormatNear || r.TransportTLSFingerprint != "" || len(r.ComposeManagerAttestation) == 0 {
			t.Fatal("wrong verification inputs")
		}
		for gateway, quote := range map[bool]string{true: r.GatewayIntelQuote, false: r.IntelQuote} {
			q := attestation.VerifyTDXQuoteOffline(t.Context(), quote, time.Date(2026, 12, 25, 22, 44, 16, 0, time.UTC))
			if q.ParseErr != nil || q.SignatureErr != nil || q.CertChainErr != nil {
				t.Fatal("invalid fixture quote")
			}
			v := NearVerifier{Gateway: gateway}
			if _, err := v.VerifyReportData(q.ReportData, r, nonce); err != nil {
				t.Fatal(err)
			}
			for _, index := range []int{0, 32} {
				bad := q.ReportData
				bad[index] ^= 1
				if _, err := v.VerifyReportData(bad, r, nonce); err == nil {
					t.Fatal("accepted changed REPORTDATA")
				}
			}
		}
	}
	changed := bytes.ReplaceAll(body, []byte(`"protocol":"near-v4"`), []byte(`"protocol":"v1"`))
	changed = bytes.Replace(changed, []byte(`"protocol":"v1"`), []byte(`"protocol":"near-v4"`), 1)
	if _, err := parseV4(changed, route, nonce); err == nil {
		t.Error("accepted conflicting protocol in server metadata")
	}
	for _, quote := range []string{raw.GatewayIntelQuote, raw.Replicas[0].IntelQuote} {
		bad := bytes.Replace(body, []byte(quote), nil, 1)
		if _, err := parseV4(bad, route, nonce); err == nil {
			t.Error("accepted empty quote")
		}
	}
	checkRepeatedVM(t, body, route, nonce, raw)
	for _, old := range []string{"near-v4", route.Model, route.Upstream, "ed25519", "intel_quote", "model_attestations", "candidates_verified", "gateway_attestation", "compose_manager_attestation"} {
		bad := bytes.Replace(body, []byte(old), []byte("changed"), 1)
		if _, err := parseV4(bad, route, nonce); err == nil {
			t.Errorf("accepted change to %s", old)
		}
	}
	if _, err := parseV4(body, route, attestation.NewNonce()); err == nil {
		t.Error("accepted stale evidence")
	}
	for _, badRoute := range []config.VeniceRoute{
		{Model: "", Upstream: route.Upstream, Protocol: route.Protocol, Format: route.Format},
		{Model: route.Model, Upstream: "", Protocol: route.Protocol, Format: route.Format},
	} {
		if _, err := parseV4(body, badRoute, nonce); err == nil {
			t.Errorf("accepted incomplete route %+v", badRoute)
		}
	}
}

func TestRelayMetadataProtocol(t *testing.T) {
	for _, tc := range []struct {
		name   string
		data   string
		reject bool
	}{
		{"valid minimal", `{"protocol":"near-v4"}`, false},
		{"valid with advisory claims", `{"protocol":"near-v4","verified":true,"limitations":["example"]}`, false},
		{"wrong protocol", `{"protocol":"v1"}`, true},
		{"missing protocol", `{"verified":true}`, true},
		{"duplicate protocol", `{"protocol":"v1","protocol":"near-v4"}`, true},
		{"duplicate nested field", `{"protocol":"near-v4","nested":{"a":1,"a":2}}`, true},
		{"malformed json", `{"protocol":"near-v4"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m relayMetadata
			if err := m.UnmarshalJSON([]byte(tc.data)); (err != nil) != tc.reject {
				t.Fatalf("reject = %t, error = %v", tc.reject, err)
			}
		})
	}
}

func TestRelayAuxiliaryEvidence(t *testing.T) {
	body := relayFixture(t)
	var sample struct {
		Models []struct {
			Aux struct {
				Config string `json:"key_config"`
			} `json:"ohttp_attestation"`
		} `json:"model_attestations"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &sample); err != nil || len(sample.Models) != 2 {
		t.Fatal("invalid sample")
	}
	aux := sample.Models[1].Aux
	route := config.VeniceRoute{Model: "e2ee-qwen3-8-27b", Upstream: "Qwen/Qwen3.8-27B", Protocol: "near-v4", Format: attestation.FormatNear}
	nonce, err := attestation.ParseNonce("99c3085f961f58202a21a18ae0b6fa5648ad2bf3d8caae8b13e9cc7bb0acf4e9")
	if err != nil {
		t.Fatal(err)
	}
	flat := []byte(`,"ohttp_key_config":"` + aux.Config + `"`)
	if bytes.Count(body, flat) != 3 {
		t.Fatal("expected all three flat copies")
	}
	// Optional auxiliary OHTTP fields may be omitted or null without failing attestation.
	omitted := bytes.ReplaceAll(body, flat, nil)
	if _, err := parseV4(omitted, route, nonce); err != nil {
		t.Fatalf("rejected omitted auxiliary key configuration: %v", err)
	}
	nullable := bytes.ReplaceAll(body, flat, []byte(`,"ohttp_key_config":null`))
	if _, err := parseV4(nullable, route, nonce); err != nil {
		t.Fatalf("rejected nullable auxiliary copies: %v", err)
	}
	// Strict JSON type validation still rejects malformed OHTTP values.
	badType := bytes.ReplaceAll(body, flat, []byte(`,"ohttp_key_config":7`))
	if raw, err := parseV4(badType, route, nonce); err == nil || raw != nil {
		t.Error("accepted non-string ohttp_key_config")
	}
}

func checkRepeatedVM(t *testing.T, body []byte, route config.VeniceRoute, nonce attestation.Nonce, raw *attestation.RawAttestation) {
	t.Helper()
	duplicate := bytes.ReplaceAll(body, []byte(raw.Replicas[0].ModelInstanceID), []byte(raw.ModelInstanceID))
	// Exercise selection only. The changed event no longer matches its original quote.
	repeated, err := parseV4(duplicate, route, nonce)
	if err != nil || len(repeated.Replicas) != 1 || repeated.ModelInstanceID != repeated.Replicas[0].ModelInstanceID || !sameText(repeated.IntelQuote, raw.IntelQuote) || !sameText(repeated.Replicas[0].IntelQuote, raw.Replicas[0].IntelQuote) {
		t.Fatal("did not retain both reports for one VM")
	}
}
