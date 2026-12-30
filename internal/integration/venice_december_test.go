package integration

import (
	"bytes"
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/verify"
)

const decemberEvidence = "testdata/venice_december/"

func decemberFixture(t *testing.T, format string) fixtureEnv {
	t.Helper()
	m, entries, err := capture.Load(decemberEvidence + format)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(m.NonceHex)
	if err != nil {
		t.Fatal("invalid recorded challenge")
	}
	return fixtureEnv{manifest: m, entries: entries, nonce: nonce}
}

// Each source is the public response for a distinct signed deployment.
// VerifyComposeManager checks each digest against the attested action log.
func glmSources(t *testing.T) []capture.RecordedEntry {
	t.Helper()
	f, err := os.Open("testdata/venice_glm_sources.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	const size = 4 << 20 // The expanded fixture contains about 3.3 MiB of source.
	data, err := io.ReadAll(io.LimitReader(reader, size+1))
	if err != nil || len(data) > size {
		t.Fatal("invalid GLM source archive")
	}
	var archive struct {
		Records []struct {
			URL  string `json:"url"`
			Body string `json:"body"`
		} `json:"records"`
	}
	if unknown, missing, err := jsonstrict.Unmarshal(data, &archive); err != nil || len(unknown)+len(missing) != 0 || len(archive.Records) != 56 {
		t.Fatal("incomplete GLM source archive")
	}
	entries := make([]capture.RecordedEntry, 0, len(archive.Records))
	for _, r := range archive.Records {
		entries = append(entries, capture.RecordedEntry{Method: http.MethodGet, URL: r.URL, Status: http.StatusOK, Body: []byte(r.Body)})
	}
	return entries
}

func TestVeniceDecemberReplay(t *testing.T) {
	for _, mode := range []string{"aci", "invalid-gpu", "dstack", "missing-source"} {
		t.Run(mode, func(t *testing.T) {
			format := "aci"
			if mode == "dstack" || mode == "missing-source" {
				format = "dstack"
			}
			env := decemberFixture(t, format)
			cfg, cp := loadVenicePolicy(t, extractBaseURL(t, env.entries), false, false)
			if format == "dstack" {
				// Exercise the historical December v1 dstack capture explicitly now
				// that default NEAR-backed Venice routes select near-v4.
				cp.Routes = []config.VeniceRoute{
					{Model: "e2ee-glm-5-3-flash", Upstream: "z-ai/glm-5.3-flash", Protocol: "v1", Format: attestation.FormatDstack},
				}
			}
			if mode == "dstack" {
				env.entries = append(env.entries, glmSources(t)...)
			}
			if mode == "invalid-gpu" {
				var payload struct {
					Value json.RawMessage `json:"nvidia_payload"`
				}
				body := env.entries[0].Body
				if _, _, err := jsonstrict.Unmarshal(body, &payload); err != nil || len(payload.Value) == 0 {
					t.Fatal("missing GPU payload")
				}
				env.entries = slices.DeleteFunc(env.entries, func(entry capture.RecordedEntry) bool {
					return strings.HasPrefix(entry.URL, "https://nras.attestation.nvidia.com/")
				})
				env.entries[0].Body = bytes.Replace(body, payload.Value, []byte(`"AAAA"`), 1)
			}
			client := &http.Client{Transport: capture.NewReplayTransport(env.entries)}
			opts := &verify.Options{
				Config: cfg, Provider: cp, ProviderName: cp.Name, ModelName: env.manifest.Model,
				Client: client, MetadataClient: client, Nonce: env.nonce, VerificationTime: fixtureVerificationTime(&env),
			}
			positive := mode == "aci" || mode == "dstack"
			if positive {
				opts.CapturedE2EE = fixtureE2EEResult(env.manifest.E2EE)
			}
			report, err := verify.Run(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			assertMustPass(t, report, []string{"response_schema", "nonce_match"})
			if mode == "missing-source" {
				if blocked := report.BlockedFactors(); len(blocked) != 1 || blocked[0].Name != attestation.FactorCMActions {
					t.Fatal("missing deployment sources must block actions only")
				}
				return
			}
			assertNoEnforcedFailures(t, report)
			if positive {
				assertMustPass(t, report, []string{"e2ee_usable"})
			}
			if format == "dstack" {
				if f := findFactor(t, report, "aci_keyset_binding"); f.Status != attestation.NotApplicable {
					t.Fatal("keyset binding applied to dstack")
				}
				if report.AllowedFailed != 4 {
					t.Errorf("dstack allowed failures = %d, want 4", report.AllowedFailed)
				}
				assertMustPass(t, report, []string{"tee_boot_config", "tee_reportdata_binding", "compose_manager_quote", "compose_manager_tcb", "compose_manager_actions"})
				return
			}
			assertMustPass(t, report, []string{"gateway_tee_reportdata_binding", "aci_key_custody", "gateway_tee_tcb_current", "gateway_tee_tcb_not_revoked", "nvidia_payload_present"})
			for _, name := range []string{"aci_keyset_binding", "aci_session_verified", "aci_session_host_attested", "tee_quote_present", "tee_reportdata_binding", "cpu_gpu_chain", "build_transparency_log"} {
				if f := findFactor(t, report, name); f.Status != attestation.Fail || f.Enforced {
					t.Errorf("missing allowed failure for %s", name)
				}
			}
			wantResponse := attestation.Skip
			if positive {
				wantResponse = attestation.Fail
			}
			for _, name := range []string{"aci_receipt_verified", "aci_request_transformation_verified"} {
				if f := findFactor(t, report, name); f.Enforced || f.Status != wantResponse {
					t.Errorf("%s = %v enforced %v, want %v allowed", name, f.Status, f.Enforced, wantResponse)
				}
			}
			if mode == "invalid-gpu" {
				for _, name := range []string{"nvidia_signature", "nvidia_claims", "nvidia_nonce_client_bound"} {
					if f := findFactor(t, report, name); f.Status != attestation.Fail || f.Enforced {
						t.Errorf("%s status=%v enforced=%v", name, f.Status, f.Enforced)
					}
				}
				return
			}
			if report.AllowedFailed != 21 {
				t.Errorf("ACI allowed failures = %d, want 21", report.AllowedFailed)
			}
			assertMustPass(t, report, []string{"nvidia_signature", "nvidia_claims", "nvidia_nonce_client_bound", "nvidia_nras_verified"})
		})
	}
}

func parseVeniceFixtureACI(t *testing.T, body []byte) *attestation.RawAttestation {
	t.Helper()
	var meta struct {
		Model    string `json:"model"`
		Upstream string `json:"upstream_model"`
		Nonce    string `json:"nonce"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &meta); err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(meta.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	route := config.VeniceRoute{Model: meta.Model, Upstream: meta.Upstream, Protocol: "v1", Format: attestation.FormatACI1}
	raw, err := venice.ParseAttestationResponse(t.Context(), body, route, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVeniceDecemberEpoch(t *testing.T) {
	env := decemberFixture(t, "aci")
	first := parseVeniceFixtureACI(t, env.entries[0].Body)
	for _, id := range []string{"e2ee-gemma-4-26b-a4b-uncensored-p", "e2ee-glm-5-3-p", "e2ee-kimi-k3-1-pro-p", "e2ee-qwen3-vl-30b-a3b-p"} {
		data, err := os.ReadFile(decemberEvidence + "survey/" + id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var sample struct {
			Body json.RawMessage `json:"body"`
		}
		if _, _, err := jsonstrict.Unmarshal(data, &sample); err != nil {
			t.Fatal("invalid survey")
		}
		raw := parseVeniceFixtureACI(t, sample.Body)
		if raw.Model != id || raw.NvidiaPayload == "" {
			t.Fatal("missing expected survey evidence")
		}
		compareVeniceGateway(t, first, raw, 1799951798)
	}
}

func compareVeniceGateway(t *testing.T, a, b *attestation.RawAttestation, expiry int64) {
	t.Helper()
	if a.Model == b.Model || a.ACIKeysetNotAfter != expiry || b.ACIKeysetNotAfter != expiry {
		t.Fatal("expected distinct models within one recorded epoch")
	}
	for _, pair := range [][2]string{{a.ACIWorkloadKeysetDigest, b.ACIWorkloadKeysetDigest}, {a.SigningKey, b.SigningKey}, {a.ACIDownstreamTLSSPKI, b.ACIDownstreamTLSSPKI}} {
		if pair[0] == "" || subtle.ConstantTimeCompare([]byte(pair[0]), []byte(pair[1])) != 1 {
			t.Error("unexpected gateway identity within one epoch")
		}
	}
	if a.ACIDownstreamTLSDomain == "" || a.ACIDownstreamTLSDomain != b.ACIDownstreamTLSDomain || a.GatewayAppCompose == "" || a.GatewayAppCompose != b.GatewayAppCompose {
		t.Error("unexpected gateway configuration")
	}
	if a.NvidiaPayload != "" && subtle.ConstantTimeCompare([]byte(a.NvidiaPayload), []byte(b.NvidiaPayload)) == 1 {
		t.Error("unexpected identical GPU evidence")
	}
}
