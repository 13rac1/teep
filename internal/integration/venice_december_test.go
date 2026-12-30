package integration

import (
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"os"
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
	for _, mode := range []string{"dstack", "missing-source"} {
		t.Run(mode, func(t *testing.T) {
			env := decemberFixture(t, "dstack")
			cfg, cp := loadVenicePolicy(t, extractBaseURL(t, env.entries), false, false)
			// Exercise the historical December v1 dstack capture explicitly now
			// that default NEAR-backed Venice routes select near-v4.
			cp.Routes = []config.VeniceRoute{
				{Model: "e2ee-glm-5-3-flash", Upstream: "z-ai/glm-5.3-flash", Protocol: "v1", Format: attestation.FormatDstack},
			}
			if mode == "dstack" {
				env.entries = append(env.entries, glmSources(t)...)
			}
			client := &http.Client{Transport: capture.NewReplayTransport(env.entries)}
			opts := &verify.Options{
				Config: cfg, Provider: cp, ProviderName: cp.Name, ModelName: env.manifest.Model,
				Client: client, MetadataClient: client, Nonce: env.nonce, VerificationTime: fixtureVerificationTime(&env),
			}
			if mode == "dstack" {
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
			assertMustPass(t, report, []string{"e2ee_usable"})
			if f := findFactor(t, report, "aci_keyset_binding"); f.Status != attestation.NotApplicable {
				t.Fatal("keyset binding applied to dstack")
			}
			if report.AllowedFailed != 4 {
				t.Errorf("dstack allowed failures = %d, want 4", report.AllowedFailed)
			}
			assertMustPass(t, report, []string{"tee_boot_config", "tee_reportdata_binding", "compose_manager_quote", "compose_manager_tcb", "compose_manager_actions"})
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
	models := []string{
		"e2ee-gemma-4-26b-a4b-uncensored-p",
		"e2ee-glm-5-3-p",
		"e2ee-kimi-k3-1-pro-p",
		"e2ee-qwen3-vl-30b-a3b-p",
	}
	var first *attestation.RawAttestation
	for _, id := range models {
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
		if first == nil {
			first = raw
			continue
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
