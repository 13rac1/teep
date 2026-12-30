package nearcloud_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/nearcloud"
)

// instanceEntry is one model_attestations entry of the instance id; the
// fields that the instances of one model share have the values of the
// gateway response of 2026-11-13.
type instanceEntry struct {
	model, instanceID, signingKey, ohttpKeyConfig string
	// eventID is the payload of the RTMR3 instance-id event; empty means
	// instanceID, and "-" means no event.
	eventID string
}

// instanceIDEvent is the dstack runtime event that carries the instance id.
func instanceIDEvent(id string) map[string]any {
	return map[string]any{"imr": 3, "event_type": 0x08000001, "digest": "", "event": "instance-id", "event_payload": id}
}

const (
	glmKey   = "5a0210f2442c79355784f9de021985429561da5bacc3a4424b01ac52b7e0caff"
	glmOHTTP = "010020da8c5a2429c23ca13bc29fbbcf6f665bfc43fb7190b4141aeac79ebcae746d14"
	dsKey    = "236f5a6b91dd47dc"
	dsAblKey = "88fbc43bdd80a7cc"
)

func instanceEntries(t *testing.T, entries ...instanceEntry) json.RawMessage {
	t.Helper()
	base := cloudFixture(t)["model_attestations"].([]any)[0].(map[string]any)
	out := make([]any, 0, len(entries))
	for _, e := range entries {
		entry := maps.Clone(base)
		info := maps.Clone(base["info"].(map[string]any))
		info["instance_id"] = e.instanceID
		entry["info"] = info
		entry["model_name"] = e.model
		entry["signing_algo"] = "ed25519"
		entry["signing_public_key"] = e.signingKey
		entry["signing_address"] = e.signingKey
		switch e.ohttpKeyConfig {
		case "":
		case "null":
			entry["ohttp_key_config"] = nil
		case "number":
			entry["ohttp_key_config"] = 7
		default:
			entry["ohttp_key_config"] = e.ohttpKeyConfig
		}
		switch e.eventID {
		case "-":
			entry["event_log"] = []any{}
		case "":
			entry["event_log"] = []any{instanceIDEvent(e.instanceID)}
		default:
			entry["event_log"] = []any{instanceIDEvent(e.eventID)}
		}
		out = append(out, entry)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The gateway response of 2026-11-13 lists several instances of one model:
// three of z-ai/glm-5.3-flash, two of each DeepSeek model, with the
// abliterated model on the same instances under another key. Teep returns
// every instance of the requested model for verification.
func TestCloudModelInstances(t *testing.T) {
	const glm, ds, abl = "z-ai/glm-5.3-flash", "deepseek-ai/DeepSeek-V4.1-Flash-1017", "deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated"
	glmEntries := []instanceEntry{
		{glm, "19aea1693533dc2d529db03e3f725f20bde8d66d", glmKey, glmOHTTP, ""},
		{glm, "a8a25faab3ef437d2da809382e05e59e3c55a0f5", glmKey, glmOHTTP, ""},
		{glm, "cc796618bcd5a6b22907d8de7ac414a968d6a1aa", glmKey, glmOHTTP, ""},
	}
	dsEntries := []instanceEntry{
		{ds, "7bb9af0ac5b0e22dde3903218f58e56f743164a1", dsKey, "0100200a", ""},
		{ds, "fccd496ae28c19105777793efa98fbbd726219cc", dsKey, "0100200a", ""},
		{abl, "7bb9af0ac5b0e22dde3903218f58e56f743164a1", dsAblKey, "0100200e", ""},
		{abl, "fccd496ae28c19105777793efa98fbbd726219cc", dsAblKey, "0100200e", ""},
	}
	for _, tc := range []struct {
		name, requested string
		entries         []instanceEntry
		wantKey         string
	}{
		{"three instances", glm, glmEntries, glmKey},
		{"two proxies on each of two VMs", glm, []instanceEntry{glmEntries[0], glmEntries[0], glmEntries[1], glmEntries[1], glmEntries[2]}, glmKey},
		{"case variants of one VM", glm, []instanceEntry{glmEntries[0], {glm, strings.ToUpper(glmEntries[0].instanceID), glmKey, glmOHTTP, glmEntries[0].instanceID}}, glmKey},
		{"two instances among another model", ds, dsEntries, dsKey},
		{"two instances of the longer name", abl, dsEntries, dsAblKey},
		{"OHTTP key null on every instance", glm, []instanceEntry{
			{glm, "19aea1693533dc2d529db03e3f725f20bde8d66d", glmKey, "null", ""},
			{glm, "a8a25faab3ef437d2da809382e05e59e3c55a0f5", glmKey, "", ""},
		}, glmKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, raw, err := nearcloud.ParseGatewayResponse(t.Context(), cloudModelsResponse(t, instanceEntries(t, tc.entries...)), tc.requested)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, e := range tc.entries {
				if e.model == tc.requested {
					want = append(want, e.instanceID)
				}
			}
			got := []string{raw.ModelInstanceID}
			for _, replica := range raw.Replicas {
				if replica.Model != tc.requested || replica.SigningKey != tc.wantKey {
					t.Errorf("replica %s: model %q key %q", replica.ModelInstanceID, replica.Model, replica.SigningKey)
				}
				got = append(got, replica.ModelInstanceID)
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("instances = %v, want %v", got, want)
			}
		})
	}
}

// Every entry counts toward the limit and must agree on the keys,
// including entries with the same instance ID.
func TestCloudModelInstancesRefused(t *testing.T) {
	const m = "z-ai/glm-5.3-flash"
	a, b := "19aea1693533dc2d529db03e3f725f20bde8d66d", "a8a25faab3ef437d2da809382e05e59e3c55a0f5"
	many := make([]instanceEntry, 9)
	for i := range many {
		many[i] = instanceEntry{m, strings.Repeat(string(rune('a'+i)), 40), glmKey, glmOHTTP, ""}
	}
	for _, tc := range []struct {
		name    string
		entries []instanceEntry
		want    string
	}{
		{"no instance id", []instanceEntry{{m, "", glmKey, glmOHTTP, "-"}, {m, b, glmKey, glmOHTTP, ""}}, "hex of 1 to 32 bytes"},
		{"same ID different signing key", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, a, dsKey, glmOHTTP, ""}}, "different signing keys"},
		{"same ID different OHTTP key", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, a, glmKey, "0100200e", ""}}, "different OHTTP key"},
		{"same ID different event", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, a, glmKey, glmOHTTP, b}}, "differs from the instance-id event"},
		{"different signing key", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, b, dsKey, glmOHTTP, ""}}, "different signing keys"},
		{"different OHTTP key", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, b, glmKey, "0100200e", ""}}, "different OHTTP key"},
		{"OHTTP key on one instance", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, b, glmKey, "null", ""}}, "different OHTTP key"},
		{"more than eight instances", many, "more than 8"},
		{"nine reports from one VM", slices.Repeat(many[:1], 9), "more than 8"},
		{"refused entries of another model", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {"other", a, glmKey, "", ""}, {"other", a, glmKey, "", b}}, "differs from the instance-id event"},
		{"instance id not hex", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, "a8a2\u001b[31m", glmKey, glmOHTTP, "-"}}, "hex of 1 to 32 bytes"},
		{"instance id too long", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, strings.Repeat("ab", 33), glmKey, glmOHTTP, ""}}, "hex of 1 to 32 bytes"},
		{"no instance-id event", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, b, glmKey, glmOHTTP, "-"}}, "no instance-id event"},
		{"instance-id event of another instance", []instanceEntry{{m, a, glmKey, glmOHTTP, ""}, {m, b, glmKey, glmOHTTP, a}}, "differs from the instance-id event"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := nearcloud.ParseGatewayResponse(t.Context(), cloudModelsResponse(t, instanceEntries(t, tc.entries...)), m)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCloudModelRejectsNonstringOHTTPKeyConfig(t *testing.T) {
	const model = "z-ai/glm-5.3-flash"
	entries := instanceEntries(t, instanceEntry{model: model, signingKey: glmKey, ohttpKeyConfig: "number"})
	_, _, err := nearcloud.ParseGatewayResponse(t.Context(), cloudModelsResponse(t, entries), model)
	if err == nil || !strings.Contains(err.Error(), "ohttp_key_config") {
		t.Fatalf("expected an error for numeric ohttp_key_config, got %v", err)
	}
}

func TestCloudModelAuxiliaryFields(t *testing.T) {
	const m = "z-ai/glm-5.3-flash"
	makeResp := func(extraCompose, extraOHTTP map[string]any) []byte {
		t.Helper()
		base := maps.Clone(cloudFixture(t)["model_attestations"].([]any)[0].(map[string]any))
		base["model_name"] = m
		cma := map[string]any{
			"actions":      []any{},
			"actions_hash": "hash",
			"nonce":        "abcd",
			"nonce_source": "client",
			"quote":        "quote",
			"event_log":    "[]",
			"report_data":  "data",
			"vm_config":    "{}",
		}
		maps.Copy(cma, extraCompose)
		ohttp := map[string]any{
			"signing_algo": "ed25519",
			"signing_key":  "abcd",
			"key_config":   glmOHTTP,
			"signature":    "sig",
		}
		maps.Copy(ohttp, extraOHTTP)
		base["compose_manager_attestation"] = cma
		base["ohttp_attestation"] = ohttp
		base["ohttp_key_config"] = glmOHTTP
		entries, err := json.Marshal([]any{base})
		if err != nil {
			t.Fatal(err)
		}
		return cloudModelsResponse(t, entries)
	}

	_, raw, err := nearcloud.ParseGatewayResponse(t.Context(), makeResp(nil, nil), m)
	if err != nil {
		t.Fatalf("ParseGatewayResponse with known auxiliary fields: %v", err)
	}
	if len(raw.UnknownFields) != 0 {
		t.Fatalf("UnknownFields = %v, want empty", raw.UnknownFields)
	}

	_, rawWithUnknown, err := nearcloud.ParseGatewayResponse(
		t.Context(),
		makeResp(map[string]any{"extra_cma": true}, map[string]any{"extra_ohttp": true}),
		m,
	)
	if err != nil {
		t.Fatalf("ParseGatewayResponse with unknown nested auxiliary fields: %v", err)
	}
	joined := strings.Join(rawWithUnknown.UnknownFields, ",")
	for _, want := range []string{
		"nearcloud.model_attestations[0].compose_manager_attestation.extra_cma",
		"nearcloud.model_attestations[0].ohttp_attestation.extra_ohttp",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("UnknownFields = %v, want %q", rawWithUnknown.UnknownFields, want)
		}
	}

	// The compose-manager factors decode the member as served: the known
	// member reaches its quote, and the unknown one fails before it.
	if r := verifyComposeManagerBytes(t, raw); r.Err != nil {
		t.Fatalf("known member: %v", r.Err)
	}
	if r := verifyComposeManagerBytes(t, rawWithUnknown); r.Err == nil || !strings.Contains(r.Err.Error(), "extra_cma") {
		t.Fatalf("unknown member: err = %v, want extra_cma", r.Err)
	}
}

// verifyComposeManagerBytes verifies the compose-manager member that raw
// carries, with a quote verifier that refuses every quote.
func verifyComposeManagerBytes(t *testing.T, raw *attestation.RawAttestation) *attestation.ComposeManagerResult {
	t.Helper()
	if len(raw.ComposeManagerAttestation) == 0 {
		t.Fatal("parser did not carry compose_manager_attestation")
	}
	noQuote := func(context.Context, string) *attestation.TDXVerifyResult {
		return &attestation.TDXVerifyResult{ParseErr: errors.New("no quote")}
	}
	return attestation.VerifyComposeManager(t.Context(), raw, nil, nil, nil, attestation.Nonce{}, noQuote, attestation.NewComposeSources(nil, true))
}
