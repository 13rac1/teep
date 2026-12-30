package aci_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/e2ee/aciv2test"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/nanogpt"
	"github.com/13rac1/teep/internal/provider/phalacloud"
)

const e2eeTestBody = `{"model":"TEE/m","stream":false,"messages":[` +
	`{"role":"system","content":"be brief"},` +
	`{"role":"user","content":[ {"type":"text","text":"hi"} ]},` +
	`{"role":"assistant","name":"bot","content":null}]}`

// A request that the production encryptor and preparer build decrypts at an
// independent gateway implementation under each field path, and the
// gateway's encrypted stream decrypts in the relay.
func TestE2EERoundTrip(t *testing.T) {
	for _, prov := range []*provider.Provider{
		{Name: "phalacloud", Preparer: phalacloud.NewPreparer("k")},
		{Name: "nanogpt", Preparer: nanogpt.NewPreparer("k")},
	} {
		t.Run(prov.Name, func(t *testing.T) {
			gw := aciv2test.New(t)
			raw := &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: gw.PubKeyHex()}
			result, err := aci.NewE2EE().EncryptRequest([]byte(e2eeTestBody), raw, e2ee.EndpointChat)
			if err != nil {
				t.Fatalf("EncryptRequest: %v", err)
			}
			session, ok := result.Session.(*e2ee.ACIv2Session)
			if !ok {
				t.Fatalf("session = %T", result.Session)
			}
			defer session.Zero()

			req := httptest.NewRequest(http.MethodPost, "https://example.com/v1/chat/completions", http.NoBody)
			if err := provider.PrepareInferenceHeaders(req, prov, session, nil, true, "/v1/chat/completions", provider.PreparationData{}); err != nil {
				t.Fatal(err)
			}
			if req.Header.Get("Authorization") != "Bearer k" {
				t.Errorf("Authorization = %q", req.Header.Get("Authorization"))
			}
			r := gw.ReadRequest(req.Header, result.Body)

			var body struct {
				Model    string                       `json:"model"`
				Stream   bool                         `json:"stream"`
				Messages []map[string]json.RawMessage `json:"messages"`
			}
			if err := json.Unmarshal(result.Body, &body); err != nil {
				t.Fatal(err)
			}
			if body.Model != "TEE/m" || !body.Stream {
				t.Errorf("model=%q stream=%v, want the clear model and stream=true", body.Model, body.Stream)
			}
			want := map[int]string{0: "be brief", 1: `[{"type":"text","text":"hi"}]`}
			for i, plaintext := range want {
				var ct string
				if err := json.Unmarshal(body.Messages[i]["content"], &ct); err != nil {
					t.Fatalf("messages.%d.content: %v", i, err)
				}
				got, err := gw.DecryptRequestField(r, fmt.Sprintf("messages.%d.content", i), ct)
				if err != nil || got != plaintext {
					t.Errorf("messages.%d.content = %q, %v; want %q", i, got, err, plaintext)
				}
				if _, err := gw.DecryptRequestField(r, "messages.9.content", ct); err == nil {
					t.Errorf("messages.%d.content decrypted under another field path", i)
				}
			}
			if string(body.Messages[2]["content"]) != "null" || string(body.Messages[2]["name"]) != `"bot"` {
				t.Errorf("message without content changed: %s", body.Messages[2]["content"])
			}

			w := httptest.NewRecorder()
			stream := gw.Stream(r, "chatcmpl-1", []string{"Hel", "lo"}, true)
			if _, err := e2ee.RelayStream(context.Background(), w, strings.NewReader(stream), session, e2ee.EndpointChat); err != nil {
				t.Fatalf("RelayStream: %v", err)
			}
			if !strings.Contains(w.Body.String(), `"content":"Hel"`) || session.DecryptedFields() != 2 {
				t.Errorf("relayed %q, %d fields", w.Body.String(), session.DecryptedFields())
			}
		})
	}
}

// A response field encrypted under another request's context does not
// decrypt: the AAD binds the request nonce, timestamp and model.
func TestE2EEResponseOfAnotherRequestFails(t *testing.T) {
	gw := aciv2test.New(t)
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: gw.PubKeyHex()}
	result, err := aci.NewE2EE().EncryptRequest([]byte(e2eeTestBody), raw, e2ee.EndpointChat)
	if err != nil {
		t.Fatal(err)
	}
	session := result.Session.(*e2ee.ACIv2Session)
	defer session.Zero()
	h := http.Header{}
	for k, v := range session.Headers() {
		h.Set(k, v)
	}
	r := gw.ReadRequest(h, result.Body)
	for _, tc := range []struct {
		name   string
		change func(*aciv2test.Request)
	}{
		{"other nonce", func(r *aciv2test.Request) { r.Nonce = strings.Repeat("ab", 32) }},
		{"other timestamp", func(r *aciv2test.Request) { r.Timestamp++ }},
		{"other model", func(r *aciv2test.Request) { r.Model = "TEE/other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := r
			tc.change(&other)
			stream := gw.Stream(other, "id", []string{"x"}, true)
			if _, err := e2ee.RelayStream(context.Background(), httptest.NewRecorder(), strings.NewReader(stream), session, e2ee.EndpointChat); err == nil {
				t.Fatal("field decrypted under another request context")
			}
		})
	}
}

// A request that carries free text in a field E2EE v2 cannot encrypt is
// refused before anything is sent, and the error names the field. Short
// identifiers and empty values pass.
func TestE2EERefusesUnencryptedFreeText(t *testing.T) {
	gw := aciv2test.New(t)
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: gw.PubKeyHex()}
	const user = `{"role":"user","content":"hi"}`
	for _, tc := range []struct {
		field string
		body  string
	}{
		{"messages.1.reasoning", `{"model":"m","messages":[` + user + `,{"role":"assistant","content":"x","reasoning":"private-reasoning"}]}`},
		{"messages.1.reasoning_content", `{"model":"m","messages":[` + user + `,{"role":"assistant","content":"x","reasoning_content":"private-reasoning"}]}`},
		{"messages.1.tool_calls", `{"model":"m","messages":[` + user + `,{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{\"q\":\"secret\"}"}}]}]}`},
		{"messages.1.function_call", `{"model":"m","messages":[` + user + `,{"role":"assistant","content":null,"function_call":{"name":"f","arguments":"{}"}}]}`},
		{"messages.1.refusal", `{"model":"m","messages":[` + user + `,{"role":"assistant","content":"x","refusal":"no"}]}`},
		{"messages.1.audio", `{"model":"m","messages":[` + user + `,{"role":"assistant","content":"x","audio":{"id":"a1"}}]}`},
		{"prediction", `{"model":"m","messages":[` + user + `],"prediction":{"type":"content","content":"draft"}}`},
		{"tools", `{"model":"m","messages":[` + user + `],"tools":[{"type":"function","function":{"name":"f","description":"d"}}]}`},
		{"functions", `{"model":"m","messages":[` + user + `],"functions":[{"name":"f","description":"d","parameters":{}}]}`},
		{"response_format.json_schema", `{"model":"m","messages":[` + user + `],"response_format":{"type":"json_schema","json_schema":{"name":"s","schema":{}}}}`},
	} {
		t.Run(tc.field, func(t *testing.T) {
			result, err := aci.NewE2EE().EncryptRequest([]byte(tc.body), raw, e2ee.EndpointChat)
			if err == nil {
				result.Session.Zero()
				t.Fatal("EncryptRequest succeeded")
			}
			if result.Body != nil || result.BodyReader != nil || result.Session != nil || strings.Contains(err.Error(), "private-reasoning") {
				t.Fatal("refused request returned wire data, a session or private reasoning")
			}
			if !strings.Contains(err.Error(), tc.field+" holds free text") || !strings.Contains(err.Error(), "defines no field path") {
				t.Fatalf("err = %v, want it to name %s", err, tc.field)
			}
		})
	}
	pass := `{"model":"m","stop":["END"],"tools":[],"functions":[],"prediction":null,"response_format":{"type":"json_object"},"tool_choice":"auto","function_call":{"name":"f"},` +
		`"messages":[{"role":"user","name":"alice","content":"hi"},{"role":"assistant","content":"x","reasoning":"","reasoning_content":null,"tool_calls":[],"refusal":null}]}`
	result, err := aci.NewE2EE().EncryptRequest([]byte(pass), raw, e2ee.EndpointChat)
	if err != nil {
		t.Fatalf("identifiers and empty values: %v", err)
	}
	result.Session.Zero()
}

func TestE2EERejectsRequest(t *testing.T) {
	gw := aciv2test.New(t)
	aciRaw := &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: gw.PubKeyHex()}
	for _, tc := range []struct {
		name     string
		body     string
		raw      *attestation.RawAttestation
		endpoint e2ee.EndpointType
	}{
		{"embeddings", e2eeTestBody, aciRaw, e2ee.EndpointEmbeddings},
		{"dstack format", e2eeTestBody, &attestation.RawAttestation{BackendFormat: attestation.FormatDstack, SigningKey: gw.PubKeyHex()}, e2ee.EndpointChat},
		{"unknown format", e2eeTestBody, &attestation.RawAttestation{SigningKey: gw.PubKeyHex()}, e2ee.EndpointChat},
		{"bad key", e2eeTestBody, &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: "04ab"}, e2ee.EndpointChat},
		{"no model", `{"messages":[{"role":"user","content":"x"}]}`, aciRaw, e2ee.EndpointChat},
		{"model not a string", `{"model":1,"messages":[{"role":"user","content":"x"}]}`, aciRaw, e2ee.EndpointChat},
		{"no content", `{"model":"m","messages":[{"role":"assistant","content":null}]}`, aciRaw, e2ee.EndpointChat},
		{"content number", `{"model":"m","messages":[{"role":"user","content":5}]}`, aciRaw, e2ee.EndpointChat},
		{"no messages", `{"model":"m"}`, aciRaw, e2ee.EndpointChat},
		{"two choices", `{"model":"m","n":2,"messages":[{"role":"user","content":"x"}]}`, aciRaw, e2ee.EndpointChat},
		{"not json", `{`, aciRaw, e2ee.EndpointChat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if result, err := aci.NewE2EE().EncryptRequest([]byte(tc.body), tc.raw, tc.endpoint); err == nil {
				result.Session.Zero()
				t.Fatal("EncryptRequest succeeded")
			}
		})
	}
}

func TestACIRequestFieldPolicy(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://tee.redpill.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	gw := aciv2test.NewV21(t)
	prov := &provider.Provider{ACISessions: true, E2EE: true, Encryptor: aci.NewE2EE(), Preparer: phalacloud.NewPreparer("test")}
	const message = `"role":"assistant","content":"private-content"`
	const call = `"function":{"name":"f","arguments":"private-arguments"}`
	for _, version := range []string{"2", "2.1"} {
		in := provider.InferenceInput{
			SigningKey: gw.PubKeyHex(), BackendFormat: attestation.FormatACI1,
			ACISessionIDs: []string{strings.Repeat("ab", 32)}, ACIV2Permitted: version == "2",
			Path: "/v1/chat/completions", ContentType: "application/json", Endpoint: e2ee.EndpointChat,
		}
		if version == "2.1" {
			in.ACIV21Key, in.ACIV21KeyID = gw.X25519KeyHex(), "dstack-kms-e2ee-x25519-v1"
		}
		for _, tc := range []struct {
			name, field, extra string
			valid              bool
		}{
			{"generation", `"temperature":0.7,"max_tokens":50,"top_p":0.5,"stream_options":{"include_usage":true},"logit_bias":{"12":-1},"stop":["END"],"tool_choice":{"type":"function","function":{"name":"lookup"}}`, `"name":"bot"`, true},
			{"prompt", `"prompt":"private-text"`, "", false},
			{"input", `"input":["private-text"]`, "", false},
			{"metadata", `"metadata":{"key":"private-text"}`, "", false},
			{"unknown", `"private-field":1`, "", false},
			{"format", `"response_format":{"type":"text","description":"private-text"}`, "", false},
			{"stream options", `"stream_options":{"private-field":true}`, "", false},
			{"bias key", `"logit_bias":{"private-field":0}`, "", false},
			{"tool choice", `"tool_choice":{"type":"function","function":{"name":"f","arguments":"private-text"}}`, "", false},
			{"function choice", `"function_call":{"name":"f","description":"private-text"}`, "", false},
			{"provider", `"provider":{"extra":"private-text"}`, "", false},
			{"stop", `"stop":[{"text":"private-text"}]`, "", false},
			{"temperature", `"temperature":"private-text"`, "", false},
			{"reasoning details", "", `"reasoning_details":[{"text":"private-text"}]`, false},
			{"content blocks", "", `"content_blocks":[{"text":"private-text"}]`, false},
			{"case", "", `"Content":"private-text"`, false},
			{"role alias", "", `"ROLE":"private-text"`, false},
			{"name", "", `"name":{"text":"private-text"}`, false},
			{"calls", "", `"tool_calls":[{"index":2.0,` + call + `},{` + call + `}]`, version == "2.1"},
			{"repeated index", "", `"tool_calls":[{"index":2.0,` + call + `},{"index":2,` + call + `}]`, false},
			{"implicit collision", "", `"tool_calls":[{"index":1,` + call + `},{` + call + `}]`, false},
			{"fractional index", "", `"tool_calls":[{"index":0.5,` + call + `}]`, false},
			{"negative index", "", `"tool_calls":[{"index":-1,` + call + `}]`, false},
			{"invalid index", "", `"tool_calls":[{"index":null,` + call + `}]`, false},
		} {
			t.Run(version+"/"+tc.name, func(t *testing.T) {
				if tc.field != "" {
					tc.field = "," + tc.field
				}
				if tc.extra != "" {
					tc.extra = "," + tc.extra
				}
				in.Body = []byte(`{"model":"m","messages":[{` + message + tc.extra + `}]` + tc.field + `}`)
				req, out, err := provider.PrepareInference(t.Context(), prov, route, &in)
				if req != nil {
					defer req.Body.Close()
				}
				if out.Session != nil {
					defer out.Session.Zero()
				}
				if !tc.valid {
					if err == nil || req != nil || out.Body != nil || out.BodyReader != nil || out.Session != nil || strings.Contains(err.Error(), "private-") {
						t.Fatal("unsupported input returned a request, wire data, session or private diagnostic")
					}
					return
				}
				if err != nil || req == nil || out.Session == nil || strings.Contains(string(out.Body), "private-") {
					t.Fatal("supported request failed or exposed encrypted fields")
				}
				if tc.name == "generation" && (!strings.Contains(string(out.Body), `"temperature":0.7`) || !strings.Contains(string(out.Body), `"name":"lookup"`)) {
					t.Fatal("request lost generation parameters or tool selection")
				}
			})
		}
	}
}

func TestEncryptPinnedRequestEdgeCases(t *testing.T) {
	gw := aciv2test.NewV21(t)
	enc := aci.NewE2EE()
	raw := &attestation.RawAttestation{
		BackendFormat:      attestation.FormatACI1,
		SigningKey:         gw.PubKeyHex(),
		ACICanonicalReport: true,
		ACIV21Key:          gw.X25519KeyHex(),
		ACIV21KeyID:        "dstack-kms-e2ee-x25519-v1",
	}
	ids := []string{strings.Repeat("ab", 32)}

	t.Run("empty_provider_object_accepted_and_pinned", func(t *testing.T) {
		body := []byte(`{"model":"m","provider":{},"messages":[{"role":"user","content":"secret"}]}`)
		out, err := enc.EncryptPinnedRequest(body, ids, raw, e2ee.EndpointChat)
		if err != nil {
			t.Fatalf("EncryptPinnedRequest with empty provider object: %v", err)
		}
		defer out.Session.Zero()
		if !strings.Contains(string(out.Body), `"aci_session_ids":["`+ids[0]+`"]`) {
			t.Fatalf("expected pinned session id in %s", out.Body)
		}
	})

	for _, tc := range []struct {
		name string
		body string
	}{
		{"client_aci_session_ids_array", `{"model":"m","provider":{"aci_session_ids":["` + ids[0] + `"]},"messages":[{"role":"user","content":"secret"}]}`},
		{"client_aci_session_ids_empty_array", `{"model":"m","provider":{"aci_session_ids":[]},"messages":[{"role":"user","content":"secret"}]}`},
		{"client_aci_session_ids_null", `{"model":"m","provider":{"aci_session_ids":null},"messages":[{"role":"user","content":"secret"}]}`},
		{"provider_null", `{"model":"m","provider":null,"messages":[{"role":"user","content":"secret"}]}`},
		{"v21_unpaired_surrogate", `{"model":"m","messages":[{"role":"user","content":"\ud800"}]}`},
		{"v21_unsafe_integer", `{"model":"m","seed":9007199254740992,"messages":[{"role":"user","content":"secret"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := enc.EncryptPinnedRequest([]byte(tc.body), ids, raw, e2ee.EndpointChat)
			if out.Session != nil {
				out.Session.Zero()
			}
			if err == nil || out.Session != nil {
				t.Fatalf("%s: expected error, got session=%v", tc.name, out.Session)
			}
		})
	}
}
