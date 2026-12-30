package provider_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/e2ee/aciv2test"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/phalacloud"
)

func v21Input(t *testing.T) (*provider.Provider, provider.ResolvedRoute, *provider.InferenceInput, *aciv2test.Gateway) {
	t.Helper()
	route, err := provider.NewResolvedRoute("https://tee.redpill.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	gw := aciv2test.NewV21(t)
	prov := &provider.Provider{ACISessions: true, E2EE: true, Encryptor: aci.NewE2EE(), Preparer: phalacloud.NewPreparer("test")}
	in := &provider.InferenceInput{
		Body:       []byte(`{"model":"m","messages":[{"role":"user","content":"private-body"}]}`),
		SigningKey: gw.PubKeyHex(), BackendFormat: attestation.FormatACI1,
		ACIV21Key: gw.X25519KeyHex(), ACIV21KeyID: "dstack-kms-e2ee-x25519-v1",
		ACISessionIDs: []string{strings.Repeat("ab", 32)},
		Path:          "/v1/chat/completions", ContentType: "application/json", Endpoint: e2ee.EndpointChat,
	}
	return prov, route, in, gw
}

// Exercise the gateway's field paths and both receipt inputs independently
// of the client's serialization. The tool call input has a different member
// order and uses a decimal index whose numeric value is an integer.
func TestPrepareInferenceACIv21(t *testing.T) {
	prov, route, in, gw := v21Input(t)
	in.Body = []byte(`{"model":"m","stream":false,"messages":[{"role":"assistant","reasoning":"private-reasoning","reasoning_content":"private-analysis","content":"[123]","tool_calls":[{"type":"function","id":"c","index":3.0,"function":{"name":"f","arguments":"private-args"}},{"function":{"arguments":""}}]},{"role":"user","content":[{"type":"text","text":"private-part"}]}]}`)
	req, out, err := provider.PrepareInference(t.Context(), prov, route, in)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Session.Zero()
	defer req.Body.Close()
	if req.GetBody != nil || req.Header.Get("X-E2ee-Version") != "2.1" || len(req.Header.Values("X-E2ee-Request-Key")) != 1 || req.Header.Get("X-Signing-Algo") != "" {
		t.Fatal("incorrect request replay policy or v2.1 headers")
	}
	if bytes.Contains(out.Body, []byte("private-")) || bytes.Contains(out.Body, []byte("[123]")) {
		t.Fatal("request contains unencrypted message fields")
	}
	var wire struct {
		Stream   bool `json:"stream"`
		Messages []struct {
			Content          string `json:"content"`
			Reasoning        string `json:"reasoning,omitempty"`
			ReasoningContent string `json:"reasoning_content,omitempty"`
			Calls            []struct {
				Function struct {
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls,omitempty"`
		} `json:"messages"`
	}
	if _, missing, err := jsonstrict.Unmarshal(out.Body, &wire); len(missing) != 0 || err != nil || !wire.Stream || len(wire.Messages) != 2 || len(wire.Messages[0].Calls) != 2 {
		t.Fatal("invalid encrypted message structure")
	}
	opened := gw.ReadRequest(req.Header, out.Body)
	defer opened.Zero()
	msg := wire.Messages[0]
	for _, tc := range []struct{ path, value, want string }{
		{"messages.0.content", msg.Content, `"[123]"`},
		{"messages.0.reasoning", msg.Reasoning, "private-reasoning"},
		{"messages.0.reasoning_content", msg.ReasoningContent, "private-analysis"},
		{"messages.0.tool_calls.3.function.arguments", msg.Calls[0].Function.Arguments, "private-args"},
		{"messages.0.tool_calls.1.function.arguments", msg.Calls[1].Function.Arguments, ""},
		{"messages.1.content", wire.Messages[1].Content, `[{"type":"text","text":"private-part"}]`},
	} {
		got, err := gw.DecryptRequestField(opened, tc.path, tc.value)
		if err != nil || got != tc.want {
			t.Errorf("failed to restore %s", tc.path)
		}
	}
	const prefix = `{"messages":[{"content":"[123]","reasoning":"private-reasoning","reasoning_content":"private-analysis","role":"assistant","tool_calls":[{"function":{"arguments":"private-args","name":"f"},"id":"c","index":3.0,"type":"function"},{"function":{"arguments":""}}]},{"content":[{"type":"text","text":"private-part"}],"role":"user"}],"model":"m",`
	const suffix = `"stream":true}`
	received := sha256.Sum256([]byte(prefix + `"provider":{"aci_session_ids":["` + in.ACISessionIDs[0] + `"]},` + suffix))
	forwarded := sha256.Sum256([]byte(prefix + suffix))
	if got := provider.ReceiptRequestHash(&out); got == nil || subtle.ConstantTimeCompare(got[:], received[:]) != 1 {
		t.Error("incorrect received request digest")
	}
	if out.ACIForwardedHash == nil || subtle.ConstantTimeCompare(out.ACIForwardedHash[:], forwarded[:]) != 1 {
		t.Error("incorrect forwarded request digest")
	}
}

func TestPrepareInferenceACIv21Refuses(t *testing.T) {
	prov, route, base, _ := v21Input(t)
	for _, tc := range []struct {
		name   string
		change func(*provider.Provider, *provider.InferenceInput)
	}{
		{"conflicting suites", func(_ *provider.Provider, i *provider.InferenceInput) { i.ACIV2Permitted = true }},
		{"compatibility report", func(p *provider.Provider, _ *provider.InferenceInput) { p.ACISessions = false }},
		{"missing key", func(_ *provider.Provider, i *provider.InferenceInput) { i.ACIV21Key = "" }},
		{"missing key id", func(_ *provider.Provider, i *provider.InferenceInput) { i.ACIV21KeyID = "" }},
		{"missing custody key", func(_ *provider.Provider, i *provider.InferenceInput) { i.SigningKey = "" }},
		{"low order key", func(_ *provider.Provider, i *provider.InferenceInput) { i.ACIV21Key = strings.Repeat("00", 32) }},
		{"no pins", func(_ *provider.Provider, i *provider.InferenceInput) { i.ACISessionIDs = nil }},
		{"missing preparer", func(p *provider.Provider, _ *provider.InferenceInput) { p.Preparer = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, in := *prov, *base
			tc.change(&p, &in)
			assertRefusedACIRequest(t, &p, route, &in)
		})
	}
	for name, field := range map[string]string{
		"duplicate field":        `"reasoning":"hidden","reasoning":"private-value"`,
		"invalid surrogate":      `"reasoning":"\ud800"`,
		"unsafe integer":         `"index":9007199254740992`,
		"unreproducible receipt": `"index":1e1`,
		"invalid reasoning":      `"reasoning_content":{"text":"private-value"}`,
		"invalid tool call":      `"tool_calls":[null]`,
		"missing arguments":      `"tool_calls":[{"function":{"name":"fn"}}]`,
		"null arguments":         `"tool_calls":[{"function":{"arguments":null}}]`,
		"unprotected tool text":  `"tool_calls":[{"function":{"arguments":"x","description":"private-value"}}]`,
		"unsupported call":       `"tool_calls":[{"type":"custom","function":{"arguments":"x"}}]`,
		"invalid arguments":      `"tool_calls":[{"function":{"arguments":{"text":"private-value"}}}]`,
		"unsupported audio":      `"audio":{"data":"private-value"}`,
	} {
		t.Run(name, func(t *testing.T) {
			in := *base
			in.Body = []byte(`{"model":"m","messages":[{"role":"assistant","content":"ok",` + field + `}]}`)
			assertRefusedACIRequest(t, prov, route, &in)
		})
	}
}

func assertRefusedACIRequest(t *testing.T, prov *provider.Provider, route provider.ResolvedRoute, in *provider.InferenceInput) {
	t.Helper()
	req, out, err := provider.PrepareInference(t.Context(), prov, route, in)
	if req != nil {
		req.Body.Close()
	}
	if out.Session != nil {
		out.Session.Zero()
	}
	if err == nil || req != nil || out.Body != nil || out.BodyReader != nil || out.Session != nil || strings.Contains(err.Error(), "private-") {
		t.Fatal("invalid ACI request yielded an inference request, session or unsafe diagnostic")
	}
}
