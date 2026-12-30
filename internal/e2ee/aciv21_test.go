package e2ee

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

// Dstack-TEE/private-ai-gateway at 2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6,
// spec/e2ee-v2-test-vectors.md, Version 2.1.
const (
	v21VectorModel    = "demo-model"
	v21VectorService  = "5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22"
	v21VectorClient   = "ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b"
	v21VectorNonce    = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	v21VectorField    = "50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495d0606060606060606060606067c3f905a1e58cb237be461eb622de6935599cbae71e1e1"
	v21VectorRequest  = `{"model":"demo-model","temperature":0.7,"messages":[{"role":"user","content":"50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495d0606060606060606060606067c3f905a1e58cb237be461eb622de6935599cbae71e1e1"}]}`
	v21VectorSealed   = "13be4feaeaf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d080808080808080808080808d4c43624763b8e0079b38271adfa9fae2e78243bb0fa918cd95421605c3b82b5bd7ac017cda0e8ac1c9836d409013e2369dd90e254dbbe44006ff09d098c5f212ff666088c3724c5c51b43e51576c633"
	v21VectorBuffered = `{"choices":[{"index":0,"message":{"content":"57db4b359f23ae5e146e4e2512056704722506348c150c14753d0c933d04d4210b0b0b0b0b0b0b0b0b0b0b0b7faa9fc1dab7d51b7151db2c848775112941ae28ccdc25655e089f8e","role":"assistant"}}],"id":"chatcmpl-123","e2ee_mac":"139caafa035982d63cbdcce428a560af4752fcfc31bf91fb3b633ffd193e1d7e"}`
	v21VectorFirst    = `{"choices":[{"delta":{"content":"97c3b10b4d6c133a78ea5dcc1cf6421d3f81ae37b1f628ce14ca6fce7730f3330d0d0d0d0d0d0d0d0d0d0d0df4e9f89190a3ecafd2eb8d3b91503afa4780983433"},"index":0}],"e2ee_mac":"902a797ccc56ecd1574b988d207f3866072f4752cd1d748968b085eb4426fb5b","id":"chatcmpl-123"}`
	v21VectorEnd      = `{"choices":[{"delta":{},"finish_reason":"stop","index":0}],"e2ee_mac":"c512289034800b6ee774ffe28f76e1156c3b3ce78d7f549f46314f8cd390843e","id":"chatcmpl-123"}`
	v21VectorOtherID  = `{"choices":[{"delta":{},"finish_reason":"stop","index":0}],"e2ee_mac":"f7e12cef22bb7334f112385f17352dacfeca09cf5d3bac59d7cc06f18b13a328","id":"chatcmpl-124"}`
)

func vectorRandomV21(seed, nonce byte) *bytes.Reader {
	return bytes.NewReader(append(bytes.Repeat([]byte{seed}, 32), bytes.Repeat([]byte{nonce}, 12)...))
}

func vectorSessionV21(t *testing.T, stream bool) *ACIv2Session {
	t.Helper()
	s, err := NewACIv21Session(v21VectorService, v21VectorModel, time.Unix(1750000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Zero)
	copy(s.v21.secret, bytes.Repeat([]byte{10}, 32))
	copy(s.v21.private, bytes.Repeat([]byte{4}, 32))
	s.publicKeyHex = v21VectorClient
	s.nonceHex = v21VectorNonce
	body := v21VectorRequest
	if stream {
		body = `{"stream":true,` + body[1:]
	}
	if err := s.sealRequest([]byte(body), vectorRandomV21(7, 8)); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestACIv21PinnedRequest(t *testing.T) {
	s := vectorSessionV21(t, false)
	aad, err := s.v21AAD("messages.0.content", nil)
	if err != nil {
		t.Fatal(err)
	}
	field, err := sealV21(vectorRandomV21(5, 6), s.v21.service, s.v21.secret, v21FieldInfo, []byte(`"hello"`), aad)
	if err != nil || subtle.ConstantTimeCompare([]byte(field), []byte(v21VectorField)) != 1 {
		t.Fatal("request field differs from the pinned vector")
	}
	h := s.Headers()
	if len(h) != 6 || h["X-E2EE-Version"] != "2.1" || subtle.ConstantTimeCompare([]byte(h["X-E2EE-Request-Key"]), []byte(v21VectorSealed)) != 1 {
		t.Fatal("request headers differ from the pinned vector")
	}
	if err := s.SealRequest([]byte(v21VectorRequest)); err == nil {
		t.Fatal("sealed the same session twice")
	}
	if _, err := s.EncryptRequestField("messages.0.content", []byte("changed")); err == nil {
		t.Fatal("encrypted a field after sealing the request")
	}
}

func TestACIv21PinnedResponses(t *testing.T) {
	for _, tc := range []struct {
		name, raw, want string
		stream          bool
	}{
		{"buffered", v21VectorBuffered, "plain-answer", false},
		{"stream", v21VectorFirst, "Hello", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := vectorSessionV21(t, tc.stream)
			full, err := s.DecryptResponseObject([]byte(tc.raw), tc.stream)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := full["e2ee_mac"]; ok || !bytes.Contains(full["choices"], []byte(tc.want)) || s.DecryptedFields() != 1 {
				t.Fatal("unexpected decrypted response")
			}
			if tc.stream {
				end, err := s.DecryptResponseObject([]byte(v21VectorEnd), true)
				if err != nil || !bytes.Contains(end["choices"], []byte(`"finish_reason":"stop"`)) || end["e2ee_mac"] != nil {
					t.Fatal("invalid finish event")
				}
			}
		})
	}
}

func TestACIv21PinnedStreamRefusals(t *testing.T) {
	for name, raw := range map[string]string{
		"finish reason":             strings.Replace(v21VectorEnd, "stop", "length", 1),
		"changed id with valid MAC": v21VectorOtherID,
		"missing MAC":               strings.Replace(v21VectorFirst, "e2ee_mac", "other", 1),
		"duplicate id":              `{"id":"chatcmpl-123",` + v21VectorEnd[1:],
		"buffered substitution":     v21VectorBuffered,
	} {
		t.Run(name, func(t *testing.T) {
			s := vectorSessionV21(t, true)
			if _, err := s.DecryptResponseObject([]byte(v21VectorFirst), true); err != nil {
				t.Fatal(err)
			}
			if full, err := s.DecryptResponseObject([]byte(raw), true); !errors.Is(err, ErrDecryptionFailed) || full != nil {
				t.Fatal("invalid event yielded content")
			}
		})
	}
	s := vectorSessionV21(t, true)
	if _, err := s.DecryptResponseObject([]byte(v21VectorOtherID), true); err != nil {
		t.Fatalf("other id must have its own valid MAC: %v", err)
	}
	if _, err := s.DecryptResponseObject([]byte(v21VectorBuffered), false); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatal("accepted buffered response to streaming request")
	}
	if err := s.DecryptChunk(nil); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatal("accepted v2.1 on the v2 path")
	}
}

func TestACIv21Headers(t *testing.T) {
	s := vectorSessionV21(t, true)
	h := http.Header{}
	for name, value := range map[string]string{"X-E2EE-Applied": "true", "X-E2EE-Version": "2.1", "X-E2EE-Algo": ACIv21Algo, "Content-Type": "text/event-stream; charset=utf-8"} {
		h.Set(name, value)
	}
	if err := s.CheckResponseHeaders(h); err != nil {
		t.Fatal(err)
	}
	for name, values := range h {
		for _, bad := range [][]string{nil, {values[0], values[0]}, {"false"}, {"application/json"}} {
			changed := h.Clone()
			changed[name] = bad
			if !errors.Is(s.CheckResponseHeaders(changed), ErrDecryptionFailed) {
				t.Errorf("accepted invalid %s", name)
			}
		}
	}
}

func TestACIv21Zero(t *testing.T) {
	s := vectorSessionV21(t, false)
	priv, secret := s.v21.private, s.v21.secret
	s.Zero()
	var empty [32]byte
	if subtle.ConstantTimeCompare(priv, empty[:]) != 1 || subtle.ConstantTimeCompare(secret, empty[:]) != 1 {
		t.Fatal("key material retained")
	}
	if _, err := s.DecryptResponseObject([]byte(v21VectorBuffered), false); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatal("zeroed session decrypted a response")
	}
	if _, err := s.EncryptRequestField("messages.0.content", []byte("hi")); err == nil {
		t.Fatal("zeroed session encrypted a request")
	}
}

func TestACIv21InvalidInputs(t *testing.T) {
	for _, raw := range []string{
		"[\"\xff\"]", `{"x":1,"\u0078":2}`, `{"nested":[{"x":1,"x":2}]}`,
		`[9007199254740992]`, `[-9007199254740992]`, `[1e500]`,
		`["\ud800"]`, `["\udc01"]`, `["\ud800\u0000"]`,
		`["\ufffe"]`, `["\uFDEF"]`, `{"\ud83f\udfff":1}`,
	} {
		if ValidateACIJSON([]byte(raw)) == nil {
			t.Errorf("accepted invalid I-JSON %s", raw)
		}
	}
	if err := ValidateACIJSON([]byte(`[-9007199254740991,9007199254740991,0.7,"\ud83d\ude03","\\ud800"]`)); err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]uint64{"1.0": 1, "1e0": 1, "1.2": 3, "-1": 3, `"1"`: 3, "null": 3, "9007199254740992": 3} {
		if got := ACIv21Index(json.RawMessage(raw), 3); got != want {
			t.Errorf("index %s = %d, want %d", raw, got, want)
		}
	}
	s, err := NewACIv21Session(strings.Repeat("00", 32), v21VectorModel, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	if _, err := s.EncryptRequestField("messages.0.content", []byte("hi")); err == nil {
		t.Fatal("encrypted to a low-order key")
	}
}

func signedV21Object(t *testing.T, s *ACIv2Session, raw string) []byte {
	t.Helper()
	canonical, err := jsoncanonicalizer.Transform([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, s.v21.secret, nil, v21MACInfo, 32)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	return []byte(fmt.Sprintf(`{"e2ee_mac":"%x",%s`, mac.Sum(nil), raw[1:]))
}

func responseSealerV21(t *testing.T, s *ACIv2Session) func(string, string) string {
	t.Helper()
	id := "chat"
	client, err := hex.DecodeString(s.publicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	return func(path, value string) string {
		aad, err := s.v21AAD(path, &id)
		if err != nil {
			t.Fatal(err)
		}
		ct, err := sealV21(rand.Reader, client, s.v21.secret, v21FieldInfo, []byte(value), aad)
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
}

func TestACIv21ResponsePaths(t *testing.T) {
	s := vectorSessionV21(t, true)
	seal := responseSealerV21(t, s)
	args := seal("choices.1.delta.tool_calls.2.function.arguments", `{"q":"ok"}`)
	refusal := seal("choices.1.delta.refusal", "no")
	probs := seal("choices.1.logprobs", `{"content":[{"token":"yes"}]}`)
	raw := fmt.Sprintf(`{"id":"chat","choices":[{"index":1.0,"delta":{"refusal":%q,"tool_calls":[{"id":"t","type":"function","index":2.0,"function":{"name":"run","arguments":%q}}]},"logprobs":%q}]}`, refusal, args, probs)
	full, err := s.DecryptResponseObject(signedV21Object(t, s, raw), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []string{`"index":2`, `"refusal":"no"`, `"arguments":"{\"q\":\"ok\"}"`, `"logprobs":{"content":[{"token":"yes"}]}`} {
		if !bytes.Contains(full["choices"], []byte(item)) {
			t.Error("decrypted field absent")
		}
	}
	for _, bad := range []string{
		strings.Replace(raw, args, "plaintext", 1),
		strings.Replace(raw, refusal, "plaintext", 1),
		strings.Replace(raw, probs, "plaintext", 1),
		strings.Replace(raw, args, refusal, 1),
		`{"id":"chat","choices":[{},{}]}`, `{"id":"chat","data":{}}`, `{"choices":[]}`,
	} {
		if got, err := s.DecryptResponseObject(signedV21Object(t, s, bad), true); !errors.Is(err, ErrDecryptionFailed) || got != nil || s.DecryptedFields() != 3 {
			t.Error("invalid signed response yielded content")
		}
	}

	stream := "data: " + string(signedV21Object(t, s, raw)) + "\n\ndata: [DONE]\n\n"
	response, _, err := ReassembleNonStream(strings.NewReader(stream), s, EndpointChat)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"refusal":"no"`, `"arguments":"{\"q\":\"ok\"}"`, `"token":"yes"`} {
		if !bytes.Contains(response, []byte(field)) {
			t.Error("reassembly lost a verified response field")
		}
	}
}

func TestACIv21RejectSignedDeltas(t *testing.T) {
	s := vectorSessionV21(t, true)
	seal := responseSealerV21(t, s)
	first := signedV21Object(t, s, `{"id":"chat","choices":[{"index":0,"delta":{"tool_calls":[{"id":"a","type":"function","function":{"name":"run"}}]}}]}`)
	badContent := seal("choices.0.delta.content", "rejected")
	for _, tc := range []struct {
		name, calls           string
		wantDecryptionFailure bool
	}{
		{"duplicate", `{"index":1,"id":"a"},{"index":1.0,"id":"a"}`, true},
		{"position", `{"index":1,"id":"a"},{"id":"b"}`, true},
		{"id", `{"id":"b"}`, true},
		{"name", `{"function":{"name":"other"}}`, true},
		{"type", `{"type":"custom","custom":{"input":"private"}}`, true},
		{"custom", `{"custom":{"input":"private"}}`, true},
		{"nested", `{"function":{"input":"private"}}`, true},
		{"wrong-name", `{"function":{"name":2}}`, false},
		{"wrong-id", `{"id":[]}`, false},
		{"wrong-kind", `{"type":"other"}`, true},
		{"empty", `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"id":"chat","choices":[{"delta":{"content":%q,"tool_calls":[%s]}}]}`, badContent, tc.calls)
			crypto := tc.wantDecryptionFailure
			rejectV21Event(t, first, signedV21Object(t, s, raw), crypto)
		})
	}

	t.Run("changed-choice", func(t *testing.T) {
		rejectV21Event(t, first, signedV21Object(t, s, `{"id":"chat","choices":[{"index":1,"delta":{}}]}`), true)
	})
	for _, probs := range []string{`[]`, `null`, `{"other":[]}`, `{"content":1}`, `{"refusal":[null]}`, `{"content":[{"token":4}]}`, `{"content":[{"token":"x","top_logprobs":[null]}]}`, `{"content":[{"token":"x","bytes":[256]}]}`} {
		t.Run("logprobs", func(t *testing.T) {
			raw := fmt.Sprintf(`{"id":"chat","choices":[{"delta":{},"logprobs":%q}]}`, seal("choices.0.logprobs", probs))
			rejectV21Event(t, first, signedV21Object(t, s, raw), true)
		})
	}
}

func rejectV21Event(t *testing.T, first, bad []byte, crypto bool) {
	t.Helper()
	input := "data: " + string(first) + "\n\ndata: " + string(bad) + "\n\ndata: [DONE]\n\n"
	rec := httptest.NewRecorder()
	stats, err := RelayStream(t.Context(), rec, strings.NewReader(input), vectorSessionV21(t, true), EndpointChat)
	if err == nil || errors.Is(err, ErrDecryptionFailed) != crypto || stats.Forwarded != 1 || strings.Count(rec.Body.String(), `"choices"`) != 1 || !strings.Contains(rec.Body.String(), `"name":"run"`) || strings.Contains(rec.Body.String(), "rejected") || strings.Contains(rec.Body.String(), "[DONE]") {
		t.Error("invalid event reached stream or valid first event lost")
	}
	if data, _, err := ReassembleNonStream(strings.NewReader(input), vectorSessionV21(t, true), EndpointChat); err == nil || errors.Is(err, ErrDecryptionFailed) != crypto || data != nil {
		t.Error("invalid event yielded reassembled response")
	}
}

func TestACIv21ToolFragments(t *testing.T) {
	s := vectorSessionV21(t, true)
	seal := responseSealerV21(t, s)
	const path = "choices.3.delta.tool_calls.0.function.arguments"
	first := signedV21Object(t, s, fmt.Sprintf(`{"id":"chat","choices":[{"index":3.0,"delta":{"tool_calls":[{"id":"a","type":"function","function":{"name":"run","arguments":%q}}]},"logprobs":%q}]}`, seal(path, "{"), seal("choices.3.logprobs", `{"content":[],"refusal":null}`)))
	second := signedV21Object(t, s, fmt.Sprintf(`{"id":"chat","choices":[{"index":3e0,"delta":{"tool_calls":[{"index":0.0,"function":{"arguments":%q}}]}}]}`, seal(path, "}")))
	input := "data: " + string(first) + "\n\ndata: " + string(second) + "\n\ndata: [DONE]\n\n"
	rec := httptest.NewRecorder()
	if _, err := RelayStream(t.Context(), rec, strings.NewReader(input), vectorSessionV21(t, true), EndpointChat); err != nil || strings.Count(rec.Body.String(), `"index":3,`)+strings.Count(rec.Body.String(), `"index":3}`) != 2 || !strings.Contains(rec.Body.String(), "[DONE]") {
		t.Errorf("stream lost normalized fragments: %v", err)
	}
	data, _, err := ReassembleNonStream(strings.NewReader(input), s, EndpointChat)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"index":3`, `"name":"run"`, `"arguments":"{}"`, `"id":"a"`, `"type":"function"`, `"content":[]`, `"refusal":null`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("lost %s", want)
		}
	}
}

func TestACIv21BufferedTools(t *testing.T) {
	s := vectorSessionV21(t, false)
	args := responseSealerV21(t, s)("choices.0.message.tool_calls.1.function.arguments", "{}")
	call := fmt.Sprintf(`{"index":1.0,"id":"a","type":"function","function":{"name":"run","arguments":%q}}`, args)
	signed := func(calls string) []byte {
		return signedV21Object(t, s, `{"id":"chat","choices":[{"message":{"tool_calls":[`+calls+`]}}]}`)
	}
	for _, bad := range []string{
		call + "," + strings.Replace(call, `"index":1.0,`, "", 1),
		strings.Replace(call, `"type":"function"`, `"type":"custom"`, 1),
		strings.Replace(call, `"name":"run"`, `"input":"private"`, 1),
		`{"id":"a","type":"function","function":{"name":"run"}}`,
	} {
		if full, err := s.DecryptResponseObject(signed(bad), false); !errors.Is(err, ErrDecryptionFailed) || full != nil || s.DecryptedFields() != 0 {
			t.Error("invalid buffered call produced output")
		}
	}
	full, err := s.DecryptResponseObject(signed(call), false)
	if err != nil || !bytes.Contains(full["choices"], []byte(`"arguments":"{}"`)) || s.DecryptedFields() != 1 {
		t.Errorf("valid buffered function call failed: %v", err)
	}
}

func TestACIv21ToolIdentitySize(t *testing.T) {
	const limit = 2 << 10
	first := v21ToolIdentity{id: strings.Repeat("i", limit-17)}
	keys := aciV21Keys{tools: map[uint64]v21ToolIdentity{0: first}, toolBytes: 8 + len(first.id)}
	for _, extra := range []int{0, 1} {
		next := first
		next.name = strings.Repeat("n", 1+extra)
		size, err := keys.toolIdentitySize(map[uint64]v21ToolIdentity{0: next, 1: {}}, limit)
		if extra == 0 && (err != nil || size != limit) || extra > 0 && err == nil {
			t.Fatalf("extra %d, size %d, error %v", extra, size, err)
		}
	}
}

func TestACIv21IncompleteToolAtEnd(t *testing.T) {
	for _, tc := range []struct {
		name, call            string
		wantDecryptionFailure bool
	}{
		{"arguments only", `{"function":{"arguments":%q}}`, false},
		{"metadata only", `{"id":"a","type":"function","function":{"name":"call"}}`, true},
		{"no type", `{"id":"a","function":{"name":"call","arguments":%q}}`, false},
		{"no name", `{"id":"a","type":"function","function":{"arguments":%q}}`, false},
		{"no id", `{"type":"function","function":{"name":"call","arguments":%q}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := vectorSessionV21(t, true)
			seal := responseSealerV21(t, s)
			crypto := tc.wantDecryptionFailure
			call := tc.call
			if strings.Contains(call, "%q") {
				call = fmt.Sprintf(call, seal("choices.0.delta.tool_calls.0.function.arguments", "{}"))
			}
			raw := fmt.Sprintf(`{"id":"chat","choices":[{"delta":{"content":%q,"tool_calls":[%s]}}]}`, seal("choices.0.delta.content", "ok"), call)
			input := "data: " + string(signedV21Object(t, s, raw)) + "\n\ndata: [DONE]\n\n"
			rec := httptest.NewRecorder()
			stats, err := RelayStream(t.Context(), rec, strings.NewReader(input), s, EndpointChat)
			if err == nil || errors.Is(err, ErrDecryptionFailed) != crypto || stats.Forwarded != 1 || strings.Contains(rec.Body.String(), "[DONE]") {
				t.Error("stream accepted an incomplete function call")
			}
			if b, _, err := ReassembleNonStream(strings.NewReader(input), vectorSessionV21(t, true), EndpointChat); err == nil || errors.Is(err, ErrDecryptionFailed) != crypto || b != nil {
				t.Error("incomplete function call reached buffered client")
			}
		})
	}
}

func TestACIv21ToolMetadataFragments(t *testing.T) {
	s := vectorSessionV21(t, true)
	arg := responseSealerV21(t, s)("choices.0.delta.tool_calls.0.function.arguments", "")
	var input strings.Builder
	for _, part := range []string{`{"id":"t"}`, `{"type":"function"}`, `{"function":{"name":"run"}}`, fmt.Sprintf(`{"function":{"arguments":%q}}`, arg)} {
		event := signedV21Object(t, s, `{"id":"chat","choices":[{"delta":{"tool_calls":[`+part+`]}}]}`)
		fmt.Fprintf(&input, "data: %s\n\n", event)
	}
	input.WriteString("data: [DONE]\n\n")
	data, _, err := ReassembleNonStream(strings.NewReader(input.String()), s, EndpointChat)
	if err != nil || !bytes.Contains(data, []byte(`"arguments":""`)) || !bytes.Contains(data, []byte(`"name":"run"`)) {
		t.Fatalf("complete fragmented function was lost: %v", err)
	}
}
