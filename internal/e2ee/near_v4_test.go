package e2ee

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// Ed25519 vectors from nearai/inference-sdk c78fad86,
// test-fixtures/e2ee-v4.json. The secrets belong to the published vectors.
const (
	v4abort        = "ffeeddccbbaa99887766554433221100909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a73528f81d9dba1f5fe1a0887c72cb87b5e336b4aa60114caafa4603860a2b965a389c7143ddc37dbbc32f6ef11fe9fdc28a6727019ffbc92bda6f32649e8b3bdcf7959ce4d607993ffb7594076f141d135b6be961eab57c25ee39d54e6ce1b621d66452e6fc8a0f5e6ae17f1b9f1136f6e886c41d7e5ee733bb95822bd2935d560f013d5b0e0a136a81cd1834f1a4519d"
	v4reply        = "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242"
	v4nonce        = "00112233445566778899aabbccddeeff"
	v4model        = "zai-org/GLM-5.1-FP8"
	v4public       = "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48"
	v4request      = "6e65617261692d653265652d726571756573742d763402c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242002f76312f636861742f636f6d706c6574696f6e73007a61692d6f72672f474c4d2d352e312d4650380000"
	v4secret       = "e0693b1cf4d0de16e9be3647e82f1e1e891d130913ee24ea8cd77beac0af8b1d"
	v4streamSecret = "b846770009341fe87e0d0aeee218abdef824b247c5e7a7a4afd2cdab74c5cf69"
	v4response     = "ffeeddccbbaa99887766554433221100c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7535564eb4b9a721607eccc31a03ef5a427e2df3aabad3292c17ca847c66bc77becc4a2932303c0322fef12078bfc1e171d1f34b766ffc3c73ebdbe978545f32152940ab3ae3cbb78512402ab1e8759727e2bdb7857d886657fbaeb57480a2611595099ea5c102796cb89d62eecee4bb23dce93e9a4eb36c85a862bca48e802bee859996339c2b0eee428d45e90ab2f1a77398343fc80885f934d7da3b1715e3e5b582b22db5bda9254c8f54a14e36b424f678734865c00338dc67c4cf4b7a374dd368e29818196eb6d2a3ee46433637432ce276cbf6e82018ad1c9d382e480b7ef41420a64b02a6f57a2427fe5e9810cb6d4701f8639b85ee1f7134be70e672c7f2d1c1777c53424a76394ed64b8b05f5fa974c1ec85303c519210f72916651e9e9096abb664e76bb6c872123d37be0aef6c66c9ec945591652dc27b6e507a9f50228b527a478442d56cfde57160a74a"
	v4first        = "ffeeddccbbaa99887766554433221100d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e793e6512a013c1074d5f48e727c316b23d71b494a135918e06d55ca331176a54268afd69440545bcf6868542ad12bb36cb349fe8656f6bd1ae5c4a015392d971ef559f046418eede1ccc75cbda2f66bb0841c28f01688415c50d0348c3cf730ebc2c1eda5a19951489e4c4cd75e908422a5a42e6a0422edffed0984eb6a2208c2aff5d90abe7eadcef46ebed013407979304f5f2e194602d7f0e66603e906621d12454673b4ad795fddc6f8b0d58907f7f2b0d85d70408873625da583afdd5d7c2e430769d15eecaa42364421c5ca812583eafbf2a0427b96bfbbad1aff854874ef9e6b33be5e0213ebc0454a5bd7560b020d098010469d4cf75a3f51d1ed3e102caa2d2788c03f9f4814258627bdcb20"
	v4second       = "ffeeddccbbaa99887766554433221100e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f725e782a64deae007a90c15387bb9ee8fc732c8568a971e6666a826c84f366ebd8334c7cfa5eafbe9ea7fb5d23a55590f6a95bf5c8c95575d9ee3bfe37f975b227581f45d3c50238610b888e52f219acec5004d3f965a2dac4c8e4caa0be2de1d162e6ef4c046cfa61765358e1f605659a07fd4f3535eb9314613ec613cc48493b13b8307b7513dc31bedfb31d335bc9e665add5d017fad1cac13e2f3f855cdfff900c7f1de64a1dabe727be172e58e7662f2ec6c8a0d2b768050de5c95f70cb0f0783a2b6fb3202a5986d1e6dca74e52"
	v4end          = "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060718ac5336f6381af51e2484a8d755926a2cf8e7e364a5ebeb4eff890ff2cff53ce111297ead98efe4482a080b68f945e09911e149c036c0bbec94870b45d0e14fe356705740ecf1654342f4adcf8fdb8f"
)

func TestNearV4Padding(t *testing.T) {
	for _, c := range [][3]int{
		{0, 256, 64},
		{1, 256, 64},
		{2, 256, 64},
		{3, 256, 64},
		{15, 256, 64},
		{16, 256, 64},
		{17, 256, 64},
		{63, 256, 64},
		{64, 256, 64},
		{65, 256, 128},
		{255, 256, 256},
		{256, 256, 256},
		{257, 512, 320},
		{4096, 4096, 4096},
		{4097, 4352, 4352},
		{65536, 65536, 65536},
	} {
		if nearPadded(c[0], 256) != c[1] || nearPadded(c[0], 64) != c[2] {
			t.Errorf("padding %d", c[0])
		}
	}
}

func vectorV4(t *testing.T, stream bool) *NearV4 {
	t.Helper()
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	secret := v4secret
	if stream {
		secret = v4streamSecret
	}
	v := &NearV4{reply: decode(v4reply), stream: stream, secret: decode(secret)}
	copy(v.nonce[:], decode(v4nonce))
	t.Cleanup(v.Zero)
	return v
}

func TestNearV4Vectors(t *testing.T) {
	v := vectorV4(t, false)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(v.requestAAD(v4model))), []byte(v4request)) != 1 {
		t.Fatal("wrong request binding")
	}
	r := httptest.NewRecorder()
	if _, err := v.Relay(t.Context(), r, strings.NewReader(`{"encrypted_response":"`+v4response+`"}`)); err != nil || !bytes.Contains(r.Body.Bytes(), []byte("Paris")) {
		t.Fatal("response", err)
	}
	first := "data: {\"encrypted_event\":\"" + v4first + "\"}\n\n"
	second := "data: {\"encrypted_event\":\"" + v4second + "\"}\n\n"
	end := "data: {\"encrypted_end\":\"" + v4end + "\"}\n\n"
	done := "data: [DONE]\n\n"
	good := first + second + end + done
	if err := vectorV4(t, true).VerifyStream(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRecorder()
	if _, err := vectorV4(t, true).Relay(t.Context(), r, strings.NewReader(": ignored\n"+good)); err != nil || strings.Contains(r.Body.String(), "ignored") || !strings.HasSuffix(r.Body.String(), done) {
		t.Fatal("relay", err)
	}
	for name, input := range map[string]string{
		"reorder":      second + first + end + done,
		"repeat":       first + good,
		"truncate":     first + end + done,
		"missing end":  first + second + done,
		"missing done": first + second + end,
		"trailing":     good + first,
		"abort":        "data: {\"encrypted_abort\":\"a\"}\n" + good,
		"plaintext":    "data: {}\n" + good,
		"unknown":      strings.Replace(good, "{", `{"choices":[],`, 1),
		"duplicate":    strings.Replace(good, "{", `{"encrypted_event":"x",`, 1),
		"mixed":        strings.Replace(good, "{", `{"encrypted_end":"x",`, 1),
		"id":           strings.Replace(good, "{", `{"id":"wrong",`, 1),
		"error":        "event: error\n" + good,
	} {
		t.Run(name, func(t *testing.T) {
			if vectorV4(t, true).VerifyStream(strings.NewReader(input)) == nil {
				t.Error("accepted invalid stream")
			}
			w := httptest.NewRecorder()
			if _, err := vectorV4(t, true).Relay(t.Context(), w, strings.NewReader(input)); err == nil || strings.Contains(w.Body.String(), "[DONE]") {
				t.Error("released completion")
			}
		})
	}
}

func TestNearV4Request(t *testing.T) {
	key, err := ParseNearModelKey(v4public)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"m","messages":[{"role":"user","content":"hidden"}]}`)
	result, err := SealNearChat(body, key, nearChatPath, "m", false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(result.Body, []byte("hidden")) || !bytes.Contains(result.Body, []byte("encrypted_request")) {
		t.Error("request exposure")
	}
	secret := result.NearV4.secret
	result.NearV4.Zero()
	if len(secret) != 32 || subtle.ConstantTimeCompare(secret, make([]byte, 32)) != 1 {
		t.Error("secret retained")
	}
	for _, invalid := range []string{`{"model":"m","n":2}`, `{"model":"m","stream":true}`, `{"model":"m","model":"m"}`, `{"model":"other"}`} {
		if _, err := SealNearChat([]byte(invalid), key, nearChatPath, "m", false); err == nil {
			t.Error("invalid request accepted")
		}
	}
}

func TestNearV4FailureScope(t *testing.T) {
	first := "data: {\"encrypted_event\":\"" + v4first + "\"}\n\n"
	second := "data: {\"encrypted_event\":\"" + v4second + "\"}\n\n"
	end := "data: {\"encrypted_end\":\"" + v4end + "\"}\n\n"
	abort := "data: {\"encrypted_abort\":\"" + v4abort + "\"}\n\n"
	done := "data: [DONE]\n\n"
	for name, body := range map[string]string{
		"end id":    first + second + strings.Replace(end, "{", `{"id":"other",`, 1),
		"abort id":  first + strings.Replace(abort, "{", `{"id":"other",`, 1),
		"marker":    first + second + end,
		"abort":     first + abort,
		"malformed": "data: {\n",
		"error":     "event: error\n",
		"empty id":  strings.Replace(first, "{", `{"id":"",`, 1)} {
		t.Run(name, func(t *testing.T) {
			err := vectorV4(t, true).VerifyStream(strings.NewReader(body))
			if !errors.Is(err, ErrRelayFailed) || errors.Is(err, ErrDecryptionFailed) {
				t.Errorf("wrong failure scope: %v", err)
			}
		})
	}
	for _, body := range []string{
		"data: " + `{"encrypted_event":"bad","id":""}` + "\n",
		"data: " + `{"encrypted_event":null}` + "\n",
		"data: " + `{"choices":[]}` + "\n",
		first + second + done, second + first + end + done, first + first, first + end} {
		if err := vectorV4(t, true).VerifyStream(strings.NewReader(body)); !errors.Is(err, ErrDecryptionFailed) {
			t.Errorf("missing authentication failure: %v", err)
		}
	}
	sentinel := errors.New("untrusted diagnostic")
	for _, prefix := range []string{"", first + second + end + done} {
		err := vectorV4(t, true).VerifyStream(io.MultiReader(strings.NewReader(prefix), iotest.ErrReader(sentinel)))
		if !errors.Is(err, sentinel) || strings.Contains(err.Error(), sentinel.Error()) {
			t.Error("reader error classification or disclosure")
		}
	}
	_, err := vectorV4(t, false).Relay(t.Context(), httptest.NewRecorder(), iotest.ErrReader(context.Canceled))
	if !errors.Is(err, context.Canceled) {
		t.Error("lost cancellation")
	}
}

func TestNearV4OpenRequest(t *testing.T) {
	pub, seed := ed25519KeyPairHex(t)
	defer clear(seed)
	priv, err := ed25519SeedToX25519(seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseNearModelKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, stream := range []bool{false, true} {
		body := []byte(`{"model":"m","messages":[],"stream":false}`)
		if stream {
			body = bytes.Replace(body, []byte("false"), []byte("true"), 1)
		}
		before := time.Now().Unix()
		result, err := SealNearChat(body, key, nearChatPath, "m", stream)
		if err != nil {
			t.Fatal(err)
		}
		v := result.NearV4
		t.Cleanup(v.Zero)
		var envelope struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
			CT     string `json:"encrypted_request"`
		}
		unknown, err := jsonstrict.UnmarshalObject(result.Body, &envelope, "request")
		if err != nil || len(unknown) != 0 || envelope.Model != "m" || envelope.Stream != stream {
			t.Fatal("wrong envelope")
		}
		frame, err := DecryptXChaCha20WithAAD(envelope.CT, priv, v.requestAAD("m"))
		if err != nil || len(frame) != 256 || frame[0] != 4 || binary.BigEndian.Uint64(frame[1:]) < uint64(before) || subtle.ConstantTimeCompare(frame[9:25], v.nonce[:]) != 1 || binary.BigEndian.Uint32(frame[25:]) != uint32(len(body)) || !bytes.Equal(frame[29:29+len(body)], body) || !bytes.Equal(frame[29+len(body):], make([]byte, 256-29-len(body))) {
			t.Fatal("invalid sealed request frame")
		}
		if _, err := DecryptXChaCha20WithAAD(envelope.CT, priv, v.requestAAD("other")); err == nil {
			t.Error("accepted wrong route")
		}
	}
}

func TestNearV4AuthenticationBeforeMetadata(t *testing.T) {
	for _, tc := range []struct {
		body string
		auth bool
	}{
		{`{"choices":[{"message":{}}]}`, true},
		{`{"encrypted_response":null}`, true},
		{`{"encrypted_response":"bad","extra":1}`, true},
		{`{"encrypted_response":"` + v4response + `","extra":1}`, false},
		{`{"encrypted_response":"` + v4response + `","id":""}`, false},
		{`{"encrypted_response":"` + v4response + `","usage":false}`, false},
	} {
		v := vectorV4(t, false)
		w := httptest.NewRecorder()
		_, err := v.Relay(t.Context(), w, strings.NewReader(tc.body))
		if err == nil || errors.Is(err, ErrDecryptionFailed) != tc.auth || v.salt != nil || v.sequence != 0 || v.ended || w.Body.Len() != 0 {
			t.Fatal("wrong failure scope or rejected reply changed session")
		}
	}
}

type failingFirstWriteRecorder struct {
	headers  http.Header
	statuses []int
	body     bytes.Buffer
	failNext bool
}

func (f *failingFirstWriteRecorder) Header() http.Header {
	if f.headers == nil {
		f.headers = make(http.Header)
	}
	return f.headers
}

func (f *failingFirstWriteRecorder) WriteHeader(code int) {
	f.statuses = append(f.statuses, code)
}

func (f *failingFirstWriteRecorder) Write(p []byte) (int, error) {
	if len(f.statuses) == 0 {
		f.statuses = append(f.statuses, http.StatusOK)
	}
	if f.failNext {
		f.failNext = false
		return 0, errors.New("client write failed")
	}
	return f.body.Write(p)
}

func (f *failingFirstWriteRecorder) Flush() {}

func TestNearV4RelayFirstWriteErrorDoesNotReturn502(t *testing.T) {
	first := "data: {\"encrypted_event\":\"" + v4first + "\"}\n\n"
	rec := &failingFirstWriteRecorder{failNext: true}
	_, err := vectorV4(t, true).Relay(t.Context(), rec, strings.NewReader(first))
	if err == nil {
		t.Fatal("expected error when first write fails")
	}
	WriteRelayError(rec, err)
	if len(rec.statuses) != 1 || rec.statuses[0] != http.StatusOK {
		t.Fatalf("statuses = %v, want single [200] without 502 after commit", rec.statuses)
	}
	if !strings.Contains(rec.body.String(), "event: error\n") {
		t.Fatalf("expected SSE error event after committed header, got %q", rec.body.String())
	}
}

func TestSealRelayedNearChat(t *testing.T) {
	key, err := ParseNearModelKey(v4public)
	if err != nil {
		t.Fatal(err)
	}
	res, err := SealRelayedNearChat(
		[]byte(`{"model":"public-alias","messages":[{"role":"user","content":"secret"}]}`),
		key, "public-alias", "org/upstream-model", false,
	)
	if err != nil {
		t.Fatalf("SealRelayedNearChat: %v", err)
	}
	defer res.NearV4.Zero()
	if res.NearV4 == nil || !bytes.Contains(res.Body, []byte(`"model":"org/upstream-model"`)) || bytes.Contains(res.Body, []byte("secret")) {
		t.Fatalf("unexpected sealed relay body: %s", res.Body)
	}
	h := res.NearV4.Headers()
	if h["X-Encryption-Version"] != "4" || h["X-Signing-Algo"] != "ed25519" || h["X-No-Aliasing"] != "true" || subtle.ConstantTimeCompare([]byte(h["X-Client-Pub-Key"]), []byte(res.NearV4.ReplyKey())) != 1 {
		t.Fatalf("unexpected NEAR v4 headers: %v", h)
	}
	for _, tc := range []struct {
		name   string
		body   string
		stream bool
	}{
		{"wrong model", `{"model":"other","messages":[{"role":"user","content":"x"}]}`, false},
		{"missing model", `{"messages":[{"role":"user","content":"x"}]}`, false},
		{"null model", `{"model":null,"messages":[{"role":"user","content":"x"}]}`, false},
		{"duplicate model", `{"model":"other","model":"public-alias","messages":[{"role":"user","content":"x"}]}`, false},
		{"case alias model", `{"Model":"public-alias","messages":[{"role":"user","content":"x"}]}`, false},
		{"null stream", `{"model":"public-alias","stream":null,"messages":[{"role":"user","content":"x"}]}`, false},
		{"stream mismatch", `{"model":"public-alias","stream":true,"messages":[{"role":"user","content":"x"}]}`, false},
		{"multiple choices", `{"model":"public-alias","n":2,"messages":[{"role":"user","content":"x"}]}`, false},
		{"null n", `{"model":"public-alias","n":null,"messages":[{"role":"user","content":"x"}]}`, false},
		{"non-object", `["public-alias"]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SealRelayedNearChat([]byte(tc.body), key, "public-alias", "org/upstream-model", tc.stream)
			if err == nil || got.NearV4 != nil {
				got.NearV4.Zero()
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
