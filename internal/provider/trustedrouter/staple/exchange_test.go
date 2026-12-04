package staple

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExchange(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{true: "SSE", false: "JSON"}[stream], func(t *testing.T) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			e := Expect{KeyID: hash(pub), Nonce: "caller-generated-nonce", Provider: "chutes", Model: "synthetic"}
			header := rawURL.EncodeToString(marshal(t, map[string]any{"alg": "EdDSA", "typ": "inference-receipt+jws", "kid": e.KeyID, "jwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": rawURL.EncodeToString(pub)}}))
			request := marshal(t, map[string]any{"model": e.Model, "stream": stream})
			attachment := []byte("synthetic provider document, not hardware evidence")
			encoded := rawURL.EncodeToString(attachment)
			jsonBody := marshal(t, map[string]string{"upstream_attestation": encoded})
			now := time.Now()
			var c claims
			c.Version = 1
			c.Issuer = "https://api.trustedrouter.com"
			c.Route = "chat.completions"
			c.Time = now.Unix()
			c.Nonce = e.Nonce
			c.Model.Provider = e.Provider
			c.Model.Requested = e.Model
			c.Model.Selected = e.Model
			c.Upstream.Verified = c.Time - 20
			c.Upstream.Expires = c.Time + 30
			c.Upstream.Tier = "tee-verified"
			c.Upstream.Policy = "chutes-tdx-nvidia-e2e-v1"
			c.Upstream.Digest = hash(attachment)
			c.Req = hashClaim{Alg: "sha256", Of: "body", Hash: hash(request)}
			c.Resp = hashClaim{Alg: "sha256", Of: "body", Hash: hash(jsonBody)}
			const chunk = "{\"choices\":[]}"
			one := 1
			if stream {
				c.Resp = hashClaim{Alg: "sha256", Of: "sse-data-v1", Hash: hash([]byte(chunk + "\n")), Events: &one}
			}
			wire := func(c claims) ([]byte, string) {
				payload := rawURL.EncodeToString(marshal(t, c))
				j := jws{Protected: header, Payload: payload, Signature: rawURL.EncodeToString(ed25519.Sign(priv, []byte(header+"."+payload)))}
				if !stream {
					return jsonBody, strings.Join([]string{j.Protected, j.Payload, j.Signature}, ".")
				}
				terminal := marshal(t, map[string]any{"id": "id", "model": e.Model, "created": c.Time, "object": "chat.completion.chunk", "choices": []any{}, "inference_receipt": j, "upstream_attestation": encoded})
				return []byte("data: " + chunk + "\n\ndata: " + string(terminal) + "\n\ndata: [DONE]\n\n"), ""
			}
			body, compact := wire(c)
			b, err := bound(e, request, body, compact, now)
			if err != nil || !bytes.Equal(b, attachment) {
				t.Fatalf("unmodified: %v", err)
			}
			reject := func(e Expect, req, resp []byte, header string) {
				t.Helper()
				if _, err := bound(e, req, resp, header, now); err == nil {
					t.Fatal("accepted modified exchange")
				}
			}
			wrong := e
			wrong.KeyID = hash([]byte("untrusted key"))
			reject(wrong, request, body, compact)
			wrong = e
			wrong.Nonce = "replayed"
			reject(wrong, request, body, compact)
			wrong = e
			wrong.Provider = "tinfoil"
			reject(wrong, request, body, compact)
			reject(e, append(bytes.Clone(request), ' '), body, compact)
			reject(e, request, bytes.Replace(body, []byte(encoded), []byte("e30"), 1), compact)
			for name, f := range map[string]func(*claims){
				"expired":                 func(c *claims) { c.Upstream.Expires = c.Time },
				"old receipt":             func(c *claims) { c.Time -= 400 },
				"later verification":      func(c *claims) { c.Upstream.Verified = c.Time + 1 },
				"wrong policy":            func(c *claims) { c.Upstream.Policy = "tinfoil-snp-dual-source-v1" },
				"unsigned TLS route":      func(c *claims) { c.Upstream.Tier = "tls-webpki" },
				"wrong selected model":    func(c *claims) { c.Model.Selected = "other" },
				"wrong attachment digest": func(c *claims) { c.Upstream.Digest = hash(nil) },
				"wrong issuer":            func(c *claims) { c.Issuer = "https://example.invalid" },
			} {
				t.Run(name, func(t *testing.T) {
					cc := c
					f(&cc)
					b, h := wire(cc)
					if _, err := bound(e, request, b, h, now); err == nil {
						t.Fatal("accepted")
					}
				})
			}
			if stream {
				reject(e, request, bytes.TrimSuffix(body, []byte("data: [DONE]\n\n")), compact)
				reject(e, request, append(bytes.Clone(body), body...), compact)
				reject(e, request, bytes.Replace(body, []byte(chunk), []byte("{\"choices\":[1]}"), 1), compact)
				reject(e, request, bytes.Replace(body, []byte(`"choices":[],"created"`), []byte(`"choices":[1],"created"`), 1), compact)
			}
		})
	}
}

// A signature over arbitrary bytes does not turn them into hardware evidence.
func TestProviderDecodersFailClosed(t *testing.T) {
	for _, s := range []string{"{}", `{"report":{},"report":{}}`, `{"evidence":{"signature":"AQ=="}}`} {
		if _, err := verifyTinfoil(t.Context(), []byte(s), nil); err == nil {
			t.Error("accepted invalid SNP evidence")
		}
		if _, err := verifyChutes(t.Context(), []byte(s), nil); err == nil {
			t.Error("accepted invalid TDX evidence")
		}
	}
}
