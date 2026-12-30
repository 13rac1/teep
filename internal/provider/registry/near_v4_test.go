package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"testing"
)

func TestNearV4Selection(t *testing.T) {
	cp := &config.Provider{Name: "nearcloud", E2EE: true, NearV4Models: []string{"selected"}}
	p, err := New(cp, true, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	cp.NearV4Models[0] = "ordinary"
	if !p.UsesNearV4("selected") || p.UsesNearV4("ordinary") {
		t.Fatal("mutable selection")
	}
	route := p.StaticRoute
	k, err := route.AuthorizationKey(p, "selected")
	if err != nil {
		t.Fatal(err)
	}
	other := *p
	other.NearV4Selected = nil
	k3, err := route.AuthorizationKey(&other, "selected")
	if err != nil || k == k3 || k.SingleflightKey() == k3.SingleflightKey() {
		t.Fatal("authorization collision")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clear(priv)
	key, err := e2ee.ParseNearModelKey(hex.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	in := &provider.InferenceInput{ModelKey: key, Path: p.ChatPath, Endpoint: e2ee.EndpointChat, ContentType: "application/json"}
	for _, model := range []string{"ordinary", "selected"} {
		in.Model = model
		in.Body = []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"test"}]}`)
		req, result, err := provider.PrepareInference(t.Context(), p, route, in)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			req.Body.Close()
			result.Zero()
		})
		h := req.Header
		if subtle.ConstantTimeCompare([]byte(h.Get("X-Model-Pub-Key")), []byte(key.Hex())) != 1 {
			t.Fatal("wrong routing key")
		}
		if model == "selected" {
			if result.NearV4 == nil || result.Session != nil || h.Get("X-Encryption-Version") != "4" || h.Get("X-Encrypt-All-Fields") != "" || h.Get("X-No-Aliasing") != "true" || h.Get("X-Signing-Algo") != "ed25519" || subtle.ConstantTimeCompare([]byte(h.Get("X-Client-Pub-Key")), []byte(result.NearV4.ReplyKey())) != 1 {
				t.Fatal("wrong v4 headers")
			}
		} else if result.NearV4 != nil || result.Session == nil || h.Get("X-Encryption-Version") != "3" {
			t.Fatal("default changed")
		}
	}
	in.Endpoint = e2ee.EndpointEmbeddings
	req, _, err := provider.PrepareInference(t.Context(), p, route, in)
	if req != nil || err == nil {
		t.Fatal("unexpected downgrade")
	}
}
