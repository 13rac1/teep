package venice_test

import (
	"bytes"
	"crypto/subtle"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/registry"
)

func TestRelaySelection(t *testing.T) {
	cp := &config.Provider{Name: "venice", BaseURL: "https://api.venice.ai", E2EE: true, Routes: []config.VeniceRoute{
		{Model: "alias", Upstream: "org/model", Protocol: "near-v4", Format: attestation.FormatNear},
		{Model: "legacy", Upstream: "org/other", Protocol: "v1", Format: attestation.FormatDstack},
	}}
	p, err := registry.New(cp, true, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	cp.Routes[0].Protocol = "v1"
	if p.AllowAuthorizedRetry || !p.UsesNearV4("alias") || p.UsesNearV4("legacy") || registry.ForModel(p, &config.Config{}, "legacy") != p {
		t.Fatal("selection escaped its route")
	}
	scoped := registry.ForModel(p, &config.Config{}, "alias")
	if scoped == p {
		t.Fatal("expected scoped provider for near-v4 alias")
	}
	wantNear := nearcloud.DefaultMeasurementPolicy()
	for rtmr := range wantNear.RTMRAllow[0] {
		if _, ok := scoped.MeasurementPolicy.RTMRAllow[0][rtmr]; !ok {
			t.Fatalf("scoped MeasurementPolicy missing nearcloud RTMR0 %s", rtmr)
		}
	}
	override := map[string]struct{}{"aa": {}}
	overridden := registry.ForModel(p, &config.Config{
		ProviderPolicies: map[string]attestation.MeasurementPolicy{
			"venice": {MRTDAllow: override},
		},
	}, "alias")
	if _, ok := overridden.MeasurementPolicy.MRTDAllow["aa"]; !ok {
		t.Fatal("scoped MeasurementPolicy ignored user provider override")
	}
	key, err := e2ee.ParseNearModelKey("89154a43a47684742c3d1753252bb6f49f61da9d8c84fc9b1def2df130cb2d93")
	if err != nil {
		t.Fatal(err)
	}
	in := provider.InferenceInput{Model: "alias", ModelKey: key, Body: []byte(`{"model":"alias","messages":[{"role":"user","content":"private-text"}]}`), Path: p.ChatPath, Endpoint: e2ee.EndpointChat, BackendFormat: attestation.FormatNear}
	req, enc, err := provider.PrepareInference(t.Context(), p, p.StaticRoute, &in)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.NearV4.Zero()
	h := req.Header
	if enc.NearV4 == nil || enc.Session != nil || !bytes.Contains(enc.Body, []byte(`"model":"org/model"`)) || bytes.Contains(enc.Body, []byte("private-text")) || h.Get("X-Venice-Model-Id") != "alias" || h.Get("X-Venice-Tee-E2ee-Version") != "near-v4" || h.Get("X-Venice-Tee-Signing-Algo") != "ed25519" || h.Get("X-Encryption-Version") != "" || subtle.ConstantTimeCompare([]byte(h.Get("X-Venice-Tee-Model-Pub-Key")), []byte(key.Hex())) != 1 {
		t.Fatal("wrong relay request")
	}
	for _, change := range []func(*provider.InferenceInput){
		func(x *provider.InferenceInput) { x.ModelKey = e2ee.NearModelKey{} },
		func(x *provider.InferenceInput) { x.BackendFormat = attestation.FormatDstack },
		func(x *provider.InferenceInput) { x.Path = "/v1/chat/completions" },
		func(x *provider.InferenceInput) { x.Body = []byte(`{"model":"other"}`) },
		func(x *provider.InferenceInput) { x.Body = []byte(`{"model":"other","model":"alias"}`) },
	} {
		bad := in
		change(&bad)
		if req, _, err := provider.PrepareInference(t.Context(), p, p.StaticRoute, &bad); err == nil || req != nil {
			t.Fatal("prepared invalid relay request")
		}
	}
}
