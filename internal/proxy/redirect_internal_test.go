package proxy

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestInferenceRejectsRedirects(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var requests atomic.Int32
		ts, fp := newTLSBindingTestServerWithHandler(t, authority, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.Header().Set("Location", "/target")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		for _, binding := range []bool{false, true} {
			s := newTLSBindingTestServerHandle()
			t.Cleanup(s.Close)
			s.authorizations = newAuthorizationStore(2, 1, time.Second)
			var input *authorizedRequest
			if binding {
				input = tlsAuthorizationInput(t, s, "neardirect", "model", ts.URL, fp)
			} else {
				route, err := provider.NewResolvedRoute(ts.URL, "")
				if err != nil {
					t.Fatal(err)
				}
				prov := &provider.Provider{Name: "venice", BaseURL: ts.URL, StaticRoute: route}
				key, err := route.AuthorizationKey(prov, "model")
				if err != nil {
					t.Fatal(err)
				}
				candidate, err := newAuthorization(key, &attestation.VerificationReport{Provider: prov.Name, Model: "model"}, "", false, false, keyPolicyOf(prov))
				if err != nil {
					t.Fatal(err)
				}
				loadTestAuthorization(t, s.authorizations, key, candidate)
				input = &authorizedRequest{provider: prov, route: route, key: key, body: []byte(`{}`), model: "model", path: "/inference", contentType: "application/json", endpoint: e2ee.EndpointChat}
			}
			recorder := newInferenceRecorder()
			s.handleAuthorizedEndpoint(t.Context(), recorder, input)
			if recorder.Code != http.StatusBadGateway || recorder.Header().Get("Location") != "" {
				t.Fatal("authorized redirect escaped to downstream client")
			}
		}
		if requests.Load() != 2 {
			t.Fatalf("received %d requests, want two source requests", requests.Load())
		}
	})
}
