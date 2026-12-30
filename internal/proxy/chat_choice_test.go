package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestSingleEncryptedChatBeforeRewrite(t *testing.T) {
	for _, prov := range []*provider.Provider{{E2EE: true, SingleChatRequestOnly: true, KeyOnlyAuthorization: true}, {E2EE: true, SingleChatRequestOnly: true, AuthorizationKey: provider.AuthorizationKeyNearModel}} {
		for _, member := range []string{`"n":2,"\u006e":1`, `"N":2`, `"n":null`, `"n":2`} {
			body := []byte(`{"model":"p:m","messages":[],` + member + `}`)
			if out, err := chatEndpoint.normalizeModel(prov, "application/json", body, "m"); err == nil || out != nil {
				t.Error("invalid n passed model rewriting")
			}
		}
		prov.E2EE = false
		if _, err := chatEndpoint.normalizeModel(prov, "application/json", []byte(`{"model":"p:m","n":2}`), "m"); err != nil {
			t.Error(err)
		}
	}
}

func TestSingleEncryptedChatRequestAliases(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var sends atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sends.Add(1) }))
		defer upstream.Close()
		for _, name := range []string{"venice", "nearcloud", "neardirect"} {
			cp := &config.Provider{Name: name, BaseURL: upstream.URL, APIKey: "test-key", E2EE: true}
			if name == "venice" {
				cp.Routes = localRoutes()
			}
			s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{name: cp}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			for _, tc := range []struct{ member, diagnostic string }{
				{`"messages":[{"role":"user","content":"ok","Content":"clear"}]`, "invalid JSON body"},
				{`"messages":[],"Messages":[{"role":"user","content":"clear"}]`, "invalid JSON body"},
				{`"messages":[{"role":"assistant","content":"ok","tool_calls":[{"function":{"Arguments":"clear"}}]}]`, "failed to normalize"},
			} {
				w := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"`+name+`:model",`+tc.member+`}`))
				req.Header.Set("Content-Type", "application/json")
				s.endpointHandler(&chatEndpoint, nil).ServeHTTP(w, req)
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.diagnostic) || sends.Load() != 0 {
					t.Errorf("%s unexpected alias rejection: status %d, upstream sends %d", name, w.Code, sends.Load())
				}
			}
		}
	})
}
