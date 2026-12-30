package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/venice"
)

func TestVeniceRouteRefusal(t *testing.T) {
	body, err := os.ReadFile("../integration/testdata/current/venice_dstack/responses/0001_api.venice.ai_api_v1_tee_attestation.body")
	if err != nil {
		t.Fatal(err)
	}
	for _, encrypted := range []bool{true, false} {
		var gets, posts atomic.Int32
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				posts.Add(1)
				return
			}
			gets.Add(1)
			_, _ = w.Write(body)
		}))
		t.Cleanup(upstream.Close)
		const model = "e2ee-qwen3-8-27b"
		cp := &config.Provider{Name: "venice", BaseURL: upstream.URL, E2EE: encrypted, APIKey: "test", Routes: []config.VeniceRoute{{Model: model, Upstream: "Qwen/Qwen3.8-27B", Format: "aci/1", Protocol: "v1"}}}
		s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{"venice": cp}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		s.providers[cp.Name].Attester.(*venice.Attester).SetClient(upstream.Client())
		if encrypted {
			for _, count := range []string{`"n":2`, `"n":2,"\u006e":1`} {
				rr := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"venice:`+model+`","messages":[{"role":"user","content":"test"}],`+count+`}`))
				req.Header.Set("Content-Type", "application/json")
				s.ServeHTTP(rr, req)
				if rr.Code != http.StatusBadRequest || gets.Load() != 0 || posts.Load() != 0 {
					t.Errorf("invalid choice count: status=%d attestations=%d posts=%d", rr.Code, gets.Load(), posts.Load())
				}
			}
		}
		for _, id := range []string{"e2ee-qwen3-5-122b-a10b", "e2ee-glm-5-2-p", model} {
			for _, path := range []string{"/explore/attest", "/v1/chat/completions"} {
				rr := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"model":"venice:`+id+`","messages":[{"role":"user","content":"test"}]}`))
				req.Header.Set("Content-Type", "application/json")
				s.ServeHTTP(rr, req)
				if id != model && (rr.Code != http.StatusBadRequest || strings.TrimSpace(rr.Body.String()) != "unknown_model") {
					t.Errorf("unknown route on %s returned %d", path, rr.Code)
				}
				if rr.Code < 400 {
					t.Errorf("accepted response on %s", path)
				}
				if len(s.authorizations.snapshots()) != 0 {
					t.Error("published authorization after route refusal")
				}
			}
			if id != model {
				rr := httptest.NewRecorder()
				s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/tee/report?provider=venice&model="+id, http.NoBody))
				if rr.Code != http.StatusBadRequest || strings.TrimSpace(rr.Body.String()) != "unknown_model" {
					t.Errorf("unknown report route returned %d", rr.Code)
				}
			}
			if id != model && gets.Load() != 0 {
				t.Error("sent unlisted route")
			}
		}
		if posts.Load() != 0 || gets.Load() == 0 {
			t.Errorf("attestations=%d posts=%d", gets.Load(), posts.Load())
		}
	}
}
