package proxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAmbiguousJSONRouteRejectedBeforeSelection(t *testing.T) {
	a := newHeldReportAttester(errors.New("unexpected attestation"))
	close(a.release)
	s, p := newReportTestServer(t, a)
	var selections atomic.Int32
	p.ValidateModel = func(string) error { selections.Add(1); return errors.New("unexpected route") }
	srv := httptest.NewTLSServer(s.mux)
	defer srv.Close()
	for _, path := range []string{"/v1/chat/completions", "/v1/embeddings"} {
		for _, body := range []string{
			`{"model":"venice:m","Model":"venice:test"}`,
			`{"model":"venice:m","model":"venice:test"}`,
			`{"model":"venice:m","mo\u0064el":"venice:test"}`,
			`{"model":"venice:m","stream":false,"Stream":true}`,
			`{"model":"venice:m","stream":null}`,
			`{"model":"venice:m","Prompt_cache_key":"test"}`,
		} {
			resp, err := srv.Client().Post(srv.URL+path, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s returned %d", path, resp.StatusCode)
			}
		}
	}
	if selections.Load() != 0 || a.calls.Load() != 0 {
		t.Fatalf("unexpected activity: %d route checks, %d attestations", selections.Load(), a.calls.Load())
	}
}

func TestJSONRouteExtension(t *testing.T) {
	for _, ep := range []*endpointConfig{&chatEndpoint, &embeddingsEndpoint} {
		selectors, err := ep.parseRequest(nil, []byte(`{"model":"venice:m","stream":false,"extension":{"Model":"x"}}`))
		if err != nil || selectors.Model != "venice:m" || selectors.Stream {
			t.Fatal("valid route rejected")
		}
	}
}

func TestRouteToolHistoryWithoutContent(t *testing.T) {
	body := []byte(`{"model":"venice:m","messages":[{"role":"assistant","tool_calls":[{"id":"one","type":"function","function":{"name":"test","arguments":"{}"}}]},{"role":"tool","tool_call_id":"one","content":"ok"}]}`)
	selectors, err := parseChatRequest(nil, body)
	if err != nil || selectors.Model != "venice:m" {
		t.Fatal("rejected assistant call without content")
	}
}
