package provider

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestKeyRejection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		media, body string
		want        bool
		bad         bool
	}{
		{"unknown", 200, "application/json", `{}`, false, true},
		{"unknown", 400, "application/json", `{}`, false, true},
		{"phalacloud", 400, "application/json", `{"error":{"type":"invalid_request_error","message":"Decryption failed"}}`, false, false},
		{"phalacloud", 412, "application/json", `{"error":{"message":"none can serve","type":"session_not_accepted","code":null,"param":null}}`, true, false},
		{"phalacloud", 412, "application/json", `{"error":{"message":"other","type":"invalid_request_error","code":null,"param":null}}`, false, false},
		{"phalacloud", 412, "text/plain", `{"error":{"message":"none can serve","type":"session_not_accepted","code":null,"param":null}}`, false, false},
		{"phalacloud", 412, "application/json", `{"error":{"type":"session_not_accepted"}}`, false, true},
		{"phalacloud", 503, "application/json", `{"error":{"message":"none can serve","type":"session_not_accepted","code":null,"param":null}}`, false, false},
		{"tinfoil_v3_cloud", 422, "application/problem+json", `{"type":"urn:ietf:params:ehbp:error:key-config"}`, true, false},
		{"tinfoil_v3_direct", 422, "application/problem+json", `{"type":"other","title":"key-config"}`, false, false},
		{"tinfoil_v3_cloud", 422, "application/json", `{"type":"urn:ietf:params:ehbp:error:key-config"}`, false, false},
		{"tinfoil_v3_cloud", 422, "application/problem+json", `{"title":"key-config"}`, false, true},
		{"tinfoil_v3_cloud", 422, "application/problem+json", strings.Repeat("x", (64<<10)+1), false, true},
		{"tinfoil_v3_cloud", 503, "application/problem+json", `{"type":"urn:ietf:params:ehbp:error:key-config"}`, false, false},
		{"neardirect", 400, "application/json", `{"error":{"type":"bad_request","message":"Decryption failed"}}`, true, false},
		{"nearcloud", 400, "application/json", `{"error":{"type":"invalid_request_error","message":"Decryption failed"}}`, true, false},
		{"nearcloud", 400, "application/json", `{"error":{"type":"invalid_request_error","message":"Decryption failed!"}}`, false, false},
	} {
		t.Run(tc.name+tc.body[:min(len(tc.body), 35)], func(t *testing.T) {
			resp := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.media}}, Body: io.NopCloser(strings.NewReader(tc.body))}
			got, err := KeyRejection(resp, keyRejectionProvider(tc.name), "/v1/chat/completions")
			defer resp.Body.Close()
			if got != tc.want || (err != nil) != tc.bad {
				t.Fatalf("rejection=%v err=%v", got, err)
			}
			if !tc.bad {
				body, err := io.ReadAll(resp.Body)
				if err != nil || string(body) != tc.body {
					t.Fatal("response body was consumed")
				}
			}
		})
	}
}

func TestNearKeyRejectionEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name, path, errType string
		want                bool
	}{
		{"neardirect", "/v1/chat/completions", "bad_request", true},
		{"neardirect", "/v1/embeddings", "bad_request", true},
		{"neardirect", "/v1/images/generations", "bad_request", true},
		{"neardirect", "/v1/rerank", "bad_request", true},
		{"neardirect", "/v1/score", "bad_request", true},
		{"neardirect", "/v1/audio/transcriptions", "bad_request", false},
		{"nearcloud", "/v1/chat/completions", "invalid_request_error", true},
		{"nearcloud", "/v1/chat/completions", "bad_request", false},
		{"nearcloud", "/v1/embeddings", "provider_error", true},
		{"nearcloud", "/v1/embeddings", "bad_request", false},
		{"nearcloud", "/v1/images/generations", "bad_request", false},
		{"nearcloud", "/v1/rerank", "bad_request", false},
		{"nearcloud", "/v1/score", "bad_request", false},
		{"nearcloud", "/v1/audio/transcriptions", "bad_request", false},
		{"tinfoil_v3_cloud", "/v1/chat/completions", "bad_request", false},
	} {
		body := `{"error":{"type":"` + tc.errType + `","message":"Decryption failed"}}`
		resp := &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
		rejected, err := KeyRejection(resp, keyRejectionProvider(tc.name), tc.path)
		resp.Body.Close()
		if err != nil || rejected != tc.want {
			t.Errorf("%s %s (%s): rejected=%v err=%v, want %v", tc.name, tc.path, tc.errType, rejected, err, tc.want)
		}
	}
}

func TestNearKeyRejectionRejectsMalformedDetail(t *testing.T) {
	for _, detail := range []string{
		`{"type":"bad_request","message":"Decryption failed","unexpected":true}`,
		`{"type":"bad_request"}`,
		`{"message":"Decryption failed"}`,
		`{"type":null,"message":"Decryption failed"}`,
		`{"type":42,"message":"Decryption failed"}`,
		`null`, `[]`, `"error"`, `{}`,
	} {
		t.Run(detail, func(t *testing.T) {
			resp := &http.Response{StatusCode: http.StatusBadRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":` + detail + `}`))}
			retry, err := KeyRejection(resp, keyRejectionProvider("neardirect"), "/v1/chat/completions")
			defer resp.Body.Close()
			if retry || err == nil {
				t.Fatalf("malformed detail: retry=%v err=%v", retry, err)
			}
		})
	}
}

func TestNearCloudExactStaleKeyRejection(t *testing.T) {
	valid := `{"error":{"type":"provider_error","message":"` + nearStaleKeyMessage + `"}}`
	for _, tt := range []struct {
		name, path, body string
		status           int
		want             bool
	}{
		{"nearcloud", "/v1/chat/completions", valid, 421, true},
		{"nearcloud", "/v1/chat/completions", strings.TrimSuffix(valid, "}}") + `,"param":null,"code":null}}`, 421, true},
		{"neardirect", "/v1/chat/completions", valid, 421, false},
		{"nearcloud", "/v1/images/generations", valid, 421, false},
		{"nearcloud", "/v1/embeddings", valid, 421, false},
		{"nearcloud", "/v1/chat/completions", valid, 400, false},
		{"nearcloud", "/v1/chat/completions", strings.Replace(valid, "provider_error", "invalid_request_error", 1), 421, false},
		{"nearcloud", "/v1/chat/completions", strings.Replace(valid, "retry.", "retry!", 1), 421, false},
	} {
		resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(tt.body))}
		got, err := KeyRejection(resp, keyRejectionProvider(tt.name), tt.path)
		resp.Body.Close()
		if err != nil || got != tt.want {
			t.Fatalf("%s %s status %d: rejected=%v err=%v", tt.name, tt.path, tt.status, got, err)
		}
	}
	for _, field := range []string{"param", "code"} {
		for _, value := range []string{`"text"`, `0`, `false`, `[]`, `{}`} {
			body := strings.TrimSuffix(valid, "}}") + `,"` + field + `":` + value + `}}`
			resp := &http.Response{StatusCode: http.StatusMisdirectedRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
			got, err := KeyRejection(resp, keyRejectionProvider("nearcloud"), "/v1/chat/completions")
			resp.Body.Close()
			if got || err == nil {
				t.Fatal("non-null optional stale-key field authorized recovery")
			}
		}
	}
	for _, body := range []string{
		strings.TrimSuffix(valid, "}}") + `,"unknown":true}}`,
		strings.TrimSuffix(valid, "}}") + `,"type":"provider_error"}}`,
		strings.TrimSuffix(valid, "}}") + `,"t\u0079pe":"provider_error"}}`,
		`{"error":{"type":"provider_error"}}`,
		strings.Repeat("x", (64<<10)+1),
	} {
		resp := &http.Response{StatusCode: http.StatusMisdirectedRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
		got, err := KeyRejection(resp, keyRejectionProvider("nearcloud"), "/v1/chat/completions")
		resp.Body.Close()
		if got || err == nil {
			t.Fatal("malformed stale-key response authorized recovery")
		}
	}
}

// keyRejectionProvider is a provider with the name and the fields that
// select its key rejection, as construction sets them. An unknown name gets
// none.
func keyRejectionProvider(name string) *Provider {
	p := &Provider{Name: name}
	switch name {
	case "phalacloud":
		p.AuthorizationKey, p.ACISessions, p.ClassifyRejection = AuthorizationKeyACIv2, true, ACISessionRejection
	case "neardirect":
		p.AuthorizationKey, p.ClassifyRejection = AuthorizationKeyNearModel, NearDirectRejection
	case "nearcloud":
		p.AuthorizationKey, p.RoutesByModelKey, p.ClassifyRejection = AuthorizationKeyNearModel, true, NearCloudRejection
	case "tinfoil_v3_cloud", "tinfoil_v3_direct":
		p.AuthorizationKey, p.ClassifyRejection = AuthorizationKeyEHBP, EHBPRejection
	}
	return p
}

func TestRejectionRequiresOneContentType(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		media, body string
	}{
		{"neardirect", 400, "application/json", `{"error":{"type":"bad_request","message":"Decryption failed"}}`},
		{"nearcloud", 421, "application/json", `{"error":{"type":"provider_error","message":"` + nearStaleKeyMessage + `"}}`},
		{"phalacloud", 412, "application/json", `{"error":{"type":"session_not_accepted","message":"none","code":null,"param":null}}`},
		{"tinfoil_v3_cloud", 422, "application/problem+json", `{"type":"urn:ietf:params:ehbp:error:key-config"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, values := range [][]string{nil, {tc.media, tc.media}, {tc.media, "text/plain"}, {"text/plain", tc.media}} {
				body := strings.NewReader(tc.body)
				resp := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": values}, Body: io.NopCloser(body)}
				rejected, err := KeyRejection(resp, keyRejectionProvider(tc.name), "/v1/chat/completions")
				resp.Body.Close()
				if err == nil || rejected || body.Len() != len(tc.body) {
					t.Errorf("ambiguous media type %v authorized rejection or consumed the body", values)
				}
			}
		})
	}
}

func TestNearV4Rejection(t *testing.T) {
	p := keyRejectionProvider("nearcloud")
	p.NearV4Selected = func(m string) bool { return m == "sealed" }
	for _, tc := range []struct {
		model  string
		status int
		body   string
		want   bool
	}{
		{"sealed", 400, `{"error":{"type":"invalid_request_error","message":"Decryption failed"}}`, false},
		{"ordinary", 400, `{"error":{"type":"invalid_request_error","message":"Decryption failed"}}`, true},
		{"sealed", 421, `{"error":{"type":"provider_error","message":"` + nearStaleKeyMessage + `"}}`, true},
	} {
		resp := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.body))}
		got, err := InferenceRejection(resp, p, "/v1/chat/completions", tc.model)
		if err != nil || got != tc.want {
			t.Errorf("status %d: %v %v", tc.status, got, err)
		}
	}
}

func TestSealedRelayRejection(t *testing.T) {
	const stale = `{"error":{"type":"invalid_request_error","message":"test","code":"e2ee_attestation_stale"}}`
	p := &Provider{
		KeyOnlyAuthorization: true,
		ChatPath:             "/api/v1/chat/completions",
		ClassifyRejection:    NearV4RelayRejection,
		NearV4RelayModel: func(m string) string {
			if m == "sealed" {
				return "org/model"
			}
			return ""
		},
	}
	for _, tc := range []struct {
		model, path, body string
		status            int
		want, bad         bool
	}{
		{"sealed", p.ChatPath, stale, 421, true, false},
		{"legacy", p.ChatPath, stale, 421, false, false},
		{"sealed", "/v1/chat/completions", stale, 421, false, false},
		{"sealed", p.ChatPath, stale, 400, false, false},
		{"sealed", p.ChatPath, strings.Replace(stale, "e2ee_attestation_stale", "other", 1), 421, false, false},
		{"sealed", p.ChatPath, strings.Replace(stale, `"code":`, `"code":"wrong","code":`, 1), 421, false, true},
	} {
		resp := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.body))}
		got, err := InferenceRejection(resp, p, tc.path, tc.model)
		if got != tc.want || (err != nil) != tc.bad {
			t.Errorf("unexpected rejection decision %t, error %v", got, err)
		}
	}
}
