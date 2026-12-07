package proxy

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/trustedrouter"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"github.com/golang-jwt/jwt/v5"
)

const (
	proxyTRDigest = "sha256:4d3779abfc121270efbc96b94a43c9273850f4b6ee61e0f8b2b5b53663796ea4"
	proxyTRRef    = trustedrouter.ExpectedImageRepoPrefix + ":gcp-release-96002b31"
)

func TestProxyTrustedRouter_SPKIPinnedForwardAndBlock(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		rogueKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		signKey := key
		var upstream *httptest.Server
		var gotAuth string
		var gotModel string

		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                attestation.DefaultGCPCSIssuer,
				"jwks_uri":                              upstream.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		})
		mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"kid": "proxy-tr-kid",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				}},
			})
		})
		mux.HandleFunc("/gcp-release.json", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"accepted_image_digests": ["` + proxyTRDigest + `"],
				"attestation_audience": "quill-cloud",
				"attestation_issuer": "https://confidentialcomputing.googleapis.com",
				"image_digest": "` + proxyTRDigest + `",
				"image_reference": "` + proxyTRRef + `",
				"platform": "gcp-confidential-space"
			}`))
		})
		mux.HandleFunc("/attestation", func(w http.ResponseWriter, r *http.Request) {
			nonceHex := r.URL.Query().Get("nonce")
			leafSum := sha256.Sum256(upstream.Certificate().Raw)
			certHash := hex.EncodeToString(leafSum[:])
			now := time.Now().UTC()
			claims := jwt.MapClaims{
				"iss":       attestation.DefaultGCPCSIssuer,
				"aud":       trustedrouter.DefaultAudience,
				"iat":       now.Add(-time.Minute).Unix(),
				"nbf":       now.Add(-time.Minute).Unix(),
				"exp":       now.Add(time.Hour).Unix(),
				"eat_nonce": []string{certHash, nonceHex},
				"secboot":   true,
				"hwmodel":   "GCP_INTEL_TDX",
				"swname":    "CONFIDENTIAL_SPACE",
				"dbgstat":   "disabled-since-boot",
				"submods": map[string]any{
					"confidential_space": map[string]any{
						"monitoring_enabled": map[string]any{"memory": false},
					},
					"container": map[string]any{
						"image_reference": proxyTRRef,
						"image_digest":    proxyTRDigest,
					},
					"gce": map[string]any{
						"zone":          "us-central1-a",
						"instance_name": "quill-enclave-proxy-test",
					},
				},
				"tdx": map[string]any{
					"gcp_attester_tcb_status":    "UpToDate",
					"gcp_attester_tcb_date":      "2025-05-14T00:00:00Z",
					"tcb_evaluation_data_number": 19,
				},
			}
			mu.Lock()
			sk := signKey
			mu.Unlock()
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			tok.Header["kid"] = "proxy-tr-kid"
			signed, err := tok.SignedString(sk)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/cbor")
			_, _ = w.Write([]byte(signed))
		})
		mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			gotAuth = r.Header.Get("Authorization")
			gotModel = body.Model
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hi"}}]}`))
		})

		upstream = authority.NewTLSServer(t, mux)
		defer upstream.Close()

		newServer := func() *Server {
			srv, err := New(&config.Config{
				ListenAddr: "127.0.0.1:0",
				Offline:    false,
				Providers: map[string]*config.Provider{
					"trustedrouter": {
						Name:    "trustedrouter",
						BaseURL: upstream.URL,
						APIKey:  "sk-tr-proxy-test",
						E2EE:    false,
					},
				},
			})
			if err != nil {
				t.Fatalf("proxy.New: %v", err)
			}
			srv.gcpCSVerifier = attestation.NewGCPCSVerifier(
				upstream.URL+"/.well-known/openid-configuration", "", attestation.DefaultGCPCSIssuer)
			srv.trustReleaseURL = upstream.URL + "/gcp-release.json"
			return srv
		}

		// Valid Confidential Space gateway attestation authorizes SPKI-pinned forwarding.
		srv := newServer()
		defer srv.Close()

		reqBody := []byte(`{"model":"trustedrouter:openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
		rec := newInferenceRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(reqBody))
		req.Header.Set("Content-Type", "application/json")
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("valid proxy chat status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		mu.Lock()
		auth, model := gotAuth, gotModel
		mu.Unlock()
		if auth != "Bearer sk-tr-proxy-test" {
			t.Errorf("upstream Authorization = %q, want Bearer sk-tr-proxy-test", auth)
		}
		if model != "openai/gpt-4o-mini" {
			t.Errorf("upstream model = %q, want openai/gpt-4o-mini", model)
		}

		// Cached report endpoint serves the gateway attestation report.
		repRec := newInferenceRecorder()
		repReq := httptest.NewRequest(http.MethodGet, "/v1/tee/report?provider=trustedrouter&model=openai/gpt-4o-mini", http.NoBody)
		srv.ServeHTTP(repRec, repReq)
		if repRec.Code != http.StatusOK {
			t.Fatalf("GET /v1/tee/report status = %d, want 200; body=%s", repRec.Code, repRec.Body.String())
		}

		// Forged gateway JWT must fail closed and refuse forwarding (HTTP 502).
		mu.Lock()
		signKey = rogueKey
		mu.Unlock()
		srvBad := newServer()
		defer srvBad.Close()

		badRec := newInferenceRecorder()
		badReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(reqBody))
		badReq.Header.Set("Content-Type", "application/json")
		srvBad.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadGateway {
			t.Fatalf("forged JWT proxy status = %d, want 502; body=%s", badRec.Code, badRec.Body.String())
		}
	})
}
