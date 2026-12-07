package integration

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/trustedrouter"
	"github.com/13rac1/teep/internal/verify"
	"github.com/golang-jwt/jwt/v5"
)

const (
	trTestImageDigest = "sha256:4d3779abfc121270efbc96b94a43c9273850f4b6ee61e0f8b2b5b53663796ea4"
	trTestImageRef    = trustedrouter.ExpectedImageRepoPrefix + ":gcp-release-96002b31"
)

type trustedRouterMockEnv struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string
	now    time.Time

	mu          sync.Mutex
	signKey     *rsa.PrivateKey
	overrideFn  func(claims map[string]any)
	releaseJSON string
}

func newTrustedRouterMockEnv(t *testing.T) *trustedRouterMockEnv {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	env := &trustedRouterMockEnv{
		key:     key,
		signKey: key,
		kid:     "gcp-cs-fixture-key",
		now:     time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		releaseJSON: `{
			"accepted_image_digests": ["` + trTestImageDigest + `"],
			"accepted_image_references": ["` + trTestImageRef + `"],
			"attestation_audience": "quill-cloud",
			"attestation_issuer": "https://confidentialcomputing.googleapis.com",
			"image_digest": "` + trTestImageDigest + `",
			"image_reference": "` + trTestImageRef + `",
			"platform": "gcp-confidential-space"
		}`,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                attestation.DefaultGCPCSIssuer,
			"jwks_uri":                              env.server.URL + "/jwks",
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
				"kid": env.kid,
				"n":   base64.RawURLEncoding.EncodeToString(env.key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(env.key.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/gcp-release.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(env.releaseJSON))
	})
	mux.HandleFunc("/attestation", func(w http.ResponseWriter, r *http.Request) {
		nonceHex := r.URL.Query().Get("nonce")
		leafSum := sha256.Sum256(env.server.Certificate().Raw)
		certHash := hex.EncodeToString(leafSum[:])

		claims := map[string]any{
			"iss":       attestation.DefaultGCPCSIssuer,
			"aud":       trustedrouter.DefaultAudience,
			"iat":       env.now.Add(-time.Minute).Unix(),
			"nbf":       env.now.Add(-time.Minute).Unix(),
			"exp":       env.now.Add(time.Hour).Unix(),
			"eat_nonce": []string{certHash, nonceHex},
			"secboot":   true,
			"hwmodel":   "GCP_INTEL_TDX",
			"swname":    "CONFIDENTIAL_SPACE",
			"swversion": []string{"261100"},
			"dbgstat":   "disabled-since-boot",
			"submods": map[string]any{
				"confidential_space": map[string]any{
					"support_attributes": []string{"LATEST", "STABLE", "USABLE"},
					"monitoring_enabled": map[string]any{"memory": false},
				},
				"container": map[string]any{
					"image_reference": trTestImageRef,
					"image_digest":    trTestImageDigest,
				},
				"gce": map[string]any{
					"zone":          "us-central1-a",
					"project_id":    "quill-cloud-proxy",
					"instance_name": "quill-enclave-fixture-1",
				},
			},
			"tdx": map[string]any{
				"gcp_attester_tcb_status":    "UpToDate",
				"gcp_attester_tcb_date":      "2025-05-14T00:00:00Z",
				"tcb_evaluation_data_number": 19,
			},
		}
		env.mu.Lock()
		sk := env.signKey
		fn := env.overrideFn
		env.mu.Unlock()
		if fn != nil {
			fn(claims)
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
		tok.Header["kid"] = env.kid
		signed, err := tok.SignedString(sk)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		_, _ = w.Write([]byte(signed))
	})

	env.server = httptest.NewTLSServer(mux)
	t.Cleanup(env.server.Close)
	return env
}

func TestIntegration_TrustedRouter_Fixture(t *testing.T) {
	env := newTrustedRouterMockEnv(t)
	cfg := &config.Config{
		Providers: map[string]*config.Provider{
			"trustedrouter": {
				Name:    "trustedrouter",
				BaseURL: env.server.URL,
				E2EE:    false,
			},
		},
	}
	cp := cfg.Providers["trustedrouter"]
	verifier := attestation.NewGCPCSVerifier(env.server.URL+"/.well-known/openid-configuration", "", attestation.DefaultGCPCSIssuer)
	defer verifier.Shutdown()

	captureDir := t.TempDir()
	report, err := verify.Run(t.Context(), &verify.Options{
		Config:           cfg,
		Provider:         cp,
		ProviderName:     "trustedrouter",
		ModelName:        "openai/gpt-4o-mini",
		CaptureDir:       captureDir,
		Offline:          false,
		Client:           env.server.Client(),
		GCPCSVerifier:    verifier,
		TrustReleaseURL:  env.server.URL + "/gcp-release.json",
		VerificationTime: env.now,
	})
	if err != nil {
		t.Fatalf("verify.Run (with capture + replay self-check): %v", err)
	}

	logReportFactors(t, report)
	assertNoEnforcedFailures(t, report)
	assertMustPass(t, report, []string{
		attestation.FactorNonceMatch,
		attestation.FactorTLSKeyBinding,
		attestation.FactorGWNonceMatch,
		attestation.FactorGWQuotePresent,
		attestation.FactorGWQuoteStructure,
		attestation.FactorGWCertChain,
		attestation.FactorGWQuoteSignature,
		attestation.FactorGWDebugDisabled,
		attestation.FactorGWMeasurement,
		attestation.FactorGWHardwareConfig,
		attestation.FactorGWReportData,
		attestation.FactorGWTCBCurrent,
		attestation.FactorGWTCBNotRevoked,
	})
	// Core model-host quote must honestly report FAIL (not Pass or N/A).
	if f := findFactor(t, report, attestation.FactorTEEQuotePresent); f.Status != attestation.Fail || f.Enforced {
		t.Errorf("tee_quote_present = %s (enforced=%v), want Fail (enforced=false)", f.Status, f.Enforced)
	}
	logReportResult(t, report)

	// Negative cases: every tampered gateway claim must block.
	rogueKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	negCases := []struct {
		name     string
		setup    func()
		wantFail string
	}{
		{
			name: "forged_signature",
			setup: func() {
				env.mu.Lock()
				env.signKey = rogueKey
				env.overrideFn = nil
				env.mu.Unlock()
			},
			wantFail: attestation.FactorGWQuoteSignature,
		},
		{
			name: "digest_mismatch",
			setup: func() {
				env.mu.Lock()
				env.signKey = env.key
				env.overrideFn = func(c map[string]any) {
					c["submods"].(map[string]any)["container"].(map[string]any)["image_digest"] = "sha256:" + strings.Repeat("00", 32)
				}
				env.mu.Unlock()
			},
			wantFail: attestation.FactorGWMeasurement,
		},
		{
			name: "tls_cert_substitution",
			setup: func() {
				env.mu.Lock()
				env.signKey = env.key
				env.overrideFn = func(c map[string]any) {
					eat := c["eat_nonce"].([]string)
					c["eat_nonce"] = []string{strings.Repeat("ff", 32), eat[1]}
				}
				env.mu.Unlock()
			},
			wantFail: attestation.FactorGWReportData,
		},
		{
			name: "debug_enabled",
			setup: func() {
				env.mu.Lock()
				env.signKey = env.key
				env.overrideFn = func(c map[string]any) {
					c["dbgstat"] = "enabled"
				}
				env.mu.Unlock()
			},
			wantFail: attestation.FactorGWDebugDisabled,
		},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			v := verifier.Clone()
			defer v.Shutdown()
			rep, err := verify.Run(t.Context(), &verify.Options{
				Config:           cfg,
				Provider:         cp,
				ProviderName:     "trustedrouter",
				ModelName:        "openai/gpt-4o-mini",
				Client:           env.server.Client(),
				GCPCSVerifier:    v,
				TrustReleaseURL:  env.server.URL + "/gcp-release.json",
				VerificationTime: env.now,
			})
			if err != nil {
				t.Fatalf("verify.Run: %v", err)
			}
			if !rep.Blocked() {
				t.Fatalf("expected report to be blocked for %s", tc.name)
			}
			if f := findFactor(t, rep, tc.wantFail); f.Status != attestation.Fail || !f.Enforced {
				t.Errorf("%s: factor %s = %s (enforced=%v), want Fail (enforced=true)", tc.name, tc.wantFail, f.Status, f.Enforced)
			}
		})
	}
}
