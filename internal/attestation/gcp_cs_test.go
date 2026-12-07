package attestation

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testCSImageDigest = "sha256:4d3779ab6b1b21f42c442006684f9e2f30f25bd0a73cc79f4d787b75447f8690"
	testCSImageRepo   = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi"
	testCSImageRef    = testCSImageRepo + ":gcp-release-2026-06-01"
	testCSCertSHA256  = "eb4b1d6c56ac40c78f9b66aea3a39488edc00a36735cd2f1deb91fd2cba59c57"
)

type gcpCSTestFixture struct {
	server        *httptest.Server
	key           *rsa.PrivateKey
	kid           string
	issuer        string
	discoveryURL  string
	jwksURL       string
	jwksFetches   atomic.Int32
	mu            sync.RWMutex
	activeKeys    map[string]*rsa.PublicKey
	discoveryJSON []byte
}

func newGCPCSTestFixture(t *testing.T) *gcpCSTestFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	f := &gcpCSTestFixture{
		key:        key,
		kid:        "test-cs-key-1",
		issuer:     DefaultGCPCSIssuer,
		activeKeys: map[string]*rsa.PublicKey{"test-cs-key-1": &key.PublicKey},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.RLock()
		custom := f.discoveryJSON
		f.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		if custom != nil {
			_, _ = w.Write(custom)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.issuer,
			"jwks_uri":                              f.jwksURL,
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		f.jwksFetches.Add(1)
		f.mu.RLock()
		keys := make([]map[string]any, 0, len(f.activeKeys))
		for kid, pub := range f.activeKeys {
			keys = append(keys, rsaPublicKeyToJWK(kid, pub))
		}
		f.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})

	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	f.discoveryURL = f.server.URL + "/.well-known/openid-configuration"
	f.jwksURL = f.server.URL + "/jwks"
	return f
}

func rsaPublicKeyToJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func (f *gcpCSTestFixture) validClaims(nonce Nonce, now time.Time) map[string]any {
	return map[string]any{
		"iss":       f.issuer,
		"aud":       "quill-cloud",
		"iat":       now.Add(-5 * time.Minute).Unix(),
		"nbf":       now.Add(-5 * time.Minute).Unix(),
		"exp":       now.Add(55 * time.Minute).Unix(),
		"eat_nonce": []string{testCSCertSHA256, nonce.Hex()},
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
				"image_reference": testCSImageRef,
				"image_digest":    testCSImageDigest,
			},
			"gce": map[string]any{
				"zone":          "us-central1-a",
				"project_id":    "quill-cloud-proxy",
				"instance_name": "quill-enclave-mig-us-test",
			},
		},
		"tdx": map[string]any{
			"gcp_attester_tcb_status":    "UpToDate",
			"gcp_attester_tcb_date":      "2025-05-14T00:00:00Z",
			"tcb_evaluation_data_number": 19,
		},
	}
}

func (f *gcpCSTestFixture) sign(t *testing.T, claims map[string]any, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	if key == nil {
		key = f.key
	}
	if kid == "" {
		kid = f.kid
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return signed
}

func defaultTestCSPolicy() *GCPCSPolicy {
	return &GCPCSPolicy{
		Issuer:                  DefaultGCPCSIssuer,
		ExpectedAudience:        "quill-cloud",
		ExpectedImageDigests:    []string{testCSImageDigest},
		ExpectedImageRepoPrefix: testCSImageRepo,
		PolicySource:            "trust.trustedrouter.com/gcp-release.json (HTTPS manifest; not Sigstore-signed)",
	}
}

func testNonce(t *testing.T) Nonce {
	t.Helper()
	return NewNonce()
}

func TestGCPCSVerifier_ValidOnline(t *testing.T) {
	f := newGCPCSTestFixture(t)
	v := NewGCPCSVerifier(f.discoveryURL, "", f.issuer)
	defer v.Shutdown()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonce := testNonce(t)
	token := f.sign(t, f.validClaims(nonce, now), nil, "")

	res := v.Verify(t.Context(), token, nonce, testCSCertSHA256, defaultTestCSPolicy(), false, f.server.Client(), now)
	if res.ParseErr != nil || res.CertChainErr != nil || res.SignatureErr != nil ||
		res.ClaimsErr != nil || res.HWModelErr != nil || res.DebugEnabled ||
		res.MeasurementErr != nil || res.ReportDataBindingErr != nil || res.TCBErr != nil {
		t.Fatalf("expected clean verification, got %+v", res)
	}
	if !res.OnlineVerified {
		t.Fatal("expected OnlineVerified=true")
	}
	if res.HWModel != "GCP_INTEL_TDX" || res.ImageDigest != testCSImageDigest || res.InstanceName != "quill-enclave-mig-us-test" {
		t.Fatalf("unexpected extracted metadata: %+v", res)
	}
	if res.TCBStatus != "UpToDate" || res.TCBEvalDataNum != 19 {
		t.Fatalf("unexpected TCB fields: status=%q eval=%d", res.TCBStatus, res.TCBEvalDataNum)
	}
}

func TestGCPCSVerifier_KeyRotationRetry(t *testing.T) {
	f := newGCPCSTestFixture(t)
	v := NewGCPCSVerifier(f.discoveryURL, "", f.issuer)
	v.cooldown = 0 // allow immediate refetch on rotation
	defer v.Shutdown()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonce := testNonce(t)

	// Warm the JWKS cache with key-1.
	tok1 := f.sign(t, f.validClaims(nonce, now), f.key, f.kid)
	res1 := v.Verify(t.Context(), tok1, nonce, testCSCertSHA256, defaultTestCSPolicy(), false, f.server.Client(), now)
	if !res1.OnlineVerified {
		t.Fatalf("initial verify failed: %+v", res1)
	}
	if got := f.jwksFetches.Load(); got != 1 {
		t.Fatalf("jwks fetches = %d, want 1", got)
	}

	// Rotate to key-2 on the server; cached JWKS does not have key-2 yet.
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rotated key: %v", err)
	}
	f.mu.Lock()
	f.activeKeys["test-cs-key-2"] = &key2.PublicKey
	f.mu.Unlock()

	tok2 := f.sign(t, f.validClaims(nonce, now), key2, "test-cs-key-2")
	res2 := v.Verify(t.Context(), tok2, nonce, testCSCertSHA256, defaultTestCSPolicy(), false, f.server.Client(), now)
	if !res2.OnlineVerified || res2.SignatureErr != nil || res2.CertChainErr != nil {
		t.Fatalf("rotated key verify failed: %+v", res2)
	}
	if got := f.jwksFetches.Load(); got != 2 {
		t.Fatalf("jwks fetches after rotation = %d, want 2", got)
	}
}

type gcpCSFailureCase struct {
	name      string
	buildTok  func() string
	policy    func() *GCPCSPolicy
	certHash  string
	checkFail func(r *GCPCSVerifyResult) string
}

func runGCPCSFailureCases(t *testing.T, f *gcpCSTestFixture, nonce Nonce, now time.Time, cases []gcpCSFailureCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := NewGCPCSVerifier(f.discoveryURL, "", f.issuer)
			defer v.Shutdown()
			res := v.Verify(t.Context(), tc.buildTok(), nonce, tc.certHash, tc.policy(), false, f.server.Client(), now)
			if msg := tc.checkFail(res); msg != "" {
				t.Error(msg)
			}
		})
	}
}

func expectErrContains(err error, want, label string) string {
	if err == nil || !strings.Contains(err.Error(), want) {
		return "expected " + label + " containing " + want
	}
	return ""
}

func TestGCPCSVerifier_SignatureAndClaimFailures(t *testing.T) {
	f := newGCPCSTestFixture(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonce := testNonce(t)

	rogueKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rogue key: %v", err)
	}
	makeRawJWT := func(headerObj, claimsObj map[string]any) string {
		hb, _ := json.Marshal(headerObj)
		cb, _ := json.Marshal(claimsObj)
		return base64.RawURLEncoding.EncodeToString(hb) + "." +
			base64.RawURLEncoding.EncodeToString(cb) + "." +
			base64.RawURLEncoding.EncodeToString([]byte("sig"))
	}

	runGCPCSFailureCases(t, f, nonce, now, []gcpCSFailureCase{
		{
			name:     "forged_signature_same_kid",
			buildTok: func() string { return f.sign(t, f.validClaims(nonce, now), rogueKey, f.kid) },
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				if r.SignatureErr == nil || r.ReportDataBindingErr == nil || r.OnlineVerified {
					return "expected SignatureErr, ReportDataBindingErr, and OnlineVerified=false for forged signature"
				}
				return ""
			},
		},
		{
			name:     "unknown_kid",
			buildTok: func() string { return f.sign(t, f.validClaims(nonce, now), rogueKey, "unknown-kid") },
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				if r.CertChainErr == nil || r.SignatureErr == nil {
					return "expected CertChainErr and SignatureErr for unknown kid"
				}
				return ""
			},
		},
		{
			name: "alg_none_rejected",
			buildTok: func() string {
				return makeRawJWT(map[string]any{"alg": "none", "kid": f.kid}, f.validClaims(nonce, now))
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.ParseErr, "RS256", "ParseErr") },
		},
		{
			name: "crit_header_rejected",
			buildTok: func() string {
				return makeRawJWT(map[string]any{"alg": "RS256", "kid": f.kid, "crit": []string{"exp"}}, f.validClaims(nonce, now))
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.ParseErr, "critical", "ParseErr") },
		},
		{
			name: "expired_token",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["exp"] = now.Add(-1 * time.Second).Unix()
				return f.sign(t, c, nil, "")
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.ClaimsErr, "expired", "ClaimsErr") },
		},
		{
			name: "future_nbf_beyond_leeway",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["nbf"] = now.Add(2 * time.Minute).Unix()
				return f.sign(t, c, nil, "")
			},
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				return expectErrContains(r.ClaimsErr, "not valid until", "ClaimsErr")
			},
		},
		{
			name: "wrong_issuer",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["iss"] = "https://evil.example.com"
				return f.sign(t, c, nil, "")
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.ClaimsErr, "issuer", "ClaimsErr") },
		},
		{
			name: "wrong_audience",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["aud"] = "other-service"
				return f.sign(t, c, nil, "")
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.ClaimsErr, "audience", "ClaimsErr") },
		},
	})
}

func TestGCPCSVerifier_PolicyAndBindingFailures(t *testing.T) {
	f := newGCPCSTestFixture(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonce := testNonce(t)

	runGCPCSFailureCases(t, f, nonce, now, []gcpCSFailureCase{
		{
			name: "debug_enabled_dbgstat",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["dbgstat"] = "enabled"
				return f.sign(t, c, nil, "")
			},
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				if !r.DebugEnabled {
					return "expected DebugEnabled=true"
				}
				return ""
			},
		},
		{
			name: "memory_monitoring_enabled",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				submods := c["submods"].(map[string]any)
				submods["confidential_space"] = map[string]any{
					"monitoring_enabled": map[string]any{"memory": true},
				}
				return f.sign(t, c, nil, "")
			},
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				if !r.DebugEnabled || !r.MemoryMonitoring {
					return "expected DebugEnabled and MemoryMonitoring true"
				}
				return ""
			},
		},
		{
			name: "secboot_false",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["secboot"] = false
				return f.sign(t, c, nil, "")
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.HWModelErr, "secure boot", "HWModelErr") },
		},
		{
			name: "unsupported_hwmodel",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["hwmodel"] = "GCP_SHIELDED_VM"
				return f.sign(t, c, nil, "")
			},
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				return expectErrContains(r.HWModelErr, "hardware model", "HWModelErr")
			},
		},
		{
			name: "nonce_mismatch",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["eat_nonce"] = []string{testCSCertSHA256, strings.Repeat("aa", 32)}
				return f.sign(t, c, nil, "")
			},
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				return expectErrContains(r.ReportDataBindingErr, "challenge nonce", "ReportDataBindingErr")
			},
		},
		{
			name:     "tls_cert_sha256_mismatch",
			buildTok: func() string { return f.sign(t, f.validClaims(nonce, now), nil, "") },
			policy:   defaultTestCSPolicy,
			certHash: strings.Repeat("ff", 32),
			checkFail: func(r *GCPCSVerifyResult) string {
				return expectErrContains(r.ReportDataBindingErr, "TLS leaf certificate", "ReportDataBindingErr")
			},
		},
		{
			name: "image_digest_mismatch",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["submods"].(map[string]any)["container"].(map[string]any)["image_digest"] = "sha256:" + strings.Repeat("11", 32)
				return f.sign(t, c, nil, "")
			},
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				return expectErrContains(r.MeasurementErr, "not in policy allowlist", "MeasurementErr")
			},
		},
		{
			name: "image_repo_prefix_mismatch",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["submods"].(map[string]any)["container"].(map[string]any)["image_reference"] = "gcr.io/evil/enclave:latest"
				return f.sign(t, c, nil, "")
			},
			policy:   defaultTestCSPolicy,
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				return expectErrContains(r.MeasurementErr, "expected repository", "MeasurementErr")
			},
		},
		{
			name:     "release_fetch_error_fails_closed",
			buildTok: func() string { return f.sign(t, f.validClaims(nonce, now), nil, "") },
			policy: func() *GCPCSPolicy {
				p := defaultTestCSPolicy()
				p.ExpectedImageDigests = nil
				p.ReleaseFetchErr = errors.New("manifest HTTP 503")
				return p
			},
			certHash: testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string {
				return expectErrContains(r.MeasurementErr, "manifest HTTP 503", "MeasurementErr")
			},
		},
		{
			name: "tdx_tcb_revoked",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				c["tdx"] = map[string]any{
					"gcp_attester_tcb_status":    "Revoked",
					"gcp_attester_tcb_date":      "2025-05-14T00:00:00Z",
					"tcb_evaluation_data_number": 19,
				}
				return f.sign(t, c, nil, "")
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.TCBErr, "Revoked", "TCBErr") },
		},
		{
			name: "tdx_hwmodel_missing_tdx_claim",
			buildTok: func() string {
				c := f.validClaims(nonce, now)
				delete(c, "tdx")
				return f.sign(t, c, nil, "")
			},
			policy:    defaultTestCSPolicy,
			certHash:  testCSCertSHA256,
			checkFail: func(r *GCPCSVerifyResult) string { return expectErrContains(r.TCBErr, "missing tdx", "TCBErr") },
		},
	})
}

func TestGCPCSVerifier_OfflineAndConcurrent(t *testing.T) {
	f := newGCPCSTestFixture(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonce := testNonce(t)
	token := f.sign(t, f.validClaims(nonce, now), nil, "")

	// Offline mode skips JWKS network calls and still validates claims, debug,
	// hardware model, eat_nonce binding, and TCB claims.
	vOffline := NewGCPCSVerifier("https://unreachable.invalid/.well-known/openid-configuration", "", f.issuer)
	defer vOffline.Shutdown()
	resOffline := vOffline.Verify(t.Context(), token, nonce, testCSCertSHA256, &GCPCSPolicy{
		Issuer:           f.issuer,
		ExpectedAudience: "quill-cloud",
	}, true, nil, now)
	if !resOffline.Offline || resOffline.OnlineVerified {
		t.Fatalf("expected Offline=true, OnlineVerified=false; got %+v", resOffline)
	}
	if resOffline.ParseErr != nil || resOffline.ClaimsErr != nil || resOffline.HWModelErr != nil ||
		resOffline.DebugEnabled || resOffline.ReportDataBindingErr != nil || resOffline.TCBErr != nil {
		t.Fatalf("unexpected offline errors: %+v", resOffline)
	}

	// Concurrent online verification coalesces JWKS fetches via singleflight.
	vOnline := NewGCPCSVerifier(f.discoveryURL, "", f.issuer)
	defer vOnline.Shutdown()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := vOnline.Verify(t.Context(), token, nonce, testCSCertSHA256, defaultTestCSPolicy(), false, f.server.Client(), now)
			if !r.OnlineVerified || r.SignatureErr != nil {
				t.Errorf("concurrent verify failed: %+v", r)
			}
		})
	}
	wg.Wait()
	if got := f.jwksFetches.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce JWKS fetches to 1, got %d", got)
	}
}

func TestGCPCSVerifier_DiscoveryValidation(t *testing.T) {
	f := newGCPCSTestFixture(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonce := testNonce(t)
	token := f.sign(t, f.validClaims(nonce, now), nil, "")

	// Discovery pointing to an unexpected external JWKS host must fail closed.
	f.mu.Lock()
	f.discoveryJSON = []byte(`{"issuer":"https://confidentialcomputing.googleapis.com","jwks_uri":"https://evil.example.com/jwks","id_token_signing_alg_values_supported":["RS256"]}`)
	f.mu.Unlock()

	v := NewGCPCSVerifier(f.discoveryURL, "", f.issuer)
	defer v.Shutdown()
	res := v.Verify(t.Context(), token, nonce, testCSCertSHA256, defaultTestCSPolicy(), false, f.server.Client(), now)
	if res.CertChainErr == nil || !strings.Contains(res.CertChainErr.Error(), "does not match discovery host") {
		t.Fatalf("expected discovery host mismatch CertChainErr, got %+v", res)
	}
}

func TestBuildReport_TrustedRouterGCPCS(t *testing.T) {
	f := newGCPCSTestFixture(t)
	v := NewGCPCSVerifier(f.discoveryURL, "", f.issuer)
	defer v.Shutdown()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nonce := testNonce(t)
	token := f.sign(t, f.validClaims(nonce, now), nil, "")

	csRes := v.Verify(t.Context(), token, nonce, testCSCertSHA256, defaultTestCSPolicy(), false, f.server.Client(), now)
	if !csRes.OnlineVerified {
		t.Fatalf("verify failed: %+v", csRes)
	}

	spkiHash := sha256.Sum256([]byte("test-leaf-spki"))
	raw := &RawAttestation{
		BackendFormat:           FormatGCPCS,
		Nonce:                   nonce.Hex(),
		NonceSource:             "client",
		GatewayNonceHex:         nonce.Hex(),
		GatewayCSJWT:            token,
		GatewayCSCertSHA256:     testCSCertSHA256,
		GatewayCSImageDigest:    testCSImageDigest,
		GatewayCSImageRef:       testCSImageRef,
		GatewayCSHWModel:        "GCP_INTEL_TDX",
		GatewayCSInstanceName:   "quill-enclave-mig-us-test",
		GatewayCSZone:           "us-central1-a",
		TransportTLSAuthority:   "api.trustedrouter.com",
		TransportTLSFingerprint: hex.EncodeToString(spkiHash[:]),
	}

	inapplicable := InapplicableFactors{
		FactorComposeBinding:       "Confidential Space attests a single container digest",
		FactorEventLogIntegrity:    "Confidential Space JWT does not expose raw UEFI event logs",
		FactorSigstoreVerify:       "TrustedRouter does not publish Sigstore bundles",
		FactorSigstoreCode:         "TrustedRouter does not publish Sigstore bundles",
		FactorNVSwitchBinding:      "gateway only; no GPU topology",
		FactorBuildTransparency:    "gateway release policy is an HTTPS manifest, not Rekor",
		FactorComponentRecognition: "gateway release policy is an HTTPS manifest",
		FactorProviderSigner:       "gateway release policy is an HTTPS manifest",
		FactorComponentSignature:   "gateway release policy is an HTTPS manifest",
	}

	report := BuildReport(&ReportInput{
		Provider:               "trustedrouter",
		Model:                  "openai/gpt-4o-mini",
		Raw:                    raw,
		Nonce:                  nonce,
		GatewayNonce:           nonce,
		GatewayNonceHex:        nonce.Hex(),
		GatewayGCPCS:           csRes,
		AllowFail:              TrustedRouterDefaultAllowFail,
		SupplyChainPolicy:      NoSupplyChainPolicy(),
		Inapplicable:           inapplicable,
		ProviderUsesTLSBinding: true,
	})

	if report.Blocked() {
		t.Fatalf("expected passing report, got blocked: %+v", report.Factors)
	}
	if report.Metadata["gateway_hardware"] != "GCP_INTEL_TDX" {
		t.Errorf("gateway_hardware = %q, want GCP_INTEL_TDX", report.Metadata["gateway_hardware"])
	}
	if subtle.ConstantTimeCompare([]byte(report.Metadata["gateway_image_digest"]), []byte(testCSImageDigest)) != 1 {
		t.Errorf("gateway_image_digest = %q, want %q", report.Metadata["gateway_image_digest"], testCSImageDigest)
	}

	// Verify core model-host factors failed honestly (allowed) while all gateway
	// enforced factors passed.
	enforcedPassed := map[string]bool{}
	coreFailedAllowed := 0
	for _, fac := range report.Factors {
		if fac.Enforced && fac.Status == Pass {
			enforcedPassed[fac.Name] = true
		}
		if fac.Tier == TierCore && fac.Name == FactorTEEQuotePresent && fac.Status == Fail && !fac.Enforced {
			coreFailedAllowed++
		}
	}
	if coreFailedAllowed != 1 {
		t.Errorf("expected tee_quote_present to fail as allowed-fail on gateway-only report")
	}
	for _, want := range []string{
		FactorNonceMatch, FactorTLSKeyBinding, FactorGWNonceMatch,
		FactorGWQuotePresent, FactorGWQuoteStructure, FactorGWCertChain,
		FactorGWQuoteSignature, FactorGWDebugDisabled, FactorGWMeasurement,
		FactorGWHardwareConfig, FactorGWReportData, FactorGWTCBCurrent, FactorGWTCBNotRevoked,
	} {
		if !enforcedPassed[want] {
			t.Errorf("expected enforced factor %s to pass", want)
		}
	}

	// Unverified evidence guard: passing GatewayCSJWT without GatewayGCPCS must block.
	unverified := BuildReport(&ReportInput{
		Provider:               "trustedrouter",
		Model:                  "openai/gpt-4o-mini",
		Raw:                    raw,
		Nonce:                  nonce,
		AllowFail:              TrustedRouterDefaultAllowFail,
		SupplyChainPolicy:      NoSupplyChainPolicy(),
		Inapplicable:           inapplicable,
		ProviderUsesTLSBinding: true,
	})
	if !unverified.Blocked() {
		t.Fatal("expected unverified GatewayCSJWT without GatewayGCPCS to block")
	}

	// Operator gateway_image_digest_allow mismatch must override and block.
	pinnedMismatch := BuildReport(&ReportInput{
		Provider:               "trustedrouter",
		Model:                  "openai/gpt-4o-mini",
		Raw:                    raw,
		Nonce:                  nonce,
		GatewayNonce:           nonce,
		GatewayNonceHex:        nonce.Hex(),
		GatewayGCPCS:           csRes,
		GatewayPolicy:          MeasurementPolicy{ImageDigestAllow: map[string]struct{}{"sha256:" + strings.Repeat("00", 32): {}}},
		AllowFail:              TrustedRouterDefaultAllowFail,
		SupplyChainPolicy:      NoSupplyChainPolicy(),
		Inapplicable:           inapplicable,
		ProviderUsesTLSBinding: true,
	})
	if !pinnedMismatch.Blocked() {
		t.Fatal("expected operator ImageDigestAllow mismatch to block")
	}
}

func TestNormalizeImageDigest(t *testing.T) {
	got, err := NormalizeImageDigest("  SHA256:" + strings.Repeat("AB", 32) + " ")
	if err != nil {
		t.Fatalf("NormalizeImageDigest valid: %v", err)
	}
	want := "sha256:" + strings.Repeat("ab", 32)
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"", "sha256:short", "md5:" + strings.Repeat("ab", 32), "sha256:" + strings.Repeat("zz", 32)} {
		if _, err := NormalizeImageDigest(bad); err == nil {
			t.Errorf("expected error for invalid digest %q", bad)
		}
	}
}
