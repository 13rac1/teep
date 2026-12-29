package attestation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

const (
	// nvidiaJWTLeeway bounds clock skew in NRAS admission time checks.
	nvidiaJWTLeeway = 10 * time.Second

	// defaultNvidiaJWKSURL is NVIDIA's public JWKS endpoint for attestation JWT verification.
	defaultNvidiaJWKSURL = "https://nras.attestation.nvidia.com/.well-known/jwks.json"

	// defaultNRASAttestURL is NVIDIA's Remote Attestation Service endpoint for GPU
	// attestation. POST raw EAT JSON to receive a signed JWT with measurement
	// comparison results against NVIDIA's Reference Integrity Manifest (RIM).
	defaultNRASAttestURL = "https://nras.attestation.nvidia.com/v3/attest/gpu"

	// maxJWKSInstances is the maximum number of cached JWKS entries.
	maxJWKSInstances = 16
)

// NvidiaVerifyResult holds the structured outcome of NVIDIA payload verification.
// Fields are populated even on partial failure. Supports EAT (local SPDM
// verification of a payload), SPDM (local verification of per-GPU evidence,
// VerifyNVIDIAGPUDirect) and JWT (NRAS cloud verification) formats.
type NvidiaVerifyResult struct {
	// admission contains verified JWT time claims for initial publication only.
	admission AdmissionTime
	// SignatureErr is non-nil if signature verification failed.
	// For EAT: cert chain or SPDM ECDSA signature failure.
	// For JWT: JWT signature verification failure.
	SignatureErr error

	// ClaimsErr is non-nil if claims/metadata are invalid.
	// For EAT: nonce mismatch or missing fields.
	// For JWT: expired, wrong issuer, etc.
	ClaimsErr error

	// Format is "EAT", "SPDM" or "JWT" depending on the payload type.
	Format string

	// SignaturesVerified is true only after the certificate chain and the
	// SPDM signature of every GPU verified (EAT and SPDM). nvidia_signature
	// passes only when it is set.
	SignaturesVerified bool

	// Algorithm is the signature algorithm (e.g. "RS256" for JWT, "ECDSA-P384" for EAT).
	Algorithm string

	// OverallResult is the x-nvidia-overall-att-result claim value (JWT only).
	OverallResult bool

	// Nonce is the nonce from the payload.
	Nonce string

	// Issuer is the iss claim from the JWT payload (JWT only).
	Issuer string

	// ExpiresAt is the exp claim from the JWT payload (JWT only).
	ExpiresAt time.Time

	// Arch is the GPU architecture family (e.g. "HOPPER") (EAT only).
	Arch string

	// GPUCount is the number of GPUs in the evidence list (EAT only).
	GPUCount int

	// GPUDiags holds per-GPU diagnostic claims from the NRAS response (JWT only).
	GPUDiags []NRASGPUDiag
}

// NRASGPUDiag holds diagnostic claims extracted from a single per-GPU NRAS JWT.
// When attestation succeeds, NRAS returns full claims (MeasRes, DriverVersion, etc.).
// When attestation fails, NRAS returns only x-nvidia-error-details.
type NRASGPUDiag struct {
	GPUID         string // e.g. "GPU-0"
	MeasRes       string // "success" or "fail" (empty on error)
	DriverVersion string
	VBIOSVersion  string
	HWModel       string
	NonceMatch    bool
	SecBoot       bool
	DbgStat       string // "disabled" or "enabled"
	ErrorDetails  string // x-nvidia-error-details (set on failure)
}

// nvidiaClaims extends jwt.RegisteredClaims with NVIDIA-specific fields.
type nvidiaClaims struct {
	jwt.RegisteredClaims
	OverallResult bool   `json:"x-nvidia-overall-att-result"`
	Nonce         string `json:"eat_nonce"`
}

// jwksEntry caches a parsed JWKS keyfunc with a creation timestamp for TTL checks.
type jwksEntry struct {
	kf        keyfunc.Keyfunc
	createdAt time.Time
}

// NVIDIAVerifier manages NVIDIA NRAS attestation verification with per-instance
// JWKS caching. Each verifier has its own URLs, cache, and singleflight group,
// eliminating mutable package-level state and making tests parallel-safe.
type NVIDIAVerifier struct {
	nrasURL string
	jwksURL string

	mu       sync.RWMutex
	group    singleflight.Group
	cache    map[string]*jwksEntry
	cacheTTL time.Duration
	cooldown time.Duration
}

// NewNVIDIAVerifier returns a verifier with custom NRAS and JWKS URLs.
// Intended for tests and environments with private NRAS instances.
func NewNVIDIAVerifier(nrasURL, jwksURL string) *NVIDIAVerifier {
	return &NVIDIAVerifier{
		nrasURL:  nrasURL,
		jwksURL:  jwksURL,
		cache:    make(map[string]*jwksEntry),
		cacheTTL: time.Hour,
		cooldown: 30 * time.Second,
	}
}

// DefaultNVIDIAVerifier returns a verifier using NVIDIA's production URLs.
func DefaultNVIDIAVerifier() *NVIDIAVerifier {
	return NewNVIDIAVerifier(defaultNRASAttestURL, defaultNvidiaJWKSURL)
}

// Shutdown clears the in-process JWKS cache. Safe to call multiple times.
// Call during graceful shutdown or between tests to prevent stale keys.
func (v *NVIDIAVerifier) Shutdown() {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.cache)
}

// VerifyNRAS posts the raw EAT payload to NVIDIA's Remote Attestation
// Service for RIM-based measurement comparison and verifies the returned JWT.
// This provides defense-in-depth: local SPDM verification proves evidence is
// well-formed; NRAS compares GPU firmware measurements against NVIDIA's
// Reference Integrity Manifest values.
func (v *NVIDIAVerifier) VerifyNRAS(ctx context.Context, eatPayload string, client *http.Client, opts ...jwt.ParserOption) *NvidiaVerifyResult {
	if client == nil {
		client = tlsct.NewHTTPClient(30 * time.Second)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.nrasURL, strings.NewReader(eatPayload))
	if err != nil {
		return &NvidiaVerifyResult{
			Format:       "JWT",
			SignatureErr: fmt.Errorf("build NRAS request: %w", err),
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	tlsct.SetUserAgent(req)

	resp, err := client.Do(req)
	if err != nil {
		return &NvidiaVerifyResult{
			Format:       "JWT",
			SignatureErr: fmt.Errorf("NRAS POST: %w", err),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &NvidiaVerifyResult{
			Format:    "JWT",
			ClaimsErr: fmt.Errorf("NRAS returned HTTP %d", resp.StatusCode),
		}
	}

	const maxNRASResponseBytes = 1 << 20 // 1 MiB max
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxNRASResponseBytes+1))
	if err != nil {
		return &NvidiaVerifyResult{
			Format:       "JWT",
			SignatureErr: fmt.Errorf("read NRAS response: %w", err),
		}
	}
	if len(body) > maxNRASResponseBytes {
		return &NvidiaVerifyResult{
			Format:       "JWT",
			SignatureErr: fmt.Errorf("NRAS response exceeds %d bytes", maxNRASResponseBytes),
		}
	}

	jwtStr := strings.TrimSpace(string(body))
	if jwtStr == "" {
		return &NvidiaVerifyResult{
			Format:       "JWT",
			SignatureErr: errors.New("NRAS returned empty response"),
		}
	}

	slog.DebugContext(ctx, "NRAS response", "status", resp.StatusCode,
		"content_type", resp.Header.Get("Content-Type"),
		"body_len", len(jwtStr),
		"body_prefix", truncate(jwtStr, 200))

	// NRAS v3 returns [["JWT","<overall>"], {"GPU-0":"<jwt>", ...}].
	overallJWT, perGPU, err := extractNRASJWT(ctx, jwtStr)
	if err != nil {
		return &NvidiaVerifyResult{
			Format:       "JWT",
			SignatureErr: fmt.Errorf("parse NRAS response: %w", err),
		}
	}

	result := v.verifyNVIDIAJWT(ctx, overallJWT, v.jwksURL, client, opts...)
	result.GPUDiags = extractGPUDiags(ctx, perGPU)
	return result
}

// getOrCreateKeyfunc returns a keyfunc.Keyfunc for the given JWKS URL.
// Instances are cached by URL with a TTL. The JWKS is fetched on demand —
// no background goroutine is started. The provided client (which may be nil)
// is used for the fetch, allowing capture/replay transports to intercept it.
// Concurrent cache misses for the same URL are coalesced via singleflight.
//
// Context note: singleflight coalesces concurrent callers under one shared
// execution. ctx is the leader's context; if the leader's context is cancelled
// mid-fetch, all waiting callers receive the cancellation error. JWKS fetches
// are short-lived and rarely cancelled.
func (v *NVIDIAVerifier) getOrCreateKeyfunc(ctx context.Context, jwksURL string, client *http.Client) (keyfunc.Keyfunc, error) {
	v.mu.RLock()
	if entry, ok := v.cache[jwksURL]; ok && time.Since(entry.createdAt) < v.cacheTTL {
		v.mu.RUnlock()
		return entry.kf, nil
	}
	v.mu.RUnlock()

	val, err, _ := v.group.Do(jwksURL, func() (any, error) {
		return v.fetchAndCacheJWKS(ctx, jwksURL, client)
	})
	if err != nil {
		return nil, err
	}
	kf, ok := val.(keyfunc.Keyfunc)
	if !ok {
		return nil, fmt.Errorf("JWKS singleflight returned unexpected type %T", val)
	}
	return kf, nil
}

// fetchAndCacheJWKS performs the HTTP fetch, parses the JWKS, and stores the
// result in the cache. It must only be called as the function argument to
// v.group.Do; calling it directly bypasses the singleflight coalescing
// guarantee. It re-checks the cache on entry to handle the case where a
// previous singleflight invocation already populated it.
func (v *NVIDIAVerifier) fetchAndCacheJWKS(ctx context.Context, jwksURL string, client *http.Client) (keyfunc.Keyfunc, error) {
	// Re-check: a previous singleflight invocation may have just populated the cache.
	v.mu.RLock()
	if entry, ok := v.cache[jwksURL]; ok && time.Since(entry.createdAt) < v.cacheTTL {
		v.mu.RUnlock()
		return entry.kf, nil
	}
	v.mu.RUnlock()

	if client == nil {
		client = tlsct.NewHTTPClient(30 * time.Second)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build JWKS request for %s: %w", jwksURL, err)
	}
	tlsct.SetUserAgent(req)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS from %s: %w", jwksURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS %s returned HTTP %d", jwksURL, resp.StatusCode)
	}
	const maxJWKSResponseBytes = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read JWKS response: %w", err)
	}
	if len(body) > maxJWKSResponseBytes {
		return nil, fmt.Errorf("JWKS response from %s exceeds %d bytes", jwksURL, maxJWKSResponseBytes)
	}
	kf, err := keyfunc.NewJWKSetJSON(body)
	if err != nil {
		return nil, fmt.Errorf("parse JWKS from %s: %w", jwksURL, err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if _, exists := v.cache[jwksURL]; !exists {
		v.evictOldestLocked()
	}
	v.cache[jwksURL] = &jwksEntry{kf: kf, createdAt: time.Now()}
	return kf, nil
}

// evictOldestLocked removes the oldest entry from the cache when the cap
// has been reached. Caller must hold v.mu for writing.
func (v *NVIDIAVerifier) evictOldestLocked() {
	if len(v.cache) < maxJWKSInstances {
		return
	}
	var oldestURL string
	var oldestTime time.Time
	for u, e := range v.cache {
		if oldestURL == "" || e.createdAt.Before(oldestTime) {
			oldestURL, oldestTime = u, e.createdAt
		}
	}
	delete(v.cache, oldestURL)
}

// shouldRefetchJWKS reports whether a JWKS re-fetch should be attempted for
// jwksURL and, if so, removes the stale cache entry so the next
// getOrCreateKeyfunc call triggers a fresh fetch.
//
// Returns false when the entry was fetched within the cooldown period,
// suppressing cache thrashing from repeated ErrTokenUnverifiable on malformed
// JWTs. Returns true when the entry is absent or old enough to re-fetch.
func (v *NVIDIAVerifier) shouldRefetchJWKS(jwksURL string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	entry, ok := v.cache[jwksURL]
	if !ok {
		return true // no cached entry; fetch unconditionally
	}
	if time.Since(entry.createdAt) < v.cooldown {
		return false // fetched too recently; suppress re-fetch
	}
	delete(v.cache, jwksURL)
	return true
}

// verifyNVIDIAJWT verifies an NVIDIA NRAS attestation JWT. It fetches (and
// caches) the NVIDIA JWKS on demand, verifies the JWT signature, and extracts
// claims. Nonce freshness is verified separately via the EAT layer
// (factor: nvidia_nonce_client_bound).
//
// If the JWT's kid is not in the cached keyset (ErrTokenUnverifiable), the
// cache is invalidated and the fetch is retried once to recover from key
// rotation without waiting for the TTL to expire.
//
// The provided client (which may be nil) is used for JWKS fetches.
func (v *NVIDIAVerifier) verifyNVIDIAJWT(ctx context.Context, jwtPayload, jwksURL string, client *http.Client, opts ...jwt.ParserOption) *NvidiaVerifyResult {
	result := &NvidiaVerifyResult{Format: "JWT"}

	kf, err := v.getOrCreateKeyfunc(ctx, jwksURL, client)
	if err != nil {
		result.SignatureErr = fmt.Errorf("JWKS initialization: %w", err)
		return result
	}

	claims := &nvidiaClaims{}
	parserOpts := append([]jwt.ParserOption{
		jwt.WithValidMethods([]string{"ES256", "ES384", "ES512"}),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(nvidiaJWTLeeway),
	}, opts...)
	token, err := jwt.ParseWithClaims(jwtPayload, claims, kf.Keyfunc, parserOpts...)

	// On unknown kid, NVIDIA may have rotated keys. Re-fetch and retry once.
	// shouldRefetchJWKS returns false if the entry is too fresh to re-fetch,
	// preventing cache thrashing from malformed JWTs.
	if err != nil && errors.Is(err, jwt.ErrTokenUnverifiable) && v.shouldRefetchJWKS(jwksURL) {
		if kf2, err2 := v.getOrCreateKeyfunc(ctx, jwksURL, client); err2 == nil {
			claims = &nvidiaClaims{}
			token, err = jwt.ParseWithClaims(jwtPayload, claims, kf2.Keyfunc, parserOpts...)
		} else {
			slog.DebugContext(ctx, "JWKS re-fetch after key rotation failed", "url", jwksURL, "err", err2)
		}
	}

	if err != nil {
		if isSignatureError(err) {
			result.SignatureErr = fmt.Errorf("JWT signature verification failed: %w", err)
		} else {
			result.ClaimsErr = fmt.Errorf("JWT claims validation failed: %w", err)
		}
		if token != nil && token.Method != nil {
			result.Algorithm = token.Method.Alg()
		}
		extractPartialClaims(claims, result)
		return result
	}

	if !token.Valid {
		result.ClaimsErr = errors.New("JWT is not valid after parsing")
		return result
	}

	result.Algorithm = token.Method.Alg()
	extractPartialClaims(claims, result)
	if claims.ExpiresAt == nil {
		result.ClaimsErr = errors.New("verified NVIDIA JWT has no expiration")
		return result
	}
	result.admission = AdmissionTime{expires: claims.ExpiresAt.Add(nvidiaJWTLeeway)}
	if claims.NotBefore != nil {
		result.admission.notBefore = claims.NotBefore.Add(-nvidiaJWTLeeway)
	}
	return result
}

// extractPartialClaims copies fields from nvidiaClaims into the result.
func extractPartialClaims(claims *nvidiaClaims, result *NvidiaVerifyResult) {
	result.OverallResult = claims.OverallResult
	result.Nonce = claims.Nonce
	result.Issuer = claims.Issuer
	if claims.ExpiresAt != nil {
		result.ExpiresAt = claims.ExpiresAt.Time
	}
}

// isSignatureError returns true when err indicates a key or signature failure
// rather than a claims failure. In jwt/v5, use errors.Is for categorisation.
func isSignatureError(err error) bool {
	return errors.Is(err, jwt.ErrTokenSignatureInvalid) ||
		errors.Is(err, jwt.ErrTokenUnverifiable) ||
		errors.Is(err, jwt.ErrTokenMalformed)
}

// VerifyNVIDIAPayload verifies the NVIDIA attestation payload via local SPDM
// certificate chain and signature verification. The payload must be EAT JSON
// (starting with '{'). NRAS cloud verification is handled separately by
// NVIDIAVerifier.VerifyNRAS.
func VerifyNVIDIAPayload(ctx context.Context, payload string, expectedNonce Nonce) *NvidiaVerifyResult {
	if payload == "" {
		return &NvidiaVerifyResult{SignatureErr: errors.New("empty NVIDIA payload")}
	}

	prefix := payload
	if len(prefix) > 200 {
		prefix = prefix[:200]
	}
	slog.DebugContext(ctx, "NVIDIA payload received", "length", len(payload), "prefix", prefix)

	if payload[0] != '{' {
		return &NvidiaVerifyResult{
			SignatureErr: fmt.Errorf("NVIDIA payload is not EAT JSON (starts with %q)", payload[:min(10, len(payload))]),
		}
	}

	return verifyNVIDIAEAT(ctx, payload, expectedNonce)
}

// extractGPUDiags decodes per-GPU JWT payloads (without signature verification)
// and extracts diagnostic claims. The per-GPU JWTs share the same JWKS as the
// overall JWT and their digests are checked via the submods claim, so
// re-verifying signatures is unnecessary.
func extractGPUDiags(ctx context.Context, perGPU map[string]string) []NRASGPUDiag {
	if len(perGPU) == 0 {
		return nil
	}

	// Sort GPU IDs for deterministic output.
	ids := make([]string, 0, len(perGPU))
	for id := range perGPU {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	diags := make([]NRASGPUDiag, 0, len(ids))
	for _, id := range ids {
		jwtStr := perGPU[id]
		claims, err := decodeJWTPayload(jwtStr)
		if err != nil {
			slog.WarnContext(ctx, "failed to decode per-GPU JWT payload", "gpu", id, "err", err)
			diags = append(diags, NRASGPUDiag{GPUID: id, MeasRes: fmt.Sprintf("decode error: %v", err)})
			continue
		}
		slog.DebugContext(ctx, "per-GPU JWT decoded", "gpu", id, "claim_count", len(claims),
			"measres", claims["measres"], "error_details", claims["x-nvidia-error-details"])
		diags = append(diags, NRASGPUDiag{
			GPUID:         id,
			MeasRes:       jsonString(claims, "measres"),
			DriverVersion: jsonString(claims, "x-nvidia-gpu-driver-version"),
			VBIOSVersion:  jsonString(claims, "x-nvidia-gpu-vbios-version"),
			HWModel:       jsonString(claims, "hwmodel"),
			NonceMatch:    jsonBool(claims, "x-nvidia-gpu-attestation-report-nonce-match"),
			SecBoot:       jsonBool(claims, "secboot"),
			DbgStat:       jsonString(claims, "dbgstat"),
			ErrorDetails:  nvidiaErrorMessage(claims),
		})
	}
	return diags
}

// decodeJWTPayload extracts and JSON-decodes the payload segment of a JWT
// without verifying the signature.
func decodeJWTPayload(jwtStr string) (map[string]any, error) {
	parts := strings.SplitN(jwtStr, ".", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("JWT has %d parts, want at least 2", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("base64url decode payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal payload JSON: %w", err)
	}
	return claims, nil
}

func jsonString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return fmt.Sprintf("%v", v)
	}
	return s
}

func jsonBool(m map[string]any, key string) bool {
	v, ok := m[key]
	if !ok {
		return false
	}
	b, ok := v.(bool)
	if !ok {
		return false
	}
	return b
}

// nvidiaErrorMessage extracts the message from x-nvidia-error-details, which is
// a nested object like {"code":4010, "message":"NONCE_NOT_MATCHING", ...}.
func nvidiaErrorMessage(claims map[string]any) string {
	v, ok := claims["x-nvidia-error-details"]
	if !ok {
		return ""
	}
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Sprintf("%v", v)
	}
	msg := jsonString(m, "message")
	if msg == "" {
		msg = jsonString(m, "description")
	}
	return msg
}

// wrapJSONValue embeds a single validated JSON value inside an object member
// because jsonstrict.Unmarshal requires a struct root.
func wrapJSONValue(raw []byte) []byte {
	wrapped := make([]byte, 0, len(raw)+6)
	wrapped = append(wrapped, `{"v":`...)
	wrapped = append(wrapped, raw...)
	wrapped = append(wrapped, '}')
	return wrapped
}

// extractNRASJWT parses the NRAS response body using strict JSON decoding.
// NRAS v3 returns a JSON array:
//
//	[["JWT","<overall-jwt>"], {"GPU-0":"<jwt>", "GPU-1":"<jwt>", ...}]
//
// Each element must be either a 2-string [type, token] pair or a map of GPU
// IDs to per-GPU JWTs (which may be empty when no per-GPU tokens are present).
// Duplicate "JWT" pairs, duplicate per-GPU objects, duplicate JSON keys,
// invalid UTF-8, and unexpected element types fail closed.
func extractNRASJWT(ctx context.Context, body string) (overallJWT string, perGPU map[string]string, err error) {
	raw := []byte(body)
	if !json.Valid(raw) {
		return "", nil, fmt.Errorf("NRAS response is not valid JSON (prefix: %q)", truncate(body, 100))
	}
	var doc struct {
		V []json.RawMessage `json:"v"`
	}
	if _, _, err := jsonstrict.Unmarshal(wrapJSONValue(raw), &doc); err != nil {
		return "", nil, fmt.Errorf("NRAS response is not a JSON array: %w (prefix: %q)", err, truncate(body, 100))
	}
	if len(doc.V) == 0 {
		return "", nil, fmt.Errorf("no JWT entry found in NRAS response (%d elements)", len(doc.V))
	}
	seenGPUMap := false
	for i, elem := range doc.V {
		trimmed := bytes.TrimSpace(elem)
		if len(trimmed) == 0 {
			return "", nil, fmt.Errorf("NRAS response element %d is empty", i)
		}
		switch trimmed[0] {
		case '[':
			if err := parseNRASPairElement(i, trimmed, &overallJWT); err != nil {
				return "", nil, err
			}
		case '{':
			if seenGPUMap {
				return "", nil, fmt.Errorf("NRAS response contains duplicate per-GPU object at element %d", i)
			}
			gpuMap, err := parseNRASGPUMapElement(i, trimmed)
			if err != nil {
				return "", nil, err
			}
			seenGPUMap = true
			if len(gpuMap) > 0 {
				perGPU = gpuMap
			}
		default:
			return "", nil, fmt.Errorf("NRAS response element %d has unexpected JSON type", i)
		}
	}
	if overallJWT == "" {
		return "", nil, fmt.Errorf("no JWT entry found in NRAS response (%d elements)", len(doc.V))
	}
	slog.DebugContext(ctx, "NRAS JWT extracted", "overall_len", len(overallJWT), "per_gpu_count", len(perGPU))
	return overallJWT, perGPU, nil
}

func parseNRASPairElement(index int, raw []byte, overallJWT *string) error {
	var pair struct {
		V []string `json:"v"`
	}
	if _, _, err := jsonstrict.Unmarshal(wrapJSONValue(raw), &pair); err != nil {
		return fmt.Errorf("NRAS response element %d is not a valid [type, token] pair: %w", index, err)
	}
	if len(pair.V) != 2 || strings.TrimSpace(pair.V[0]) == "" {
		return fmt.Errorf("NRAS response element %d must be a 2-element [type, token] pair", index)
	}
	if pair.V[0] == "JWT" {
		if *overallJWT != "" {
			return fmt.Errorf("NRAS response contains duplicate JWT entry at element %d", index)
		}
		tok := strings.TrimSpace(pair.V[1])
		if tok == "" {
			return fmt.Errorf("NRAS response JWT entry at element %d is empty", index)
		}
		*overallJWT = tok
	}
	return nil
}

func parseNRASGPUMapElement(index int, raw []byte) (map[string]string, error) {
	var gpuObj struct {
		V map[string]string `json:"v"`
	}
	if _, _, err := jsonstrict.Unmarshal(wrapJSONValue(raw), &gpuObj); err != nil {
		return nil, fmt.Errorf("NRAS response element %d is not a valid per-GPU map: %w", index, err)
	}
	for gpuID, tok := range gpuObj.V {
		if strings.TrimSpace(gpuID) == "" || strings.TrimSpace(tok) == "" {
			return nil, fmt.Errorf("NRAS response element %d contains an empty GPU ID or token", index)
		}
	}
	return gpuObj.V, nil
}

// truncate returns s truncated to maxLen characters with "..." appended if truncated.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
