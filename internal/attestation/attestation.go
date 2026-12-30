package attestation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Nonce is a 32-byte cryptographic nonce for attestation replay protection.
// The zero value is not valid; use NewNonce or ParseNonce.
type Nonce [32]byte

// NewNonce generates a fresh random 32-byte nonce.
// Panics if crypto/rand fails — a broken random source is unrecoverable.
func NewNonce() Nonce {
	var n Nonce
	if _, err := rand.Read(n[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return n
}

// Hex returns the nonce as a 64-character lowercase hex string.
func (n Nonce) Hex() string { return hex.EncodeToString(n[:]) }

// HexPrefix returns the first 8 hex characters of the nonce for safe logging.
func (n Nonce) HexPrefix() string { return hex.EncodeToString(n[:4]) }

// NoncePrefix returns the first 8 characters of a hex-encoded nonce string.
// Used for safe logging of nonce values from untrusted sources.
func NoncePrefix(hexNonce string) string {
	if len(hexNonce) > 8 {
		return hexNonce[:8]
	}
	return hexNonce
}

// ParseNonce decodes a 64-character hex string into a Nonce.
func ParseNonce(s string) (Nonce, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return Nonce{}, fmt.Errorf("invalid nonce hex: %w", err)
	}
	if len(b) != 32 {
		return Nonce{}, fmt.Errorf("nonce must be 32 bytes, got %d", len(b))
	}
	var n Nonce
	copy(n[:], b)
	return n, nil
}

// BackendFormat identifies which backend attestation format a response uses.
// Set by Attesters during ParseAttestationResponse. Gateway providers use this
// to dispatch to the correct ReportDataVerifier via multi.Verifier.
type BackendFormat string

// AttestationCacheTTL bounds the report and signing-key caches for providers
// without TLS binding. TLS-binding providers use atomic authorizations whose
// expiry comes only from authenticated evidence.
const AttestationCacheTTL = 1 * time.Hour

// BackendFormat constants for known attestation backends.
const (
	FormatDstack  BackendFormat = "dstack"
	FormatACI1    BackendFormat = "aci/1"
	FormatChutes  BackendFormat = "chutes"
	FormatTinfoil BackendFormat = "tinfoil"
	FormatGateway BackendFormat = "gateway"
	FormatNear    BackendFormat = "near"
)

// GPUEvidence is a single GPU's NVIDIA attestation entry: an X.509 certificate
// chain and SPDM 1.1 measurement signature. Used by chutes-format providers
// that return per-GPU evidence instead of a single EAT envelope.
type GPUEvidence struct {
	Certificate string `json:"certificate"` // base64-encoded PEM certificate chain
	Evidence    string `json:"evidence"`    // base64-encoded SPDM measurement blob
	Arch        string `json:"arch"`        // GPU architecture (e.g. "HOPPER")
}

// EventLogEntry is one entry in the TDX event log — a RTMR extend event.
// The JSON tags match both Venice and NEAR AI attestation response formats.
type EventLogEntry struct {
	IMR          int    `json:"imr"`
	Digest       string `json:"digest"` // 96 hex chars (SHA-384)
	EventType    int    `json:"event_type"`
	Event        string `json:"event"`
	EventPayload string `json:"event_payload"`
}

// LogModelNameMatch logs a NEAR report whose attested model name is not the
// requested one: at info level when one name contains the other, at warn
// level when neither does. The name is the provider's assertion.
func LogModelNameMatch(ctx context.Context, provider, requested string, raw *RawAttestation) {
	switch raw.ModelNameMatch {
	case "contains":
		slog.InfoContext(ctx, "attested model name differs from the requested model; one contains the other",
			"provider", provider, "requested_model", requested, "attested_model", raw.Model)
	case "differs":
		slog.WarnContext(ctx, "attested model name differs from the requested model; neither contains the other",
			"provider", provider, "requested_model", requested, "attested_model", raw.Model)
	}
}

// ACIReceiptKey is a receipt_signing_keys entry of an ACI/1 workload keyset.
type ACIReceiptKey struct {
	KeyID     string
	Algo      string
	PublicKey string // lowercase hex
}

// RawAttestation holds the parsed fields from a TEE provider's attestation
// endpoint response (Venice /tee/attestation, NEAR /attestation/report, etc.).
// All fields are raw strings exactly as returned by the provider; higher layers
// are responsible for validation.
type RawAttestation struct {
	// BackendFormat identifies which backend attestation format this response
	// uses. Set by Attesters during ParseAttestationResponse. Gateway providers
	// use this to dispatch to the correct ReportDataVerifier.
	BackendFormat BackendFormat

	// ModelNameMatch states how Model, the attested model name, relates to
	// the requested model: "" (the same name), "contains" (one name
	// contains the other) or "differs". Set by the NEAR parsers.
	ModelNameMatch string

	// Verified is the server-side verification result. This is a convenience
	// flag from the provider — clients must perform their own client-side checks.
	Verified bool

	// Nonce is the hex nonce echoed back by the provider.
	Nonce string

	// Model is the attested model identifier.
	Model string

	// TEEProvider identifies the TEE type (e.g. "TDX", "TDX+NVIDIA").
	TEEProvider string

	// SigningKey is the enclave's ECDH public key in hex, used for E2EE key
	// exchange. For v1 (ECDSA/Venice): uncompressed secp256k1 (130 chars,
	// starts with "04"). For v2 (Ed25519/nearcloud): Ed25519 public key
	// (64 chars).
	SigningKey string

	// SigningAddress is the keccak256-derived address of SigningKey.
	// Present for Venice; may be empty for other providers.
	SigningAddress string

	// IntelQuote is the raw Intel TDX quote, hex or base64-encoded.
	IntelQuote string

	// NvidiaPayload is the NVIDIA GPU attestation JWT or raw payload.
	// Used by dstack-based providers that return a single EAT envelope.
	NvidiaPayload string

	// GPUEvidence is per-GPU NVIDIA attestation evidence (certificate chain +
	// SPDM measurement signature). Used by chutes-format providers that return
	// individual GPU evidence entries instead of a single EAT envelope.
	GPUEvidence []GPUEvidence

	// TLSFingerprint is the hex SHA-256 of the backend's TLS certificate SPKI.
	// Set by providers that perform connection-level attestation (NEAR AI).
	// Empty for E2EE providers (Venice).
	TLSFingerprint string

	// TEE environment metadata from the provider's attestation response.
	TEEHardware     string          // e.g. "intel-tdx"
	SigningAlgo     string          // e.g. "ecdsa"
	UpstreamModel   string          // HuggingFace model ID
	AppName         string          // dstack app name
	ComposeHash     string          // docker-compose hash
	AppCompose      string          // raw app_compose JSON from info.tcb_info
	OSImageHash     string          // OS image hash
	DeviceID        string          // TDX device ID
	EventLog        []EventLogEntry // TDX RTMR extend events
	EventLogCount   int             // number of event log entries
	NonceSource     string          // "client", "server", NonceSourceNotEchoed, or a value a provider states
	CandidatesAvail int             // node pool size
	CandidatesEval  int             // nodes evaluated

	// ModelInstanceID is the VM ID of a NEAR model report. It can repeat.
	// Replicas holds the other reports for the same model, which share the
	// signing key. The gateway selects the instance for each request, so
	// every replica must pass the same verification as this attestation.
	ModelInstanceID string            `json:"-"`
	Replicas        []*RawAttestation `json:"-"`

	// E2EE instance metadata — populated by providers that use instance-level
	// key exchange (Chutes). Carried through to the Session for header injection.
	InstanceID string `json:"-"` // selected instance for E2EE
	E2ENonce   string `json:"-"` // single-use nonce token from instance discovery
	ChuteID    string `json:"-"` // resolved chute UUID (may differ from model name)

	// Tinfoil-specific fields — populated by the tinfoil provider's Attester.
	SEVReportBytes []byte `json:"-"` // raw binary SEV-SNP report (tinfoil sev-snp platform)

	// Tinfoil v3 crypto material (each 64 hex chars = 32 bytes).
	// TransportTLSFingerprint is the live-peer-matched attested SPKI. NEAR
	// cloud uses the gateway key; direct providers use the model endpoint key.
	TransportTLSFingerprint string `json:"-"`
	// TransportTLSAuthority is the canonical HTTPS authority checked by WebPKI
	// on the attestation connection. Set together with TransportTLSFingerprint.
	TransportTLSAuthority string `json:"-"`

	TinfoilTLSKeyFP string `json:"-"` // crypto_material item "tls"
	TinfoilHPKEKey  string `json:"-"` // crypto_material item "hpke"
	TinfoilNonce    string `json:"-"` // challenge.nonce

	// Tinfoil v3 endorsed sections. The two sections are hash-bound into the
	// CPU quote's REPORT_DATA, so the hashes must be computed over these exact
	// base64-decoded bytes. Re-serializing either section changes its hash and
	// breaks the binding.
	TinfoilCryptoMaterialBytes []byte `json:"-"`
	TinfoilDeviceEvidenceBytes []byte `json:"-"`

	// Tinfoil v3 values the enclave claims. Each is checked against a value
	// teep recomputes; none is trusted on its own.
	TinfoilEndorsedCryptoHash  string `json:"-"` // cpu_evidence.endorsed.crypto_material_hash
	TinfoilEndorsedDeviceHash  string `json:"-"` // cpu_evidence.endorsed.device_evidence_hash
	TinfoilChallengeReportData string `json:"-"` // challenge.report_data

	// TinfoilRepo is the Sigstore GitHub repo for supply chain verification.
	// Populated by the DirectAttester from the proxy discovery endpoint.
	// Empty for the cloud provider (which always uses the router repo).
	TinfoilRepo string `json:"-"`

	// ACI/1-specific fields — populated by the Venice ACI/1 parser
	// (internal/provider/aci/aci.go). ACI/1 publishes no manifest for
	// the machine serving inference; its verifiable provenance is the
	// gateway app_compose (in GatewayAppCompose) plus a workload keyset
	// whose keys are connected to a dstack-KMS root by signature chains.
	ACISourceRepoURL        string `json:"-"` // attestation.source_provenance.repo_url
	ACIWorkloadKeysetDigest string `json:"-"` // top-level workload_keyset_digest
	ACIDownstreamTLSDomain  string `json:"-"` // attestation.evidence.downstream_tls_binding.domain
	ACIDownstreamTLSSPKI    string `json:"-"` // attestation.evidence.downstream_tls_binding.spki_sha256
	// ACIQuoteReportData holds the decoded 64-byte attestation.evidence.quote_report_data
	// echo when present, cross-checked against the signed quote's REPORTDATA.
	ACIQuoteReportData []byte `json:"-"`
	// ACIGatewayVariant is true for the gateway variant of an ACI/1 response:
	// it carries all_attestations and defines no echoed nonce or model.
	ACIGatewayVariant bool `json:"-"`
	// ACICanonicalReport is true for the ACI/1 report of /v1/aci/attestation:
	// it defines no echoed nonce or model, and its quote binds the workload
	// keyset digest through the ACI/1 §3.2 statement.
	ACICanonicalReport bool `json:"-"`
	// ACIV2Permitted records suite selection from the canonical keyset.
	// The gateway quote must still authenticate the keyset before use.
	ACIV2Permitted bool   `json:"-"`
	ACIV21Key      string `json:"-"`
	ACIV21KeyID    string `json:"-"`
	// ACIWorkloadKeyset and ACIKeyCustody hold the parsed ACI/1 structs of
	// the aci package (opaque `any` here because concrete types would create
	// an attestation → aci import cycle; aci.VerifyKeyset type-asserts them
	// back). Nil for non-ACI/1 formats.
	ACIWorkloadKeyset any `json:"-"`
	ACIKeyCustody     any `json:"-"`
	// ACIReceiptKeys and ACIKeysetNotAfter are the receipt signing keys and
	// the not_after of the workload keyset of a canonical ACI/1 report.
	// The quote binds them through the §3.2 statement once
	// gateway_tee_reportdata_binding passes.
	ACIReceiptKeys    []ACIReceiptKey `json:"-"`
	ACIKeysetNotAfter int64           `json:"-"`
	// ACISessions holds the attested sessions that the attester fetched
	// for the requested model, as the phalacloud package defines them
	// (opaque here for the same reason). The proxy and teep verify audit
	// them (phalacloud.AuditSessions). Nil when no sessions were fetched.
	ACISessions any `json:"-"`

	// Gateway fields — populated by providers with TEE-attested API gateways.
	// Empty for providers without a gateway (e.g. Venice, NEAR AI direct).
	GatewayIntelQuote     string          `json:"-"`
	GatewaySEVReportBytes []byte          `json:"-"` // raw SEV-SNP report from an attested gateway
	GatewayNonceHex       string          `json:"-"`
	GatewayAppCompose     string          `json:"-"`
	GatewayEventLog       []EventLogEntry `json:"-"`
	GatewaySigningAddress string          `json:"-"`
	GatewayTLSFingerprint string          `json:"-"`

	// RequireComposeManager comes from the local route, never the response.
	RequireComposeManager bool `json:"-"`

	// ComposeManagerAttestation is the compose_manager_attestation member
	// of a NEAR model entry as served, empty when absent. VerifyComposeManager
	// decodes and verifies it.
	ComposeManagerAttestation []byte `json:"-"`

	// UnknownFields lists unexpected JSON keys found in the attestation
	// response. Populated by provider parse functions via jsonstrict.UnmarshalWarn.
	UnknownFields []string `json:"-"`

	// MissingFields lists expected JSON keys absent from the attestation
	// response. Populated by provider parse functions via jsonstrict.UnmarshalWarn.
	MissingFields []string `json:"-"`

	// RawBody is the unmodified HTTP response body from the provider.
	// Used by --capture to write the original JSON as-is.
	RawBody []byte `json:"-"`
}

// cacheKey identifies a provider/model pair for cache lookups.
// Using a struct avoids delimiter-based key collisions.
type cacheKey struct {
	provider string
	model    string
}

// cacheEntry stores a verified report, its publication number, and the time
// it was populated.
type cacheEntry struct {
	report      *VerificationReport
	publication uint64
	fetchedAt   time.Time
}

// evictWarnInterval throttles eviction warnings so that sustained cache
// pressure does not fill the log.
const evictWarnInterval = 10 * time.Second

// Cache stores expensive attestation verification results keyed by
// provider+model. The signing key is cached separately in SigningKeyCache
// with a shorter TTL to avoid re-fetching attestation on every E2EE request.
type Cache struct {
	mu            sync.RWMutex
	entries       map[cacheKey]*cacheEntry
	ttl           time.Duration
	lastEvictWarn time.Time
	published     uint64 // last publication number that Put assigned
	now           func() time.Time
}

// NewCache returns a Cache with the specified TTL.
func NewCache(ttl time.Duration) *Cache {
	return &Cache{
		entries: make(map[cacheKey]*cacheEntry),
		ttl:     ttl,
		now:     time.Now,
	}
}

// Get returns the cached VerificationReport for the given provider and model,
// or (nil, false) if absent or expired.
func (c *Cache) Get(provider, model string) (*VerificationReport, bool) {
	report, _, ok := c.GetPublication(provider, model)
	return report, ok
}

// GetPublication returns the cached VerificationReport for the given provider
// and model and the publication number that Put assigned to it, or
// (nil, 0, false) if absent or expired.
func (c *Cache) GetPublication(provider, model string) (*VerificationReport, uint64, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[cacheKey{provider, model}]
	now := c.now()
	if !ok || now.Sub(e.fetchedAt) > c.ttl || e.report.ACIKeysetExpired(now) {
		// An ACI/1 report ends at its keyset not_after even within the
		// TTL; the signing key pairs only with a cached report.
		return nil, 0, false
	}
	return e.report, e.publication, true
}

// maxCacheEntries is the threshold above which expired entries are evicted
// during Put/Record to prevent unbounded memory growth.
const maxCacheEntries = 1000

// Put stores a VerificationReport for the given provider and model and
// returns its publication number. Each Put assigns a new number, starting at
// 1, so no two stored reports have the same number.
func (c *Cache) Put(provider, model string, report *VerificationReport) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := cacheKey{provider, model}
	// Only evict when inserting a new key that would exceed the cap.
	// Updates to existing keys don't grow the map.
	if _, exists := c.entries[key]; !exists && len(c.entries) >= maxCacheEntries {
		now := time.Now()
		sizeBefore := len(c.entries)
		for k, e := range c.entries {
			if now.Sub(e.fetchedAt) > c.ttl {
				delete(c.entries, k)
			}
		}
		// If still at capacity after pruning expired entries,
		// evict the oldest entry to enforce the hard cap.
		if len(c.entries) >= maxCacheEntries {
			var oldestKey cacheKey
			var oldestTime time.Time
			for k, e := range c.entries {
				if oldestTime.IsZero() || e.fetchedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.fetchedAt
				}
			}
			if !oldestTime.IsZero() {
				delete(c.entries, oldestKey)
			}
		}
		if len(c.entries) < sizeBefore && now.Sub(c.lastEvictWarn) > evictWarnInterval {
			slog.Warn("attestation cache at capacity, evicting entries",
				"cache", "attestation",
				"size", len(c.entries),
				"max", maxCacheEntries,
			)
			c.lastEvictWarn = now
		}
	}
	c.published++
	c.entries[key] = &cacheEntry{
		report:      report,
		publication: c.published,
		fetchedAt:   c.now(),
	}
	return c.published
}

// Replace stores report in place of the entry with the given publication
// number for the given provider and model. It keeps the entry's publication
// number and the time at which the entry was populated, so a replacement does
// not extend the entry's lifetime. It returns false and changes nothing if the
// entry is absent, expired, or has a different publication number.
func (c *Cache) Replace(provider, model string, publication uint64, report *VerificationReport) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[cacheKey{provider, model}]
	if !ok || e.publication != publication || time.Since(e.fetchedAt) > c.ttl {
		return false
	}
	c.entries[cacheKey{provider, model}] = &cacheEntry{report: report, publication: publication, fetchedAt: e.fetchedAt}
	return true
}

// Delete removes the cached report for the given provider and model.
func (c *Cache) Delete(provider, model string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, cacheKey{provider, model})
}

// Len returns the number of entries in the cache (including expired ones).
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// CacheInfo describes a single cached attestation entry for status reporting.
type CacheInfo struct {
	Provider  string
	Model     string
	FetchedAt time.Time
}

// Models returns (provider, model, fetchedAt) for all non-expired entries.
func (c *Cache) Models() []CacheInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	var out []CacheInfo
	for k, e := range c.entries {
		if now.Sub(e.fetchedAt) <= c.ttl {
			out = append(out, CacheInfo{
				Provider:  k.provider,
				Model:     k.model,
				FetchedAt: e.fetchedAt,
			})
		}
	}
	return out
}

// NegativeCache records attestation failures to prevent repeated upstream
// requests when attestation has recently failed. Entries expire after TTL.
type NegativeCache struct {
	mu            sync.RWMutex
	entries       map[cacheKey]negativeEntry
	ttl           time.Duration
	lastEvictWarn time.Time
}

type negativeEntry struct {
	recordedAt time.Time
	label      string
}

// NegativeCacheInfo describes an active negative-cache entry.
type NegativeCacheInfo struct {
	Provider   string
	Model      string
	RecordedAt time.Time
	Age        time.Duration
	TTL        time.Duration
	Remaining  time.Duration
}

// NegativeCacheRecord describes an entry at the point it was recorded. It only
// includes stable fields; ActiveInfo computes age and remaining TTL for active
// entries when callers need read-side timing metadata.
type NegativeCacheRecord struct {
	Provider   string
	Model      string
	RecordedAt time.Time
	TTL        time.Duration
}

// NewNegativeCache returns a NegativeCache with the specified TTL.
func NewNegativeCache(ttl time.Duration) *NegativeCache {
	return &NegativeCache{
		entries: make(map[cacheKey]negativeEntry),
		ttl:     ttl,
	}
}

// IsBlocked returns true if a recent failure for the given provider and model
// is still within the TTL window.
func (c *NegativeCache) IsBlocked(provider, model string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[cacheKey{provider, model}]
	return ok && time.Since(entry.recordedAt) < c.ttl
}

// ActiveInfo returns metadata for an active negative-cache entry.
func (c *NegativeCache) ActiveInfo(provider, model string) (NegativeCacheInfo, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[cacheKey{provider, model}]
	if !ok {
		return NegativeCacheInfo{}, false
	}
	now := time.Now()
	age := now.Sub(entry.recordedAt)
	if age >= c.ttl {
		return NegativeCacheInfo{}, false
	}
	return NegativeCacheInfo{
		Provider:   provider,
		Model:      entry.label,
		RecordedAt: entry.recordedAt,
		Age:        age,
		TTL:        c.ttl,
		Remaining:  c.ttl - age,
	}, true
}

// Record records an attestation failure for the given provider and model and
// returns stable metadata for the recorded entry.
func (c *NegativeCache) Record(provider, model string) NegativeCacheRecord {
	return c.RecordScope(provider, model, model)
}

// RecordScope keeps the display label separate from the exact lookup key.
func (c *NegativeCache) RecordScope(provider, identity, label string) NegativeCacheRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := cacheKey{provider, identity}
	recordedAt := time.Now()
	// Only evict when inserting a new key that would exceed the cap.
	// Updates to existing keys don't grow the map.
	if _, exists := c.entries[key]; !exists && len(c.entries) >= maxCacheEntries {
		sizeBefore := len(c.entries)
		for k, entry := range c.entries {
			if recordedAt.Sub(entry.recordedAt) > c.ttl {
				delete(c.entries, k)
			}
		}
		// If still at capacity after pruning expired entries,
		// evict the oldest entry to enforce the hard cap.
		if len(c.entries) >= maxCacheEntries {
			var oldestKey cacheKey
			var oldestTime time.Time
			for k, entry := range c.entries {
				if oldestTime.IsZero() || entry.recordedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = entry.recordedAt
				}
			}
			if !oldestTime.IsZero() {
				delete(c.entries, oldestKey)
			}
		}
		if len(c.entries) < sizeBefore && recordedAt.Sub(c.lastEvictWarn) > evictWarnInterval {
			slog.Warn("attestation cache at capacity, evicting entries",
				"cache", "negative",
				"size", len(c.entries),
				"max", maxCacheEntries,
			)
			c.lastEvictWarn = recordedAt
		}
	}
	c.entries[key] = negativeEntry{recordedAt: recordedAt, label: label}
	return NegativeCacheRecord{
		Provider:   provider,
		Model:      label,
		RecordedAt: recordedAt,
		TTL:        c.ttl,
	}
}

// Len returns the number of entries in the negative cache (including expired ones).
func (c *NegativeCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// BlockedEntry describes a provider+model pair currently blocked by the
// negative cache.
type BlockedEntry struct {
	Provider  string
	Model     string
	ExpiresAt time.Time
}

// Blocked returns all non-expired entries in the negative cache. The read lock
// is held for the full iteration; the returned slice is an independent snapshot.
func (c *NegativeCache) Blocked() []BlockedEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	var out []BlockedEntry
	for k, entry := range c.entries {
		if now.Sub(entry.recordedAt) < c.ttl {
			out = append(out, BlockedEntry{
				Provider:  k.provider,
				Model:     entry.label,
				ExpiresAt: entry.recordedAt.Add(c.ttl),
			})
		}
	}
	return out
}

// signingKeyEntry stores a REPORTDATA-verified signing key and fetch time.
type signingKeyEntry struct {
	signingKey string
	fetchedAt  time.Time
}

// SigningKeyCache stores REPORTDATA-verified signing keys for providers without
// TLS binding. TLS-binding providers keep keys in atomic authorizations.
type SigningKeyCache struct {
	mu            sync.RWMutex
	entries       map[cacheKey]*signingKeyEntry
	ttl           time.Duration
	lastEvictWarn time.Time
}

// NewSigningKeyCache returns a SigningKeyCache with the specified TTL.
func NewSigningKeyCache(ttl time.Duration) *SigningKeyCache {
	return &SigningKeyCache{
		entries: make(map[cacheKey]*signingKeyEntry),
		ttl:     ttl,
	}
}

// Get returns the cached signing key for the given provider and model,
// or ("", false) if absent or expired.
func (c *SigningKeyCache) Get(provider, model string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.entries[cacheKey{provider, model}]
	if !ok || time.Since(e.fetchedAt) > c.ttl {
		return "", false
	}
	return e.signingKey, true
}

// Put stores a signing key for the given provider and model.
func (c *SigningKeyCache) Put(provider, model, signingKey string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := cacheKey{provider, model}
	// Only evict when inserting a new key that would exceed the cap.
	// Updates to existing keys don't grow the map.
	if _, exists := c.entries[key]; !exists && len(c.entries) >= maxCacheEntries {
		now := time.Now()
		sizeBefore := len(c.entries)
		for k, e := range c.entries {
			if now.Sub(e.fetchedAt) > c.ttl {
				delete(c.entries, k)
			}
		}
		// If still at capacity after pruning expired entries,
		// evict the oldest entry to enforce the hard cap.
		if len(c.entries) >= maxCacheEntries {
			var oldestKey cacheKey
			var oldestTime time.Time
			for k, e := range c.entries {
				if oldestTime.IsZero() || e.fetchedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.fetchedAt
				}
			}
			if !oldestTime.IsZero() {
				delete(c.entries, oldestKey)
			}
		}
		if len(c.entries) < sizeBefore && now.Sub(c.lastEvictWarn) > evictWarnInterval {
			slog.Warn("attestation cache at capacity, evicting entries",
				"cache", "signing_key",
				"size", len(c.entries),
				"max", maxCacheEntries,
			)
			c.lastEvictWarn = now
		}
	}
	c.entries[key] = &signingKeyEntry{
		signingKey: signingKey,
		fetchedAt:  time.Now(),
	}
}

// Delete removes the cached signing key for the given provider and model.
func (c *SigningKeyCache) Delete(provider, model string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, cacheKey{provider, model})
}

// Len returns the number of entries in the signing key cache (including expired).
func (c *SigningKeyCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
