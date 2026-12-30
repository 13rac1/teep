package attestation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// defaultRekorBase is the production Rekor transparency log API URL.
const defaultRekorBase = "https://rekor.sigstore.dev"

// maxRekorResponseBytes bounds Rekor index and entry HTTP response bodies.
const maxRekorResponseBytes = 1 << 20

// rekorLogPublicKeyPEM is the production Rekor transparency log's signing key.
// This key signs the Signed Entry Timestamp (SET) and checkpoints.
// Source: https://rekor.sigstore.dev/api/v1/log/publicKey
const rekorLogPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----`

// rekorEntry holds the full data returned by the Rekor API for a single log
// entry. The Verification fields are used for SET and inclusion proof checks.
type rekorEntry struct {
	Body           string // base64-encoded entry body
	IntegratedTime int64
	LogID          string
	LogIndex       int64
	Verification   *rekorVerification
}

// rekorVerification holds the cryptographic verification data from a Rekor entry.
type rekorVerification struct {
	SignedEntryTimestamp string // base64-encoded SET
	InclusionProof       *rekorInclusionProof
}

// rekorInclusionProof holds the Merkle tree inclusion proof for a Rekor entry.
type rekorInclusionProof struct {
	Checkpoint string   // signed checkpoint (note format)
	Hashes     []string // hex-encoded sibling hashes
	LogIndex   int64
	RootHash   string // hex-encoded root hash
	TreeSize   int64
}

// RekorClient is an HTTP client for the Rekor transparency log API.
// The base URL is set at construction time and cannot be changed,
// preventing runtime redirection of Rekor lookups.
type RekorClient struct {
	baseURL      string
	httpClient   *http.Client
	publicKeyPEM string // overrides rekorLogPublicKeyPEM when non-empty (tests)
}

// NewRekorClient returns a RekorClient pointing at the production Rekor API.
func NewRekorClient(httpClient *http.Client) *RekorClient {
	return &RekorClient{baseURL: defaultRekorBase, httpClient: httpClient}
}

// NewRekorClientWithBase returns a RekorClient with a custom base URL.
// Intended for tests and environments with a private Rekor instance.
func NewRekorClientWithBase(baseURL string, httpClient *http.Client) *RekorClient {
	return &RekorClient{baseURL: baseURL, httpClient: httpClient}
}

// NewRekorClientWithKey returns a RekorClient with a custom base URL and
// signing public key PEM. Intended for tests that need to verify entries
// against a known key without hitting the production Rekor log.
func NewRekorClientWithKey(baseURL, publicKeyPEM string, httpClient *http.Client) *RekorClient {
	return &RekorClient{baseURL: baseURL, publicKeyPEM: publicKeyPEM, httpClient: httpClient}
}

// Fulcio OIDC extension OID prefix: 1.3.6.1.4.1.57264.1.
var (
	fulcioOIDPrefix  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1}
	oidOIDCIssuer    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidTrigger       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 2}
	oidSourceCommit  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 3}
	oidSourceRepo    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 5}
	oidSourceRef     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 6}
	oidRunnerEnv     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	oidSourceRepoURL = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidRunURL        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 21}
)

// RekorProvenance holds the build provenance metadata extracted from a Rekor
// transparency log entry's Fulcio certificate.
type RekorProvenance struct {
	batch            int // index of the repository lookup group in the report
	Digest           string
	HasCert          bool   // false = raw public key or non-Fulcio cert
	HasNonFulcioCert bool   // true = X.509 cert present but missing Fulcio OIDC extensions
	KeyFingerprint   string // SHA-256 hex of the PKIX public key bytes
	SubjectURI       string // SAN URI from Fulcio cert (OIDC identity)
	OIDCIssuer       string // 1.3.6.1.4.1.57264.1.1
	Trigger          string // 1.3.6.1.4.1.57264.1.2
	SourceCommit     string // 1.3.6.1.4.1.57264.1.3
	SourceRepo       string // 1.3.6.1.4.1.57264.1.5
	SourceRef        string // 1.3.6.1.4.1.57264.1.6
	SourceRepoURL    string // 1.3.6.1.4.1.57264.1.12
	RunnerEnv        string // 1.3.6.1.4.1.57264.1.11
	RunURL           string // 1.3.6.1.4.1.57264.1.21
	Err              error  // non-fatal: provenance unavailable but digest exists

	// requestErr is the first request to Rekor that failed, also when Err is
	// nil because another entry was read. The entry that was not read could
	// satisfy a policy that this one does not.
	requestErr error

	// SignatureVerified is true when the DSSE envelope signature was
	// successfully verified against the Fulcio certificate's public key.
	SignatureVerified bool

	// SignatureErr is set when signature verification was attempted but failed.
	SignatureErr error

	// SETVerified is true when the Rekor Signed Entry Timestamp was
	// successfully verified against the Rekor log's public key.
	SETVerified bool

	// SETErr is set when SET verification was attempted but failed.
	SETErr error

	// InclusionVerified is true when the Merkle tree inclusion proof was
	// successfully verified.
	InclusionVerified bool

	// InclusionErr is set when inclusion proof verification was attempted but failed.
	InclusionErr error

	// IntegratedTime is the Unix timestamp when Rekor integrated the entry.
	IntegratedTime int64
}

// FetchRekorProvenance queries the Rekor API for a digest's log entry and
// parses Fulcio certificate provenance if present.
//
// All returned UUIDs are tried in order. The function prefers an entry backed
// by a Fulcio certificate (which carries OIDC build-provenance metadata) over
// a raw-public-key entry (F-23: mitigates front-running where an attacker
// inserts a raw-key entry before the legitimate Fulcio-signed entry).
func (rc *RekorClient) FetchRekorProvenance(ctx context.Context, digest string) RekorProvenance {
	return rc.fetchRekorProvenance(ctx, digest, nil)
}

// FetchRekorProvenanceForImage queries Rekor for a digest and, when img has a
// component-specific signature policy, prefers an entry that satisfies it. This
// avoids accepting unrelated downstream attestations that merely reference the
// same digest.
func (rc *RekorClient) FetchRekorProvenanceForImage(ctx context.Context, digest string, img *ImageProvenance) RekorProvenance {
	return rc.fetchRekorProvenance(ctx, digest, rekorImageMatcher(img))
}

// FetchRekorProvenanceForPolicy queries Rekor for a digest and prefers entries
// matching either the recognized component policy for repo (on the model tier)
// or, when repo is not yet recognized, any provider-wide component signature policy.
func (rc *RekorClient) FetchRekorProvenanceForPolicy(
	ctx context.Context,
	digest string,
	repo string,
	policy *SupplyChainPolicy,
) RekorProvenance {
	return rc.FetchRekorProvenanceForTier(ctx, digest, repo, false, policy)
}

// FetchRekorProvenanceForTier queries Rekor for a digest using the tier-scoped
// supply-chain policy for repo.
func (rc *RekorClient) FetchRekorProvenanceForTier(
	ctx context.Context,
	digest string,
	repo string,
	gateway bool,
	policy *SupplyChainPolicy,
) RekorProvenance {
	if policy == nil {
		return rc.FetchRekorProvenance(ctx, digest)
	}
	return rc.fetchRekorProvenance(ctx, digest, rekorPolicyMatcherForRepo(policy, repo, gateway))
}

// FetchRekorProvenancesForPolicy fetches provenance for each digest
// concurrently, preferring entries that match the component-specific policy for
// that digest when one is available.
func (rc *RekorClient) FetchRekorProvenancesForPolicy(
	ctx context.Context,
	digests []string,
	digestToRepo map[string]string,
	policy *SupplyChainPolicy,
) []RekorProvenance {
	return rc.FetchRekorProvenancesForTier(ctx, digests, digestToRepo, nil, policy)
}

// FetchRekorProvenancesForTier fetches provenance for each digest concurrently
// using tier-scoped repository rules from gateways (nil means model tier).
func (rc *RekorClient) FetchRekorProvenancesForTier(
	ctx context.Context,
	digests []string,
	digestToRepo map[string]string,
	gateways map[string]bool,
	policy *SupplyChainPolicy,
) []RekorProvenance {
	results := make([]RekorProvenance, len(digests))
	var wg sync.WaitGroup
	for i, d := range digests {
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			results[i] = rc.FetchRekorProvenanceForTier(ctx, d, digestToRepo[d], gateways[d], policy)
		}(i, d)
	}
	wg.Wait()
	return results
}

type rekorMatch int

const (
	rekorNoMatch rekorMatch = iota
	rekorFallbackMatch
	rekorPreferredMatch
)

type rekorMatcher func(*RekorProvenance) rekorMatch

type rekorRequestErrors struct {
	first       error
	capacityErr error
	cancelErr   error
}

func (e *rekorRequestErrors) add(err error) {
	if err == nil {
		return
	}
	isCapacity := errors.Is(err, tlsct.ErrConnectionCapacity)
	isCancel := !isCapacity && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded))
	if e.first == nil && !isCapacity && !isCancel {
		e.first = err
	}
	if e.capacityErr == nil && isCapacity {
		e.capacityErr = err
	}
	if e.cancelErr == nil && isCancel {
		e.cancelErr = err
	}
}

func (e *rekorRequestErrors) err() error {
	return errors.Join(e.first, e.capacityErr, e.cancelErr)
}

func (rc *RekorClient) fetchRekorProvenance(ctx context.Context, digest string, matcher rekorMatcher) RekorProvenance {
	uuids, err := rc.fetchRekorUUIDs(ctx, digest)
	if err != nil {
		err = fmt.Errorf("search Rekor: %w", err)
		return RekorProvenance{Digest: digest, Err: err, requestErr: err}
	}
	if len(uuids) == 0 {
		return RekorProvenance{Digest: digest, Err: fmt.Errorf("no Rekor entries for sha256:%s", digest)}
	}

	preferPolicyMatch := matcher != nil
	// Try each UUID; prefer one whose verifier is a Fulcio certificate.
	// This prevents a front-running attack where an adversary inserts a
	// raw-key entry first, causing us to skip build-provenance verification.
	var rawKeyFallback *RekorProvenance
	var fulcioFallback *RekorProvenance
	var policyFallback *RekorProvenance
	var lastErr error
	var reqErrs rekorRequestErrors
	for _, uuid := range uuids {
		if err := ctx.Err(); err != nil {
			lastErr = err
			reqErrs.add(err)
			break
		}
		entry, err := rc.fetchRekorEntry(ctx, uuid)
		if err != nil {
			lastErr = fmt.Errorf("fetch Rekor entry %s: %w", uuid, err)
			reqErrs.add(lastErr)
			if ctx.Err() != nil {
				break
			}
			continue
		}

		body, err := base64.StdEncoding.DecodeString(entry.Body)
		if err != nil {
			lastErr = fmt.Errorf("base64 decode body for %s: %w", uuid, err)
			continue
		}

		verifierPEM, err := extractVerifierPEM(body)
		if err != nil {
			lastErr = fmt.Errorf("extract verifier from %s: %w", uuid, err)
			continue
		}

		block, _ := pem.Decode(verifierPEM)
		if block == nil {
			lastErr = fmt.Errorf("invalid PEM in verifier for %s", uuid)
			continue
		}

		if block.Type == "PUBLIC KEY" {
			// Raw public key — no Fulcio provenance. Keep as fallback and
			// continue looking for an entry with a Fulcio certificate.
			h := sha256.Sum256(block.Bytes)
			p := RekorProvenance{
				Digest:         digest,
				HasCert:        false,
				KeyFingerprint: hex.EncodeToString(h[:]),
			}
			rc.verifyRekorEntry(entry, &p)
			if preferPolicyMatch && rekorPolicyMatched(matcher, &p, &policyFallback) {
				p.requestErr = reqErrs.err()
				return p
			}
			if rawKeyFallback == nil {
				rawKeyFallback = &p
			}
			continue
		}

		if block.Type != "CERTIFICATE" {
			lastErr = fmt.Errorf("unexpected PEM type %q in entry %s", block.Type, uuid)
			continue
		}

		prov, err := parseFulcioProvenance(verifierPEM)
		if err != nil {
			lastErr = fmt.Errorf("parse Fulcio cert in entry %s: %w", uuid, err)
			continue
		}
		prov.Digest = digest
		prov.IntegratedTime = entry.IntegratedTime

		// Distinguish genuine Fulcio certs (with OIDC issuer) from non-Fulcio
		// X.509 certs that happen to be used for signing. A non-Fulcio cert
		// has no build-provenance OIDs so OIDCIssuer is empty. Treat it like
		// a raw-key fallback and keep looking for a real Fulcio entry.
		if prov.OIDCIssuer == "" {
			p := RekorProvenance{
				Digest:           digest,
				HasCert:          false,
				HasNonFulcioCert: true,
				KeyFingerprint:   prov.KeyFingerprint,
			}
			rc.verifyRekorEntry(entry, &p)
			if preferPolicyMatch && rekorPolicyMatched(matcher, &p, &policyFallback) {
				p.requestErr = reqErrs.err()
				return p
			}
			if rawKeyFallback == nil {
				rawKeyFallback = &p
			}
			continue
		}
		// Verify the DSSE envelope signature against the Fulcio cert.
		if err := verifyDSSESignature(body, verifierPEM); err != nil {
			prov.SignatureErr = fmt.Errorf("DSSE signature verification: %w", err)
		} else {
			prov.SignatureVerified = true
		}

		// Verify the Signed Entry Timestamp (SET) and inclusion proof.
		rc.verifyRekorEntry(entry, prov)

		if preferPolicyMatch {
			if rekorPolicyMatched(matcher, prov, &policyFallback) {
				prov.requestErr = reqErrs.err()
				return *prov
			}
			if fulcioFallback == nil {
				p := *prov
				fulcioFallback = &p
			}
			continue
		}

		prov.requestErr = reqErrs.err()
		return *prov
	}

	// No Fulcio-backed entry found; return raw-key fallback if available.
	for _, fallback := range []*RekorProvenance{policyFallback, fulcioFallback, rawKeyFallback} {
		if fallback != nil {
			fallback.requestErr = reqErrs.err()
			return *fallback
		}
	}

	if lastErr != nil {
		return RekorProvenance{Digest: digest, Err: lastErr, requestErr: reqErrs.err()}
	}
	return RekorProvenance{Digest: digest, Err: fmt.Errorf("no usable Rekor entry for sha256:%s", digest)}
}

func rekorPolicyMatched(matcher rekorMatcher, prov *RekorProvenance, fallback **RekorProvenance) bool {
	switch matcher(prov) {
	case rekorPreferredMatch:
		return true
	case rekorFallbackMatch:
		if *fallback == nil {
			p := *prov
			*fallback = &p
		}
	case rekorNoMatch:
	}
	return false
}

func hasComponentSignaturePolicy(img *ImageProvenance) bool {
	if img == nil {
		return false
	}
	switch img.Provenance {
	case FulcioSigned:
		return img.OIDCIssuer != "" && hasFulcioIdentityPolicy(img) && len(img.SourceRepos) > 0
	case SigstorePresent:
		return img.KeyFingerprint != ""
	default:
		return false
	}
}

func rekorImageMatcher(img *ImageProvenance) rekorMatcher {
	if !hasComponentSignaturePolicy(img) {
		return nil
	}
	return func(prov *RekorProvenance) rekorMatch {
		if rekorMatchesImagePolicy(prov, img) {
			return rekorPreferredMatch
		}
		return rekorNoMatch
	}
}

func rekorPolicyMatcherForTier(policy *SupplyChainPolicy, gateway bool) rekorMatcher {
	if policy == nil || !policy.HasSignedComponents() {
		return nil
	}
	return func(prov *RekorProvenance) rekorMatch {
		if policy.LookupBySignatureForTier(prov, gateway) != nil {
			return rekorPreferredMatch
		}
		return rekorNoMatch
	}
}

func rekorPolicyMatcherForRepo(policy *SupplyChainPolicy, repo string, gateway bool) rekorMatcher {
	img := policy.LookupForTier(repo, gateway)
	if img == nil && policy != nil && policy.Lookup(repo) != nil {
		// Known repository prohibited in this tier: refuse to fall back to
		// unrelated component signer policies during Rekor entry selection.
		return nil
	}
	componentMatcher := rekorImageMatcher(img)
	providerMatcher := rekorPolicyMatcherForTier(policy, gateway)
	if componentMatcher == nil {
		return providerMatcher
	}
	return func(prov *RekorProvenance) rekorMatch {
		if componentMatcher(prov) == rekorPreferredMatch {
			return rekorPreferredMatch
		}
		if providerMatcher != nil && providerMatcher(prov) != rekorNoMatch {
			return rekorFallbackMatch
		}
		return rekorNoMatch
	}
}

func rekorMatchesImagePolicy(prov *RekorProvenance, img *ImageProvenance) bool {
	if prov == nil || img == nil {
		return false
	}
	_, failed := verifyComponentSignature(prov, img, img.Repo, false)
	return !failed
}

// post uses the same response policy for Rekor searches and entry retrieval.
func (rc *RekorClient) post(ctx context.Context, path string, payload []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rc.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	tlsct.SetUserAgent(req)

	resp, err := rc.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	return ReadResponse(resp, maxRekorResponseBytes)
}

// fetchRekorUUIDs calls POST /api/v1/index/retrieve to search for log entries
// matching a digest.
func (rc *RekorClient) fetchRekorUUIDs(ctx context.Context, digest string) ([]string, error) {
	payload, err := json.Marshal(map[string]string{"hash": "sha256:" + digest})
	if err != nil {
		return nil, err
	}

	body, err := rc.post(ctx, "/api/v1/index/retrieve", payload)
	if err != nil {
		return nil, err
	}

	// jsonstrict decodes structs. Require one complete value before
	// wrapping the search array so extra input cannot add members.
	if !json.Valid(body) {
		return nil, errors.New("invalid Rekor search response")
	}
	var result struct {
		IDs []string `json:"ids"`
	}
	doc := append([]byte(`{"ids":`), body...)
	doc = append(doc, '}')
	if _, _, err := jsonstrict.Unmarshal(doc, &result); err != nil || result.IDs == nil {
		return nil, errors.New("expected a Rekor identifier array")
	}
	// Rekor v1 searchIndex permits UUIDs and entry IDs with a tree ID.
	// Validate the entire list before any entry can supply coverage.
	for _, id := range result.IDs {
		if len(id) != 64 && len(id) != 80 {
			return nil, errors.New("invalid Rekor identifier length")
		}
		if _, err := hex.DecodeString(id); err != nil {
			return nil, errors.New("invalid hexadecimal Rekor identifier")
		}
	}
	return result.IDs, nil
}

// fetchRekorEntry calls POST /api/v1/log/entries/retrieve to fetch a log entry
// by UUID and returns the full entry including verification data.
func (rc *RekorClient) fetchRekorEntry(ctx context.Context, uuid string) (*rekorEntry, error) {
	payload, err := json.Marshal(map[string][]string{"entryUUIDs": {uuid}})
	if err != nil {
		return nil, err
	}

	respBody, err := rc.post(ctx, "/api/v1/log/entries/retrieve", payload)
	if err != nil {
		return nil, err
	}

	// Response is an array of maps: [{"<uuid>": {"body": "<base64>", ...}}]
	// ValidateUniqueFields checks syntax, rejects trailing tokens, and rejects
	// duplicate keys inside the array's objects before decoding into a map.
	if err := jsonstrict.ValidateUniqueFields(respBody); err != nil {
		return nil, fmt.Errorf("validate entries array: %w", err)
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(respBody, &entries); err != nil {
		return nil, fmt.Errorf("decode entries array: %w", err)
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("expected 1 Rekor entry, got %d", len(entries))
	}
	if len(entries[0]) != 1 {
		return nil, fmt.Errorf("expected 1 Rekor entry key, got %d", len(entries[0]))
	}

	var entryValue json.RawMessage
	wantUUID := strings.ToLower(uuid)
	for k, v := range entries[0] {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(k)), []byte(wantUUID)) != 1 {
			return nil, errors.New("rekor entry UUID mismatch")
		}
		entryValue = v
	}

	var entryObj struct {
		Body           string `json:"body"`
		IntegratedTime *int64 `json:"integratedTime"`
		LogID          string `json:"logID"`
		LogIndex       *int64 `json:"logIndex"`
		Verification   *struct {
			SignedEntryTimestamp string `json:"signedEntryTimestamp"`
			InclusionProof       *struct {
				Checkpoint string   `json:"checkpoint"`
				Hashes     []string `json:"hashes"`
				LogIndex   *int64   `json:"logIndex"`
				RootHash   string   `json:"rootHash"`
				TreeSize   *int64   `json:"treeSize"`
			} `json:"inclusionProof"`
		} `json:"verification"`
	}
	// Production Rekor entries may include an optional "attestation" member
	// outside entryObj; ignore unknown/missing slices while failing closed on
	// duplicate keys, case-folded field collisions, and invalid UTF-8.
	if _, _, err := jsonstrict.Unmarshal(entryValue, &entryObj); err != nil {
		return nil, fmt.Errorf("decode entry object: %w", err)
	}

	re := &rekorEntry{
		Body:  entryObj.Body,
		LogID: entryObj.LogID,
	}
	if entryObj.IntegratedTime != nil {
		re.IntegratedTime = *entryObj.IntegratedTime
	}
	if entryObj.LogIndex != nil {
		re.LogIndex = *entryObj.LogIndex
	}
	if entryObj.Verification != nil {
		re.Verification = &rekorVerification{
			SignedEntryTimestamp: entryObj.Verification.SignedEntryTimestamp,
		}
		if ip := entryObj.Verification.InclusionProof; ip != nil {
			rip := &rekorInclusionProof{
				Checkpoint: ip.Checkpoint,
				Hashes:     ip.Hashes,
				RootHash:   ip.RootHash,
			}
			if ip.LogIndex != nil {
				rip.LogIndex = *ip.LogIndex
			}
			if ip.TreeSize != nil {
				rip.TreeSize = *ip.TreeSize
			}
			re.Verification.InclusionProof = rip
		}
	}
	return re, nil
}

// extractVerifierPEM extracts the verifier PEM from a decoded Rekor entry body
// (DSSE envelope). The verifier is at spec.signatures[0].verifier and is itself
// base64-encoded.
func extractVerifierPEM(entryBody []byte) ([]byte, error) {
	var entry struct {
		Spec struct {
			Signatures []struct {
				Verifier string `json:"verifier"`
			} `json:"signatures"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(entryBody, &entry); err != nil {
		return nil, fmt.Errorf("decode DSSE entry: %w", err)
	}
	if len(entry.Spec.Signatures) == 0 {
		return nil, errors.New("no signatures in DSSE entry")
	}

	verifierB64 := entry.Spec.Signatures[0].Verifier
	if verifierB64 == "" {
		return nil, errors.New("empty verifier in DSSE signature")
	}

	verifierPEM, err := base64.StdEncoding.DecodeString(verifierB64)
	if err != nil {
		// Some entries have the PEM directly (not base64-wrapped).
		if _, rest := pem.Decode([]byte(verifierB64)); rest != nil {
			return []byte(verifierB64), nil
		}
		return nil, fmt.Errorf("decode verifier base64: %w", err)
	}
	return verifierPEM, nil
}

// parseFulcioProvenance parses a Fulcio certificate PEM and extracts the
// Sigstore OIDC extension OIDs containing build provenance metadata.
func parseFulcioProvenance(certPEM []byte) (*RekorProvenance, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse X.509: %w", err)
	}

	prov := &RekorProvenance{HasCert: true}

	// Extract the OIDC identity from the certificate SAN (URI type).
	if len(cert.URIs) > 0 {
		prov.SubjectURI = cert.URIs[0].String()
	}

	// Compute the public key fingerprint (SHA-256 of SPKI DER bytes).
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	prov.KeyFingerprint = hex.EncodeToString(h[:])

	for _, ext := range cert.Extensions {
		if !hasFulcioPrefix(ext.Id) {
			continue
		}
		val := decodeExtensionValue(ext.Value)

		switch {
		case ext.Id.Equal(oidOIDCIssuer):
			prov.OIDCIssuer = val
		case ext.Id.Equal(oidTrigger):
			prov.Trigger = val
		case ext.Id.Equal(oidSourceCommit):
			prov.SourceCommit = val
		case ext.Id.Equal(oidSourceRepo):
			prov.SourceRepo = val
		case ext.Id.Equal(oidSourceRef):
			prov.SourceRef = val
		case ext.Id.Equal(oidRunnerEnv):
			prov.RunnerEnv = val
		case ext.Id.Equal(oidSourceRepoURL):
			prov.SourceRepoURL = val
		case ext.Id.Equal(oidRunURL):
			prov.RunURL = val
		}
	}

	return prov, nil
}

// hasFulcioPrefix checks whether oid starts with 1.3.6.1.4.1.57264.1.
func hasFulcioPrefix(oid asn1.ObjectIdentifier) bool {
	if len(oid) < len(fulcioOIDPrefix) {
		return false
	}
	for i, v := range fulcioOIDPrefix {
		if oid[i] != v {
			return false
		}
	}
	return true
}

// decodeExtensionValue decodes a Fulcio extension value. These are ASN.1
// UTF8String encoded (tag 0x0C). Some older entries may use raw bytes.
//
// The fallback to raw bytes is logged at Warn level to avoid silently masking
// ASN.1 encoding errors in Rekor entries (F-26).
func decodeExtensionValue(raw []byte) string {
	var s string
	if _, err := asn1.Unmarshal(raw, &s); err == nil {
		return s
	}
	// Fallback: some older Rekor entries store the value as raw UTF-8
	// (pre-ASN.1 encoding convention). Validate it's valid UTF-8 before using.
	if !utf8.Valid(raw) {
		slog.Warn("Rekor extension value is neither valid ASN.1 UTF8String nor valid UTF-8; skipping",
			"oid_hex", hex.EncodeToString(raw))
		return ""
	}
	slog.Debug("Rekor extension: using raw UTF-8 fallback (not ASN.1 encoded)")
	return string(raw)
}

// verifyDSSESignature verifies the DSSE envelope signature in a Rekor entry
// body against the provided verifier certificate. The DSSE Pre-Authentication
// Encoding (PAE) is: "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
// where payload is the raw (base64-decoded) content.
func verifyDSSESignature(entryBody, verifierPEM []byte) error {
	var entry struct {
		Kind string `json:"kind"`
		Spec struct {
			Content struct {
				Envelope struct {
					Payload     string `json:"payload"`
					PayloadType string `json:"payloadType"`
					Signatures  []struct {
						Sig string `json:"sig"`
					} `json:"signatures"`
				} `json:"envelope"`
			} `json:"content"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(entryBody, &entry); err != nil {
		return fmt.Errorf("decode entry: %w", err)
	}
	if entry.Kind != "dsse" {
		return fmt.Errorf("signature verification not supported for entry kind %q", entry.Kind)
	}

	env := entry.Spec.Content.Envelope
	if len(env.Signatures) == 0 {
		return errors.New("no signatures in DSSE envelope")
	}

	// Decode the signature.
	sigBytes, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}

	// Build the PAE (Pre-Authentication Encoding).
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return fmt.Errorf("decode payload: %w", err)
	}
	pae := buildPAE(env.PayloadType, payloadBytes)

	// Parse the verifier certificate.
	block, _ := pem.Decode(verifierPEM)
	if block == nil {
		return errors.New("no PEM block in verifier")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse verifier certificate: %w", err)
	}

	// Verify the signature over the PAE using the cert's public key.
	digest := sha256.Sum256(pae)
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
			return errors.New("ECDSA signature verification failed")
		}
	default:
		return fmt.Errorf("unsupported public key type %T for DSSE verification", cert.PublicKey)
	}
	return nil
}

// buildPAE constructs the DSSE Pre-Authentication Encoding.
// Format: "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload.
func buildPAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1")
	buf.WriteByte(' ')
	fmt.Fprintf(&buf, "%d", len(payloadType))
	buf.WriteByte(' ')
	buf.WriteString(payloadType)
	buf.WriteByte(' ')
	fmt.Fprintf(&buf, "%d", len(payload))
	buf.WriteByte(' ')
	buf.Write(payload)
	return buf.Bytes()
}

// verifyRekorEntry verifies the Signed Entry Timestamp (SET) and Merkle tree
// inclusion proof for a Rekor entry. Results are stored on the provided
// RekorProvenance. Verification failures are non-fatal — the provenance is
// still usable, but the report will reflect the verification status.
func (rc *RekorClient) verifyRekorEntry(entry *rekorEntry, prov *RekorProvenance) {
	// SET verification requires the Rekor public key; inclusion proof does not.
	// Verify them independently so a key parse failure doesn't mask a working
	// inclusion proof (or vice versa).
	rekorKey, err := rc.parseRekorPublicKey()
	if err != nil {
		prov.SETErr = fmt.Errorf("parse Rekor public key: %w", err)
	} else {
		if err := verifySET(entry, rekorKey); err != nil {
			prov.SETErr = fmt.Errorf("SET verification: %w", err)
		} else {
			prov.SETVerified = true
		}
	}

	// Verify the Merkle tree inclusion proof independently of SET.
	if err := verifyInclusionProof(entry); err != nil {
		prov.InclusionErr = fmt.Errorf("inclusion proof: %w", err)
	} else {
		prov.InclusionVerified = true
	}
}

// verifySET verifies the Rekor Signed Entry Timestamp (SET). The SET is an
// ECDSA signature over the JSON-canonicalized bundle {body, integratedTime,
// logIndex, logID}. This proves Rekor's log server acknowledged the entry.
func verifySET(entry *rekorEntry, rekorKey *ecdsa.PublicKey) error {
	if entry.Verification == nil || entry.Verification.SignedEntryTimestamp == "" {
		return errors.New("no signed entry timestamp in Rekor response")
	}

	setBytes, err := base64.StdEncoding.DecodeString(entry.Verification.SignedEntryTimestamp)
	if err != nil {
		return fmt.Errorf("decode SET: %w", err)
	}

	// The SET signs over {body, integratedTime, logIndex, logID}.
	// body is the base64-encoded entry body (kept as-is, not decoded).
	type setBundle struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogIndex       int64  `json:"logIndex"`
		LogID          string `json:"logID"`
	}
	bundle := setBundle{
		Body:           entry.Body,
		IntegratedTime: entry.IntegratedTime,
		LogIndex:       entry.LogIndex,
		LogID:          entry.LogID,
	}
	contents, err := json.Marshal(bundle)
	if err != nil {
		return fmt.Errorf("marshal bundle: %w", err)
	}
	canonicalized, err := jsoncanonicalizer.Transform(contents)
	if err != nil {
		return fmt.Errorf("canonicalize bundle: %w", err)
	}

	h := sha256.Sum256(canonicalized)
	if !ecdsa.VerifyASN1(rekorKey, h[:], setBytes) {
		return errors.New("SET signature does not match Rekor public key")
	}
	return nil
}

// verifyInclusionProof verifies a Rekor entry's Merkle tree inclusion proof.
// The leaf hash is SHA-256(0x00 || entryBytes) per RFC 6962 §2.1.
// This proves the entry is actually present in the append-only log at the
// claimed position, preventing a MITM from fabricating entries.
func verifyInclusionProof(entry *rekorEntry) error {
	if entry.Verification == nil || entry.Verification.InclusionProof == nil {
		return errors.New("no inclusion proof in Rekor response")
	}

	ip := entry.Verification.InclusionProof

	// Validate bounds before casting int64 → uint64. A malicious or garbled
	// Rekor response could produce negative values that wrap to huge uint64s.
	if ip.LogIndex < 0 {
		return fmt.Errorf("inclusion proof logIndex is negative: %d", ip.LogIndex)
	}
	if ip.TreeSize <= 0 {
		return fmt.Errorf("inclusion proof treeSize is non-positive: %d", ip.TreeSize)
	}
	if ip.LogIndex >= ip.TreeSize {
		return fmt.Errorf("inclusion proof logIndex (%d) >= treeSize (%d)", ip.LogIndex, ip.TreeSize)
	}
	// A Merkle tree of depth D has at most D sibling hashes. For a SHA-256
	// tree, D ≤ 64 covers well beyond any realistic log size (~2^64 entries).
	const maxProofHashes = 64
	if len(ip.Hashes) > maxProofHashes {
		return fmt.Errorf("inclusion proof has %d hashes, exceeds maximum %d", len(ip.Hashes), maxProofHashes)
	}

	entryBytes, err := base64.StdEncoding.DecodeString(entry.Body)
	if err != nil {
		return fmt.Errorf("decode entry body: %w", err)
	}
	leafHash := rfc6962.DefaultHasher.HashLeaf(entryBytes)

	rootHash, err := hex.DecodeString(ip.RootHash)
	if err != nil {
		return fmt.Errorf("decode root hash: %w", err)
	}

	var hashes [][]byte
	for _, h := range ip.Hashes {
		hb, err := hex.DecodeString(h)
		if err != nil {
			return fmt.Errorf("decode proof hash: %w", err)
		}
		hashes = append(hashes, hb)
	}

	if err := proof.VerifyInclusion(rfc6962.DefaultHasher,
		uint64(ip.LogIndex), uint64(ip.TreeSize), leafHash, hashes, rootHash); err != nil {
		return fmt.Errorf("merkle inclusion proof invalid: %w", err)
	}
	return nil
}

// parseRekorPublicKey parses the Rekor transparency log public key.
// Uses rc.publicKeyPEM if set, otherwise the embedded production key.
func (rc *RekorClient) parseRekorPublicKey() (*ecdsa.PublicKey, error) {
	keyPEM := rekorLogPublicKeyPEM
	if rc.publicKeyPEM != "" {
		keyPEM = rc.publicKeyPEM
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("no PEM block in Rekor public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	ecKey, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("rekor public key is %T, expected *ecdsa.PublicKey", pub)
	}
	return ecKey, nil
}
