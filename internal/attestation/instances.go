package attestation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// GatewayResults are the results of the gateway TDX checks of one
// verification: the gateway quote with its REPORTDATA binding, the gateway
// compose binding, and the Proof of Cloud check of the gateway quote.
type GatewayResults struct {
	TDX     *TDXVerifyResult
	Compose *ComposeBindingResult
	PoC     *PoCResult
}

// GatewayMemo holds the gateway results of one verification of several
// instances of a model. Every instance of a NEAR cloud model carries the same
// gateway evidence, so the gateway checks run once.
//
// A result is reused only for an instance whose key fields are equal, so a
// failure of the first instance's gateway checks (a transient collateral or
// Proof of Cloud error, or a cancelled context) is reused for the others too.
// The verdict stays the same for every instance, and no request repeats.
//
// It is not safe for concurrent use: one verification uses it in sequence.
type GatewayMemo struct {
	key   gatewayMemoKey
	value GatewayResults
	set   bool
}

// Get returns the gateway results for raw. It calls verify for the first
// instance and again for any instance whose key fields differ.
func (m *GatewayMemo) Get(raw *RawAttestation, verify func() GatewayResults) GatewayResults {
	key := newGatewayMemoKey(raw)
	if m.set && key == m.key {
		return m.value
	}
	m.key, m.value, m.set = key, verify(), true
	return m.value
}

// gatewayMemoKey holds every field of RawAttestation that a gateway check
// or a gateway REPORTDATA verifier reads. The key is public evidence, so the
// comparison need not be constant time.
//
// The gateway checks read GatewayIntelQuote, GatewayAppCompose, and, in
// the REPORTDATA verifiers: GatewayNonceHex, GatewaySigningAddress and
// GatewayTLSFingerprint (nearcloud); SigningKey and SigningAddress
// (venice); SigningKey, ACICanonicalReport and the ACI workload keyset
// (aci). VerifyGatewayComposeBinding reads GatewayEventLog for an MRConfigID
// of version 3. The replay of the event log is not memoised: the report
// builder does it for each instance from that instance's attestation. A
// field that a gateway check starts to read must be added here.
type gatewayMemoKey struct {
	quote, compose, nonce, gatewayAddress, gatewayTLS string
	signingKey, signingAddress                        string
	aciCanonical                                      bool
	aciKeysetDigest, aciKeyset, eventLog              string
}

func newGatewayMemoKey(raw *RawAttestation) gatewayMemoKey {
	return gatewayMemoKey{
		quote: raw.GatewayIntelQuote, compose: raw.GatewayAppCompose, nonce: raw.GatewayNonceHex,
		gatewayAddress: raw.GatewaySigningAddress, gatewayTLS: raw.GatewayTLSFingerprint,
		signingKey: raw.SigningKey, signingAddress: raw.SigningAddress,
		aciCanonical: raw.ACICanonicalReport, aciKeysetDigest: raw.ACIWorkloadKeysetDigest,
		aciKeyset: memoJSON(raw.ACIWorkloadKeyset), eventLog: memoJSON(raw.GatewayEventLog),
	}
}

// memoJSON encodes v for a memo key. A value that does not encode gets a
// key that matches no other, so its result is never reused.
func memoJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "unencodable:" + NewNonce().Hex()
	}
	return string(b)
}

// SupplyChainMemo holds the Sigstore and Rekor results of one verification
// of several instances of a model, so each image digest is looked up once.
// A failed lookup (a transient Rekor error or a cancelled context) is reused
// for the other instances too: the verdict stays the same for every
// instance, and no request repeats.
// A Rekor search result depends only on the digest. A signed image index
// result and a provenance result also depend on the digest's repository and
// the supply chain policy, which one verification does not change, so they
// are kept by digest and repository. It is not safe for concurrent use: one
// verification uses it in sequence.
type SupplyChainMemo struct {
	sigstore map[string]SigstoreResult
	index    map[string]SigstoreResult
	rekor    map[string]RekorProvenance
	// indexTime is the time that signed image index lookups have used.
	indexTime time.Duration
}

// repoKey returns the memo key of digest d in repository repo.
func repoKey(d, repo string) string { return d + "\x00" + repo }

// tierRepoKey returns the memo key of digest d in repository repo on a specific
// tier so gateway and model lookups with different policy rules never collide.
func tierRepoKey(d, repo string, gateway bool) string {
	if gateway {
		return d + "\x00gw\x00" + repo
	}
	return d + "\x00m\x00" + repo
}

// NewSupplyChainMemo returns an empty memo.
func NewSupplyChainMemo() *SupplyChainMemo {
	return &SupplyChainMemo{
		sigstore: make(map[string]SigstoreResult),
		index:    make(map[string]SigstoreResult),
		rekor:    make(map[string]RekorProvenance),
	}
}

// CheckSigstoreDigests returns rc.CheckSigstoreDigests(digests), and sends
// requests only for digests that the memo has no result for. A nil memo
// sends a request for every digest.
func (m *SupplyChainMemo) CheckSigstoreDigests(ctx context.Context, rc *RekorClient, digests []string) []SigstoreResult {
	if m == nil {
		return rc.CheckSigstoreDigests(ctx, digests)
	}
	var missing []string
	for _, d := range digests {
		if _, ok := m.sigstore[d]; !ok && !slices.Contains(missing, d) {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		for _, r := range rc.CheckSigstoreDigests(ctx, missing) {
			m.sigstore[r.Digest] = r
		}
	}
	out := make([]SigstoreResult, 0, len(digests))
	for _, d := range digests {
		result, ok := m.sigstore[d]
		if !ok {
			result = SigstoreResult{Digest: d, Err: errors.New("missing Sigstore lookup result")}
		}
		out = append(out, result)
	}
	return out
}

// ResolveSignedIndexes replaces each result that found no Rekor entry, for a
// repository whose tier-scoped policy names a signer, with the outcome of
// looking for a signed image index that lists the digest (SEE:
// RekorClient.resolveSignedIndex). gateways may be nil for model-tier lookups.
// All lookups with one memo share one time limit (SEE: indexLookupLimit). A
// lookup that the limit ends fails. A nil memo gives each lookup the limit.
func (m *SupplyChainMemo) ResolveSignedIndexes(ctx context.Context, rc *RekorClient, reg *RegistryClient,
	results []SigstoreResult, digestToRepo map[string]string, gateways map[string]bool, policy *SupplyChainPolicy,
) []SigstoreResult {
	out := slices.Clone(results)
	for i, r := range out {
		repo := digestToRepo[r.Digest]
		isGateway := gateways[r.Digest]
		img := policy.LookupForTier(repo, isGateway)
		if r.OK || r.Err != nil || !hasComponentSignaturePolicy(img) {
			continue
		}
		if m == nil {
			out[i] = rc.resolveWithin(ctx, reg.lookupLimit, reg, &r, repo, img)
			continue
		}
		key := tierRepoKey(r.Digest, repo, isGateway)
		if _, ok := m.index[key]; !ok {
			start := time.Now()
			m.index[key] = rc.resolveWithin(ctx, reg.lookupLimit-m.indexTime, reg, &r, repo, img)
			m.indexTime += time.Since(start)
		}
		out[i] = m.index[key]
	}
	return out
}

// resolveWithin returns resolveSignedIndex with the time that is left for
// signed image index lookups.
func (rc *RekorClient) resolveWithin(ctx context.Context, left time.Duration, reg *RegistryClient,
	r *SigstoreResult, repo string, img *ImageProvenance,
) SigstoreResult {
	limit := fmt.Errorf("the signed image index lookups of one verification reached their limit of %s", reg.lookupLimit)
	ctx, cancel := context.WithTimeoutCause(ctx, left, limit)
	defer cancel()
	return rc.resolveSignedIndex(ctx, reg, r, repo, img)
}

// FetchRekorForResults returns the Rekor provenance of each passing result in
// order. A result that passed through a signed image index takes the index's
// provenance, recorded under the pinned digest. gateways may be nil for
// model-tier lookups.
func (m *SupplyChainMemo) FetchRekorForResults(ctx context.Context, rc *RekorClient,
	results []SigstoreResult, digestToRepo map[string]string, gateways map[string]bool, policy *SupplyChainPolicy,
) []RekorProvenance {
	var direct []string
	for _, r := range results {
		if r.OK && r.IndexProvenance == nil {
			direct = append(direct, r.Digest)
		}
	}
	fetched := m.FetchRekorProvenancesForTier(ctx, rc, direct, digestToRepo, gateways, policy)
	var out []RekorProvenance
	for _, r := range results {
		switch {
		case !r.OK:
		case r.IndexProvenance != nil:
			p := *r.IndexProvenance
			p.Digest = r.Digest
			out = append(out, p)
		default:
			out = append(out, fetched[0])
			fetched = fetched[1:]
		}
	}
	return out
}

// FetchRekorProvenancesForPolicy returns
// rc.FetchRekorProvenancesForPolicy(digests, digestToRepo, policy), and sends
// requests only for digest and repository pairs that the memo has no result
// for.
func (m *SupplyChainMemo) FetchRekorProvenancesForPolicy(ctx context.Context, rc *RekorClient,
	digests []string, digestToRepo map[string]string, policy *SupplyChainPolicy,
) []RekorProvenance {
	return m.FetchRekorProvenancesForTier(ctx, rc, digests, digestToRepo, nil, policy)
}

// FetchRekorProvenancesForTier returns
// rc.FetchRekorProvenancesForTier(digests, digestToRepo, gateways, policy),
// memoized per (digest, tier, repository).
func (m *SupplyChainMemo) FetchRekorProvenancesForTier(ctx context.Context, rc *RekorClient,
	digests []string, digestToRepo map[string]string, gateways map[string]bool, policy *SupplyChainPolicy,
) []RekorProvenance {
	if m == nil {
		return rc.FetchRekorProvenancesForTier(ctx, digests, digestToRepo, gateways, policy)
	}
	key := func(d string) string { return tierRepoKey(d, digestToRepo[d], gateways[d]) }
	var missing []string
	for _, d := range digests {
		if _, ok := m.rekor[key(d)]; !ok && !slices.Contains(missing, d) {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		results := rc.FetchRekorProvenancesForTier(ctx, missing, digestToRepo, gateways, policy)
		for i := range results {
			m.rekor[key(missing[i])] = results[i]
		}
	}
	out := make([]RekorProvenance, 0, len(digests))
	for _, d := range digests {
		out = append(out, m.rekor[key(d)])
	}
	return out
}
