package attestation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
)

// SigstoreResult records the outcome of checking one supply-chain component digest
// against the Sigstore transparency log.
type SigstoreResult struct {
	batch  int // index of the repository lookup group in the report
	Digest string
	OK     bool
	Status int // Logical search result. An empty HTTP 200 response maps to 404.
	Err    error
	// Index is set when Rekor has no entry for Digest and OK rests on a
	// matching image index that lists Digest for linux/amd64. IndexProvenance
	// is the Rekor provenance of that index.
	Index           string
	IndexProvenance *RekorProvenance
}

const noDirectEntry = "Rekor returned no entries for the component digest"

// FailureDetail distinguishes an empty search from a failed request.
// Status describes the search result, not the HTTP response.
func (r *SigstoreResult) FailureDetail() string {
	switch {
	case r.OK:
		return ""
	case r.Err != nil:
		return r.Err.Error()
	case r.Status == http.StatusNotFound:
		return noDirectEntry
	default:
		return "no Sigstore lookup result"
	}
}

// CheckSigstoreDigests verifies that each sha256 digest is present in the
// Sigstore/Rekor transparency log using the Rekor search API
// (POST /api/v1/index/retrieve). A digest is considered OK when at least one
// log entry is returned; an empty result means the digest is absent.
//
// Using the Rekor API instead of the search.sigstore.dev HTML endpoint (F-22)
// provides access to actual log entry UUIDs rather than relying solely on an
// HTTP status code from a non-machine-readable endpoint (F-24).
//
// NOTE: This check confirms the digest is recorded in the transparency log.
// It does not verify the cosign bundle signature on each entry. Full bundle
// signature verification would additionally confirm the signing identity.
func (rc *RekorClient) CheckSigstoreDigests(ctx context.Context, digests []string) []SigstoreResult {
	results := make([]SigstoreResult, len(digests))
	var wg sync.WaitGroup
	for i, digest := range digests {
		wg.Add(1)
		go func(i int, d string) {
			defer wg.Done()
			results[i] = rc.checkDigestViaRekor(ctx, d)
		}(i, digest)
	}
	wg.Wait()
	return results
}

func (rc *RekorClient) checkDigestViaRekor(ctx context.Context, digest string) SigstoreResult {
	uuids, err := rc.fetchRekorUUIDs(ctx, digest)
	if err != nil {
		return SigstoreResult{Digest: digest, Err: fmt.Errorf("rekor transparency log search: %w", err)}
	}
	if len(uuids) == 0 {
		return SigstoreResult{Digest: digest, OK: false, Status: http.StatusNotFound}
	}
	return SigstoreResult{Digest: digest, OK: true, Status: http.StatusOK}
}

// resolveSignedIndex handles a pinned digest that Rekor has no entry for and
// whose repository policy names a signer. It passes when a Docker Hub tag of
// repo names an image index that lists the digest as its only linux/amd64
// image and whose Rekor entry satisfies that policy. Otherwise it fails with
// the cause.
func (rc *RekorClient) resolveSignedIndex(ctx context.Context, reg *RegistryClient, r *SigstoreResult, repo string, img *ImageProvenance) SigstoreResult {
	var prov RekorProvenance
	index, err := reg.FindIndex(ctx, repo, r.Digest, func(index string) error {
		prov = rc.FetchRekorProvenanceForImage(ctx, index, img)
		if detail, failed := verifyComponentSignature(&prov, img, repo, false); failed {
			if prov.requestErr != nil {
				return &serviceError{prov.requestErr}
			}
			return errors.New(detail)
		}
		return nil
	})
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && !errors.Is(err, cause) {
			err = fmt.Errorf("%w: %w", cause, err)
		}
		err = fmt.Errorf("%s. Teep could not verify image index coverage: %w", noDirectEntry, err)
		return SigstoreResult{Digest: r.Digest, Status: r.Status, Err: &lookupError{err}}
	}
	return SigstoreResult{Digest: r.Digest, OK: true, Status: http.StatusOK, Index: index, IndexProvenance: &prov}
}
