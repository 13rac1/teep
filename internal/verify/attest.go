package verify

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

// fetchAttestation fetches raw attestation data from the provider with timing log.
func fetchAttestation(ctx context.Context, attester provider.Attester, providerName, modelName string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	slog.Debug("attestation fetch starting", "provider", providerName, "model", modelName)
	fetchStart := time.Now()
	raw, err := attester.FetchAttestation(ctx, modelName, nonce)
	if err != nil {
		return nil, fmt.Errorf("fetch attestation from %s model %s: %w", providerName, modelName, err)
	}
	slog.Debug("attestation fetch complete", "provider", providerName, "elapsed", time.Since(fetchStart))
	return raw, nil
}

// sigstoreVerifierFor returns the constructor of the Sigstore verifier of a
// run. Only a replay uses the embedded trusted root.
func sigstoreVerifierFor(opts *Options) func(*http.Client) *tinfoil.SigstoreVerifier {
	if opts.replay {
		return tinfoil.NewReplaySigstoreVerifier
	}
	return tinfoil.NewSigstoreVerifier
}
