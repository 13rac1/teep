package nearcloud

import (
	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
)

// E2EE implements provider.RequestEncryptor and provider.InferenceEncryptor
// for NEAR Cloud, sealing configured NEAR v4 chat models and encrypting all
// other covered endpoints with NEAR v3.
type E2EE struct {
	near   *neardirect.E2EE
	nearV4 func(string) bool
}

// NewE2EE returns a NEAR Cloud encryptor with optional NEAR v4 chat selection.
func NewE2EE(nearV4 func(string) bool) *E2EE {
	return &E2EE{near: neardirect.NewE2EE(), nearV4: nearV4}
}

// EncryptRequest delegates raw-key encryption to the NEAR v3 encryptor.
func (e *E2EE) EncryptRequest(body []byte, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	return e.near.EncryptRequest(body, raw, endpoint)
}

// CoversE2EE reports whether NEAR E2EE covers endpoint.
func (e *E2EE) CoversE2EE(endpoint e2ee.EndpointType) bool {
	return e.near.CoversE2EE(endpoint)
}

// EncryptInference seals configured NEAR v4 chat models and encrypts all other
// requests with NEAR v3 using the validated authorization model key.
func (e *E2EE) EncryptInference(in *provider.InferenceInput) (e2ee.EncryptResult, error) {
	if e.nearV4 != nil && e.nearV4(in.Model) {
		if in.Endpoint != e2ee.EndpointChat {
			return e2ee.EncryptResult{}, e2ee.ErrEndpointNotCovered
		}
		return e2ee.SealNearChat(in.Body, in.ModelKey, in.Path, in.Model, in.Stream)
	}
	return e.near.EncryptRequestWithModelKey(in.Body, in.ModelKey, in.Endpoint)
}
