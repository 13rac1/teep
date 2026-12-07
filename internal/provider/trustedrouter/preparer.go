package trustedrouter

import (
	"net/http"

	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
)

// Preparer injects the TrustedRouter Authorization header into outgoing
// upstream inference requests.
type Preparer struct {
	apiKey string
}

// NewPreparer returns a TrustedRouter Preparer configured with apiKey.
func NewPreparer(apiKey string) *Preparer {
	return &Preparer{apiKey: apiKey}
}

// PrepareRequest sets the Bearer Authorization header on req.
func (p *Preparer) PrepareRequest(req *http.Request, _ http.Header, _ *e2ee.ChutesE2EE, _ bool, _ string, _ provider.PreparationData) error {
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
	return nil
}
