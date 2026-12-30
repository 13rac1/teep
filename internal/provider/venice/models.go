package venice

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
)

// modelsPath is the Venice API path for listing models.
const modelsPath = "/api/v1/models"

// veniceModelEntry matches the Venice /api/v1/models entry schema. Used for
// jsonstrict schema drift detection and TEE/E2EE capability filtering.
type veniceModelEntry struct {
	ID            string `json:"id"`
	Object        string `json:"object"`
	Created       int64  `json:"created"`
	OwnedBy       string `json:"owned_by"`
	Type          string `json:"type"`
	ContextLength int    `json:"context_length"`
	ModelSpec     struct {
		AvailableContextTokens int    `json:"availableContextTokens"`
		Description            string `json:"description"`
		Name                   string `json:"name"`
		Capabilities           struct {
			SupportsTeeAttestation bool `json:"supportsTeeAttestation"`
			SupportsE2EE           bool `json:"supportsE2EE"`
		} `json:"capabilities"`
	} `json:"model_spec"`
}

// ModelLister fetches TEE/E2EE models from Venice's /api/v1/models endpoint.
type ModelLister struct {
	baseURL string
	apiKey  string
	client  *http.Client
}

// NewModelLister returns a ModelLister for Venice.
func NewModelLister(baseURL, apiKey string, client *http.Client) *ModelLister {
	return &ModelLister{
		baseURL: baseURL,
		apiKey:  apiKey,
		client:  client,
	}
}

// ListModels fetches models from Venice and returns raw JSON entries for those
// with TEE or E2EE support. All upstream fields are preserved.
func (l *ModelLister) ListModels(ctx context.Context) ([]json.RawMessage, error) {
	rawEntries, err := provider.FetchModelCatalog(ctx, l.client, l.baseURL+modelsPath, l.apiKey)
	if err != nil {
		return nil, fmt.Errorf("venice: %w", err)
	}

	var models []json.RawMessage
	seen := make(map[string]bool, len(rawEntries))
	for i, raw := range rawEntries {
		var entry veniceModelEntry
		if _, _, err := jsonstrict.UnmarshalWarn(raw, &entry, "venice model entry"); err != nil || entry.ID == "" || strings.TrimSpace(entry.ID) != entry.ID || seen[entry.ID] {
			return nil, fmt.Errorf("venice: invalid or duplicate model entry at index %d", i)
		}
		seen[entry.ID] = true
		if entry.ModelSpec.Capabilities.SupportsTeeAttestation || entry.ModelSpec.Capabilities.SupportsE2EE {
			models = append(models, raw)
		}
	}
	return models, nil
}

// CloseIdleConnections releases idle connections owned by this component.
func (l *ModelLister) CloseIdleConnections() { l.client.CloseIdleConnections() }
