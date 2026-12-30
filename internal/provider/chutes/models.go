package chutes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
)

// chutesModelEntry matches the Chutes /v1/models entry schema. Used for
// jsonstrict schema drift detection and confidential_compute filtering.
type chutesModelEntry struct {
	ID                  string          `json:"id"`
	Object              string          `json:"object"`
	Created             int64           `json:"created"`
	OwnedBy             string          `json:"owned_by"`
	ChuteID             string          `json:"chute_id"`
	ConfidentialCompute bool            `json:"confidential_compute"`
	Root                string          `json:"root"`
	MaxModelLen         int             `json:"max_model_len"`
	Pricing             json.RawMessage `json:"pricing"`
	Price               json.RawMessage `json:"price"`
	Parent              json.RawMessage `json:"parent"`

	// Optional — not present on all Chutes model entries (e.g. older chutes
	// omit modalities, quantization, and features).
	Quantization                string          `json:"quantization,omitempty"`
	ContextLength               int             `json:"context_length,omitempty"`
	MaxOutputLength             int             `json:"max_output_length,omitempty"`
	InputModalities             []string        `json:"input_modalities,omitempty"`
	OutputModalities            []string        `json:"output_modalities,omitempty"`
	SupportedFeatures           []string        `json:"supported_features,omitempty"`
	SupportedSamplingParameters []string        `json:"supported_sampling_parameters,omitempty"`
	Permission                  json.RawMessage `json:"permission,omitempty"`
}

// ModelLister fetches TEE-enabled models from the Chutes /v1/models endpoint.
type ModelLister struct {
	modelsBase string
	apiKey     string
	client     *http.Client
}

// NewModelLister returns a ModelLister that fetches from modelsBase/v1/models
// and filters for TEE-enabled models. If modelsBase is empty,
// DefaultModelsBaseURL is used.
func NewModelLister(modelsBase, apiKey string, client *http.Client) *ModelLister {
	if modelsBase == "" {
		modelsBase = DefaultModelsBaseURL
	}
	return &ModelLister{
		modelsBase: strings.TrimRight(modelsBase, "/"),
		apiKey:     apiKey,
		client:     client,
	}
}

// parseChutesModelEntry decodes and validates one Chutes /v1/models catalog
// entry. Both ModelLister and ModelResolver use this check so discovery never
// advertises an entry that resolution rejects.
func parseChutesModelEntry(raw json.RawMessage, index int, seen map[string]bool, warnUnknown bool) (chutesModelEntry, error) {
	var entry chutesModelEntry
	var err error
	if warnUnknown {
		_, _, err = jsonstrict.UnmarshalWarn(raw, &entry, "chutes model entry")
	} else {
		_, _, err = jsonstrict.Unmarshal(raw, &entry)
	}
	if err != nil {
		return chutesModelEntry{}, fmt.Errorf("chutes: unmarshal model entry %d: %w", index, err)
	}
	if entry.ID == "" || strings.TrimSpace(entry.ID) != entry.ID || seen[entry.ID] {
		return chutesModelEntry{}, fmt.Errorf("chutes: invalid or duplicate model id at index %d", index)
	}
	seen[entry.ID] = true
	if entry.ChuteID != "" && !looksLikeUUID(entry.ChuteID) {
		return chutesModelEntry{}, fmt.Errorf("chutes: invalid chute_id at index %d", index)
	}
	if entry.ConfidentialCompute && entry.ChuteID == "" {
		return chutesModelEntry{}, fmt.Errorf("chutes: confidential model entry %d missing chute_id", index)
	}
	return entry, nil
}

// ListModels fetches models from the Chutes LLM gateway and returns raw JSON
// entries for those with confidential_compute enabled (running in Intel TDX
// TEE). All upstream fields (pricing, context_length, etc.) are preserved.
func (l *ModelLister) ListModels(ctx context.Context) ([]json.RawMessage, error) {
	rawEntries, err := provider.FetchModelCatalog(ctx, l.client, l.modelsBase+modelsPath, l.apiKey)
	if err != nil {
		return nil, fmt.Errorf("chutes: %w", err)
	}

	var models []json.RawMessage
	seen := make(map[string]bool, len(rawEntries))
	for i, raw := range rawEntries {
		entry, err := parseChutesModelEntry(raw, i, seen, true)
		if err != nil {
			return nil, err
		}
		if entry.ConfidentialCompute {
			models = append(models, raw)
		}
	}
	return models, nil
}

// CloseIdleConnections releases idle connections owned by this component.
func (l *ModelLister) CloseIdleConnections() { l.client.CloseIdleConnections() }
