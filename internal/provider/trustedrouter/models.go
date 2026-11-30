package trustedrouter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
)

const (
	modelsPath        = "/v1/models"
	maxModelsBodySize = 4 << 20 // 4 MiB; TrustedRouter aggregates 1+ MiB model catalogs
)

type modelsResponse struct {
	Object string            `json:"object,omitempty"`
	Data   []json.RawMessage `json:"data"`
}

// ModelLister fetches available models from TrustedRouter's /v1/models
// endpoint using a 4 MiB response limit.
type ModelLister struct {
	baseURL string
	apiKey  string
	client  *http.Client
}

// NewModelLister returns a provider.ModelLister for TrustedRouter.
func NewModelLister(baseURL, apiKey string, client *http.Client) provider.ModelLister {
	return &ModelLister{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		client:  client,
	}
}

// CloseIdleConnections releases idle HTTP connections on the model lister's client.
func (l *ModelLister) CloseIdleConnections() {
	if l.client != nil {
		l.client.CloseIdleConnections()
	}
}

// ListModels fetches the OpenAI-compatible model catalog from /v1/models.
func (l *ModelLister) ListModels(ctx context.Context) ([]json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.baseURL+modelsPath, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("trustedrouter models: build request: %w", err)
	}
	if l.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+l.apiKey)
	}
	provider.SetUserAgent(req)

	resp, err := l.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("trustedrouter models: GET %s: %w", l.baseURL+modelsPath, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxModelsBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("trustedrouter models: read response: %w", err)
	}
	if len(body) > maxModelsBodySize {
		return nil, fmt.Errorf("trustedrouter models: response exceeds %d-byte limit", maxModelsBodySize)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("trustedrouter models: endpoint returned HTTP %d: %s", resp.StatusCode, provider.Truncate(string(body), 256))
	}

	var mr modelsResponse
	if _, _, err := jsonstrict.UnmarshalWarn(body, &mr, "trustedrouter models response"); err != nil {
		return nil, fmt.Errorf("trustedrouter models: unmarshal response: %w", err)
	}
	return mr.Data, nil
}
