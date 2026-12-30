package chutes

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/13rac1/teep/internal/provider"
	"golang.org/x/sync/singleflight"
)

const (
	// modelsPath is the OpenAI-compatible models listing endpoint.
	modelsPath = "/v1/models"

	// modelMapTTL controls how long cached model→chute_id mappings are used.
	modelMapTTL = 5 * time.Minute

	// modelMapRefreshTimeout bounds one shared /v1/models refresh.
	modelMapRefreshTimeout = 30 * time.Second

	// DefaultModelsBaseURL is the Chutes MegaLLM gateway that serves /v1/models.
	DefaultModelsBaseURL = "https://llm.chutes.ai"
)

// ModelResolver maps human-readable model names (e.g. "deepseek-ai/DeepSeek-V3-0324-TEE")
// to chute UUIDs required by the Chutes E2EE API. UUIDs pass through unchanged.
type ModelResolver struct {
	modelsBase string
	apiKey     string
	client     *http.Client

	mu       sync.Mutex
	refresh  singleflight.Group
	cache    map[string]string // model name → chute_id
	loadedAt time.Time
}

// NewModelResolver returns a resolver that fetches model mappings from
// modelsBase/v1/models. If modelsBase is empty, DefaultModelsBaseURL is used.
func NewModelResolver(modelsBase, apiKey string, client *http.Client) *ModelResolver {
	if modelsBase == "" {
		modelsBase = DefaultModelsBaseURL
	}
	return &ModelResolver{
		modelsBase: strings.TrimRight(modelsBase, "/"),
		apiKey:     apiKey,
		client:     client,
	}
}

// Resolve maps a model identifier to a chute UUID. If model is already a UUID
// it is returned unchanged. Otherwise the /v1/models listing is consulted
// (with caching). Returns an error if the model cannot be resolved.
func (r *ModelResolver) Resolve(ctx context.Context, model string) (string, error) {
	if looksLikeUUID(model) {
		return model, nil
	}

	if err := r.maybeRefresh(ctx, false); err != nil {
		return "", err
	}

	r.mu.Lock()
	id, ok := r.cache[model]
	r.mu.Unlock()
	if ok {
		return id, nil
	}

	if err := r.maybeRefresh(ctx, true); err != nil {
		return "", err
	}

	r.mu.Lock()
	id, ok = r.cache[model]
	r.mu.Unlock()
	if ok {
		return id, nil
	}

	return "", fmt.Errorf("chutes: model %q not found in /v1/models listing; use a chute UUID or check available models", model)
}

// SetClient replaces the HTTP client used for /v1/models requests.
func (r *ModelResolver) SetClient(c *http.Client) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.client = c
}

// CloseIdleConnections releases idle connections owned by this component.
func (r *ModelResolver) CloseIdleConnections() { r.httpClient().CloseIdleConnections() }

func (r *ModelResolver) httpClient() *http.Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.client
}

// maybeRefresh fetches /v1/models if the cache has expired or force is true.
// Concurrent refreshes deduplicate via singleflight with a bounded server-owned
// context so one caller's cancellation does not abort a peer's refresh.
func (r *ModelResolver) maybeRefresh(ctx context.Context, force bool) error {
	if !force {
		r.mu.Lock()
		fresh := time.Since(r.loadedAt) < modelMapTTL
		r.mu.Unlock()
		if fresh {
			return nil
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	ch := r.refresh.DoChan("models", func() (any, error) {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), modelMapRefreshTimeout)
		defer cancel()
		return nil, r.refreshModels(refreshCtx)
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-ch:
		return res.Err
	}
}

func (r *ModelResolver) refreshModels(ctx context.Context) error {
	newMap, err := r.fetchModels(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.cache = newMap
	r.loadedAt = time.Now()
	r.mu.Unlock()
	return nil
}

// fetchModels calls GET modelsBase/v1/models and returns a name→chute_id map.
func (r *ModelResolver) fetchModels(ctx context.Context) (map[string]string, error) {
	rawEntries, err := provider.FetchModelCatalog(ctx, r.httpClient(), r.modelsBase+modelsPath, r.apiKey)
	if err != nil {
		return nil, fmt.Errorf("chutes: %w", err)
	}

	result := make(map[string]string, len(rawEntries))
	seen := make(map[string]bool, len(rawEntries))
	for i, raw := range rawEntries {
		entry, err := parseChutesModelEntry(raw, i, seen, false)
		if err != nil {
			return nil, err
		}
		if entry.ChuteID != "" {
			result[entry.ID] = entry.ChuteID
		}
	}

	slog.DebugContext(ctx, "chutes: model map refreshed", "models", len(result))
	return result, nil
}

// looksLikeUUID returns true if s has the format of a UUID (8-4-4-4-12 hex).
func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return false
	}
	wantLens := [5]int{8, 4, 4, 4, 12}
	for i, part := range parts {
		if len(part) != wantLens[i] {
			return false
		}
		for j := range len(part) {
			c := part[j]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}
