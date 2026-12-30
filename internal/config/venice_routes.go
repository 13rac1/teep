package config

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/tlsct"
)

// VeniceRoute specifies one exact public ID and its expected evidence.
type VeniceRoute struct {
	Model    string                    `toml:"model"`
	Upstream string                    `toml:"upstream_model"`
	Protocol string                    `toml:"protocol"`
	Format   attestation.BackendFormat `toml:"format"`
}

// VeniceRoutes keeps a private copy for the lifetime of a provider.
type VeniceRoutes struct {
	byModel map[string]VeniceRoute
}

// UnknownModelError identifies a model outside the configured routes.
type UnknownModelError struct{}

func (*UnknownModelError) Error() string { return "no approved route for this model" }

// Resolve returns a value so callers cannot mutate a shared route.
func (r VeniceRoutes) Resolve(model string) (VeniceRoute, error) {
	route, ok := r.byModel[model]
	if !ok {
		return VeniceRoute{}, &UnknownModelError{}
	}
	return route, nil
}

var veniceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*$`)

// CheckEncryption rejects any compiled sealed route when encryption is disabled.
func (r VeniceRoutes) CheckEncryption() error {
	for _, route := range r.byModel {
		if route.Protocol == "near-v4" {
			return errors.New("venice: near-v4 requires e2ee")
		}
	}
	return nil
}

// CompileVeniceRoutes replaces the December 24 catalog as a unit. A custom
// authority must have its own policy, even for a familiar model ID.
func CompileVeniceRoutes(origin string, routes []VeniceRoute) (VeniceRoutes, error) {
	authority, err := tlsct.HTTPSOriginAuthority(origin)
	if err != nil {
		return VeniceRoutes{}, err
	}
	if routes == nil && authority == "api.venice.ai" {
		routes = decemberVeniceRoutes()
	}
	if len(routes) == 0 {
		return VeniceRoutes{}, errors.New("venice: specify at least one route for this authority")
	}
	byModel := make(map[string]VeniceRoute, len(routes))
	for i, route := range routes {
		v1 := route.Protocol == "v1" && (route.Format == attestation.FormatDstack || route.Format == attestation.FormatACI1)
		v4 := route.Protocol == "near-v4" && route.Format == attestation.FormatNear
		if !veniceID.MatchString(route.Model) || !veniceID.MatchString(route.Upstream) || (!v1 && !v4) {
			return VeniceRoutes{}, fmt.Errorf("venice: route %d requires exact model and upstream IDs, v1 with dstack or aci/1, or near-v4 with near", i+1)
		}
		if _, dup := byModel[route.Model]; dup {
			return VeniceRoutes{}, fmt.Errorf("venice: route %d repeats a model", i+1)
		}
		byModel[route.Model] = route
	}
	return VeniceRoutes{byModel: byModel}, nil
}

// These are the ten catalog IDs with verified evidence on api.venice.ai.
// NEAR-backed routes default to near-v4 sealed chat (supporting full-body
// encryption and tool calling); Phala/RedPill routes default to v1 ACI/1
// compatibility. An attestation for an unlisted alias does not add a route.
func decemberVeniceRoutes() []VeniceRoute {
	return []VeniceRoute{
		{"e2ee-deepseek-v4-1-flash-1017", "deepseek-ai/DeepSeek-V4.1-Flash-1017", "near-v4", attestation.FormatNear},
		{"e2ee-deepseek-v4-1-flash-1017-abliterated", "deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated", "near-v4", attestation.FormatNear},
		{"e2ee-gemma-4-26b-a4b-uncensored-p", "phala/gemma-4-26b-a4b-uncensored", "v1", attestation.FormatACI1},
		{"e2ee-glm-5-3-flash", "z-ai/glm-5.3-flash", "near-v4", attestation.FormatNear},
		{"e2ee-glm-5-3-p", "z-ai/glm-5.3", "v1", attestation.FormatACI1},
		{"e2ee-kimi-k3-1-pro-p", "moonshotai/kimi-k3.1-pro", "v1", attestation.FormatACI1},
		{"e2ee-qwen-2-5-7b-p", "qwen/qwen-2.5-7b-instruct", "v1", attestation.FormatACI1},
		{"e2ee-qwen3-6-35b-a3b", "Qwen/Qwen3.6-35B-A3B-FP8", "near-v4", attestation.FormatNear},
		{"e2ee-qwen3-8-27b", "Qwen/Qwen3.8-27B", "near-v4", attestation.FormatNear},
		{"e2ee-qwen3-vl-30b-a3b-p", "qwen/qwen3-vl-30b-a3b-instruct", "v1", attestation.FormatACI1},
	}
}
