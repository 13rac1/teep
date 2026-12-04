// Package verify implements attestation verification orchestration, extracted
// from cmd/teep for testability. Run is the primary entry point.
package verify

import (
	"strings"
)

// providerEnvVars maps provider names to their API key environment variables.
// Unexported to prevent accidental mutation by importers; use ProviderEnvVar
// to look up individual entries. This satisfies the repo's "no exported
// mutable package-level vars (maps/slices/pointers)" guidance.
var providerEnvVars = map[string]string{
	"venice":            "VENICE_API_KEY",
	"neardirect":        "NEARAI_API_KEY",
	"nearcloud":         "NEARAI_API_KEY",
	"nanogpt":           "NANOGPT_API_KEY",
	"phalacloud":        "PHALA_API_KEY",
	"chutes":            "CHUTES_API_KEY",
	"tinfoil_v3_cloud":  "TINFOIL_API_KEY",
	"tinfoil_v3_direct": "TINFOIL_API_KEY",
}

// ProviderEnvVar returns the API key environment variable name for the given
// provider, and whether the provider is known. Safe for concurrent use;
// callers cannot mutate the underlying map.
func ProviderEnvVar(name string) (string, bool) {
	v, ok := providerEnvVars[name]
	return v, ok
}

// HasProviderEnvVar reports whether the given provider (or any provider with
// the given prefix) has an entry in the env var map. Used by the teeplint
// checker to verify all providers have env var entries.
func HasProviderEnvVar(prov string) bool {
	if _, ok := providerEnvVars[prov]; ok {
		return true
	}
	for k := range providerEnvVars {
		if strings.HasPrefix(k, prov) {
			return true
		}
	}
	return false
}
