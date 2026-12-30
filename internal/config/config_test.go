package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// writeConfigFile creates a temporary TOML config file with the given content
// and the given permission bits. Returns the file path.
func writeConfigFile(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatalf("writeConfigFile: %v", err)
	}
	return path
}

// setenv sets an environment variable for the duration of the test.
func setenv(t *testing.T, key, value string) {
	t.Helper()
	t.Setenv(key, value)
}

func unsetenv(t *testing.T, key string) {
	t.Helper()
	original, wasSet := os.LookupEnv(key)
	os.Unsetenv(key)
	t.Cleanup(func() {
		if wasSet {
			os.Setenv(key, original) //nolint:usetesting // os.Setenv is correct inside t.Cleanup
		} else {
			os.Unsetenv(key)
		}
	})
}

// clearProviderEnv unsets all provider API key env vars to isolate tests.
func clearProviderEnv(t *testing.T) {
	t.Helper()
	unsetenv(t, "VENICE_API_KEY")
	unsetenv(t, "NEARAI_API_KEY")
	unsetenv(t, "NANOGPT_API_KEY")
	unsetenv(t, "PHALA_API_KEY")
	unsetenv(t, "CHUTES_API_KEY")
	unsetenv(t, "TINFOIL_API_KEY")
}

// --- Default values ---

func TestLoadDefaults(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Errorf("ListenAddr: got %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if len(cfg.Providers) != 0 {
		t.Errorf("Providers: got %d entries, want 0", len(cfg.Providers))
	}
	// AllowFail is nil when no TOML is loaded; MergedAllowFail falls back
	// to per-provider Go defaults or DefaultAllowFail.
	if cfg.AllowFail != nil {
		t.Errorf("AllowFail: got %v, want nil (no TOML loaded)", cfg.AllowFail)
	}
}

// --- TOML loading ---

func TestLoadTOMLProviders(t *testing.T) {
	toml := `
[providers.venice]
api_key = "test-venice-key"
base_url = "https://api.venice.ai"
e2ee = true

[providers.neardirect]
api_key = "test-neardirect-key"
base_url = "https://api.near.ai"
e2ee = false
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	venice, ok := cfg.Providers["venice"]
	if !ok {
		t.Fatal("venice provider missing from config")
	}
	if venice.APIKey != "test-venice-key" {
		t.Errorf("venice APIKey: got %q, want %q", venice.APIKey, "test-venice-key")
	}
	if venice.BaseURL != "https://api.venice.ai" {
		t.Errorf("venice BaseURL: got %q, want %q", venice.BaseURL, "https://api.venice.ai")
	}
	if !venice.E2EE {
		t.Error("venice E2EE: got false, want true")
	}

	neardirect, ok := cfg.Providers["neardirect"]
	if !ok {
		t.Fatal("neardirect provider missing from config")
	}
	if neardirect.APIKey != "test-neardirect-key" {
		t.Errorf("neardirect APIKey: got %q, want %q", neardirect.APIKey, "test-neardirect-key")
	}
	if neardirect.E2EE {
		t.Error("neardirect E2EE: got true, want false (TOML fixture explicitly sets e2ee=false)")
	}
}

func TestLoadTOMLPolicy(t *testing.T) {
	toml := `
[policy]
allow_fail = ["nonce_match", "tls_key_binding"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(cfg.AllowFail) != 2 {
		t.Fatalf("AllowFail: got %d entries, want 2", len(cfg.AllowFail))
	}
	if cfg.AllowFail[0] != "nonce_match" {
		t.Errorf("AllowFail[0]: got %q, want %q", cfg.AllowFail[0], "nonce_match")
	}
	if cfg.AllowFail[1] != "tls_key_binding" {
		t.Errorf("AllowFail[1]: got %q, want %q", cfg.AllowFail[1], "tls_key_binding")
	}
}

func TestLoadTOMLMaxConns(t *testing.T) {
	toml := `
max_conns = 1234
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "TEEP_MAX_CONNS")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.MaxConns != 1234 {
		t.Errorf("MaxConns from TOML: got %d, want %d", cfg.MaxConns, 1234)
	}
}

func TestLoadTOMLMaxConnsInvalid(t *testing.T) {
	tests := []struct {
		name    string
		toml    string
		wantErr string
	}{
		{
			name:    "non-positive",
			toml:    "max_conns = 0\n",
			wantErr: "max_conns must be a positive integer",
		},
		{
			name:    "too-large",
			toml:    fmt.Sprintf("max_conns = %d\n", MaxConnections+1),
			wantErr: "max_conns exceeds maximum",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, tc.toml, 0o600)
			setenv(t, "TEEP_CONFIG", path)
			unsetenv(t, "TEEP_LISTEN_ADDR")
			unsetenv(t, "TEEP_MAX_CONNS")
			clearProviderEnv(t)

			_, err := Load()
			if err == nil {
				t.Fatal("expected error for invalid max_conns, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadTOMLUnknownAllowFailFactor(t *testing.T) {
	toml := `
[policy]
allow_fail = ["nonce_match", "typo_factor"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for unknown allow_fail factor, got nil")
	}
	if !strings.Contains(err.Error(), "typo_factor") {
		t.Errorf("error should mention the unknown factor: %v", err)
	}
}

func TestLoadTOMLEmptyAllowFailEnforcesAll(t *testing.T) {
	// An explicitly empty allow_fail = [] means "enforce all factors" —
	// overrides the built-in defaults to an empty list.
	toml := `
allow_fail = []
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "VENICE_API_KEY")
	unsetenv(t, "NEARAI_API_KEY")
	unsetenv(t, "NANOGPT_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(cfg.AllowFail) != 0 {
		t.Errorf("AllowFail: got %d entries, want 0 (enforce all)", len(cfg.AllowFail))
	}
}

func TestLoadTOMLEmptyPolicyAllowFailEnforcesAll(t *testing.T) {
	// An explicitly empty [policy] allow_fail = [] also means "enforce all".
	toml := `
[policy]
allow_fail = []
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "VENICE_API_KEY")
	unsetenv(t, "NEARAI_API_KEY")
	unsetenv(t, "NANOGPT_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(cfg.AllowFail) != 0 {
		t.Errorf("AllowFail: got %d entries, want 0 (enforce all)", len(cfg.AllowFail))
	}
}

func TestLoadTOMLPerProviderEmptyAllowFailEnforcesAll(t *testing.T) {
	// An explicitly empty per-provider allow_fail = [] means "enforce all"
	// for that provider, overriding the global default.
	toml := `
[providers.venice]
api_key = "k"
base_url = "https://api.venice.ai"
allow_fail = []
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "VENICE_API_KEY")
	unsetenv(t, "NEARAI_API_KEY")
	unsetenv(t, "NANOGPT_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	// No global allow_fail in TOML → cfg.AllowFail stays nil;
	// MergedAllowFail falls back to DefaultAllowFail for non-overridden providers.
	if cfg.AllowFail != nil {
		t.Errorf("global AllowFail: got %v, want nil (TOML didn't set global allow_fail)", cfg.AllowFail)
	}
	// Per-provider allow_fail should be empty (enforce all).
	af := MergedAllowFail("venice", "", cfg, false)
	if len(af) != 0 {
		t.Errorf("MergedAllowFail(\"venice\"): got %d entries, want 0 (enforce all)", len(af))
	}
}

func TestLoadTOMLMeasurementPolicy(t *testing.T) {
	valid48 := strings.Repeat("ab", 48)
	toml := `
[policy]
mrtd_allow = ["` + valid48 + `"]
mrseam_allow = ["0x` + valid48 + `"]
rtmr0_allow = ["` + valid48 + `"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if !cfg.MeasurementPolicy.HasMRTDPolicy() {
		t.Fatal("expected MRTD allowlist policy to be configured")
	}
	if !cfg.MeasurementPolicy.HasMRSeamPolicy() {
		t.Fatal("expected MRSEAM allowlist policy to be configured")
	}
	if !cfg.MeasurementPolicy.HasRTMRPolicy(0) {
		t.Fatal("expected RTMR0 allowlist policy to be configured")
	}
}

func TestLoadTOMLMeasurementPolicyExplicitlyEmpty(t *testing.T) {
	tomlCfg := `
[policy]
mrtd_allow = []
`
	path := writeConfigFile(t, tomlCfg, 0o600)
	setenv(t, "TEEP_CONFIG", path)

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for explicitly empty mrtd_allow, got nil")
	}
	t.Logf("got expected error: %v", err)
	if !strings.Contains(err.Error(), "mrtd_allow") {
		t.Errorf("error should mention mrtd_allow, got: %v", err)
	}
	if !strings.Contains(err.Error(), "empty") {
		t.Errorf("error should mention 'empty', got: %v", err)
	}
}

func TestLoadTOMLMeasurementPolicyInvalidLength(t *testing.T) {
	toml := `
[policy]
mrtd_allow = ["abcd"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid measurement length")
	}
	if !strings.Contains(err.Error(), "mrtd_allow") {
		t.Fatalf("error should mention mrtd_allow, got: %v", err)
	}
}

func TestLoadTOMLEmptyPolicyKeepsDefaults(t *testing.T) {
	// A [policy] section with no allow_fail list must keep the built-in defaults.
	toml := `
[providers.venice]
api_key = "k"
base_url = "https://api.venice.ai"
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	// No allow_fail in TOML → cfg.AllowFail stays nil;
	// MergedAllowFail falls back to the Go default list for venice.
	if cfg.AllowFail != nil {
		t.Errorf("AllowFail after TOML with no [policy]: got %v, want nil", cfg.AllowFail)
	}
	af := MergedAllowFail("venice", "", cfg, false)
	if len(af) != len(attestation.VeniceDefaultAllowFail) {
		t.Errorf("MergedAllowFail(venice): got %d entries, want %d", len(af), len(attestation.VeniceDefaultAllowFail))
	}
}

func TestLoadTOMLPerProviderPolicy(t *testing.T) {
	valid48a := strings.Repeat("ab", 48)
	valid48b := strings.Repeat("cd", 48)
	tomlCfg := `
[policy]
mrtd_allow = ["` + valid48a + `"]

[providers.venice]
api_key = "k"
base_url = "https://api.venice.ai"

[providers.venice.policy]
mrtd_allow = ["` + valid48b + `"]
`
	path := writeConfigFile(t, tomlCfg, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "VENICE_API_KEY")
	unsetenv(t, "NEARAI_API_KEY")
	unsetenv(t, "NANOGPT_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	// Global policy should have valid48a.
	if !cfg.MeasurementPolicy.HasMRTDPolicy() {
		t.Fatal("global MeasurementPolicy should have MRTD allowlist")
	}
	// Per-provider policy should have valid48b.
	pp, ok := cfg.ProviderPolicies["venice"]
	if !ok {
		t.Fatal("ProviderPolicies[venice] should be set")
	}
	if !pp.HasMRTDPolicy() {
		t.Fatal("venice per-provider MRTD policy should be set")
	}
	if _, ok := pp.MRTDAllow[valid48b]; !ok {
		t.Error("venice per-provider MRTD allowlist should contain " + valid48b[:16] + "...")
	}
}

func TestMergedMeasurementPolicy(t *testing.T) {
	valid48a := strings.Repeat("aa", 48)
	valid48b := strings.Repeat("bb", 48)
	valid48c := strings.Repeat("cc", 48)

	goDefaults := attestation.MeasurementPolicy{
		MRTDAllow:   map[string]struct{}{valid48a: {}},
		MRSeamAllow: map[string]struct{}{valid48a: {}},
	}
	cfg := &Config{
		MeasurementPolicy: attestation.MeasurementPolicy{
			MRTDAllow: map[string]struct{}{valid48b: {}},
		},
		ProviderPolicies: map[string]attestation.MeasurementPolicy{
			"venice": {MRTDAllow: map[string]struct{}{valid48c: {}}},
		},
		ProviderGatewayPolicies: make(map[string]attestation.MeasurementPolicy),
	}

	// Per-provider > global > Go defaults.
	merged := MergedMeasurementPolicy("venice", cfg, goDefaults)
	if _, ok := merged.MRTDAllow[valid48c]; !ok {
		t.Error("per-provider MRTD should win over global and defaults")
	}
	// MRSeamAllow: no per-provider, no global → Go default.
	if _, ok := merged.MRSeamAllow[valid48a]; !ok {
		t.Error("Go default MRSeamAllow should be used when no per-provider or global override")
	}

	// For a provider without per-provider config, global > Go defaults.
	merged2 := MergedMeasurementPolicy("neardirect", cfg, goDefaults)
	if _, ok := merged2.MRTDAllow[valid48b]; !ok {
		t.Error("global MRTD should override Go defaults for neardirect")
	}
}

func TestLoadTOMLAPIKeyEnv(t *testing.T) {
	// api_key_env resolves the API key from the named env var.
	toml := `
[providers.venice]
api_key_env = "VENICE_API_KEY"
base_url = "https://api.venice.ai"
e2ee = true
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)
	setenv(t, "VENICE_API_KEY", "env-resolved-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	venice := cfg.Providers["venice"]
	if venice == nil {
		t.Fatal("venice provider missing")
	}
	if venice.APIKey != "env-resolved-key" {
		t.Errorf("APIKey from api_key_env: got %q, want %q", venice.APIKey, "env-resolved-key")
	}
}

func TestLoadTOMLAPIKeyEnvOverridesInline(t *testing.T) {
	// When both api_key and api_key_env are set, the env var value wins.
	toml := `
[providers.venice]
api_key = "toml-key"
api_key_env = "VENICE_API_KEY"
base_url = "https://api.venice.ai"
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)
	setenv(t, "VENICE_API_KEY", "env-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	venice := cfg.Providers["venice"]
	if venice.APIKey != "env-key" {
		t.Errorf("api_key_env should override api_key: got %q, want %q", venice.APIKey, "env-key")
	}
}

func TestLoadTOMLInvalidFile(t *testing.T) {
	path := writeConfigFile(t, "this is not valid toml ={}", 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	_, err := Load()
	if err == nil {
		t.Fatal("Load() with invalid TOML: expected error, got nil")
	}
}

func TestLoadTOMLMissingFile(t *testing.T) {
	setenv(t, "TEEP_CONFIG", "/nonexistent/path/teep.toml")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	_, err := Load()
	if err == nil {
		t.Fatal("Load() with missing file: expected error, got nil")
	}
}

// --- Env var overrides ---

func TestEnvListenAddr(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	setenv(t, "TEEP_LISTEN_ADDR", "127.0.0.1:9090")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Errorf("ListenAddr: got %q, want %q", cfg.ListenAddr, "127.0.0.1:9090")
	}
}

func TestEnvMaxConns(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	// Valid value overrides the default.
	setenv(t, "TEEP_MAX_CONNS", "50")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	t.Logf("MaxConns with TEEP_MAX_CONNS=50: %d", cfg.MaxConns)
	if cfg.MaxConns != 50 {
		t.Errorf("MaxConns = %d, want 50", cfg.MaxConns)
	}

	// Invalid value is ignored; computed default is kept.
	setenv(t, "TEEP_MAX_CONNS", "not-a-number")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	t.Logf("MaxConns with TEEP_MAX_CONNS=not-a-number: %d", cfg.MaxConns)
	if cfg.MaxConns <= 0 || cfg.MaxConns > MaxConnections {
		t.Errorf("MaxConns = %d, want positive value <= MaxConnections (%d)", cfg.MaxConns, MaxConnections)
	}

	// Zero is rejected; computed default is kept.
	setenv(t, "TEEP_MAX_CONNS", "0")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	t.Logf("MaxConns with TEEP_MAX_CONNS=0: %d", cfg.MaxConns)
	if cfg.MaxConns <= 0 || cfg.MaxConns > MaxConnections {
		t.Errorf("MaxConns = %d, want positive value <= MaxConnections (%d)", cfg.MaxConns, MaxConnections)
	}

	// Negative is rejected; computed default is kept.
	setenv(t, "TEEP_MAX_CONNS", "-1")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	t.Logf("MaxConns with TEEP_MAX_CONNS=-1: %d", cfg.MaxConns)
	if cfg.MaxConns <= 0 || cfg.MaxConns > MaxConnections {
		t.Errorf("MaxConns = %d, want positive value <= MaxConnections (%d)", cfg.MaxConns, MaxConnections)
	}

	// Value exceeding MaxConnections is clamped.
	setenv(t, "TEEP_MAX_CONNS", "99999")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	t.Logf("MaxConns with TEEP_MAX_CONNS=99999: %d", cfg.MaxConns)
	if cfg.MaxConns != MaxConnections {
		t.Errorf("MaxConns = %d, want MaxConnections %d", cfg.MaxConns, MaxConnections)
	}
}

func TestLoadDefaultsMaxConns(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "TEEP_MAX_CONNS")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	t.Logf("default MaxConns: %d", cfg.MaxConns)
	// The default is ulimit-based so the exact value varies by environment.
	// Verify it is within the valid range.
	if cfg.MaxConns <= 0 || cfg.MaxConns > MaxConnections {
		t.Errorf("MaxConns = %d, want positive value <= MaxConnections (%d)", cfg.MaxConns, MaxConnections)
	}
}

func TestEnvVeniceAPIKey(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)
	setenv(t, "VENICE_API_KEY", "direct-venice-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	venice, ok := cfg.Providers["venice"]
	if !ok {
		t.Fatal("venice provider not created from VENICE_API_KEY env var")
	}
	if venice.APIKey != "direct-venice-key" {
		t.Errorf("venice APIKey: got %q, want %q", venice.APIKey, "direct-venice-key")
	}
	if venice.BaseURL != "https://api.venice.ai" {
		t.Errorf("venice BaseURL default: got %q, want %q", venice.BaseURL, "https://api.venice.ai")
	}
	if !venice.E2EE {
		t.Error("venice E2EE default: got false, want true")
	}
}

func TestEnvNearDirectAPIKey(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)
	setenv(t, "NEARAI_API_KEY", "direct-neardirect-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	neardirect, ok := cfg.Providers["neardirect"]
	if !ok {
		t.Fatal("neardirect provider not created from NEARAI_API_KEY env var")
	}
	if neardirect.APIKey != "direct-neardirect-key" {
		t.Errorf("neardirect APIKey: got %q, want %q", neardirect.APIKey, "direct-neardirect-key")
	}
	if neardirect.BaseURL != "https://completions.near.ai" {
		t.Errorf("neardirect BaseURL default: got %q, want %q", neardirect.BaseURL, "https://completions.near.ai")
	}
}

// Phala Cloud's default base URL is a TEE-only domain of the private-ai-gateway,
// which routes requests only to verified TEE upstreams.
func TestEnvPhalaCloudDefaultsToTEEOnlyDomain(t *testing.T) {
	clearProviderEnv(t)
	setenv(t, "PHALA_API_KEY", "phala-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	phala, ok := cfg.Providers["phalacloud"]
	if !ok {
		t.Fatal("phalacloud provider not created from PHALA_API_KEY env var")
	}
	if phala.BaseURL != "https://tee.redpill.ai" {
		t.Errorf("phalacloud BaseURL default: got %q, want %q", phala.BaseURL, "https://tee.redpill.ai")
	}
	if !phala.E2EE {
		t.Error("phalacloud from PHALA_API_KEY: E2EE = false, want E2EE v2 by default")
	}
}

// NANOGPT_API_KEY creates NanoGPT without E2EE: NanoGPT does not forward
// E2EE v2, and E2EE v2 cannot encrypt to its dstack-format models, so E2EE
// on would serve no NanoGPT model. Phala Cloud, created in the same load,
// keeps E2EE v2.
func TestEnvNanoGPTDefaultsToPlaintext(t *testing.T) {
	clearProviderEnv(t)
	setenv(t, "NANOGPT_API_KEY", "nano-key")
	setenv(t, "PHALA_API_KEY", "phala-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	nano, ok := cfg.Providers["nanogpt"]
	if !ok {
		t.Fatal("nanogpt provider not created from NANOGPT_API_KEY env var")
	}
	if nano.E2EE || nano.BaseURL != "https://nano-gpt.com/api" {
		t.Errorf("nanogpt defaults: E2EE=%v BaseURL=%q, want E2EE false", nano.E2EE, nano.BaseURL)
	}
	phala, ok := cfg.Providers["phalacloud"]
	if !ok {
		t.Fatal("phalacloud provider not created from PHALA_API_KEY env var")
	}
	if !phala.E2EE {
		t.Error("phalacloud from PHALA_API_KEY: E2EE = false, want E2EE v2 by default")
	}
}

func TestEnvAPIKeyOverridesToml(t *testing.T) {
	// VENICE_API_KEY env var must override the API key from TOML.
	toml := `
[providers.venice]
api_key = "toml-key"
base_url = "https://api.venice.ai"
e2ee = true
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)
	setenv(t, "VENICE_API_KEY", "env-override-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	venice := cfg.Providers["venice"]
	if venice.APIKey != "env-override-key" {
		t.Errorf("VENICE_API_KEY env should override TOML api_key: got %q, want %q", venice.APIKey, "env-override-key")
	}
}

// --- File permission check ---

func TestCheckFilePermissionsSecure(t *testing.T) {
	path := writeConfigFile(t, "[policy]", 0o600)
	if err := checkFilePermissions(path); err != nil {
		t.Errorf("checkFilePermissions(0600): unexpected error: %v", err)
	}
}

func TestCheckFilePermissionsGroupReadable(t *testing.T) {
	path := writeConfigFile(t, "[policy]", 0o640)
	if err := checkFilePermissions(path); err == nil {
		t.Error("checkFilePermissions(0640): expected error, got nil")
	}
}

func TestCheckFilePermissionsWorldReadable(t *testing.T) {
	path := writeConfigFile(t, "[policy]", 0o644)
	if err := checkFilePermissions(path); err == nil {
		t.Error("checkFilePermissions(0644): expected error, got nil")
	}
}

func TestCheckFilePermissionsOwnerOnly(t *testing.T) {
	path := writeConfigFile(t, "[policy]", 0o700)
	// 0700 has no read bits for group or world, so checkFilePermissions accepts it.
	if err := checkFilePermissions(path); err != nil {
		t.Errorf("checkFilePermissions(0700): unexpected error: %v", err)
	}
}

func TestCheckFilePermissionsGroupWritable(t *testing.T) {
	path := writeConfigFile(t, "[policy]", 0o600)
	// os.WriteFile is subject to umask; chmod explicitly.
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := checkFilePermissions(path); err == nil {
		t.Error("checkFilePermissions(0620): expected error for group-writable, got nil")
	}
}

func TestCheckFilePermissionsNotFound(t *testing.T) {
	if err := checkFilePermissions("/nonexistent/path/file.toml"); err == nil {
		t.Error("checkFilePermissions on nonexistent file: expected error, got nil")
	}
}

// --- API key redaction ---

func TestRedactKeyLong(t *testing.T) {
	got := RedactKey("abcdefghij")
	if got != "abcd****" {
		t.Errorf("RedactKey long: got %q, want %q", got, "abcd****")
	}
}

func TestRedactKeyExactlyFour(t *testing.T) {
	got := RedactKey("abcd")
	if got != "****" {
		t.Errorf("RedactKey exactly 4 chars: got %q, want %q", got, "****")
	}
}

func TestRedactKeyShort(t *testing.T) {
	got := RedactKey("ab")
	if got != "****" {
		t.Errorf("RedactKey short: got %q, want %q", got, "****")
	}
}

func TestRedactKeyEmpty(t *testing.T) {
	got := RedactKey("")
	if got != "****" {
		t.Errorf("RedactKey empty: got %q, want %q", got, "****")
	}
}

func TestRedactKeyDoesNotContainFullKey(t *testing.T) {
	key := "super-secret-api-key-12345"
	got := RedactKey(key)
	// The redacted string must not contain the full key.
	if strings.Contains(got, key) {
		t.Errorf("RedactKey output %q contains full key", got)
	}
	// It must not contain anything past the first four characters.
	if strings.Contains(got, key[4:]) {
		t.Errorf("RedactKey output %q leaks key suffix", got)
	}
}

func TestIsBoundedLogMetadataToken(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"empty", "", false},
		{"simple path", "/v1/chat/completions", true},
		{"max length", strings.Repeat("a", MaxLogMetadataTokenBytes), true},
		{"oversize", strings.Repeat("a", MaxLogMetadataTokenBytes+1), false},
		{"space", "has space", false},
		{"tab", "has\ttab", false},
		{"newline", "has\nnewline", false},
		{"nul", "has\x00nul", false},
		{"del", "has\x7fdel", false},
		{"non-ascii", "caf\u00e9", false},
		{"all printable bounds", "!~", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsBoundedLogMetadataToken(tc.in); got != tc.want {
				t.Errorf("IsBoundedLogMetadataToken(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// --- HTTP client ---

func TestNewAttestationClient(t *testing.T) {
	client := NewAttestationClient(false)
	if client == nil {
		t.Fatal("NewAttestationClient returned nil")
	}
	if client.Timeout != AttestationTimeout {
		t.Errorf("client Timeout: got %v, want %v", client.Timeout, AttestationTimeout)
	}
}

func TestNewAttestationClientOfflineEnforcesEmbeddedCT(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		// Loopback TLS 1.3 + WebPKI succeeds through NewAttestationClient(true).
		loopback := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		client := NewAttestationClient(true)
		if client == nil {
			t.Fatal("NewAttestationClient returned nil")
		}
		defer client.CloseIdleConnections()
		if client.Timeout != AttestationTimeout {
			t.Errorf("client Timeout: got %v, want %v", client.Timeout, AttestationTimeout)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, loopback.URL, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("NewAttestationClient(true) loopback TLS failed: %v", err)
		}
		resp.Body.Close()

		// Public-IP SAN cert lacking SCTs fails closed through NewAttestationClient(true)
		// without any transport override.
		srv := authority.NewTLSServerWithIPs(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Error("request reached server despite missing SCT under offline CT")
			w.WriteHeader(http.StatusOK)
		}), "example.com", []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(198, 51, 100, 1)})
		pubReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		pubResp, err := client.Do(pubReq)
		if pubResp != nil {
			pubResp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "no SCTs") {
			t.Fatalf("NewAttestationClient(true) public-SAN error = %v, want CT failure (no SCTs)", err)
		}
	})
}

// --- Loopback listen-address detection ---

func TestIsLoopbackAddr(t *testing.T) {
	cases := []struct {
		addr     string
		loopback bool
		wantErr  bool
	}{
		{"127.0.0.1:8337", true, false},
		{"[::1]:8337", true, false},
		{"0.0.0.0:8337", false, false},
		{"192.168.1.1:8337", false, false},
		{":8337", false, false},
		{"not-an-address", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.addr, func(t *testing.T) {
			got, err := IsLoopbackAddr(tc.addr)
			if (err != nil) != tc.wantErr {
				t.Fatalf("IsLoopbackAddr(%q) err=%v, wantErr=%v", tc.addr, err, tc.wantErr)
			}
			if got != tc.loopback {
				t.Errorf("IsLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.loopback)
			}
		})
	}
}

// rtFunc adapts a function to http.RoundTripper for RetryTransport tests.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// --- RetryTransport ---

func TestRetryTransport_SuccessFirstAttempt(t *testing.T) {
	calls := 0
	rt := &RetryTransport{
		Base: rtFunc(func(_ *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}),
		MaxAttempts: 3,
		MaxDelay:    time.Millisecond,
	}

	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	resp.Body.Close()
	t.Logf("calls: %d", calls)
	if calls != 1 {
		t.Errorf("expected 1 call, got %d", calls)
	}
}

func TestRetryTransport_RetriesOn5xx(t *testing.T) {
	calls := 0
	rt := &RetryTransport{
		Base: rtFunc(func(_ *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte("ok")))}, nil
		}),
		MaxAttempts: 3,
		MaxDelay:    time.Millisecond,
	}

	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("calls: %d, body: %s", calls, body)
	if calls != 2 {
		t.Errorf("expected 2 calls, got %d", calls)
	}
	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
}

func TestRetryTransport_RetriesOnNetworkError(t *testing.T) {
	calls := 0
	netErr := errors.New("connection refused")
	rt := &RetryTransport{
		Base: rtFunc(func(_ *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return nil, netErr
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}),
		MaxAttempts: 3,
		MaxDelay:    time.Millisecond,
	}

	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	resp.Body.Close()
	t.Logf("calls: %d", calls)
	if calls != 2 {
		t.Errorf("expected 2 calls, got %d", calls)
	}
}

func TestRetryTransport_ExhaustsMaxAttempts(t *testing.T) {
	calls := 0
	rt := &RetryTransport{
		Base: rtFunc(func(_ *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}),
		MaxAttempts: 3,
		MaxDelay:    time.Millisecond,
	}

	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("calls: %d, err: %v", calls, err)
	if err == nil {
		t.Fatal("expected error after exhausting all attempts")
	}
	if calls != 3 {
		t.Errorf("expected 3 calls, got %d", calls)
	}
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("error = %q, should mention 503", err)
	}
}

func TestRetryTransport_ContextCancelledDuringDelay(t *testing.T) {
	calls := 0
	rt := &RetryTransport{
		Base: rtFunc(func(_ *http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("transient")
		}),
		MaxAttempts: 3,
		MaxDelay:    time.Millisecond,
	}

	// Cancel before RoundTrip so the retry-delay select immediately fires ctx.Done.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", http.NoBody)
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("calls: %d, err: %v", calls, err)
	if err == nil {
		t.Fatal("expected context cancellation error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestRetryTransport_ResetsBodyBetweenRetries(t *testing.T) {
	// Verify the request body is readable on both attempts.
	var bodies []string
	rt := &RetryTransport{
		Base: rtFunc(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			bodies = append(bodies, string(b))
			if len(bodies) == 1 {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}),
		MaxAttempts: 3,
		MaxDelay:    time.Millisecond,
	}

	payload := []byte(`{"nonce":"abc"}`)
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/attest", bytes.NewReader(payload))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	resp.Body.Close()
	t.Logf("bodies: %v", bodies)
	if len(bodies) != 2 {
		t.Fatalf("expected 2 attempts, got %d", len(bodies))
	}
	if bodies[0] != string(payload) {
		t.Errorf("attempt 1 body = %q, want %q", bodies[0], payload)
	}
	if bodies[1] != string(payload) {
		t.Errorf("attempt 2 body = %q, want %q (body should be reset)", bodies[1], payload)
	}
}

// TestLoadNonLoopbackEnvAddrLoads verifies Load succeeds even when the listen
// address is non-loopback. The serve command owns the startup warning.
func TestLoadNonLoopbackEnvAddrLoads(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	setenv(t, "TEEP_LISTEN_ADDR", "0.0.0.0:8337")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.ListenAddr != "0.0.0.0:8337" {
		t.Errorf("ListenAddr: got %q, want %q", cfg.ListenAddr, "0.0.0.0:8337")
	}
}

// --- Insecure permissions warning ---

// TestLoadInsecurePermissionsWarns verifies Load succeeds even when the config
// file has insecure permissions (warning is logged but no error returned).
func TestLoadInsecurePermissionsWarns(t *testing.T) {
	toml := `
[providers.venice]
api_key = "k"
base_url = "https://api.venice.ai"
`
	path := writeConfigFile(t, toml, 0o644)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	// Load must succeed — bad permissions are a warning, not a hard error.
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() with world-readable config: unexpected error: %v", err)
	}
	if cfg == nil {
		t.Fatal("Load() returned nil config")
	}
}

// --- DefaultAllowFail isolation ---

// TestDefaultAllowFailImmutable verifies that mutating the slice returned by
// MergedAllowFail does not alter the package-level DefaultAllowFail.
func TestDefaultAllowFailImmutable(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	// MergedAllowFail for a provider without Go defaults uses DefaultAllowFail.
	af := MergedAllowFail("venice", "", cfg, false)
	if len(af) == 0 {
		t.Fatal("expected non-empty allow_fail for venice defaults")
	}
	af[0] = "mutated"

	// DefaultAllowFail must be unchanged.
	if DefaultAllowFail[0] == "mutated" {
		t.Error("mutating MergedAllowFail result affected DefaultAllowFail; must return a copy")
	}
}

// --- Per-provider Go defaults ---

func TestMergedAllowFailNearcloudGoDefaults(t *testing.T) {
	// When no TOML config is loaded, nearcloud should use its tighter
	// Go-level defaults instead of the global DefaultAllowFail.
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "NEARAI_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	af := MergedAllowFail("nearcloud", "", cfg, false)
	want := attestation.NearcloudDefaultAllowFail
	if len(af) != len(want) {
		t.Fatalf("MergedAllowFail(\"nearcloud\"): got %d entries, want %d", len(af), len(want))
	}
	for i, name := range want {
		if af[i] != name {
			t.Errorf("MergedAllowFail(\"nearcloud\")[%d]: got %q, want %q", i, af[i], name)
		}
	}

	// Factors removed from nearcloud defaults must not be present.
	enforced := []string{
		"tee_quote_present", "tee_quote_structure",
		"intel_pcs_collateral", "tee_tcb_current",
		"nvidia_payload_present", "nvidia_claims", "nvidia_nras_verified",
		"e2ee_capable", "tls_key_binding",
		"gateway_tee_quote_present", "gateway_tee_quote_structure",
	}
	afSet := make(map[string]bool, len(af))
	for _, name := range af {
		afSet[name] = true
	}
	for _, name := range enforced {
		if afSet[name] {
			t.Errorf("factor %q should be enforced (not in allow_fail) for nearcloud", name)
		}
	}
}

func TestMergedAllowFailNonNearcloudUsesGlobalDefaults(t *testing.T) {
	// Providers without per-provider Go defaults should still use the
	// global DefaultAllowFail.
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "VENICE_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	af := MergedAllowFail("unlisted", "", cfg, false)
	if !reflect.DeepEqual(af, DefaultAllowFail) {
		t.Errorf("MergedAllowFail(\"unlisted\"): got %v, want the global DefaultAllowFail", af)
	}
}

func TestMergedAllowFailGlobalTOMLOverridesNearcloudDefaults(t *testing.T) {
	// A global TOML allow_fail should override nearcloud's Go-level defaults.
	toml := `allow_fail = ["cpu_gpu_chain"]`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "NEARAI_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	af := MergedAllowFail("nearcloud", "", cfg, false)
	if len(af) != 1 || af[0] != "cpu_gpu_chain" {
		t.Errorf("MergedAllowFail(\"nearcloud\"): got %v, want [cpu_gpu_chain]", af)
	}
}

func TestMergedAllowFailPerProviderTOMLOverridesAll(t *testing.T) {
	// Per-provider TOML allow_fail should take highest priority,
	// overriding both nearcloud Go defaults and global TOML.
	toml := `
allow_fail = ["e2ee_usable", "cpu_gpu_chain"]

[providers.nearcloud]
api_key = "k"
base_url = "https://cloud-api.near.ai"
allow_fail = ["tee_hardware_config"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "NEARAI_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	af := MergedAllowFail("nearcloud", "", cfg, false)
	if len(af) != 1 || af[0] != "tee_hardware_config" {
		t.Errorf("MergedAllowFail(\"nearcloud\"): got %v, want [tee_hardware_config]", af)
	}
}

func TestMergedAllowFailNeardirectGoDefaults(t *testing.T) {
	// When no TOML config is loaded, neardirect should use its tighter
	// Go-level defaults instead of the global DefaultAllowFail.
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "NEARAI_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	af := MergedAllowFail("neardirect", "", cfg, false)
	want := attestation.NeardirectDefaultAllowFail
	if len(af) != len(want) {
		t.Fatalf("MergedAllowFail(\"neardirect\"): got %d entries, want %d", len(af), len(want))
	}
	for i, name := range want {
		if af[i] != name {
			t.Errorf("MergedAllowFail(\"neardirect\")[%d]: got %q, want %q", i, af[i], name)
		}
	}

	// Factors removed from neardirect defaults must not be present.
	enforced := []string{
		"tee_quote_present", "tee_quote_structure",
		"intel_pcs_collateral", "tee_tcb_current",
		"nvidia_payload_present", "nvidia_claims", "nvidia_nras_verified",
		"e2ee_capable", "tls_key_binding",
	}
	afSet := make(map[string]bool, len(af))
	for _, name := range af {
		afSet[name] = true
	}
	for _, name := range enforced {
		if afSet[name] {
			t.Errorf("factor %q should be enforced (not in allow_fail) for neardirect", name)
		}
	}
}

// TINFOIL_API_KEY configures tinfoil_v3_cloud only: tinfoil_v3_direct is
// disabled, and proxy.New would refuse it at startup.
func TestTinfoilAPIKeyDoesNotAddDisabledDirect(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	setenv(t, "TINFOIL_API_KEY", "test-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.Providers["tinfoil_v3_cloud"] == nil {
		t.Error("TINFOIL_API_KEY did not configure tinfoil_v3_cloud")
	}
	if cfg.Providers["tinfoil_v3_direct"] != nil {
		t.Error("TINFOIL_API_KEY configured the disabled tinfoil_v3_direct")
	}
}

func TestMergedAllowFailTinfoilDirectAllowsNVSwitchByDefault(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "TINFOIL_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	af := MergedAllowFail("tinfoil_v3_direct", "", cfg, false)
	afSet := make(map[string]bool, len(af))
	for _, name := range af {
		afSet[name] = true
	}
	if !afSet["nvswitch_binding"] {
		t.Errorf("nvswitch_binding should be in allow_fail for tinfoil_v3_direct: got %v", af)
	}
	if afSet["response_schema"] {
		t.Errorf("response_schema should be enforced for tinfoil_v3_direct: got %v", af)
	}
}

func TestMergedAllowFailTinfoilCloudAllowsKDSAndGPUFactorsByDefault(t *testing.T) {
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "TINFOIL_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	af := MergedAllowFail("tinfoil_v3_cloud", "", cfg, false)
	afSet := make(map[string]bool, len(af))
	for _, name := range af {
		afSet[name] = true
	}
	for _, name := range []string{
		"tee_cert_chain",
		"tee_quote_signature",
		"nvidia_payload_present",
		"nvidia_signature",
		"nvidia_claims",
		"cpu_gpu_chain",
		"nvswitch_binding",
	} {
		if !afSet[name] {
			t.Errorf("%s should be in allow_fail for tinfoil_v3_cloud: got %v", name, af)
		}
	}
	if afSet["response_schema"] {
		t.Errorf("response_schema should be enforced for tinfoil_v3_cloud: got %v", af)
	}
}

// --- Offline mode ---

func TestMergedAllowFailOfflineAddsOnlineFactors(t *testing.T) {
	// When cfg.Offline is true, MergedAllowFail should include all
	// OnlineFactors in the returned list.
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "NEARAI_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	af := MergedAllowFail("nearcloud", "", cfg, true)
	afSet := make(map[string]bool, len(af))
	for _, name := range af {
		afSet[name] = true
	}
	for _, name := range attestation.OnlineFactors {
		if !afSet[name] {
			t.Errorf("offline mode: factor %q should be in allow_fail but is not", name)
		}
	}
}

func TestMergedAllowFailOnlineDoesNotAddOnlineFactors(t *testing.T) {
	// When cfg.Offline is false, nearcloud's tighter defaults should NOT
	// include online factors that were removed.
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "NEARAI_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	// Offline is false by default.

	af := MergedAllowFail("nearcloud", "", cfg, false)
	afSet := make(map[string]bool, len(af))
	for _, name := range af {
		afSet[name] = true
	}
	// intel_pcs_collateral is an online factor that was removed from
	// NearcloudDefaultAllowFail; it should NOT be in the list.
	if afSet["intel_pcs_collateral"] {
		t.Error("online mode: intel_pcs_collateral should not be in allow_fail for nearcloud")
	}
}

func TestMergedAllowFailOfflinePerProviderTOML(t *testing.T) {
	// Even with a per-provider TOML override (enforce all), offline mode
	// should still add OnlineFactors.
	toml := `
[providers.venice]
api_key = "k"
base_url = "https://api.venice.ai"
allow_fail = []
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "VENICE_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	af := MergedAllowFail("venice", "", cfg, true)
	if len(af) != len(attestation.OnlineFactors) {
		t.Errorf("offline + empty TOML: got %d entries, want %d (OnlineFactors only)",
			len(af), len(attestation.OnlineFactors))
	}
	afSet := make(map[string]bool, len(af))
	for _, name := range af {
		afSet[name] = true
	}
	for _, name := range attestation.OnlineFactors {
		if !afSet[name] {
			t.Errorf("offline mode: factor %q should be in allow_fail but is not", name)
		}
	}
}

func TestMergedAllowFailProgrammaticAllowFail(t *testing.T) {
	// Programmatic configs that set AllowFail directly (without Load())
	// must be honored even for providers with Go-level defaults.
	cfg := &Config{
		AllowFail: attestation.KnownFactors,
	}
	af := MergedAllowFail("nearcloud", "", cfg, false)
	if len(af) != len(attestation.KnownFactors) {
		t.Errorf("programmatic AllowFail: got %d entries, want %d (KnownFactors)",
			len(af), len(attestation.KnownFactors))
	}

	// Also verify an explicitly empty AllowFail is honored (enforce all).
	cfg2 := &Config{
		AllowFail: []string{},
	}
	af2 := MergedAllowFail("nearcloud", "", cfg2, false)
	if len(af2) != 0 {
		t.Errorf("programmatic empty AllowFail: got %d entries, want 0", len(af2))
	}
}

func TestMergedAllowFailReturnsDefensiveCopy(t *testing.T) {
	// MergedAllowFail must return a distinct slice so callers cannot
	// mutate shared package-level defaults or Config fields.
	toml := `
[providers.nearcloud]
api_key = "k"
base_url = "https://api.near.ai"
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	unsetenv(t, "NEARAI_API_KEY")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	a := MergedAllowFail("nearcloud", "", cfg, false)
	b := MergedAllowFail("nearcloud", "", cfg, false)
	if len(a) == 0 {
		t.Fatal("expected non-empty allow_fail for nearcloud defaults")
	}
	// Mutate the first result and verify the second is unaffected.
	a[0] = "MUTATED"
	if b[0] == "MUTATED" {
		t.Error("MergedAllowFail returned a shared slice; callers can mutate defaults")
	}
}

func TestMergedGatewayMeasurementPolicy_NoPerProvider(t *testing.T) {
	cfg := &Config{}
	defaults := attestation.MeasurementPolicy{MRTDAllow: map[string]struct{}{"aabbcc": {}}}
	p := MergedGatewayMeasurementPolicy("venice", cfg, defaults)
	if _, ok := p.MRTDAllow["aabbcc"]; !ok {
		t.Errorf("unexpected MRTDAllow: %v (want key aabbcc)", p.MRTDAllow)
	}
}

func TestMergedGatewayMeasurementPolicy_WithPerProvider(t *testing.T) {
	cfg := &Config{
		ProviderGatewayPolicies: map[string]attestation.MeasurementPolicy{
			"venice": {MRTDAllow: map[string]struct{}{"override": {}}},
		},
	}
	defaults := attestation.MeasurementPolicy{MRTDAllow: map[string]struct{}{"default": {}}}
	p := MergedGatewayMeasurementPolicy("venice", cfg, defaults)
	if _, ok := p.MRTDAllow["override"]; !ok {
		t.Errorf("unexpected MRTDAllow: %v (want key override)", p.MRTDAllow)
	}
	if _, ok := p.MRTDAllow["default"]; ok {
		t.Errorf("MRTDAllow should not contain 'default' after per-provider override")
	}
}

// --------------------------------------------------------------------------
// normalizeAllowlist / buildMeasurementPolicy / buildGatewayMeasurementPolicy
// error-path coverage
// --------------------------------------------------------------------------

func TestLoadTOMLMRSeamAllowInvalidHex(t *testing.T) {
	toml := `
[policy]
mrseam_allow = ["notvalidhex!"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("mrseam_allow invalid hex: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid mrseam_allow hex")
	}
	if !strings.Contains(err.Error(), "mrseam_allow") {
		t.Errorf("error should mention mrseam_allow, got: %v", err)
	}
}

func TestLoadTOMLRTMR0AllowInvalidHex(t *testing.T) {
	toml := `
[policy]
rtmr0_allow = ["notvalidhex!"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("rtmr0_allow invalid hex: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid rtmr0_allow hex")
	}
	if !strings.Contains(err.Error(), "rtmr0_allow") {
		t.Errorf("error should mention rtmr0_allow, got: %v", err)
	}
}

func TestLoadTOMLGatewayMRTDAllowInvalidHex(t *testing.T) {
	toml := `
[policy]
gateway_mrtd_allow = ["notvalidhex!"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("gateway_mrtd_allow invalid hex: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid gateway_mrtd_allow hex")
	}
	if !strings.Contains(err.Error(), "gateway_mrtd_allow") {
		t.Errorf("error should mention gateway_mrtd_allow, got: %v", err)
	}
}

func TestLoadTOMLGatewayComposeHashAllow(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	toml := `
[providers.phalacloud]
base_url = "https://example.com"

[providers.phalacloud.policy]
gateway_compose_hash_allow = ["` + strings.ToUpper(hash) + `"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	merged := MergedGatewayMeasurementPolicy("phalacloud", cfg, attestation.MeasurementPolicy{})
	if _, ok := merged.Compose.HashAllow[hash]; !ok || len(merged.Compose.HashAllow) != 1 {
		t.Fatalf("HashAllow = %v, want only %s", merged.Compose.HashAllow, hash)
	}
}

func TestLoadTOMLGatewayComposeTemplate(t *testing.T) {
	tmpl := strings.Repeat("ab", 32)
	launcher := strings.Repeat("cd", 32)
	toml := `
[providers.phalacloud]
base_url = "https://example.com"

[providers.phalacloud.policy]
gateway_compose_template_allow = ["` + tmpl + `"]
gateway_launcher_digest_allow = ["` + launcher + `"]
gateway_min_commit = "` + strings.Repeat("e", 40) + `"
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	merged := MergedGatewayMeasurementPolicy("phalacloud", cfg, attestation.MeasurementPolicy{})
	if _, ok := merged.Compose.TemplateAllow[tmpl]; !ok || len(merged.Compose.TemplateAllow) != 1 {
		t.Errorf("TemplateAllow = %v, want only %s", merged.Compose.TemplateAllow, tmpl)
	}
	if _, ok := merged.Compose.LauncherDigestAllow[launcher]; !ok || len(merged.Compose.LauncherDigestAllow) != 1 {
		t.Errorf("LauncherDigestAllow = %v, want only %s", merged.Compose.LauncherDigestAllow, launcher)
	}
	if merged.Compose.MinCommit != strings.Repeat("e", 40) {
		t.Errorf("MinCommit = %q", merged.Compose.MinCommit)
	}
}

func TestLoadTOMLGatewayComposeTemplateHalfSet(t *testing.T) {
	keys := map[string]string{
		"gateway_compose_template_allow": `["` + strings.Repeat("ab", 32) + `"]`,
		"gateway_launcher_digest_allow":  `["` + strings.Repeat("ab", 32) + `"]`,
		"gateway_min_commit":             `"` + strings.Repeat("e", 40) + `"`,
	}
	for omit := range keys {
		for only := range keys {
			var body strings.Builder
			body.WriteString("[policy]\n")
			for k, v := range keys {
				if k != omit && (only == omit || k == only) {
					body.WriteString(k + " = " + v + "\n")
				}
			}
			path := writeConfigFile(t, body.String(), 0o600)
			setenv(t, "TEEP_CONFIG", path)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "set together") {
				t.Errorf("%q: want a set-together error, got %v", body.String(), err)
			}
		}
	}
}

// The gateway compose keys merge as one: a provider layer that sets only
// gateway_compose_hash_allow replaces the template rule of the global layer,
// and a provider layer without them keeps it.
func TestMergedGatewayComposeKeysReplaceAsOne(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	toml := `
[policy]
gateway_compose_template_allow = ["` + strings.Repeat("cd", 32) + `"]
gateway_launcher_digest_allow = ["` + strings.Repeat("ef", 32) + `"]
gateway_min_commit = "` + strings.Repeat("e", 40) + `"

[providers.phalacloud]
base_url = "https://example.com"

[providers.phalacloud.policy]
gateway_compose_hash_allow = ["` + hash + `"]

[providers.venice]
base_url = "https://api.venice.ai"
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	phala := MergedGatewayMeasurementPolicy("phalacloud", cfg, attestation.MeasurementPolicy{})
	if !phala.HasComposeHashPolicy() || phala.HasComposeTemplatePolicy() || phala.Compose.MinCommit != "" || len(phala.Compose.LauncherDigestAllow) != 0 {
		t.Errorf("phalacloud: %+v, want only the hash list of the provider layer", phala.Compose)
	}
	venice := MergedGatewayMeasurementPolicy("venice", cfg, attestation.MeasurementPolicy{})
	if venice.HasComposeHashPolicy() || !venice.HasComposeTemplatePolicy() || venice.Compose.MinCommit == "" {
		t.Errorf("venice: %+v, want the rule of the global layer", venice.Compose)
	}
}

func TestLoadTOMLGatewayMinCommitInvalid(t *testing.T) {
	for _, commit := range []string{strings.Repeat("E", 40), strings.Repeat("e", 39), strings.Repeat("e", 64), "HEAD"} {
		path := writeConfigFile(t, `[policy]
gateway_compose_template_allow = ["`+strings.Repeat("ab", 32)+`"]
gateway_launcher_digest_allow = ["`+strings.Repeat("ab", 32)+`"]
gateway_min_commit = "`+commit+`"
`, 0o600)
		setenv(t, "TEEP_CONFIG", path)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "gateway_min_commit") {
			t.Errorf("gateway_min_commit %q: want an error, got %v", commit, err)
		}
	}
}

func TestLoadTOMLGatewayComposeHashAllowWrongLength(t *testing.T) {
	toml := `
[policy]
gateway_compose_hash_allow = ["` + strings.Repeat("ab", 48) + `"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "gateway_compose_hash_allow") {
		t.Fatalf("want a gateway_compose_hash_allow length error, got %v", err)
	}
}

func TestLoadTOMLGatewayMRSeamAllowInvalidHex(t *testing.T) {
	toml := `
[policy]
gateway_mrseam_allow = ["notvalidhex!"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("gateway_mrseam_allow invalid hex: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid gateway_mrseam_allow hex")
	}
	if !strings.Contains(err.Error(), "gateway_mrseam_allow") {
		t.Errorf("error should mention gateway_mrseam_allow, got: %v", err)
	}
}

func TestLoadTOMLGatewayRTMR0AllowInvalidHex(t *testing.T) {
	toml := `
[policy]
gateway_rtmr0_allow = ["notvalidhex!"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("gateway_rtmr0_allow invalid hex: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid gateway_rtmr0_allow hex")
	}
	if !strings.Contains(err.Error(), "gateway_rtmr0_allow") {
		t.Errorf("error should mention gateway_rtmr0_allow, got: %v", err)
	}
}

func TestLoadTOMLPerProviderMRTDAllowInvalidHex(t *testing.T) {
	toml := `
[providers.venice]
api_key = "k"
[providers.venice.policy]
mrtd_allow = ["notvalidhex!"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("per-provider mrtd_allow invalid hex: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid per-provider mrtd_allow hex")
	}
}

func TestLoadTOMLPerProviderGatewayMRTDAllowInvalidHex(t *testing.T) {
	toml := `
[providers.venice]
api_key = "k"
[providers.venice.policy]
gateway_mrtd_allow = ["notvalidhex!"]
`
	path := writeConfigFile(t, toml, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("per-provider gateway_mrtd_allow invalid hex: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid per-provider gateway_mrtd_allow hex")
	}
}

func TestMergeAllowlists_MRSeamAndRTMR(t *testing.T) {
	valid48a := strings.Repeat("aa", 48)
	valid48b := strings.Repeat("bb", 48)

	base := attestation.MeasurementPolicy{}
	overlay := attestation.MeasurementPolicy{
		MRSeamAllow: map[string]struct{}{valid48a: {}},
		RTMRAllow: [4]map[string]struct{}{
			{valid48b: {}}, nil, nil, nil,
		},
	}
	merged := mergeAllowlists(base, overlay)
	t.Logf("merged MRSeamAllow: %v", merged.MRSeamAllow)
	t.Logf("merged RTMR0Allow: %v", merged.RTMRAllow[0])
	if _, ok := merged.MRSeamAllow[valid48a]; !ok {
		t.Error("overlay MRSeamAllow should win")
	}
	if _, ok := merged.RTMRAllow[0][valid48b]; !ok {
		t.Error("overlay RTMR0 should win")
	}
}

func TestRetryTransport_BodyCannotReset(t *testing.T) {
	// A request with a non-nil body but no GetBody function cannot be retried
	// after the first attempt consumes the body. The transport should return
	// the last error without attempting a reset.
	attempts := 0
	rt := &RetryTransport{
		Base: rtFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}),
		MaxAttempts: 3,
		MaxDelay:    time.Millisecond,
	}

	// Manually create a request with body but no GetBody.
	req, _ := http.NewRequest(http.MethodPost, "https://example.com/attest", http.NoBody)
	req.Body = io.NopCloser(bytes.NewReader([]byte(`{"nonce":"abc"}`)))
	req.GetBody = nil

	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	t.Logf("BodyCannotReset: err=%v attempts=%d", err, attempts)
	if attempts != 1 {
		t.Errorf("expected 1 attempt (body cannot be reset), got %d", attempts)
	}
	// The 503 triggers retry logic, but since GetBody==nil, the transport
	// gives up after the first attempt and returns the last error.
	if err == nil {
		t.Error("expected non-nil error when body cannot be reset")
	}
}

func TestLoadTOMLUnknownKey(t *testing.T) {
	tomlContent := `
unknown_setting = "value"

[providers.venice]
api_key = "k"
`
	path := writeConfigFile(t, tomlContent, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("unknown key: %v", err)
	if err == nil {
		t.Fatal("expected error for unknown TOML key")
	}
	if !strings.Contains(err.Error(), "unknown config keys") {
		t.Errorf("error should mention 'unknown config keys', got: %v", err)
	}
}

func TestLoadTOMLPerProviderUnknownAllowFailFactor(t *testing.T) {
	tomlContent := `
[providers.venice]
api_key = "k"
allow_fail = ["nonexistent_factor_xyz"]
`
	path := writeConfigFile(t, tomlContent, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	_, err := Load()
	t.Logf("per-provider unknown allow_fail factor: %v", err)
	if err == nil {
		t.Fatal("expected error for unknown allow_fail factor")
	}
	if !strings.Contains(err.Error(), "nonexistent_factor_xyz") {
		t.Errorf("error should mention unknown factor name, got: %v", err)
	}
}

func TestLoadTOMLPerProviderGatewayPolicy(t *testing.T) {
	valid48 := strings.Repeat("ab", 48)
	tomlContent := fmt.Sprintf(`
[providers.venice]
api_key = "k"
[providers.venice.policy]
gateway_mrtd_allow = ["%s"]
`, valid48)
	path := writeConfigFile(t, tomlContent, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	cfg, err := Load()
	t.Logf("per-provider gateway policy: err=%v", err)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := cfg.ProviderGatewayPolicies["venice"]; !ok {
		t.Error("expected per-provider gateway policy to be stored")
	}
}

// --- allow_fail startup WARN logging ---

// captureSlogWarn redirects the default slog logger to a buffer for the
// duration of the test, returning a function that reads the captured output.
func captureSlogWarn(t *testing.T) func() string {
	t.Helper()
	var buf bytes.Buffer
	h := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf.String
}

// TestLoad_AllowFailWarnLogging_GlobalTOML verifies that loading a TOML with a
// global [policy] allow_fail list emits a WARN for each configured factor.
func TestLoad_AllowFailWarnLogging_GlobalTOML(t *testing.T) {
	getLogs := captureSlogWarn(t)

	tomlCfg := `
[policy]
allow_fail = ["nonce_match", "tls_key_binding"]
`
	path := writeConfigFile(t, tomlCfg, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	_, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	logs := getLogs()
	for _, factor := range []string{"nonce_match", "tls_key_binding"} {
		if !strings.Contains(logs, factor) {
			t.Errorf("expected WARN log containing factor %q; output:\n%s", factor, logs)
		}
	}
	if !strings.Contains(logs, "global allow_fail") {
		t.Errorf("expected 'global allow_fail' in WARN log; output:\n%s", logs)
	}
}

// TestLoad_AllowFailWarnLogging_PerProviderTOML verifies that loading a TOML
// with a per-provider allow_fail list emits a WARN that includes the provider
// name and the configured factor.
func TestLoad_AllowFailWarnLogging_PerProviderTOML(t *testing.T) {
	getLogs := captureSlogWarn(t)

	tomlCfg := `
[providers.venice]
api_key = "k"
base_url = "https://api.venice.ai"
allow_fail = ["cpu_gpu_chain"]
`
	path := writeConfigFile(t, tomlCfg, 0o600)
	setenv(t, "TEEP_CONFIG", path)
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	_, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	logs := getLogs()
	if !strings.Contains(logs, "cpu_gpu_chain") {
		t.Errorf("expected WARN log containing factor %q; output:\n%s", "cpu_gpu_chain", logs)
	}
	if !strings.Contains(logs, "venice") {
		t.Errorf("expected provider name %q in WARN log; output:\n%s", "venice", logs)
	}
	if !strings.Contains(logs, "provider allow_fail") {
		t.Errorf("expected 'provider allow_fail' in WARN log; output:\n%s", logs)
	}
}

// TestLoad_AllowFailWarnLogging_NoTOML verifies that loading with no TOML
// (Go defaults only, GlobalAllowFailDefined=false) emits no allow_fail WARNs.
func TestLoad_AllowFailWarnLogging_NoTOML(t *testing.T) {
	getLogs := captureSlogWarn(t)

	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_LISTEN_ADDR")
	clearProviderEnv(t)

	_, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	logs := getLogs()
	if strings.Contains(logs, "allow_fail") {
		t.Errorf("expected no allow_fail WARN when no TOML loaded; output:\n%s", logs)
	}
}

func TestUsableFDHeadroom(t *testing.T) {
	tests := []struct {
		name string
		soft int
		want int
	}{
		{name: "below-headroom", soft: 40, want: 0},
		{name: "equal-headroom", soft: rlimitHeadroom, want: 0},
		{name: "above-headroom", soft: 1000, want: 950},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := usableFDHeadroom(tc.soft)
			if got != tc.want {
				t.Fatalf("usableFDHeadroom(%d) = %d, want %d", tc.soft, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Format-aware allow_fail (Venice ACI/1)
// ---------------------------------------------------------------------------

// TestMergedAllowFail_VeniceFormatLayer: venice serves dstack and ACI/1 under
// one provider name, and only ACI/1 responses select the ACI list. A waiver
// list keyed on the provider alone would weaken enforcement for the dstack
// models that do attest the inference host.
func TestMergedAllowFail_VeniceFormatLayer(t *testing.T) {
	cfg := &Config{}

	aci := MergedAllowFail("venice", attestation.FormatACI1, cfg, false)
	if !reflect.DeepEqual(aci, attestation.VeniceACIDefaultAllowFail) {
		t.Errorf("venice/aci1: got %v, want VeniceACIDefaultAllowFail", aci)
	}

	dstack := MergedAllowFail("venice", attestation.FormatDstack, cfg, false)
	if !reflect.DeepEqual(dstack, attestation.VeniceDefaultAllowFail) {
		t.Errorf("venice/dstack: got %v, want VeniceDefaultAllowFail", dstack)
	}

	// The ACI/1 format selects the ACI/1 list of Phala Cloud (the canonical
	// report, which echoes no nonce and carries no GPU evidence) and of
	// NanoGPT (the gateway variant, which echoes no nonce); their other
	// formats keep the provider list.
	phalaACI := MergedAllowFail("phalacloud", attestation.FormatACI1, cfg, false)
	if !reflect.DeepEqual(phalaACI, attestation.PhalaCloudACIDefaultAllowFail) {
		t.Errorf("phalacloud/aci1: got %v, want PhalaCloudACIDefaultAllowFail", phalaACI)
	}
	phalaDstack := MergedAllowFail("phalacloud", attestation.FormatDstack, cfg, false)
	if !reflect.DeepEqual(phalaDstack, attestation.PhalaCloudDefaultAllowFail) {
		t.Errorf("phalacloud/dstack: got %v, want PhalaCloudDefaultAllowFail", phalaDstack)
	}
	nanoACI := MergedAllowFail("nanogpt", attestation.FormatACI1, cfg, false)
	if !reflect.DeepEqual(nanoACI, attestation.NanoGPTACIDefaultAllowFail) {
		t.Errorf("nanogpt/aci1: got %v, want NanoGPTACIDefaultAllowFail", nanoACI)
	}
	nanoDstack := MergedAllowFail("nanogpt", attestation.FormatDstack, cfg, false)
	if !reflect.DeepEqual(nanoDstack, attestation.NanoGPTDefaultAllowFail) {
		t.Errorf("nanogpt/dstack: got %v, want NanoGPTDefaultAllowFail", nanoDstack)
	}

	noFormat := MergedAllowFail("venice", "", cfg, false)
	if !reflect.DeepEqual(noFormat, attestation.VeniceDefaultAllowFail) {
		t.Errorf("venice/<none>: got %v, want VeniceDefaultAllowFail", noFormat)
	}

	// An unknown future format must not inherit the ACI/1 waivers.
	unknown := MergedAllowFail("venice", attestation.BackendFormat("aci/2"), cfg, false)
	if !reflect.DeepEqual(unknown, attestation.VeniceDefaultAllowFail) {
		t.Errorf("venice/aci2: got %v, want VeniceDefaultAllowFail", unknown)
	}
}

// TestMergedAllowFail_TOMLOverridesFormatLayer: operator TOML replaces the
// Go defaults for every format the provider serves.
func TestMergedAllowFail_TOMLOverridesFormatLayer(t *testing.T) {
	cfg := &Config{ProviderAllowFail: map[string][]string{
		"venice": {attestation.FactorCPUGPUChain},
	}}
	got := MergedAllowFail("venice", attestation.FormatACI1, cfg, false)
	if !reflect.DeepEqual(got, []string{attestation.FactorCPUGPUChain}) {
		t.Errorf("per-provider TOML must override the format layer: got %v", got)
	}

	global := &Config{AllowFail: []string{attestation.FactorTEEBootConfig}}
	got = MergedAllowFail("venice", attestation.FormatACI1, global, false)
	if !reflect.DeepEqual(got, []string{attestation.FactorTEEBootConfig}) {
		t.Errorf("global TOML must override the format layer: got %v", got)
	}
}

// TestVeniceACIAllowFail_KeyBindingFactorsStayEnforced: the factors that
// prove the E2EE key is the gateway's KMS-issued, hardware-bound key must
// never be waived by default — together they are the whole of what
// authorizes E2EE for ACI/1. The NVIDIA factors stay enforced in the shared
// ACI/1 list. Some Venice responses lack GPU evidence.
func TestVeniceACIAllowFail_KeyBindingFactorsStayEnforced(t *testing.T) {
	keyBinding := []string{
		attestation.FactorACIKeyCustody,
		"gateway_tee_reportdata_binding",
		"gateway_tee_quote_signature",
		"gateway_event_log_integrity",
		"nonce_match",
	}
	for _, list := range []struct {
		name  string
		names []string
	}{{"ACIDefaultAllowFail", attestation.ACIDefaultAllowFail}, {"VeniceACIDefaultAllowFail", attestation.VeniceACIDefaultAllowFail}} {
		for _, name := range keyBinding {
			if slices.Contains(list.names, name) {
				t.Errorf("%s contains %s; it must stay enforced", list.name, name)
			}
		}
	}
	for _, name := range []string{"nvidia_signature", "nvidia_nonce_client_bound"} {
		if slices.Contains(attestation.ACIDefaultAllowFail, name) {
			t.Errorf("ACIDefaultAllowFail contains %s; it must stay enforced", name)
		}
		if !slices.Contains(attestation.VeniceACIDefaultAllowFail, name) {
			t.Errorf("VeniceACIDefaultAllowFail does not allow %s to fail", name)
		}
	}
}

func TestMergedAllowFail_ACIKeysetBinding(t *testing.T) {
	const binding = attestation.FactorACIKeysetBinding
	for _, tc := range []struct {
		name    string
		format  attestation.BackendFormat
		allowed bool
	}{
		{"venice", attestation.FormatACI1, true},
		{"nanogpt", attestation.FormatACI1, true},
		{"phalacloud", attestation.FormatACI1, false},
		{"venice", attestation.FormatDstack, false},
		{"nanogpt", attestation.FormatDstack, false},
	} {
		for _, offline := range []bool{false, true} {
			defaults := MergedAllowFail(tc.name, tc.format, &Config{}, offline)
			if slices.Contains(defaults, binding) != tc.allowed {
				t.Errorf("%s %s offline=%t: wrong keyset policy", tc.name, tc.format, offline)
			}
			strict := &Config{ProviderAllowFail: map[string][]string{tc.name: {}}}
			if slices.Contains(MergedAllowFail(tc.name, tc.format, strict, offline), binding) {
				t.Errorf("%s: explicit policy lost", tc.name)
			}
		}
	}
}

// The gateway MRTD allowance of the ACI/1 list reaches every provider that
// routes ACI/1 responses through the private-ai-gateway.
func TestMergedAllowFail_ACIGatewayMeasurement(t *testing.T) {
	for _, name := range []string{"venice", "phalacloud", "nanogpt"} {
		got := MergedAllowFail(name, attestation.FormatACI1, &Config{}, false)
		if !slices.Contains(got, attestation.FactorGWMeasurement) {
			t.Errorf("%s ACI/1 default allow_fail does not allow %s to fail", name, attestation.FactorGWMeasurement)
		}
	}
}

func TestValidateProviderOriginOnlyBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name      string
		baseURL   string
		wantErr   bool
		forbidStr string
	}{
		{"valid_origin", "https://tee.redpill.ai", false, ""},
		{"valid_trailing_slash", "https://tee.redpill.ai/", false, ""},
		{"http_scheme", "http://tee.redpill.ai", true, ""},
		{"path_suffix", "https://tee.redpill.ai/v1", true, ""},
		{"query", "https://tee.redpill.ai?a=1", true, ""},
		{"bare_query", "https://tee.redpill.ai?", true, ""},
		{"fragment", "https://tee.redpill.ai#frag", true, ""},
		{"bare_fragment", "https://tee.redpill.ai#", true, ""},
		{"userinfo_redacted", "https://alice:super-secret-pass@tee.redpill.ai", true, "super-secret-pass"},
		{"username_secret", "https://sk-secret-user@tee.redpill.ai", true, "sk-secret-user"},
		{"path_secret", "https://tee.redpill.ai/sk-secret-path", true, "sk-secret-path"},
		{"query_secret", "https://tee.redpill.ai?api_key=sk-secret-query", true, "sk-secret-query"},
		{"fragment_secret", "https://tee.redpill.ai#sk-secret-frag", true, "sk-secret-frag"},
	} {
		for _, provName := range []string{"phalacloud", "chutes"} {
			t.Run(provName+"/"+tc.name, func(t *testing.T) {
				p := &Provider{
					Name:    provName,
					APIKey:  "test-key",
					BaseURL: tc.baseURL,
				}
				err := p.Validate()
				if (err != nil) != tc.wantErr {
					t.Fatalf("Validate(%s, %q) = %v, wantErr=%v", provName, tc.baseURL, err, tc.wantErr)
				}
				if tc.forbidStr != "" && err != nil && strings.Contains(err.Error(), tc.forbidStr) {
					t.Fatalf("Validate(%s, %q) leaked credential in error: %v", provName, tc.baseURL, err)
				}
			})
		}
	}
}

func TestValidateProviderPathPrefixURLOmitsCredentials(t *testing.T) {
	const marker = "sk-synthetic-marker-999"
	cases := []struct {
		name    string
		baseURL string
	}{
		{"username", "https://" + marker + "@nano-gpt.com/api"},
		{"userinfo_password", "https://user:" + marker + "@nano-gpt.com/api"},
		{"query", "https://nano-gpt.com/api?key=" + marker},
		{"fragment", "https://nano-gpt.com/api#" + marker},
		{"escaped_path", "https://nano-gpt.com/" + marker + "%2Fapi"},
		{"dot_segment_path", "https://nano-gpt.com/" + marker + "/../api"},
		{"invalid_path_char", "https://nano-gpt.com/" + marker + " bad"},
	}
	for _, provName := range []string{"nanogpt", "venice"} {
		for _, tc := range cases {
			t.Run(provName+"/"+tc.name, func(t *testing.T) {
				p := &Provider{
					Name:    provName,
					APIKey:  "test-key",
					BaseURL: tc.baseURL,
				}
				err := p.Validate()
				if err == nil {
					t.Fatalf("Validate(%s, %q) succeeded, want error", provName, tc.baseURL)
				}
				if strings.Contains(err.Error(), marker) {
					t.Fatalf("Validate(%s, %q) leaked marker in error: %v", provName, tc.baseURL, err)
				}
			})
		}
	}
}
