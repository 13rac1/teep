// Package config loads and validates teep proxy configuration from an optional
// TOML file and environment variable overrides.
//
// Load order:
//
//  1. Built-in defaults (listen addr 127.0.0.1:8337, default enforced factors).
//  2. TOML file at $TEEP_CONFIG, if set.
//  3. Environment variables (TEEP_LISTEN_ADDR, TEEP_MAX_CONNS, TEEP_API_KEY, TEEP_ALLOWED_HOSTS, VENICE_API_KEY, NEARAI_API_KEY, NANOGPT_API_KEY).
//
// API keys are never logged; use RedactKey to produce a safe representation.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	stdpath "path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/nearroute"
	"github.com/13rac1/teep/internal/tlsct"
)

const (
	// DefaultListenAddr is the proxy's default listen address.
	// It deliberately binds only to loopback — never to all interfaces.
	DefaultListenAddr = "127.0.0.1:8337"

	// MaxConnections is the upper bound accepted for TEEP_MAX_CONNS.
	// Values above this are clamped with a warning.
	MaxConnections = 10000

	// rlimitHeadroom is the number of file descriptors reserved for non-connection
	// use (log files, config files, attestation HTTP clients, etc.) when computing
	// the default connection limit from RLIMIT_NOFILE.
	rlimitHeadroom = 50

	// AttestationTimeout is the HTTP client timeout for attestation fetches.
	// 45 seconds accommodates Chutes' multi-GPU evidence endpoint which
	// consistently takes ~30 seconds for large TEE deployments.
	AttestationTimeout = 45 * time.Second
)

// DefaultAllowFail lists the factor names that are allowed to fail without
// blocking the proxy. Every factor NOT in this list is enforced.
var DefaultAllowFail = attestation.DefaultAllowFail

// providerDefaultAllowFail maps provider names to their provider-specific
// Go-level default allow_fail lists. Providers not in this map fall back to
// the global DefaultAllowFail.
var providerDefaultAllowFail = map[string][]string{
	"chutes":            attestation.ChutesDefaultAllowFail,
	"nanogpt":           attestation.NanoGPTDefaultAllowFail,
	"nearcloud":         attestation.NearcloudDefaultAllowFail,
	"neardirect":        attestation.NeardirectDefaultAllowFail,
	"phalacloud":        attestation.PhalaCloudDefaultAllowFail,
	"tinfoil_v3_cloud":  attestation.TinfoilCloudDefaultAllowFail,
	"tinfoil_v3_direct": attestation.TinfoilDirectDefaultAllowFail,
	"venice":            attestation.VeniceDefaultAllowFail,
}

// providerFormatDefaultAllowFail maps (provider, attestation format) pairs to
// format-specific Go-level default allow_fail lists, for providers that
// serve more than one attestation format under one name. Selected ahead of
// providerDefaultAllowFail so a format-specific list cannot be diluted by a
// provider-wide one; a (provider, format) pair not in this map falls through
// to the provider layer. Venice's dstack models keep the provider list —
// waiving the ACI/1 core-tier gaps provider-wide would weaken enforcement
// for the models that do attest the inference host.
var providerFormatDefaultAllowFail = map[string]map[attestation.BackendFormat][]string{
	"venice": {
		attestation.FormatNear: append(slices.Clone(attestation.VeniceDefaultAllowFail), attestation.FactorCMActions),
		attestation.FormatACI1: attestation.VeniceACIDefaultAllowFail,
	},
	"phalacloud": {
		attestation.FormatACI1: attestation.PhalaCloudACIDefaultAllowFail,
	},
	"nanogpt": {
		attestation.FormatACI1: attestation.NanoGPTACIDefaultAllowFail,
	},
}

// ProviderDefaultAllowFail returns a defensive copy of the provider-specific
// default allow_fail lists. Callers must not rely on mutating the returned
// map or its slices to change enforcement behavior at runtime.
func ProviderDefaultAllowFail() map[string][]string {
	out := make(map[string][]string, len(providerDefaultAllowFail))
	for provider, allowList := range providerDefaultAllowFail {
		if allowList == nil {
			continue
		}
		copied := make([]string, len(allowList))
		copy(copied, allowList)
		out[provider] = copied
	}
	return out
}

// ProviderConfig holds the TOML-parsed configuration for one provider.
// Either APIKey or APIKeyEnv must be set; APIKeyEnv takes precedence if both
// are present. The resolved key is exposed via the Provider struct, not here.
type ProviderConfig struct {
	NearV4Models []string      `toml:"near_v4_models,omitempty"`
	Routes       []VeniceRoute `toml:"routes,omitempty"`
	APIKey       string        `toml:"api_key,omitempty"`
	APIKeyEnv    string        `toml:"api_key_env,omitempty"`
	BaseURL      string        `toml:"base_url,omitempty"`
	E2EE         *bool         `toml:"e2ee,omitempty"`
	AllowFail    []string      `toml:"allow_fail"`
	Policy       PolicyConfig  `toml:"policy,omitempty"`
}

// PolicyConfig holds the optional [policy] section from the TOML file.
type PolicyConfig struct {
	AllowFail   []string `toml:"allow_fail"`
	MRTDAllow   []string `toml:"mrtd_allow"`
	MRSEAMAllow []string `toml:"mrseam_allow"`
	RTMR0Allow  []string `toml:"rtmr0_allow"`
	RTMR1Allow  []string `toml:"rtmr1_allow"`
	RTMR2Allow  []string `toml:"rtmr2_allow"`
	RTMR3Allow  []string `toml:"rtmr3_allow"`

	// Gateway-specific measurement allowlists (GW-M-04).
	GatewayMRTDAllow   []string `toml:"gateway_mrtd_allow"`
	GatewayMRSEAMAllow []string `toml:"gateway_mrseam_allow"`
	GatewayRTMR0Allow  []string `toml:"gateway_rtmr0_allow"`
	GatewayRTMR1Allow  []string `toml:"gateway_rtmr1_allow"`
	GatewayRTMR2Allow  []string `toml:"gateway_rtmr2_allow"`
	GatewayRTMR3Allow  []string `toml:"gateway_rtmr3_allow"`
	// GatewayComposeHashAllow lists sha256(app_compose) values the gateway
	// may run, checked by gateway_compose_binding.
	GatewayComposeHashAllow []string `toml:"gateway_compose_hash_allow"`
	// GatewayComposeTemplateAllow and GatewayLauncherDigestAllow are the ACI
	// gateway compose rule, checked by gateway_compose_binding (SEE:
	// attestation.ParseGatewayComposeTemplate).
	GatewayComposeTemplateAllow []string `toml:"gateway_compose_template_allow"`
	GatewayLauncherDigestAllow  []string `toml:"gateway_launcher_digest_allow"`
	// GatewayMinCommit is the oldest gateway commit that the rule accepts:
	// the commit must descend from it. Required with the rule.
	GatewayMinCommit string `toml:"gateway_min_commit,omitempty"`
}

// tomlFile is the shared schema for loading and updating a configuration.
// The encoder omits nil slices. Keep explicit empty allow_fail lists at every
// scope, including inside an otherwise empty global policy.
type tomlFile struct {
	tomlLocalAccess
	Providers map[string]ProviderConfig `toml:"providers,omitempty"`
	AllowFail []string                  `toml:"allow_fail"`
	MaxConns  int                       `toml:"max_conns,omitzero"`
	Policy    *PolicyConfig             `toml:"policy,omitempty"`
}

// Provider is a fully resolved provider configuration, ready for use by the
// proxy and attestation verifier. Attester and Preparer are populated in Phase 4.
type Provider struct {
	NearV4Models []string
	Routes       []VeniceRoute
	Name         string
	BaseURL      string
	APIKey       string
	E2EE         bool
}

// Config is the fully resolved runtime configuration for the teep proxy.
type Config struct {
	// ListenAddr is the TCP address the proxy HTTP server binds to.
	ListenAddr string

	// MaxConns is the maximum number of concurrent inbound connections.
	// By default this is computed by defaultMaxConns() from RLIMIT_NOFILE
	// and can be overridden by TOML max_conns or TEEP_MAX_CONNS.
	MaxConns int

	// maxConnsDefined tracks whether max_conns was explicitly configured via
	// TOML or TEEP_MAX_CONNS. When true, RLIMIT-derived default diagnostics are
	// suppressed because the default value is not selected.
	maxConnsDefined bool

	// Providers is the map of provider name → resolved provider config.
	Providers map[string]*Provider

	// AllowFail lists factor names that are allowed to fail without blocking.
	// Every factor NOT in this list is enforced. When nil (no TOML loaded or
	// programmatic config), MergedAllowFail selects per-provider or global
	// Go defaults. Use MergedAllowFail to obtain the effective list.
	AllowFail []string

	// ProviderAllowFail holds per-provider allow_fail overrides parsed from
	// [providers.X] TOML sections. Keys are provider names.
	ProviderAllowFail map[string][]string

	// MeasurementPolicy defines optional allowlists for TDX measurements.
	MeasurementPolicy attestation.MeasurementPolicy

	// GatewayMeasurementPolicy defines optional allowlists for gateway CVM
	// TDX measurements, separate from model backend measurements (GW-M-04).
	GatewayMeasurementPolicy attestation.MeasurementPolicy

	// ProviderPolicies holds per-provider measurement allowlists parsed from
	// [providers.X.policy] TOML sections. Keys are provider names.
	ProviderPolicies map[string]attestation.MeasurementPolicy

	// ProviderGatewayPolicies holds per-provider gateway measurement
	// allowlists parsed from [providers.X.policy] gateway_ fields.
	ProviderGatewayPolicies map[string]attestation.MeasurementPolicy

	// GlobalAllowFailDefined is true when the TOML config explicitly sets a
	// global allow_fail list (including an empty list), either via the root
	// allow_fail field or [policy].allow_fail. When false, MergedAllowFail
	// checks per-provider Go defaults before the global default.
	GlobalAllowFailDefined bool

	// Offline skips external verification calls (Intel PCS collateral and
	// Proof of Cloud registry) and checks Certificate Transparency against
	// the embedded log list. Set via --offline flag at runtime.
	Offline bool

	// Force forwards requests even when enforced attestation factors fail.
	// Set via --force flag. WARNING: this reduces security guarantees.
	Force bool

	// APIKey is the optional local API key required on inference endpoints
	// via Authorization: Bearer <key>. Empty disables local API key checks.
	APIKey string

	// AllowedHosts is the optional normalized list of Host header values
	// accepted on all routes. Nil disables Host header checks.
	AllowedHosts []string

	// tomlAPIKey and tomlAPIKeyEnv hold TOML-validated values until Load
	// resolves them against TEEP_API_KEY.
	tomlAPIKey    string
	tomlAPIKeyEnv string
}

// warnIfRlimitLow logs a warning when the soft RLIMIT_NOFILE is below 1000,
// regardless of whether MaxConns was set by default or by TEEP_MAX_CONNS.
func warnIfRlimitLow(soft int) {
	if soft < 1000 {
		slog.Warn("RLIMIT_NOFILE is very low; consider raising 'ulimit -n'",
			"rlimit_nofile", soft)
	}
}

func usableFDHeadroom(soft int) int {
	if soft <= rlimitHeadroom {
		return 0
	}
	return soft - rlimitHeadroom
}

// warnIfMaxConnsExceedsHeadroom emits RLIMIT diagnostics for an explicit
// max_conns value when RLIMIT_NOFILE is available and finite.
func warnIfMaxConnsExceedsHeadroom(source string, maxConns int) {
	soft, unlimited, rerr := nofileRlimit()
	if rerr != nil || unlimited {
		return
	}
	warnIfRlimitLow(soft)
	usable := usableFDHeadroom(soft)
	if maxConns > usable {
		slog.Warn("max_conns exceeds usable file descriptor headroom",
			"source", source, "max_conns", maxConns,
			"rlimit_nofile", soft, "headroom", rlimitHeadroom, "usable_fds", usable)
	}
}

// defaultMaxConns computes the default connection limit from RLIMIT_NOFILE,
// reserving rlimitHeadroom FDs for non-connection use.
//
// It intentionally does not log: callers should emit RLIMIT diagnostics only
// when this computed default is actually selected after TOML/env overrides.
func defaultMaxConns() int {
	soft, unlimited, err := nofileRlimit()
	if err != nil {
		return 1000
	}
	if unlimited {
		return 1000
	}
	return max(1, min(soft-rlimitHeadroom, MaxConnections))
}

func logDefaultMaxConnsDiagnostics() {
	soft, unlimited, err := nofileRlimit()
	if err != nil {
		slog.Warn("cannot read RLIMIT_NOFILE; using built-in default",
			"default", 1000, "err", err)
		return
	}
	if unlimited {
		slog.Info("RLIMIT_NOFILE is unlimited; connection limit defaults to 1000; "+
			"set TEEP_MAX_CONNS to configure explicitly",
			"default", 1000)
		return
	}
	warnIfRlimitLow(soft)
}

func newConfig() *Config {
	return &Config{
		ListenAddr:              DefaultListenAddr,
		MaxConns:                defaultMaxConns(),
		Providers:               make(map[string]*Provider),
		ProviderAllowFail:       make(map[string][]string),
		ProviderPolicies:        make(map[string]attestation.MeasurementPolicy),
		ProviderGatewayPolicies: make(map[string]attestation.MeasurementPolicy),
	}
}

// Load reads configuration from the optional TOML file (path from $TEEP_CONFIG)
// and applies environment variable overrides. It logs a warning to stderr if
// the config file has insecure permissions, but does not return an error for
// that condition. Non-loopback listen-address and local access-control warnings
// are emitted by teep serve.
func Load() (*Config, error) {
	cfg := newConfig()

	configPath := os.Getenv("TEEP_CONFIG")
	if configPath != "" {
		if err := loadTOML(cfg, configPath); err != nil {
			return nil, fmt.Errorf("loading config file %q: %w", configPath, err)
		}
	}

	applyEnvOverrides(cfg)
	if err := resolveLocalAccess(cfg); err != nil {
		return nil, err
	}
	for _, cp := range cfg.Providers {
		if err := cp.Validate(); err != nil {
			return nil, err
		}
	}
	if !cfg.maxConnsDefined {
		logDefaultMaxConnsDiagnostics()
	}
	if cfg.GlobalAllowFailDefined {
		for _, factor := range cfg.AllowFail {
			slog.Warn("security factor in global allow_fail; failures will not block requests", "factor", factor)
		}
	}
	for name, factors := range cfg.ProviderAllowFail {
		for _, factor := range factors {
			slog.Warn("security factor in provider allow_fail; failures will not block requests", "provider", name, "factor", factor)
		}
	}
	return cfg, nil
}

// The decoder matches field names without regard to case, but IsDefined
// requires an exact match. Check every spelling, including duplicate variants.
func validateTOMLKeys(meta *toml.MetaData) error {
	if undecoded := meta.Undecoded(); len(undecoded) > 0 {
		return fmt.Errorf("unknown config keys: %v", undecoded)
	}
	if meta.IsDefined("allow_fail") && meta.IsDefined("policy", "allow_fail") {
		return errors.New("define global allow_fail only once, at the top level or in [policy]")
	}
	for _, key := range meta.Keys() {
		for i, name := range key {
			if i == 1 && key[0] == "providers" {
				continue // Provider names are map keys, not TOML struct fields.
			}
			if !canonicalFieldName(name) {
				return fmt.Errorf("invalid config key %q: use lowercase ASCII field names", key)
			}
		}
		if len(key) == 4 && key[0] == "providers" && key[2] == "policy" && key[3] == "allow_fail" {
			return errors.New("set allow_fail in the provider section, outside its policy table")
		}
	}
	return nil
}

func canonicalFieldName(name string) bool {
	for _, ch := range name {
		if ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' {
			continue
		}
		return false
	}
	return true
}

// loadTOML parses the TOML file at path and merges its values into cfg.
// It checks file permissions before parsing and logs a warning if the file
// is readable by group or world.
func loadTOML(cfg *Config, path string) error {
	if err := checkFilePermissions(path); err != nil {
		slog.Warn("config file permission check", "err", err)
	}

	var f tomlFile
	meta, err := toml.DecodeFile(path, &f)
	if err != nil {
		return fmt.Errorf("TOML decode: %w", err)
	}
	if err := f.applySettings(cfg, &meta); err != nil {
		return err
	}
	if cfg.maxConnsDefined {
		warnIfMaxConnsExceedsHeadroom("TOML max_conns", cfg.MaxConns)
	}
	for name := range f.Providers {
		pc := f.Providers[name]
		cfg.Providers[name] = resolveProvider(name, &pc)
	}
	return nil
}

// applySettings validates file settings without resolving environment
// references or changing the TOML data that UpdateConfig writes.
func (f *tomlFile) applySettings(cfg *Config, meta *toml.MetaData) error {
	if err := validateTOMLKeys(meta); err != nil {
		return err
	}
	hosts, err := f.validateLocalAccess(meta)
	if err != nil {
		return err
	}
	cfg.tomlAPIKey, cfg.tomlAPIKeyEnv = f.APIKey, f.APIKeyEnv
	cfg.AllowedHosts = hosts

	if meta.IsDefined("max_conns") {
		if f.MaxConns <= 0 {
			return fmt.Errorf("max_conns must be a positive integer, got %d", f.MaxConns)
		}
		if f.MaxConns > MaxConnections {
			return fmt.Errorf("max_conns exceeds maximum %d: got %d", MaxConnections, f.MaxConns)
		}
		cfg.MaxConns = f.MaxConns
		cfg.maxConnsDefined = true
	}

	for name := range f.Providers {
		pc := f.Providers[name]

		if meta.IsDefined("providers", name, "base_url") && strings.TrimSpace(pc.BaseURL) == "" {
			return fmt.Errorf("providers.%s.base_url must not be empty; remove the key to use the default, or set a URL", name)
		}

		d := knownProviderDefaults[name]
		cp := Provider{
			Name:         name,
			BaseURL:      pc.BaseURL,
			E2EE:         d.e2ee,
			Routes:       pc.Routes,
			NearV4Models: pc.NearV4Models,
		}
		if cp.BaseURL == "" {
			cp.BaseURL = d.baseURL
		}
		if pc.E2EE != nil {
			cp.E2EE = *pc.E2EE
		}
		if err := cp.Validate(); err != nil {
			return err
		}
		// Parse per-provider allow_fail list.
		// Use meta.IsDefined to distinguish "not set" from explicitly empty
		// (allow_fail = []), which means "enforce all factors".
		if meta.IsDefined("providers", name, "allow_fail") {
			if err := validateAllowFail(pc.AllowFail); err != nil {
				return fmt.Errorf("providers.%s.allow_fail: %w", name, err)
			}
			cfg.ProviderAllowFail[name] = pc.AllowFail
		}

		// Parse per-provider [providers.X.policy] sections.
		pp, err := buildMeasurementPolicy(&pc.Policy)
		if err != nil {
			return fmt.Errorf("providers.%s.policy: %w", name, err)
		}
		if hasMeasurementPolicy(pp) {
			cfg.ProviderPolicies[name] = pp
		}
		gpp, err := buildGatewayMeasurementPolicy(&pc.Policy)
		if err != nil {
			return fmt.Errorf("providers.%s.policy (gateway): %w", name, err)
		}
		if hasMeasurementPolicy(gpp) {
			cfg.ProviderGatewayPolicies[name] = gpp
		}
	}

	// Top-level allow_fail (from toml file root or [policy] section).
	// Provider-level takes precedence; this is the global fallback.
	// Use meta.IsDefined to distinguish "not set" from explicitly empty
	// (allow_fail = []), which means "enforce all factors".
	topLevelAF := f.AllowFail
	topLevelDefined := meta.IsDefined("allow_fail")
	if meta.IsDefined("policy", "allow_fail") {
		topLevelAF = f.Policy.AllowFail
		topLevelDefined = true
	}
	if topLevelDefined {
		if err := validateAllowFail(topLevelAF); err != nil {
			return fmt.Errorf("allow_fail: %w", err)
		}
		cfg.AllowFail = topLevelAF
		cfg.GlobalAllowFailDefined = true
	}

	if f.Policy == nil {
		return nil
	}
	policy, err := buildMeasurementPolicy(f.Policy)
	if err != nil {
		return err
	}
	cfg.MeasurementPolicy = policy

	gatewayPolicy, err := buildGatewayMeasurementPolicy(f.Policy)
	if err != nil {
		return err
	}
	cfg.GatewayMeasurementPolicy = gatewayPolicy

	return nil
}

func buildMeasurementPolicy(p *PolicyConfig) (attestation.MeasurementPolicy, error) {
	var out attestation.MeasurementPolicy

	var err error
	out.MRTDAllow, err = normalizeAllowlist(p.MRTDAllow, "policy.mrtd_allow")
	if err != nil {
		return out, err
	}
	out.MRSeamAllow, err = normalizeAllowlist(p.MRSEAMAllow, "policy.mrseam_allow")
	if err != nil {
		return out, err
	}

	for i, list := range [4][]string{p.RTMR0Allow, p.RTMR1Allow, p.RTMR2Allow, p.RTMR3Allow} {
		out.RTMRAllow[i], err = normalizeAllowlist(list, fmt.Sprintf("policy.rtmr%d_allow", i))
		if err != nil {
			return out, err
		}
	}

	return out, nil
}

func buildGatewayMeasurementPolicy(p *PolicyConfig) (attestation.MeasurementPolicy, error) {
	var out attestation.MeasurementPolicy

	var err error
	out.MRTDAllow, err = normalizeAllowlist(p.GatewayMRTDAllow, "policy.gateway_mrtd_allow")
	if err != nil {
		return out, err
	}
	out.MRSeamAllow, err = normalizeAllowlist(p.GatewayMRSEAMAllow, "policy.gateway_mrseam_allow")
	if err != nil {
		return out, err
	}

	for i, list := range [4][]string{p.GatewayRTMR0Allow, p.GatewayRTMR1Allow, p.GatewayRTMR2Allow, p.GatewayRTMR3Allow} {
		out.RTMRAllow[i], err = normalizeAllowlist(list, fmt.Sprintf("policy.gateway_rtmr%d_allow", i))
		if err != nil {
			return out, err
		}
	}
	var compose attestation.GatewayComposePolicy
	compose.HashAllow, err = normalizeHexAllowlist(p.GatewayComposeHashAllow, "policy.gateway_compose_hash_allow", sha256.Size)
	if err != nil {
		return out, err
	}
	compose.TemplateAllow, err = normalizeHexAllowlist(p.GatewayComposeTemplateAllow, "policy.gateway_compose_template_allow", sha256.Size)
	if err != nil {
		return out, err
	}
	compose.LauncherDigestAllow, err = normalizeHexAllowlist(p.GatewayLauncherDigestAllow, "policy.gateway_launcher_digest_allow", sha256.Size)
	if err != nil {
		return out, err
	}
	compose.MinCommit = p.GatewayMinCommit
	if (len(compose.TemplateAllow) > 0) != (len(compose.LauncherDigestAllow) > 0) ||
		(len(compose.TemplateAllow) > 0) != (compose.MinCommit != "") {
		return out, errors.New("policy.gateway_compose_template_allow, policy.gateway_launcher_digest_allow and policy.gateway_min_commit must be set together")
	}
	if compose.MinCommit != "" && !gitCommitRE.MatchString(compose.MinCommit) {
		return out, fmt.Errorf("policy.gateway_min_commit %q is not 40 lowercase hex", compose.MinCommit)
	}
	if len(compose.HashAllow) > 0 || len(compose.TemplateAllow) > 0 {
		out.Compose = &compose
	}

	return out, nil
}

// gitCommitRE matches a full git commit id.
var gitCommitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

// validateAllowFail checks that every name in the allow_fail list is a known factor.
func validateAllowFail(names []string) error {
	known := make(map[string]bool, len(attestation.KnownFactors))
	for _, n := range attestation.KnownFactors {
		known[n] = true
	}
	for _, n := range names {
		if !known[n] {
			return fmt.Errorf("unknown allow_fail factor %q", n)
		}
	}
	return nil
}

// MergedAllowFail returns the allow_fail list for a provider, applying a
// five-layer merge (first defined wins):
//  1. Per-provider TOML override      ([providers.X] allow_fail)
//  2. Global TOML override            (top-level allow_fail)
//  3. Per-(provider, format) Go defaults (providerFormatDefaultAllowFail)
//  4. Per-provider Go defaults        (ProviderDefaultAllowFail)
//  5. Global Go defaults              (DefaultAllowFail)
//
// format is the attestation format of the response under evaluation, known
// only at report time for providers that serve more than one format. Callers
// without a response in hand (provider construction) pass ""; a TOML
// override replaces the defaults for every format the provider serves.
//
// When offline is true, factors that require network access (OnlineFactors)
// are automatically added to the result so they cannot block requests.
func MergedAllowFail(providerName string, format attestation.BackendFormat, cfg *Config, offline bool) []string {
	var af []string
	switch {
	case cfg.ProviderAllowFail[providerName] != nil:
		// Use != nil (not ok) so that an explicitly empty slice is honored.
		af = cfg.ProviderAllowFail[providerName]
	case cfg.GlobalAllowFailDefined || cfg.AllowFail != nil:
		// GlobalAllowFailDefined is set by loadTOML; cfg.AllowFail != nil
		// covers programmatic configs (tests, proxy setup) that set
		// AllowFail directly without calling Load().
		af = cfg.AllowFail
	default:
		if faf, ok := providerFormatDefaultAllowFail[providerName][format]; ok && format != "" {
			af = faf
		} else if paf, ok := ProviderDefaultAllowFail()[providerName]; ok {
			af = paf
		} else {
			af = DefaultAllowFail
		}
	}
	if offline {
		return attestation.WithOfflineAllowFail(af)
	}
	// Return a copy so callers cannot mutate shared defaults.
	return append([]string(nil), af...)
}

// hasMeasurementPolicy reports whether p has any configured allowlists.
func hasMeasurementPolicy(p attestation.MeasurementPolicy) bool {
	return p.HasMRTDPolicy() || p.HasMRSeamPolicy() ||
		p.HasRTMRPolicy(0) || p.HasRTMRPolicy(1) ||
		p.HasRTMRPolicy(2) || p.HasRTMRPolicy(3) || p.Compose != nil
}

// MergedMeasurementPolicy returns a MeasurementPolicy that merges three layers:
// per-provider TOML > global TOML > Go defaults. For each allowlist field, the
// most specific non-empty layer wins.
func MergedMeasurementPolicy(providerName string, cfg *Config, goDefaults attestation.MeasurementPolicy) attestation.MeasurementPolicy {
	global := cfg.MeasurementPolicy
	perProvider, hasPerProvider := cfg.ProviderPolicies[providerName]

	out := goDefaults
	out = mergeAllowlists(out, global)
	if hasPerProvider {
		out = mergeAllowlists(out, perProvider)
	}
	return out
}

// MergedGatewayMeasurementPolicy returns a gateway MeasurementPolicy with the
// same three-layer merge: per-provider TOML > global TOML > Go defaults.
func MergedGatewayMeasurementPolicy(providerName string, cfg *Config, goDefaults attestation.MeasurementPolicy) attestation.MeasurementPolicy {
	global := cfg.GatewayMeasurementPolicy
	perProvider, hasPerProvider := cfg.ProviderGatewayPolicies[providerName]

	out := goDefaults
	out = mergeAllowlists(out, global)
	if hasPerProvider {
		out = mergeAllowlists(out, perProvider)
	}
	return out
}

// mergeAllowlists applies overlay on top of base: for each field that has a
// configured policy in overlay, it replaces the corresponding field in base.
func mergeAllowlists(base, overlay attestation.MeasurementPolicy) attestation.MeasurementPolicy {
	if overlay.HasMRTDPolicy() {
		base.MRTDAllow = overlay.MRTDAllow
	}
	if overlay.HasMRSeamPolicy() {
		base.MRSeamAllow = overlay.MRSeamAllow
	}
	for i := range overlay.RTMRAllow {
		if overlay.HasRTMRPolicy(i) {
			base.RTMRAllow[i] = overlay.RTMRAllow[i]
		}
	}
	if overlay.Compose != nil {
		base.Compose = overlay.Compose
	}
	return base
}

// tdxMeasurementBytes is the expected size (in bytes) of TDX measurement
// values (MRTD, MRSEAM, RTMR0–3): 48 bytes = 384 bits (SHA-384).
const tdxMeasurementBytes = 48

func normalizeAllowlist(values []string, field string) (map[string]struct{}, error) {
	return normalizeHexAllowlist(values, field, tdxMeasurementBytes)
}

func normalizeHexAllowlist(values []string, field string, size int) (map[string]struct{}, error) {
	if values == nil {
		return map[string]struct{}{}, nil // field absent from TOML — no policy
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("%s is set but empty; remove the key to disable policy, or add at least one hex value", field)
	}
	norm := make(map[string]struct{}, len(values))
	for _, v := range values {
		s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "0x")
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%s contains invalid hex %q: %w", field, v, err)
		}
		if len(b) != size {
			return nil, fmt.Errorf("%s entry %q decodes to %d bytes, want %d", field, v, len(b), size)
		}
		norm[s] = struct{}{}
	}
	return norm, nil
}

// resolveProvider builds a Provider from a ProviderConfig, resolving the API
// key from the env var if APIKeyEnv is set and filling omitted BaseURL/E2EE
// fields from knownProviderDefaults for known providers.
func resolveProvider(name string, pc *ProviderConfig) *Provider {
	apiKey := pc.APIKey
	if pc.APIKeyEnv != "" {
		if v := os.Getenv(pc.APIKeyEnv); v != "" {
			apiKey = v
		}
	}

	d, known := knownProviderDefaults[name]
	baseURL := pc.BaseURL
	if known && baseURL == "" {
		baseURL = d.baseURL
	}
	var e2ee bool
	if pc.E2EE != nil {
		e2ee = *pc.E2EE
	} else if known {
		e2ee = d.e2ee
	}

	return &Provider{
		Routes:       pc.Routes,
		NearV4Models: pc.NearV4Models,
		Name:         name,
		BaseURL:      baseURL,
		APIKey:       apiKey,
		E2EE:         e2ee,
	}
}

// Startup and UpdateConfig use the same defaults for new providers.
// The disabled tinfoil_v3_direct provider has no entry.
var knownProviderDefaults = map[string]struct {
	baseURL       string
	keyEnvVar     string
	veniceRoutes  bool
	nearV4        bool
	nearOrigin    bool
	originOnlyURL bool
	pathPrefixURL bool
	e2ee          bool
}{
	"venice":     {baseURL: "https://api.venice.ai", keyEnvVar: "VENICE_API_KEY", e2ee: true, veniceRoutes: true},
	"neardirect": {baseURL: "https://completions.near.ai", keyEnvVar: "NEARAI_API_KEY", e2ee: true, nearOrigin: true},
	"nearcloud":  {baseURL: "https://cloud-api.near.ai", keyEnvVar: "NEARAI_API_KEY", e2ee: true, nearV4: true},
	// NanoGPT does not forward E2EE v2 (observed 2026-10-30), and E2EE v2
	// cannot encrypt to a dstack-format model, so E2EE on would serve no
	// NanoGPT model. Without E2EE the request goes in plaintext over TLS to
	// NanoGPT's servers. SEE: docs/providers/nanogpt/nanogpt_support.md.
	"nanogpt": {baseURL: "https://nano-gpt.com/api", keyEnvVar: "NANOGPT_API_KEY", pathPrefixURL: true},
	// tee.redpill.ai is a TEE-only domain of the private-ai-gateway: the
	// gateway routes its requests only to verified TEE upstreams.
	"phalacloud":       {baseURL: "https://tee.redpill.ai", keyEnvVar: "PHALA_API_KEY", e2ee: true, originOnlyURL: true},
	"chutes":           {baseURL: "https://api.chutes.ai", keyEnvVar: "CHUTES_API_KEY", e2ee: true, originOnlyURL: true},
	"tinfoil_v3_cloud": {baseURL: "https://inference.tinfoil.sh", keyEnvVar: "TINFOIL_API_KEY", e2ee: true},
}

// applyEnvOverrides applies environment variable overrides to cfg.
// TEEP_LISTEN_ADDR overrides the listen address.
// TEEP_MAX_CONNS overrides the maximum concurrent connections.
// Each configured provider key variable overrides the corresponding API key.
func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("TEEP_LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("TEEP_MAX_CONNS"); v != "" {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil:
			slog.Warn("TEEP_MAX_CONNS is not a valid integer; ignoring override",
				"value", v, "keeping", cfg.MaxConns)
		case n <= 0:
			slog.Warn("TEEP_MAX_CONNS must be a positive integer; ignoring override",
				"value", n, "keeping", cfg.MaxConns)
		case n > MaxConnections:
			slog.Warn("TEEP_MAX_CONNS exceeds maximum; clamping", "value", n, "max", MaxConnections)
			cfg.MaxConns = MaxConnections
			cfg.maxConnsDefined = true
			warnIfMaxConnsExceedsHeadroom("TEEP_MAX_CONNS", cfg.MaxConns)
		default:
			warnIfMaxConnsExceedsHeadroom("TEEP_MAX_CONNS", n)
			cfg.MaxConns = n
			cfg.maxConnsDefined = true
		}
	}

	for name, d := range knownProviderDefaults {
		applyAPIKeyEnv(cfg, name, d.keyEnvVar, d.baseURL, d.e2ee)
	}
}

// applyAPIKeyEnv sets or updates the API key for the named provider from the
// given environment variable. If the provider does not yet exist in cfg and the
// env var is set, a minimal provider entry is created with the given base URL
// and E2EE setting.
func applyAPIKeyEnv(cfg *Config, name, envVar, defaultBaseURL string, defaultE2EE bool) {
	key := os.Getenv(envVar)
	if key == "" {
		return
	}

	p, ok := cfg.Providers[name]
	if !ok {
		p = &Provider{
			Name:    name,
			BaseURL: defaultBaseURL,
			E2EE:    defaultE2EE,
		}
		cfg.Providers[name] = p
	}
	p.APIKey = key
}

// checkFilePermissions returns an error if the file at path is group- or
// world-readable (permission bits 0o044 set).
func checkFilePermissions(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %q: %w", path, err)
	}
	mode := info.Mode().Perm()
	if mode&0o066 != 0 {
		return fmt.Errorf("%q has insecure permissions %04o (group- or world-readable/writable); restrict to 0600", path, mode)
	}
	return nil
}

// IsLoopbackAddr reports whether addr parses as host:port with a loopback IP
// literal (such as 127.0.0.1:8337 or [::1]:8337).
func IsLoopbackAddr(addr string) (bool, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false, err
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback(), nil
}

// RedactKey returns a redacted representation of an API key safe for logging.
// It shows the first four characters followed by "****". If the key is shorter
// than four characters it is fully replaced with "****".
func RedactKey(key string) string {
	if len(key) <= 4 {
		return "****"
	}
	return key[:4] + "****"
}

// MaxLogMetadataTokenBytes caps printable non-space ASCII metadata tokens
// (URL paths, unrouted model names, and non-standard response header names)
// logged or reported for operator diagnostics.
const MaxLogMetadataTokenBytes = 128

// IsBoundedLogMetadataToken reports whether s is a non-empty printable
// non-space ASCII token within MaxLogMetadataTokenBytes, so prose, control
// characters, and oversized values are omitted or logged by byte length only.
func IsBoundedLogMetadataToken(s string) bool {
	if s == "" || len(s) > MaxLogMetadataTokenBytes {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// RetryTransport retries requests on 5xx responses and network errors. For
// requests with a body it requires req.GetBody to be set so the body can be
// reset between attempts (http.NewRequestWithContext sets GetBody automatically
// when passed a *bytes.Reader). If a retry is needed and GetBody is nil for a
// request with a body, the last error is returned immediately rather than
// sending an empty body. GET requests have no body and are always retried
// unconditionally.
//
// Base must be non-nil.
//
// All attestation endpoints retried by this transport are effectively
// idempotent reads. Do not use for POST endpoints with side effects (nonce
// consumption, billing) without explicit consideration.
type RetryTransport struct {
	Base        http.RoundTripper
	MaxAttempts int           // 0 → default 3
	MaxDelay    time.Duration // 0 → default 4s
}

// RoundTrip executes the request, retrying on 5xx and network errors.
func (t *RetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	maxAttempts := t.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	maxDelay := t.MaxDelay
	if maxDelay <= 0 {
		maxDelay = 4 * time.Second
	}
	hasBody := req.Body != nil && req.Body != http.NoBody
	var lastErr error
	for attempt := range maxAttempts {
		if attempt > 0 {
			if hasBody && req.GetBody == nil {
				// Body was consumed on the first attempt and cannot be reset.
				return nil, lastErr
			}
			exp := min(attempt-1, 30) // cap to avoid int64 overflow; 2^30s >> any realistic maxDelay
			timer := time.NewTimer(min(time.Duration(1<<exp)*time.Second, maxDelay))
			select {
			case <-req.Context().Done():
				timer.Stop()
				return nil, req.Context().Err()
			case <-timer.C:
			}
			slog.WarnContext(req.Context(), "retrying after error",
				"host", req.URL.Host, "path", req.URL.Path, "attempt", attempt+1, "err", lastErr)
			if req.GetBody != nil {
				body, err := req.GetBody()
				if err != nil {
					return nil, err
				}
				req.Body = body
			}
		}
		resp, err := t.Base.RoundTrip(req)
		if err != nil {
			if errors.Is(err, tlsct.ErrConnectionCapacity) {
				return nil, err
			}
			lastErr = err
			continue
		}
		if resp.StatusCode >= 500 {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, req.URL.Host)
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

// NewAttestationClient returns an *http.Client with a 30-second timeout and
// tuned transport, suitable for fetching attestation data from TEE provider
// endpoints. The default MaxIdleConnsPerHost (2) is too low for providers
// that serve multiple models from the same host. In offline mode, CT stays
// enforced using the embedded CT log list without downloading over the network.
//
// AMD KDS (kdsintf.amd.com) only supports TLS 1.2, so a TLS 1.2 fallback
// transport routes KDS requests to a separate base while everything else
// uses TLS 1.3 + CT.
func NewAttestationClient(offline bool) *http.Client {
	return NewAttestationClientFactory(offline, tlsct.NewSocketBudget(tlsct.MaxConnectionsPerHost), nil).NewClient()
}

// CloseIdleConnections forwards transport cleanup through this wrapper.
func (t *RetryTransport) CloseIdleConnections() {
	if closer, ok := t.Base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// Validate checks static per-provider configuration invariants (routes, NEAR v4
// selection, NEAR origin syntax, and origin-only base URLs) using capability
// flags from knownProviderDefaults.
func (p *Provider) Validate() error {
	if p == nil {
		return errors.New("provider configuration is nil")
	}
	d := knownProviderDefaults[p.Name]
	if p.NearV4Models != nil {
		if _, err := p.NearV4Selection(); err != nil {
			return err
		}
	}
	if d.veniceRoutes {
		compiled, err := CompileVeniceRoutes(p.BaseURL, p.Routes)
		if err != nil {
			return fmt.Errorf("providers.%s.routes: %w", p.Name, err)
		}
		if !p.E2EE {
			if err := compiled.CheckEncryption(); err != nil {
				return err
			}
		}
	} else if p.Routes != nil {
		return fmt.Errorf("providers.%s.routes: only Venice accepts routes", p.Name)
	}
	if d.nearOrigin {
		if _, err := nearroute.ParseOrigin(p.BaseURL); err != nil {
			return fmt.Errorf("%s configured origin: %w", p.Name, err)
		}
	}
	if d.originOnlyURL {
		u, err := url.Parse(p.BaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("%s base_url is invalid: must be an https origin URL", p.Name)
		}
		if path := strings.TrimSuffix(u.EscapedPath(), "/"); path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(p.BaseURL, "#") || u.User != nil {
			base := *u
			base.User = nil
			base.Path = ""
			base.RawPath = ""
			base.RawQuery = ""
			base.ForceQuery = false
			base.Fragment = ""
			return fmt.Errorf("%s base_url must not include a path suffix, query, fragment, or userinfo; use %q", p.Name, base.String())
		}
	}
	if d.pathPrefixURL {
		if err := validatePathPrefixURL(p.Name, p.BaseURL); err != nil {
			return err
		}
	}
	return nil
}

func validatePathPrefixURL(name, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("%s base_url is invalid: must be an https URL", name)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || strings.ContainsAny(rawURL, "?#") {
		return fmt.Errorf("%s base_url must not include userinfo, query, or fragment", name)
	}
	if _, err := tlsct.HTTPSOriginAuthority("https://" + u.Host); err != nil {
		return fmt.Errorf("%s base_url authority is invalid: %w", name, err)
	}
	if u.RawPath != "" || strings.Contains(rawURL, "%") {
		return fmt.Errorf("%s base_url must use a clean unescaped path", name)
	}
	trimmed := strings.TrimSuffix(u.Path, "/")
	if trimmed != "" {
		if strings.HasSuffix(trimmed, "/") || stdpath.Clean(trimmed) != trimmed {
			return fmt.Errorf("%s base_url must use a clean path without dot or empty segments", name)
		}
		for i := range len(trimmed) {
			if trimmed[i] < 0x21 || trimmed[i] > 0x7e {
				return fmt.Errorf("%s base_url contains invalid path characters", name)
			}
		}
	}
	return nil
}

// NearV4Selection validates and copies the exact upstream chat IDs.
func (p *Provider) NearV4Selection() (func(string) bool, error) {
	if !knownProviderDefaults[p.Name].nearV4 || !p.E2EE || len(p.NearV4Models) == 0 {
		return nil, errors.New("near_v4_models requires encrypted NEAR Cloud and at least one chat model")
	}
	models := make(map[string]bool, len(p.NearV4Models))
	for _, model := range p.NearV4Models {
		_, nonchat := nearroute.UnprobedKind(model)
		if nonchat || nearroute.ValidateModel(model) != nil || strings.TrimSpace(model) != model || strings.ContainsAny(model, ":*") || models[model] {
			return nil, errors.New("near_v4_models requires distinct upstream chat model IDs")
		}
		models[model] = true
	}
	return func(model string) bool { return models[model] }, nil
}
