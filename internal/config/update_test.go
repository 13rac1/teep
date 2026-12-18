package config

import (
	"bytes"
	"crypto/subtle"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestUpdateConfigNewFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")

	obs := ObservedMeasurements{
		MRSeam: strings.Repeat("ab", 48),
		MRTD:   strings.Repeat("cd", 48),
		RTMR0:  strings.Repeat("ef", 48),
	}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig error: %v", err)
	}
	if cfg := loadUpdatedConfig(t, path); cfg.maxConnsDefined {
		t.Error("new configuration overrides the default connection limit")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}

	// Parse back and verify.
	var f tomlFile
	if _, err := toml.Decode(string(data), &f); err != nil {
		t.Fatalf("parse output: %v", err)
	}
	prov, ok := f.Providers["venice"]
	if !ok {
		t.Fatal("missing providers.venice")
	}
	if len(prov.Policy.MRSEAMAllow) != 1 || prov.Policy.MRSEAMAllow[0] != obs.MRSeam {
		t.Errorf("mrseam_allow = %v, want [%s]", prov.Policy.MRSEAMAllow, obs.MRSeam)
	}
	if len(prov.Policy.MRTDAllow) != 1 || prov.Policy.MRTDAllow[0] != obs.MRTD {
		t.Errorf("mrtd_allow = %v, want [%s]", prov.Policy.MRTDAllow, obs.MRTD)
	}
	if len(prov.Policy.RTMR0Allow) != 1 || prov.Policy.RTMR0Allow[0] != obs.RTMR0 {
		t.Errorf("rtmr0_allow = %v, want [%s]", prov.Policy.RTMR0Allow, obs.RTMR0)
	}

	// No backup for new file.
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Error("backup should not exist for new file")
	}

	// File permissions.
	info, _ := os.Stat(path)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file permissions = %o, want 600", perm)
	}
}

func TestUpdateConfigNewProviderDefaults(t *testing.T) {
	clearProviderEnv(t)
	unsetenv(t, "TEEP_CONFIG")
	unsetenv(t, "TEEP_API_KEY")
	unsetenv(t, "TEEP_ALLOWED_HOSTS")
	providers := []struct{ name, keyEnv string }{
		{"venice", "VENICE_API_KEY"},
		{"neardirect", "NEARAI_API_KEY"},
		{"nearcloud", "NEARAI_API_KEY"},
		{"nanogpt", "NANOGPT_API_KEY"},
		{"phalacloud", "PHALA_API_KEY"},
		{"chutes", "CHUTES_API_KEY"},
		{"tinfoil_v3_cloud", "TINFOIL_API_KEY"},
	}
	for _, provider := range providers {
		t.Setenv(provider.keyEnv, "test-provider-key")
	}
	startup, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(startup.Providers) != len(providers) {
		t.Fatalf("unexpected number of providers at startup: %d", len(startup.Providers))
	}
	path := filepath.Join(t.TempDir(), "teep.toml")
	for _, provider := range providers {
		if err := UpdateConfig(path, provider.name, &ObservedMeasurements{MRTD: strings.Repeat("cd", 48)}); err != nil {
			t.Fatal(err)
		}
	}
	var file tomlFile
	meta, err := toml.DecodeFile(path, &file)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEEP_CONFIG", path)
	reloaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range providers {
		name := provider.name
		raw, ok := file.Providers[name]
		if !ok || raw.APIKeyEnv != provider.keyEnv || meta.IsDefined("providers", name, "api_key") {
			t.Errorf("%s: expected only the provider key reference", name)
		}
		want, got := startup.Providers[name], reloaded.Providers[name]
		if want == nil || got == nil || got.BaseURL == "" || got.BaseURL != want.BaseURL || got.E2EE != want.E2EE {
			t.Errorf("%s: generated provider does not match startup URL and E2EE defaults", name)
		}
	}
}

func TestUpdateConfigDedup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")

	val := strings.Repeat("ab", 48)
	obs := ObservedMeasurements{MRSeam: val}

	// Write twice with the same value.
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("first UpdateConfig: %v", err)
	}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("second UpdateConfig: %v", err)
	}

	data, _ := os.ReadFile(path)
	var f tomlFile
	toml.Decode(string(data), &f)
	if len(f.Providers["venice"].Policy.MRSEAMAllow) != 1 {
		t.Errorf("duplicate was not deduplicated: %v", f.Providers["venice"].Policy.MRSEAMAllow)
	}
}

func TestUpdateConfigBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	original := []byte("# original config\n[policy]\n")
	os.WriteFile(path, original, 0o600)

	obs := ObservedMeasurements{MRSeam: strings.Repeat("ab", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	if !bytes.Equal(backup, original) {
		t.Error("backup content does not match original")
	}
}

func TestUpdateConfigPreservesExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	existing := `[providers.venice]
api_key = "test-key"
base_url = "https://api.venice.ai"
`
	os.WriteFile(path, []byte(existing), 0o600)

	obs := ObservedMeasurements{MRTD: strings.Repeat("cd", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if cfg := loadUpdatedConfig(t, path); cfg.maxConnsDefined {
		t.Error("update added a connection limit")
	}

	data, _ := os.ReadFile(path)
	var f tomlFile
	toml.Decode(string(data), &f)
	prov := f.Providers["venice"]
	if prov.APIKey != "test-key" {
		t.Errorf("api_key lost: got %q", prov.APIKey)
	}
	if prov.BaseURL != "https://api.venice.ai" {
		t.Errorf("base_url lost: got %q", prov.BaseURL)
	}
	if len(prov.Policy.MRTDAllow) != 1 {
		t.Errorf("mrtd_allow not added: %v", prov.Policy.MRTDAllow)
	}
}

func TestUpdateConfigPreservesProviderWithoutBaseURL(t *testing.T) {
	path := writeConfigFile(t, `[providers.nearcloud]
api_key_env = "CUSTOM_NEAR_KEY"
e2ee = false
`, 0o600)
	if err := UpdateConfig(path, "nearcloud", &ObservedMeasurements{MRTD: strings.Repeat("cd", 48)}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CUSTOM_NEAR_KEY", "custom-test-key")
	cfg := loadUpdatedConfig(t, path)
	prov := cfg.Providers["nearcloud"]
	if prov == nil || subtle.ConstantTimeCompare([]byte(prov.APIKey), []byte("custom-test-key")) != 1 {
		t.Fatal("update changed the provider key reference")
	}
	if prov.E2EE {
		t.Error("update overwrote explicit e2ee = false")
	}
	if prov.BaseURL != knownProviderDefaults["nearcloud"].baseURL {
		t.Errorf("BaseURL = %q, want default %q", prov.BaseURL, knownProviderDefaults["nearcloud"].baseURL)
	}
	if !cfg.ProviderPolicies["nearcloud"].HasMRTDPolicy() {
		t.Error("update did not add the observed measurement")
	}
}

func TestLoadAndUpdatePolicyOnlyProviderDefaults(t *testing.T) {
	path := writeConfigFile(t, `[providers.venice.policy]
mrtd_allow = ["`+strings.Repeat("ab", 48)+`"]
`, 0o600)

	// Load fills omitted base_url and e2ee defaults for known providers instead
	// of silently disabling E2EE.
	cfg := loadUpdatedConfig(t, path)
	prov := cfg.Providers["venice"]
	if prov == nil {
		t.Fatal("venice missing after Load")
	}
	if prov.BaseURL != knownProviderDefaults["venice"].baseURL || !prov.E2EE {
		t.Errorf("Load policy-only venice: BaseURL=%q E2EE=%v, want default URL and E2EE=true", prov.BaseURL, prov.E2EE)
	}

	// UpdateConfig also fills omitted fields on existing partial provider entries.
	if err := UpdateConfig(path, "venice", &ObservedMeasurements{MRSeam: strings.Repeat("cd", 48)}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read updated config: %v", err)
	}
	var raw tomlFile
	if _, err := toml.Decode(string(data), &raw); err != nil {
		t.Fatalf("decode updated config: %v", err)
	}
	rawVenice := raw.Providers["venice"]
	if rawVenice.APIKeyEnv != "VENICE_API_KEY" || rawVenice.APIKey != "" {
		t.Errorf("updated venice key fields: api_key_env=%q api_key=%q, want VENICE_API_KEY and empty api_key", rawVenice.APIKeyEnv, rawVenice.APIKey)
	}
	reloaded := loadUpdatedConfig(t, path)
	prov = reloaded.Providers["venice"]
	if prov == nil || prov.BaseURL != knownProviderDefaults["venice"].baseURL || !prov.E2EE {
		t.Fatalf("reloaded policy-only venice: %+v, want default URL and E2EE=true", prov)
	}
	if !reloaded.ProviderPolicies["venice"].HasMRSeamPolicy() || !reloaded.ProviderPolicies["venice"].HasMRTDPolicy() {
		t.Error("reloaded venice policy missing expected measurements")
	}
}

func TestUpdateConfigRejectsMalformedObservedBeforeBackup(t *testing.T) {
	original := `[providers.venice]
base_url = "https://api.venice.ai"
api_key_env = "VENICE_API_KEY"
e2ee = true
`
	path := writeConfigFile(t, original, 0o600)

	err := UpdateConfig(path, "venice", &ObservedMeasurements{MRTD: "not-valid-hex"})
	if err == nil {
		t.Fatal("UpdateConfig succeeded with malformed observed MRTD, want error")
	}
	if _, statErr := os.Stat(path + ".bak"); !os.IsNotExist(statErr) {
		t.Errorf("backup file %s.bak should not be created on validation failure", path)
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read config: %v", readErr)
	}
	if string(got) != original {
		t.Errorf("destination file was modified on validation failure")
	}
}

func TestUpdateConfigPreservesGatewayComposeHashAllow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "teep.toml")
	hash := strings.Repeat("ab", 32)
	os.WriteFile(path, []byte(`[providers.phalacloud.policy]
gateway_compose_hash_allow = ["`+hash+`"]
gateway_compose_template_allow = ["`+hash+`"]
gateway_launcher_digest_allow = ["`+hash+`"]
gateway_min_commit = "`+strings.Repeat("e", 40)+`"
`), 0o600)

	obs := ObservedMeasurements{GatewayMRTD: strings.Repeat("cd", 48)}
	if err := UpdateConfig(path, "phalacloud", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	data, _ := os.ReadFile(path)
	var f tomlFile
	toml.Decode(string(data), &f)
	if got := f.Providers["phalacloud"].Policy.GatewayComposeHashAllow; len(got) != 1 || got[0] != hash {
		t.Errorf("gateway_compose_hash_allow lost: %v", got)
	}
	p := f.Providers["phalacloud"].Policy
	if len(p.GatewayComposeTemplateAllow) != 1 || len(p.GatewayLauncherDigestAllow) != 1 || p.GatewayMinCommit != strings.Repeat("e", 40) {
		t.Errorf("gateway compose rule lost: %v %v %q", p.GatewayComposeTemplateAllow, p.GatewayLauncherDigestAllow, p.GatewayMinCommit)
	}
}

func TestUpdateConfigMultipleProviders(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")

	val1 := strings.Repeat("aa", 48)
	val2 := strings.Repeat("bb", 48)

	if err := UpdateConfig(path, "venice", &ObservedMeasurements{MRSeam: val1}); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := UpdateConfig(path, "nanogpt", &ObservedMeasurements{MRSeam: val2}); err != nil {
		t.Fatalf("second: %v", err)
	}

	data, _ := os.ReadFile(path)
	var f tomlFile
	toml.Decode(string(data), &f)
	if len(f.Providers) != 2 {
		t.Errorf("expected 2 providers, got %d", len(f.Providers))
	}
	if f.Providers["venice"].Policy.MRSEAMAllow[0] != val1 {
		t.Error("venice mrseam lost")
	}
	if f.Providers["nanogpt"].Policy.MRSEAMAllow[0] != val2 {
		t.Error("nanogpt mrseam lost")
	}
}

func TestUpdateConfigOmitsRTMR3(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")

	val := strings.Repeat("ab", 48)
	obs := ObservedMeasurements{
		RTMR2:        val,
		RTMR3:        val,
		GatewayRTMR2: val,
		GatewayRTMR3: val,
	}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	data, _ := os.ReadFile(path)
	var f tomlFile
	toml.Decode(string(data), &f)
	prov := f.Providers["venice"]
	if len(prov.Policy.RTMR2Allow) != 1 {
		t.Errorf("rtmr2_allow should have 1 entry, got %d", len(prov.Policy.RTMR2Allow))
	}
	if len(prov.Policy.RTMR3Allow) != 0 {
		t.Error("rtmr3_allow should be empty (RTMR3 is omitted by design)")
	}
	if len(prov.Policy.GatewayRTMR2Allow) != 1 {
		t.Errorf("gateway_rtmr2_allow should have 1 entry, got %d", len(prov.Policy.GatewayRTMR2Allow))
	}
	if len(prov.Policy.GatewayRTMR3Allow) != 0 {
		t.Error("gateway_rtmr3_allow should be empty (gateway RTMR3 is omitted by design)")
	}
}

func loadUpdatedConfig(t *testing.T, path string) *Config {
	t.Helper()
	clearProviderEnv(t)
	unsetenv(t, "TEEP_MAX_CONNS")
	unsetenv(t, "TEEP_API_KEY")
	unsetenv(t, "TEEP_ALLOWED_HOSTS")
	t.Setenv("TEEP_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("load updated configuration: %v", err)
	}
	return cfg
}

func TestUpdateConfigPreservesEmptyAllowFail(t *testing.T) {
	for _, tc := range []struct {
		name, settings string
	}{
		{"root", "allow_fail = []"},
		{"policy", "[policy]\nallow_fail = []"},
		{"provider", "allow_fail = [\"tee_boot_config\"]\n[providers.venice]\nbase_url = \"https://api.venice.ai\"\nallow_fail = []"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfigFile(t, "max_conns = 100\n"+tc.settings, 0o600)
			if err := UpdateConfig(path, "venice", &ObservedMeasurements{}); err != nil {
				t.Fatal(err)
			}
			cfg := loadUpdatedConfig(t, path)
			if got := MergedAllowFail("venice", "", cfg, false); len(got) != 0 {
				t.Errorf("updated configuration allows %v to fail, want all factors enforced", got)
			}
		})
	}
}

func TestUpdateConfigPreservesTopLevelAllowFail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	existing := `allow_fail = ["tee_quote_present", "tee_boot_config"]

[providers.venice]
base_url = "https://api.venice.ai"
`
	os.WriteFile(path, []byte(existing), 0o600)

	obs := ObservedMeasurements{MRSeam: strings.Repeat("ab", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	data, _ := os.ReadFile(path)
	var f tomlFile
	toml.Decode(string(data), &f)
	if len(f.AllowFail) != 2 {
		t.Fatalf("top-level allow_fail lost: got %v", f.AllowFail)
	}
	if f.AllowFail[0] != "tee_quote_present" || f.AllowFail[1] != "tee_boot_config" {
		t.Errorf("top-level allow_fail changed: got %v", f.AllowFail)
	}
}

func TestUpdateConfigPreservesTopLevelMaxConns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	existing := `max_conns = 4321

[providers.venice]
base_url = "https://api.venice.ai"
`
	os.WriteFile(path, []byte(existing), 0o600)

	obs := ObservedMeasurements{MRSeam: strings.Repeat("ab", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	if cfg := loadUpdatedConfig(t, path); !cfg.maxConnsDefined || cfg.MaxConns != 4321 {
		t.Fatalf("updated max_conns = %d, want 4321", cfg.MaxConns)
	}
}

func TestUpdateConfigPreservesLocalAccessFields(t *testing.T) {
	unsetenv(t, "MY_LOCAL_KEY")
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	existing := `api_key_env = "MY_LOCAL_KEY"
allowed_hosts = ["localhost:8337", "teep.internal"]

[providers.venice]
base_url = "https://api.venice.ai"
`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	obs := ObservedMeasurements{MRSeam: strings.Repeat("ab", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	// The destination may refer to a variable that only the server sets.
	t.Setenv("MY_LOCAL_KEY", "test-local")
	f := loadUpdatedConfig(t, path)
	if subtle.ConstantTimeCompare([]byte(f.APIKey), []byte("test-local")) != 1 {
		t.Error("updated configuration did not resolve the local key")
	}
	if len(f.AllowedHosts) != 2 || f.AllowedHosts[0] != "localhost:8337" || f.AllowedHosts[1] != "teep.internal" {
		t.Errorf("allowed_hosts lost/changed: got %v", f.AllowedHosts)
	}
}

func TestUpdateConfigPreservesTopLevelAPIKeyAndMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	existing := `api_key = "local-secret-value"

[providers.venice]
base_url = "https://api.venice.ai"
`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	obs := ObservedMeasurements{MRSeam: strings.Repeat("ab", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat updated config: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("updated config mode = %04o, want 0600", mode)
	}

	cfg := loadUpdatedConfig(t, path)
	if subtle.ConstantTimeCompare([]byte(cfg.APIKey), []byte("local-secret-value")) != 1 {
		t.Error("updated configuration lost the local key")
	}
}

func TestUpdateConfigPreservesPerProviderAllowFail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "teep.toml")
	existing := `[providers.venice]
base_url = "https://api.venice.ai"
allow_fail = ["cpu_gpu_chain", "measured_model_weights"]
`
	os.WriteFile(path, []byte(existing), 0o600)

	obs := ObservedMeasurements{MRTD: strings.Repeat("cd", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	data, _ := os.ReadFile(path)
	var f tomlFile
	toml.Decode(string(data), &f)
	prov := f.Providers["venice"]
	if len(prov.AllowFail) != 2 {
		t.Fatalf("per-provider allow_fail lost: got %v", prov.AllowFail)
	}
	if prov.AllowFail[0] != "cpu_gpu_chain" || prov.AllowFail[1] != "measured_model_weights" {
		t.Errorf("per-provider allow_fail changed: got %v", prov.AllowFail)
	}
}

func TestUpdateConfigCreatesParentDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "subdir", "teep.toml")

	obs := ObservedMeasurements{MRSeam: strings.Repeat("ab", 48)}
	if err := UpdateConfig(path, "venice", &obs); err != nil {
		t.Fatalf("UpdateConfig error: %v", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config file not created: %v", err)
	}

	// Verify parent directory permissions.
	info, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("parent dir stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("parent dir permissions = %o, want 700", perm)
	}
}

// TestUpdateConfigEmptyPath verifies that UpdateConfig with empty path writes
// TOML to stdout (used by the --dry-run / no-file workflow).
func TestUpdateConfigEmptyPath(t *testing.T) {
	// Capture stdout so the TOML output doesn't pollute test logs.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := os.Stdout
	os.Stdout = w

	obs := ObservedMeasurements{MRSeam: strings.Repeat("ab", 48)}
	updateErr := UpdateConfig("", "venice", &obs)

	w.Close()
	os.Stdout = orig

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	r.Close()

	t.Logf("UpdateConfig(empty path) error: %v", updateErr)
	t.Logf("stdout: %s", buf.String())
	if updateErr != nil {
		t.Errorf("UpdateConfig with empty path returned error: %v", updateErr)
	}
	if !strings.Contains(buf.String(), "mrseam_allow") {
		t.Error("expected TOML output to contain mrseam_allow")
	}
}
