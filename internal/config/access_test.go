package config

import (
	"crypto/subtle"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNormalizeHost_Valid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"localhost", "localhost"},
		{"LOCALHOST", "localhost"},
		{"LocalHost:8337", "localhost:8337"},
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.1:8337", "127.0.0.1:8337"},
		{"teep.example.com", "teep.example.com"},
		{"TEEP.Example.COM:443", "teep.example.com:443"},
		{"[::1]", "[::1]"},
		{"[::1]:8337", "[::1]:8337"},
		{"[0:0:0:0:0:0:0:1]:8337", "[::1]:8337"},
		{"[2001:DB8::1]", "[2001:db8::1]"},
		{"a-b.c1.internal:1", "a-b.c1.internal:1"},
		{"example.com:65535", "example.com:65535"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			got, err := NormalizeHost(tc.in)
			if err != nil {
				t.Fatalf("NormalizeHost(%q): unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("NormalizeHost(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizeHost_Invalid(t *testing.T) {
	t.Parallel()
	cases := []string{
		"",
		" ",
		" localhost",
		"localhost ",
		"local host",
		"localhost\r\n",
		"http://localhost:8337",
		"localhost/path",
		"localhost?q=1",
		"localhost#frag",
		"user@localhost",
		`localhost\foo`,
		"*.example.com",
		"localhost:",
		":8337",
		"localhost:0",
		"localhost:08337",
		"localhost:65536",
		"localhost:abc",
		"localhost:-1",
		"::1",
		"[::1",
		"::1]",
		"[127.0.0.1]",
		"[fe80::1%eth0]",
		"[::1]:",
		"[::1]:0",
		"[::1]:08337",
		"[::1]foo",
		".example.com",
		"example.com.",
		"a..b",
		"-bad.example.com",
		"bad-.example.com",
		"exämple.com",
		"host_name.internal",
		"1.2.3",
		"999.1.1.1",
		"127.0.0.01",
		"12345",
	}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			if got, err := NormalizeHost(in); err == nil {
				t.Errorf("NormalizeHost(%q) succeeded with %q, want error", in, got)
			}
		})
	}
}

func TestValidateAPIKey(t *testing.T) {
	t.Parallel()
	if err := ValidateAPIKey("sk-local-secret-123!", "api_key"); err != nil {
		t.Fatal("valid key rejected")
	}
	badKeys := []string{
		"",
		" ",
		" supersecret",
		"supersecret ",
		"super secret",
		"super\tsecret",
		"super\nsecret",
		"super\rsecret",
		"supersecret-\xc3\xa9",
	}
	for i, k := range badKeys {
		err := ValidateAPIKey(k, "api_key")
		if err == nil {
			t.Errorf("case %d: invalid key accepted", i)
			continue
		}
		if strings.Contains(err.Error(), "supersecret") {
			t.Errorf("case %d: error included the key", i)
		}
	}
}

func TestLoadLocalAccess_TOMLAndEnv(t *testing.T) {
	clearAccessEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("TEEP_CONFIG", "")
		unsetenv(t, "TEEP_API_KEY")
		unsetenv(t, "TEEP_ALLOWED_HOSTS")
	}

	t.Run("toml api_key and allowed_hosts", func(t *testing.T) {
		clearAccessEnv(t)
		p := writeTempConfig(t, `
api_key = "local-secret"
allowed_hosts = ["LOCALHOST:8337", "teep.internal", "localhost:8337", "[0:0:0:0:0:0:0:1]:8337"]
`)
		t.Setenv("TEEP_CONFIG", p)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if subtle.ConstantTimeCompare([]byte(cfg.APIKey), []byte("local-secret")) != 1 {
			t.Error("unexpected local API key")
		}
		wantHosts := []string{"localhost:8337", "teep.internal", "[::1]:8337"}
		if !slices.Equal(cfg.AllowedHosts, wantHosts) {
			t.Errorf("AllowedHosts = %v, want %v", cfg.AllowedHosts, wantHosts)
		}
	})

	t.Run("toml api_key_env resolved", func(t *testing.T) {
		clearAccessEnv(t)
		t.Setenv("MY_LOCAL_KEY", "from-custom-env")
		p := writeTempConfig(t, `api_key_env = "MY_LOCAL_KEY"`)
		t.Setenv("TEEP_CONFIG", p)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if subtle.ConstantTimeCompare([]byte(cfg.APIKey), []byte("from-custom-env")) != 1 {
			t.Error("unexpected local API key")
		}
	})

	t.Run("TEEP_API_KEY overrides unset api_key_env", func(t *testing.T) {
		clearAccessEnv(t)
		unsetenv(t, "UNSET_LOCAL_KEY_VAR")
		t.Setenv("TEEP_API_KEY", "env-override-key")
		p := writeTempConfig(t, `api_key_env = "UNSET_LOCAL_KEY_VAR"`)
		t.Setenv("TEEP_CONFIG", p)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if subtle.ConstantTimeCompare([]byte(cfg.APIKey), []byte("env-override-key")) != 1 {
			t.Error("unexpected local API key")
		}
	})

	t.Run("unset api_key_env fails closed", func(t *testing.T) {
		clearAccessEnv(t)
		unsetenv(t, "UNSET_LOCAL_KEY_VAR")
		p := writeTempConfig(t, `api_key_env = "UNSET_LOCAL_KEY_VAR"`)
		t.Setenv("TEEP_CONFIG", p)
		if _, err := Load(); err == nil {
			t.Fatal("expected error when api_key_env is unset")
		}
	})

	t.Run("api_key and api_key_env mutually exclusive", func(t *testing.T) {
		clearAccessEnv(t)
		p := writeTempConfig(t, "api_key = \"a\"\napi_key_env = \"B\"\n")
		t.Setenv("TEEP_CONFIG", p)
		if _, err := Load(); err == nil {
			t.Fatal("expected error when both api_key and api_key_env are set")
		}
	})

	t.Run("empty TEEP_API_KEY fails closed", func(t *testing.T) {
		clearAccessEnv(t)
		t.Setenv("TEEP_API_KEY", "")
		if _, err := Load(); err == nil {
			t.Fatal("expected error when TEEP_API_KEY is set to empty string")
		}
	})

	t.Run("empty toml allowed_hosts fails closed", func(t *testing.T) {
		clearAccessEnv(t)
		p := writeTempConfig(t, `allowed_hosts = []`)
		t.Setenv("TEEP_CONFIG", p)
		if _, err := Load(); err == nil {
			t.Fatal("expected error when allowed_hosts is empty")
		}
	})

	t.Run("TEEP_ALLOWED_HOSTS overrides toml", func(t *testing.T) {
		clearAccessEnv(t)
		p := writeTempConfig(t, `allowed_hosts = ["old.internal"]`)
		t.Setenv("TEEP_CONFIG", p)
		t.Setenv("TEEP_ALLOWED_HOSTS", "new.internal, 127.0.0.1:8337")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		want := []string{"new.internal", "127.0.0.1:8337"}
		if !slices.Equal(cfg.AllowedHosts, want) {
			t.Errorf("AllowedHosts = %v, want %v", cfg.AllowedHosts, want)
		}
	})

	t.Run("TEEP_ALLOWED_HOSTS empty or trailing comma fails closed", func(t *testing.T) {
		for _, val := range []string{"", "   ", "localhost:8337,", ",localhost:8337", "a,,b"} {
			clearAccessEnv(t)
			t.Setenv("TEEP_ALLOWED_HOSTS", val)
			if _, err := Load(); err == nil {
				t.Errorf("Load with TEEP_ALLOWED_HOSTS=%q succeeded, want error", val)
			}
		}
	})
}

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "teep.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}

func TestRejectInvalidTOMLSettings(t *testing.T) {
	unsetenv(t, "TEEP_API_KEY")
	unsetenv(t, "TEEP_ALLOWED_HOSTS")
	t.Setenv("TEST_LOCAL_KEY", "test-key")
	for _, tc := range []struct{ name, settings string }{
		{"key case", `API_KEY = "test-key"`},
		{"reference case", `API_KEY_ENV = "TEST_LOCAL_KEY"`},
		{"host case", `Allowed_Hosts = ["localhost"]`},
		{"duplicate key", "api_key = \"first\"\nAPI_KEY = \"second\""},
		{"duplicate reference", "API_KEY_ENV = \"TEST_LOCAL_KEY\"\napi_key_env = \"TEST_LOCAL_KEY\""},
		{"duplicate hosts", "allowed_hosts = [\"localhost\"]\nALLOWED_HOSTS = [\"example.com\"]"},
		{"empty key", `api_key = ""`},
		{"empty reference", `api_key_env = ""`},
		{"empty hosts", `allowed_hosts = []`},
		{"invalid key", `api_key = "bad key"`},
		{"invalid reference", `api_key_env = "invalid name"`},
		{"invalid hosts", `allowed_hosts = ["http://localhost"]`},
		{"conflict", "api_key = \"first\"\napi_key_env = \"TEST_LOCAL_KEY\""},
		{"policy case", "[policy]\nALLOW_FAIL = []"},
		{"duplicate global policy", "allow_fail = [\"tee_boot_config\"]\n[policy]\nallow_fail = []"},
		{"invalid second policy", "allow_fail = []\n[policy]\nallow_fail = [\"unknown\"]"},
		{"provider case", "[providers.venice]\nAllow_Fail = []"},
		{"provider duplicate", "[providers.venice]\nallow_fail = []\nALLOW_FAIL = [\"tee_boot_config\"]"},
		{"provider policy", "[providers.venice.policy]\nallow_fail = []"},
		{"inline provider policy", "providers.venice.policy = { allow_fail = [] }"},
		{"global measurement", "[policy]\nmrtd_allow = []"},
		{"provider measurement", "[providers.venice.policy]\nrtmr0_allow = []"},
		{"other gateway", "[providers.nearcloud.policy]\ngateway_mrseam_allow = []"},
		{"gateway compose", "[policy]\ngateway_compose_hash_allow = []"},
		{"incomplete compose", "[policy]\ngateway_min_commit = \"1234567890123456789012345678901234567890\""},
		{"invalid measurement", "[policy]\nmrtd_allow = [\"ab\"]"},
		{"unknown factor", "allow_fail = [\"unknown\"]"},
		{"invalid max conns", "max_conns = 0"},
		{"empty provider base_url", "[providers.venice]\nbase_url = \"\""},
		{"unknown", `allowed_host = ["localhost"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempConfig(t, tc.settings)
			t.Setenv("TEEP_CONFIG", path)
			if _, err := Load(); err == nil {
				t.Error("Load accepted invalid settings")
			}
			t.Setenv("TEEP_CONFIG", "")
			observed := &ObservedMeasurements{RTMR0: strings.Repeat("ab", 48)}
			if err := UpdateConfig(path, "venice", observed); err == nil {
				t.Error("UpdateConfig accepted invalid settings in the output file")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != tc.settings {
				t.Error("UpdateConfig changed the invalid output file")
			}
			if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
				t.Error("UpdateConfig created a backup before validation")
			}
		})
	}
}
