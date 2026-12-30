package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNearV4Config(t *testing.T) {
	for _, src := range []string{`[providers.neardirect]
near_v4_models=["a"]`, `[providers.nearcloud]
e2ee=false
near_v4_models=["a"]`, `[providers.nearcloud]
near_v4_models=[]`, `[providers.nearcloud]
near_v4_models=["a","a"]`, `[providers.nearcloud]
near_v4_models=["nearcloud:a"]`, `[providers.nearcloud]
near_v4_models=["Qwen/Qwen3-Embedding-0.6B"]`} {
		path := filepath.Join(t.TempDir(), "test.toml")
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		if loadTOML(newConfig(), path) == nil || UpdateConfig(path, "nearcloud", &ObservedMeasurements{}) == nil {
			t.Fatal("accepted invalid selection")
		}
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, []byte(src)) {
			t.Error("modified invalid config")
		}
	}
}

func TestProviderValidateStaticChecks(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"phalacloud path suffix", "[providers.phalacloud]\nbase_url = \"https://tee.redpill.ai/v1\"\n"},
		{"neardirect http origin", "[providers.neardirect]\nbase_url = \"http://completions.near.ai\"\n"},
		{"non-venice routes", "[providers.nearcloud]\n[[providers.nearcloud.routes]]\nmodel = \"a\"\nupstream_model = \"b\"\nprotocol = \"v1\"\nformat = \"dstack\"\n"},
		{"venice near-v4 without e2ee", "[providers.venice]\ne2ee = false\n[[providers.venice.routes]]\nmodel = \"a\"\nupstream_model = \"b\"\nprotocol = \"near-v4\"\nformat = \"near\"\n"},
		{"venice default near-v4 without e2ee", "[providers.venice]\ne2ee = false\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.toml")
			if err := os.WriteFile(path, []byte(tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := loadTOML(newConfig(), path); err == nil {
				t.Fatalf("loadTOML accepted %s", tc.name)
			}
			if err := UpdateConfig(path, "phalacloud", &ObservedMeasurements{}); err == nil {
				t.Fatalf("UpdateConfig accepted %s", tc.name)
			}
		})
	}
	for _, bad := range []string{
		"https://tee.redpill.ai/v1",
		"https://tee.redpill.ai?x=1",
		"https://tee.redpill.ai#frag",
		"https://user:pass@tee.redpill.ai",
	} {
		if err := (&Provider{Name: "phalacloud", BaseURL: bad}).Validate(); err == nil {
			t.Errorf("Validate accepted invalid phalacloud base_url %q", bad)
		}
	}
	if err := (&Provider{Name: "phalacloud", BaseURL: "https://tee.redpill.ai/"}).Validate(); err != nil {
		t.Errorf("Validate rejected phalacloud root slash: %v", err)
	}
	for _, bad := range []string{
		"",
		"http://nano-gpt.com/api",
		"https://",
		"https://user:pass@nano-gpt.com/api",
		"https://nano-gpt.com/api?x=1",
		"https://nano-gpt.com/api?",
		"https://nano-gpt.com/api#frag",
		"https://nano-gpt.com/api#",
		"https://nano-gpt.com//",
		"https://nano-gpt.com/api//",
		"https://nano-gpt.com/api/../v2",
		"https://nano-gpt.com/api/./v2",
		"https://nano-gpt.com/api%2fv2",
		"https://nano-gpt.com/api bad",
	} {
		if err := (&Provider{Name: "nanogpt", BaseURL: bad}).Validate(); err == nil {
			t.Errorf("Validate accepted invalid nanogpt base_url %q", bad)
		}
	}
	for _, good := range []string{
		"https://nano-gpt.com",
		"https://nano-gpt.com/",
		"https://nano-gpt.com/api",
		"https://nano-gpt.com/api/",
		"https://127.0.0.1:8443/api/",
	} {
		if err := (&Provider{Name: "nanogpt", BaseURL: good}).Validate(); err != nil {
			t.Errorf("Validate rejected valid nanogpt base_url %q: %v", good, err)
		}
	}
}
