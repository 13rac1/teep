package config

import (
	"os"
	"strings"
	"testing"
)

func TestVeniceRouteSettings(t *testing.T) {
	const route = `[[providers.venice.routes]]
model = "custom"
upstream_model = "Vendor/Hosted"
protocol = "v1"
format = "aci/1"
`
	const header = "[providers.venice]\n"
	const custom = header + "base_url = \"https://custom.example\"\n"
	for _, doc := range []string{header, header + route, custom + route} {
		path := writeConfigFile(t, doc, 0o600)
		t.Setenv("TEEP_CONFIG", path)
		for range 2 {
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			p := cfg.Providers["venice"]
			routes, err := CompileVeniceRoutes(p.BaseURL, p.Routes)
			if err != nil {
				t.Fatal(err)
			}
			_, alias := routes.Resolve("custom")
			_, standard := routes.Resolve("e2ee-glm-5-3-p")
			if (alias == nil) != (doc != header) || (standard == nil) != (doc == header) {
				t.Fatal("settings changed on round trip")
			}
			if err := UpdateConfig(path, "venice", &ObservedMeasurements{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, doc := range []string{custom, header + "routes=[]", header + route + route, strings.Replace(route, "venice", "nearcloud", 1), strings.Replace(route, "format", "Format", 1), strings.Replace(route, "v1", "v2", 1), strings.Replace(route, "upstream_model", "upstream", 1)} {
		path := writeConfigFile(t, doc, 0o600)
		t.Setenv("TEEP_CONFIG", path)
		if _, err := Load(); err == nil {
			t.Error("invalid settings passed")
		}
		if err := UpdateConfig(path, "venice", &ObservedMeasurements{}); err == nil {
			t.Error("updated invalid settings")
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != doc {
			t.Fatal("overwrote invalid settings")
		}
	}
}
