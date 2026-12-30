package proxy_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
)

// skipIntegration skips the test if VENICE_API_KEY is unset or if running
// under go test -short.
func skipIntegration(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if os.Getenv("VENICE_API_KEY") == "" {
		t.Skip("VENICE_API_KEY not set")
	}
}

const (
	liveDstack = "venice:e2ee-glm-5-3-flash"
	liveACI    = "venice:e2ee-glm-5-3-p"
)

func integrationModel() string {
	model := "venice:" + strings.TrimPrefix(os.Getenv("VENICE_E2EE_MODEL"), "venice:")
	if model != liveDstack && model != liveACI {
		return ""
	}
	return model
}

func TestIntegrationModel_PrefixHandling(t *testing.T) {
	for _, want := range []string{liveDstack, liveACI} {
		for _, input := range []string{want, strings.TrimPrefix(want, "venice:")} {
			t.Setenv("VENICE_E2EE_MODEL", input)
			if integrationModel() != want {
				t.Error("wrong Venice integration route")
			}
		}
	}
}

func integrationPlaintextConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		ListenAddr: "127.0.0.1:0",
		Providers: map[string]*config.Provider{
			"venice": {
				Name:    "venice",
				BaseURL: "https://api.venice.ai",
				APIKey:  os.Getenv("VENICE_API_KEY"),
				E2EE:    false,
				Routes: []config.VeniceRoute{
					{Model: "e2ee-glm-5-3-flash", Upstream: "z-ai/glm-5.3-flash", Protocol: "v1", Format: attestation.FormatDstack},
					{Model: "e2ee-glm-5-3-p", Upstream: "z-ai/glm-5.3", Protocol: "v1", Format: attestation.FormatACI1},
				},
			},
		},
	}
}

func integrationE2EEConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		ListenAddr: "127.0.0.1:0",
		Providers: map[string]*config.Provider{
			"venice": {
				Name:    "venice",
				BaseURL: "https://api.venice.ai",
				APIKey:  os.Getenv("VENICE_API_KEY"),
				E2EE:    true,
			},
		},
	}
}

// The requested model determines the checks even if a server changes format.
func checkVeniceReport(model string, encrypted bool, report *attestation.VerificationReport) error {
	if report.Model != strings.TrimPrefix(model, "venice:") || report.Provider != "venice" {
		return errors.New("unexpected report identity")
	}
	required := []string{"nonce_match", "signing_key_present"}
	if encrypted {
		required = append(required, "e2ee_usable")
	}
	switch model {
	case liveDstack:
		required = append(required, "tee_quote_present", "tee_quote_structure", "tee_cert_chain", "tee_quote_signature", "tee_debug_disabled", "tee_reportdata_binding", "compose_manager_quote", "compose_manager_tcb")
		if encrypted {
			// Default encrypted Venice NEAR routes use near-v4 (which attests the
			// NEAR gateway alongside each model VM and allows compose_manager_actions).
			required = append(required, "gateway_tee_quote_present", "gateway_tee_reportdata_binding")
		} else {
			required = append(required, "compose_manager_actions")
		}
	case liveACI:
		required = append(required, "gateway_nonce_match", "gateway_tee_quote_present", "gateway_tee_quote_structure", "gateway_tee_cert_chain", "gateway_tee_quote_signature", "gateway_tee_debug_disabled", "gateway_tee_reportdata_binding", "aci_key_custody")
		for _, name := range []string{"aci_keyset_binding", "aci_session_verified", "aci_session_host_attested", "tee_quote_present", "tee_reportdata_binding"} {
			if f, ok := findFactor(report.Factors, name); !ok || f.Status != attestation.Fail || f.Enforced {
				return fmt.Errorf("expected visible allowed failure for %s", name)
			}
		}
	default:
		return errors.New("unreviewed Venice model")
	}
	for _, name := range required {
		if f, ok := findFactor(report.Factors, name); !ok || f.Status != attestation.Pass {
			return fmt.Errorf("missing pass for %s", name)
		}
	}
	if report.Blocked() {
		return errors.New("blocked Venice report")
	}
	return nil
}

func TestIntegration_Venice(t *testing.T) {
	skipIntegration(t)

	model := integrationModel()
	if model == "" {
		t.Fatal("set VENICE_E2EE_MODEL to e2ee-glm-5-3-flash or e2ee-glm-5-3-p")
	}
	for _, tc := range []struct {
		name                     string
		stream, encrypted, tools bool
	}{
		{"NonStream", false, false, false},
		{"Streaming", true, false, false},
		{"E2EEStreaming", true, true, false},
		{"E2EENonStream", false, true, false},
		{"E2EEStreamingWithTools", true, true, true},
		{"E2EENonStreamWithTools", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := integrationE2EEConfig(t)
			if !tc.encrypted {
				cfg = integrationPlaintextConfig(t)
			}
			srv := newProxyServer(t, cfg)
			ctx, cancel := context.WithTimeout(t.Context(), integrationRequestTimeout(t))
			defer cancel()
			body := chatBodyForIntegration(model, tc.stream)
			selection := noTools
			if model == liveDstack && tc.encrypted {
				// Leave room for reasoning tokens on default near-v4 models.
				body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":512}`, model, integrationPrompt, tc.stream)
			}
			if tc.tools {
				if model == liveDstack && tc.encrypted {
					selection = automaticTools
					body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":512,"tool_choice":"auto","tools":[{"type":"function","function":{"name":"get_weather","description":"Get the weather","parameters":{"type":"object","properties":{"location":{"type":"string"}},"required":["location"]}}}]}`, model, integrationToolPrompt, tc.stream)
				} else {
					selection = namedTool
					body = toolChatBody(model, tc.stream)
				}
			}
			result, report, err := integrationChatAndReport(ctx, t, integrationClient, srv.URL, model, body, tc.stream, selection)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkVeniceReport(model, tc.encrypted, report); err != nil {
				t.Fatal(err)
			}
			logReportScore(t, report)
			if tc.tools && len(result.calls) == 0 {
				if model == liveDstack && tc.encrypted {
					t.Fatal("Venice default near-v4 completed without tool calls")
				}
				t.Skip("Venice completed without tool calls. Tool coverage unavailable.")
			}
		})
	}
}

func TestVeniceLiveSelection(t *testing.T) {
	for _, model := range []string{"", "venice:venice:e2ee-glm-5-3-flash", "e2ee-qwen3-6-35b-a3b", "e2ee-qwen3-8-27b", "e2ee-qwen3-5-122b-a10b", "e2ee-glm-5-2-p"} {
		t.Setenv("VENICE_E2EE_MODEL", model)
		if integrationModel() != "" {
			t.Error("accepted unreviewed live selection")
		}
	}
}

func TestVeniceReportExpectations(t *testing.T) {
	for _, model := range []string{liveDstack, liveACI} {
		t.Run(model, func(t *testing.T) {
			r := &attestation.VerificationReport{Provider: "venice", Model: strings.TrimPrefix(model, "venice:")}
			pass := []string{"e2ee_usable", "nonce_match", "signing_key_present"}
			if model == liveACI {
				pass = append(pass, "gateway_nonce_match", "gateway_tee_quote_present", "gateway_tee_quote_structure", "gateway_tee_cert_chain", "gateway_tee_quote_signature", "gateway_tee_debug_disabled", "gateway_tee_reportdata_binding", "aci_key_custody")
				for _, name := range []string{"aci_keyset_binding", "aci_session_verified", "aci_session_host_attested", "tee_quote_present", "tee_reportdata_binding"} {
					r.Factors = append(r.Factors, attestation.FactorResult{Name: name, Status: attestation.Fail})
				}
			} else {
				pass = append(pass, "tee_quote_present", "tee_quote_structure", "tee_cert_chain", "tee_quote_signature", "tee_debug_disabled", "tee_reportdata_binding", "compose_manager_quote", "compose_manager_tcb", "gateway_tee_quote_present", "gateway_tee_reportdata_binding")
			}
			for _, name := range pass {
				r.Factors = append(r.Factors, attestation.FactorResult{Name: name, Status: attestation.Pass, Enforced: true})
			}
			if err := checkVeniceReport(model, true, r); err != nil {
				t.Fatal(err)
			}
			for i, f := range r.Factors {
				r.Factors[i].Status = attestation.Skip
				if checkVeniceReport(model, true, r) == nil {
					t.Errorf("accepted missing %s", f.Name)
				}
				if f.Name == "e2ee_usable" && model == liveACI && checkVeniceReport(model, false, r) != nil {
					t.Error("TLS control requires E2EE")
				}
				r.Factors[i] = f
			}
			if model == liveDstack {
				// TLS-only control runs explicit v1 dstack, requiring compose_manager_actions without E2EE.
				if checkVeniceReport(model, false, r) == nil {
					t.Error("v1 TLS control accepted missing compose_manager_actions")
				}
				v1 := &attestation.VerificationReport{Provider: "venice", Model: r.Model}
				for _, name := range []string{"nonce_match", "signing_key_present", "tee_quote_present", "tee_quote_structure", "tee_cert_chain", "tee_quote_signature", "tee_debug_disabled", "tee_reportdata_binding", "compose_manager_quote", "compose_manager_tcb", "compose_manager_actions"} {
					v1.Factors = append(v1.Factors, attestation.FactorResult{Name: name, Status: attestation.Pass, Enforced: true})
				}
				if err := checkVeniceReport(model, false, v1); err != nil {
					t.Fatalf("v1 TLS control failed: %v", err)
				}
			}
			other := liveDstack
			if model == liveDstack {
				other = liveACI
			}
			if checkVeniceReport(other, true, r) == nil {
				t.Error("accepted wrong model")
			}
			r.Model = strings.TrimPrefix(other, "venice:")
			if checkVeniceReport(other, true, r) == nil {
				t.Error("accepted wrong evidence")
			}
		})
	}
}

func TestIntegration_VeniceV4(t *testing.T) {
	skipIntegration(t)
	const upstream = "e2ee-deepseek-v4-1-flash-1017"
	const model = "venice:" + upstream
	cfg := integrationE2EEConfig(t)

	for _, tc := range []struct {
		name   string
		stream bool
		tools  bool
	}{
		{"stream=false", false, false},
		{"stream=true", true, false},
		{"stream=false/tools", false, true},
		{"stream=true/tools", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newProxyServer(t, cfg)
			ctx, cancel := context.WithTimeout(t.Context(), integrationRequestTimeout(t))
			defer cancel()
			// Leave space for reasoning tokens before the final answer or tool call.
			selection := noTools
			body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":256}`, model, integrationPrompt, tc.stream)
			if tc.tools {
				selection = automaticTools
				body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":512,"tool_choice":"auto","tools":[{"type":"function","function":{"name":"get_weather","description":"Get the weather","parameters":{"type":"object","properties":{"location":{"type":"string"}},"required":["location"]}}}]}`, model, integrationToolPrompt, tc.stream)
			}
			result, report, err := integrationChatAndReport(ctx, t, integrationClient, srv.URL, model, body, tc.stream, selection)
			if err != nil {
				t.Fatal(err)
			}
			if tc.tools && len(result.calls) == 0 {
				t.Fatal("Venice near-v4 completed without tool calls")
			}
			if f, ok := findFactor(report.Factors, attestation.FactorE2EEUsable); !ok || f.Status != attestation.Pass || !strings.HasPrefix(f.Detail, "NEAR v4 ") {
				t.Fatal("missing verified v4 response")
			}
			if report.Blocked() || report.Model != upstream || report.Provider != "venice" {
				t.Fatal("unexpected Venice report")
			}
		})
	}
}
