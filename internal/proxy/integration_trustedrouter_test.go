package proxy_test

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/proxy"
)

func skipTrustedRouterIntegration(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if os.Getenv("TRUSTEDROUTER_API_KEY") == "" {
		t.Skip("TRUSTEDROUTER_API_KEY not set")
	}
}

func trustedRouterIntegrationModel() string {
	if m := os.Getenv("TRUSTEDROUTER_MODEL"); m != "" {
		if strings.HasPrefix(m, "trustedrouter:") {
			return m
		}
		return "trustedrouter:" + m
	}
	return "trustedrouter:openai/gpt-4o-mini"
}

func TestProxyTrustedRouter_ConfigValidation(t *testing.T) {
	// Valid configuration constructs cleanly.
	srv, err := proxy.New(&config.Config{
		ListenAddr: "127.0.0.1:0",
		Offline:    true,
		Providers: map[string]*config.Provider{
			"trustedrouter": {
				Name:    "trustedrouter",
				BaseURL: "https://api.trustedrouter.com",
				APIKey:  "sk-tr-test",
				E2EE:    false,
			},
		},
	})
	if err != nil {
		t.Fatalf("proxy.New valid trustedrouter: %v", err)
	}
	srv.Close()

	// E2EE enabled must fail closed at startup (TrustedRouter has no E2EE protocol).
	if _, err := proxy.New(&config.Config{
		ListenAddr: "127.0.0.1:0",
		Offline:    true,
		Providers: map[string]*config.Provider{
			"trustedrouter": {
				Name:    "trustedrouter",
				BaseURL: "https://api.trustedrouter.com",
				APIKey:  "sk-tr-test",
				E2EE:    true,
			},
		},
	}); err == nil {
		t.Fatal("expected proxy.New to reject trustedrouter with E2EE=true")
	}

	// Non-HTTPS base_url must fail closed.
	if _, err := proxy.New(&config.Config{
		ListenAddr: "127.0.0.1:0",
		Offline:    true,
		Providers: map[string]*config.Provider{
			"trustedrouter": {
				Name:    "trustedrouter",
				BaseURL: "http://api.trustedrouter.com",
				APIKey:  "sk-tr-test",
				E2EE:    false,
			},
		},
	}); err == nil {
		t.Fatal("expected proxy.New to reject non-HTTPS trustedrouter base_url")
	}
}

func TestIntegration_TrustedRouter(t *testing.T) {
	skipTrustedRouterIntegration(t)

	cfg := &config.Config{
		ListenAddr: "127.0.0.1:0",
		Offline:    false,
		Providers: map[string]*config.Provider{
			"trustedrouter": {
				Name:    "trustedrouter",
				BaseURL: "https://api.trustedrouter.com",
				APIKey:  os.Getenv("TRUSTEDROUTER_API_KEY"),
				E2EE:    false,
			},
		},
	}

	t.Run("StreamingAndReport", func(t *testing.T) {
		proxySrv := newProxyServer(t, cfg)
		defer proxySrv.Close()

		model := trustedRouterIntegrationModel()
		_, upstreamModel, _ := strings.Cut(model, ":")

		chatResp := postChatIntegration(t, proxySrv.URL, model, true)
		defer chatResp.Body.Close()
		assertStreamResponse(t, chatResp)

		reportURL := fmt.Sprintf("%s/v1/tee/report?provider=trustedrouter&model=%s", proxySrv.URL, upstreamModel)
		reportResp, err := integrationClient.Get(reportURL)
		if err != nil {
			t.Fatalf("GET report: %v", err)
		}
		defer reportResp.Body.Close()
		if reportResp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(reportResp.Body)
			t.Fatalf("report status = %d, want 200; body=%s", reportResp.StatusCode, body)
		}
	})
}
