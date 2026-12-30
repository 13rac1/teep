package verify

import (
	"compress/gzip"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func loadLocalBuildComposeFixture(t *testing.T) (intelQuote string, cm json.RawMessage, nonce attestation.Nonce, files map[string]string) {
	t.Helper()
	rawManager, err := os.ReadFile("../attestation/testdata/near_compose_manager.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Nonce     string `json:"nonce"`
		Instances []struct {
			InstanceID     string          `json:"instance_id"`
			IntelQuote     string          `json:"intel_quote"`
			ComposeManager json.RawMessage `json:"compose_manager_attestation"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(rawManager, &fx); err != nil {
		t.Fatal(err)
	}
	nonce, err = attestation.ParseNonce(fx.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	for _, inst := range fx.Instances {
		if strings.HasPrefix(inst.InstanceID, "7bb9af0a") {
			intelQuote = inst.IntelQuote
			cm = inst.ComposeManager
			break
		}
	}
	if intelQuote == "" {
		t.Fatal("missing local-build instance 7bb9af0a in near_compose_manager.json")
	}

	f, err := os.Open("../attestation/testdata/near_compose_files.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var composeFiles struct {
		Files map[string]string `json:"files"`
	}
	if err := json.NewDecoder(zr).Decode(&composeFiles); err != nil {
		t.Fatal(err)
	}
	return intelQuote, cm, nonce, composeFiles.Files
}

func TestVeniceLocalBuildRefusal(t *testing.T) {
	intelQuote, cm, nonce, files := loadLocalBuildComposeFixture(t)
	modelKey, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatal(err)
	}
	defer modelKey.Zero()
	const model = "e2ee-qwen3-8-27b"
	const upstream = "Qwen/Qwen3.8-27B"
	body, err := json.Marshal(map[string]any{
		"verified":             true,
		"nonce":                nonce.Hex(),
		"model":                model,
		"model_name":           upstream,
		"upstream_model":       upstream,
		"tee_provider":         "TDX+NVIDIA",
		"tee_hardware":         "intel-tdx",
		"signing_algo":         "ecdsa",
		"signing_public_key":   modelKey.ClientPubKeyHex(),
		"signing_address":      "0xdeadbeef",
		"intel_quote":          intelQuote,
		"nvidia_payload":       "eyJhbGciOiJSUzI1NiJ9.test.payload",
		"gpu_evidence_omitted": false,
		"nonce_source":         "client",
		"candidates_available": 1,
		"candidates_evaluated": 1,
		"event_log":            []any{},
		"info": map[string]any{
			"app_cert":          "test",
			"app_id":            "test-app-id",
			"app_name":          "dstack-nvidia-0.5.5",
			"compose_hash":      "242a6272abcdef01",
			"device_id":         "aa781567bbccddee",
			"instance_id":       "inst-12345678",
			"key_provider_info": "kms",
			"mr_aggregated":     "aabbccdd",
			"os_image_hash":     "9b69bb16aabbccdd",
			"tcb_info":          map[string]any{"app_compose": "test"},
			"vm_config":         "tdx-vm",
		},
		"compose_manager_attestation": cm,
	})
	if err != nil {
		t.Fatal(err)
	}

	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		var posts atomic.Int32
		srv := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			posts.Add(1)
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		route := config.VeniceRoute{Model: model, Upstream: upstream, Protocol: "v1", Format: attestation.FormatDstack}
		cp := &config.Provider{Name: "venice", APIKey: "test", BaseURL: srv.URL, Routes: []config.VeniceRoute{route}, E2EE: true}
		cfg := &config.Config{Providers: map[string]*config.Provider{"venice": cp}}

		entries := make([]capture.RecordedEntry, 0, 1+len(files))
		entries = append(entries, capture.RecordedEntry{
			Method: http.MethodGet,
			URL:    srv.URL + "/api/v1/tee/attestation?model=" + model + "&nonce=" + nonce.Hex(),
			Status: 200,
			Body:   body,
		})
		for path, content := range files {
			entries = append(entries, capture.RecordedEntry{
				Method: http.MethodGet,
				URL:    "https://raw.githubusercontent.com/" + attestation.ComposeFilesRepo + "/" + path,
				Status: 200,
				Body:   []byte(content),
			})
		}

		client := &http.Client{Transport: capture.NewReplayTransport(entries)}
		verifyAt := time.Date(2026, 11, 21, 5, 31, 0, 0, time.UTC)
		report, err := Run(t.Context(), &Options{
			ProviderName:     "venice",
			Config:           cfg,
			Provider:         cp,
			ModelName:        model,
			Nonce:            nonce,
			VerificationTime: verifyAt,
			Client:           client,
			MetadataClient:   client,
		})
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if posts.Load() != 0 {
			t.Error("sent chat despite local build")
		}
		for _, f := range report.BlockedFactors() {
			if f.Name == attestation.FactorCMActions {
				if !strings.Contains(f.Detail, "uses build") {
					t.Errorf("unexpected action failure: %s", f.Detail)
				}
				return
			}
		}
		t.Fatal("local build did not block verification")
	})
}
