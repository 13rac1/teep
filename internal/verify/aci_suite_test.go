package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestPhalaSuiteRefusesBeforeProbe(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		var calls atomic.Int32
		ts := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusBadRequest) }))
		defer ts.Close()
		route, err := provider.NewResolvedRoute(ts.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		fp := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
		identity, err := tlsct.NewTransportIdentity(route.Authority(), hex.EncodeToString(fp[:]))
		if err != nil {
			t.Fatal(err)
		}
		client, err := tlsct.NewSPKIPinnedHTTPClientWithTransport(0, tlsct.NewPooledTransport(), identity, tlsct.CTDisabled)
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		for _, fixture := range []string{"phalacloud_aci/responses/0001_tee.redpill.ai_v1_aci_attestation.body", "phalacloud_aci_rapid/responses/0001_rapid.inference.phala.com_v1_aci_attestation.body"} {
			data, err := os.ReadFile("../integration/testdata/current/" + fixture)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := aci.ParseCanonical(t.Context(), data, "phalacloud")
			if err != nil {
				t.Fatal(err)
			}
			for _, enabled := range []bool{true, false} {
				opts := withProvider(t, &Options{ProviderName: "phalacloud", Provider: &config.Provider{BaseURL: ts.URL, APIKey: "test", E2EE: enabled}, ModelName: "model"})
				got, retry, err := testStandaloneInference(t.Context(), opts, route, raw, e2ee.NearModelKey{}, &attestation.VerificationReport{BackendFormat: attestation.FormatACI1, ACI: &attestation.ACIReportState{PinnedSessions: []attestation.ACIPinnedSession{{ID: pinnedSessionID}}}}, client)
				if err == nil || !strings.Contains(err.Error(), "v2.1") || got != nil || retry || calls.Load() != 0 {
					t.Errorf("expected v2.1 refusal without probe or retry, sends=%d", calls.Load())
				}
			}
		}
	})
}
