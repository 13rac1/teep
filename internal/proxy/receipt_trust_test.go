package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestReceiptOriginTrust(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		for _, mode := range []string{"wrong pin", "replacement", "connection closed"} {
			t.Run(mode, func(t *testing.T) {
				var requests atomic.Int32
				upstream := a.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1); panic(http.ErrAbortHandler) }))
				defer upstream.Close()
				server := newTLSBindingTestServerHandle()
				server.authorizations = newAuthorizationStore(2, 1, time.Second)
				defer server.Close()
				route, err := provider.NewResolvedRoute(upstream.URL, "")
				if err != nil {
					t.Fatal(err)
				}
				prov := testCapabilityProvider("phalacloud")
				prov.APIKey = "test"
				key, err := route.AuthorizationKey(prov, "model")
				if err != nil {
					t.Fatal(err)
				}
				actual := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
				fp := actual
				if mode != "connection closed" {
					fp[0] ^= 1
				}
				publish := func(pin [32]byte) *authorization {
					report := &attestation.VerificationReport{Provider: prov.Name, Model: "model", TLSAuthority: route.Authority(), TLSKeyFP: hex.EncodeToString(pin[:])}
					candidate, err := newAuthorization(key, report, "", false, false, testKeyPolicy(prov.Name))
					if err != nil {
						t.Fatal(err)
					}
					return loadTestAuthorization(t, server.authorizations, key, candidate)
				}
				used := publish(fp)
				want := used
				if mode == "replacement" {
					if !server.authorizations.deleteGeneration(key, used.generation) {
						t.Fatal("old generation not found")
					}
					want = publish(actual)
				}
				input := &authorizedRequest{provider: prov, route: route, key: key, model: "model"}
				result := &authorizedResponse{authorization: used}
				rr := &receiptRelay{id: "private-receipt", wire: aci.NewResponseHash(strings.NewReader("body"))}
				err = server.checkReceipt(t.Context(), input, result, rr)
				if got := server.authorizedStats(input).exchange.snapshot()[attestation.FactorACIReceiptVerified]; got != (exchangeCounts{EnforcedFailures: 1}) {
					t.Errorf("receipt checks = %+v", got)
				}
				if err == nil || strings.Contains(err.Error(), rr.id) {
					t.Fatal("missing or unsafe receipt error")
				}
				current, ok := server.authorizations.acquire(key)
				if mode == "connection closed" {
					if tlsct.IsTrustFailure(err) || requests.Load() != 1 {
						t.Fatal("expected one interrupted GET")
					}
				} else if !errors.Is(err, tlsct.ErrSPKIMismatch) || requests.Load() != 0 {
					t.Fatal("wrong pin did not stop receipt GET")
				}
				if ok != (mode != "wrong pin") || ok && current.generation != want.generation {
					t.Error("wrong authorization after receipt failure")
				}
				if server.negCache.Len() != 0 {
					t.Error("receipt failure started a cooldown")
				}
			})
		}
	})
}
