package proxy

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"golang.org/x/crypto/chacha20poly1305"
)

// Fail an entire inner loop, then build a real encrypted stream for
// the new request's response key.
type recoveringChutesEncryptor struct {
	*chutes.E2EE
	t          *testing.T
	calls      int
	failBuilds int
	reply      chan string
}

func (e *recoveringChutesEncryptor) EncryptRequest(body []byte, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	e.calls++
	if e.calls <= e.failBuilds {
		return e2ee.EncryptResult{}, errors.New("test body build failure")
	}
	result, err := e.E2EE.EncryptRequest(body, raw, endpoint)
	if err != nil {
		return result, err
	}
	e.reply <- chutesRecoveryStream(e.t, result.Chutes.Session.MLKEMClientPubKeyBase64())
	return result, nil
}

func chutesRecoveryStream(t *testing.T, public string) string {
	t.Helper()
	enc := base64.StdEncoding
	pk, err := enc.DecodeString(public)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mlkem.NewEncapsulationKey768(pk)
	if err != nil {
		t.Fatal(err)
	}
	secret, ct := key.Encapsulate()
	defer clear(secret)
	stream, err := hkdf.Key(sha256.New, secret, ct[:16], "e2e-stream-v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(stream)
	aead, err := chacha20poly1305.New(stream)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	chunk := aead.Seal(nonce, nonce, []byte("data: {\"choices\":[]}\n\n"), nil)
	return fmt.Sprintf("data: {\"e2e_init\":%q}\n\ndata: {\"e2e\":%q}\n\ndata: [DONE]\n\n", enc.EncodeToString(ct), enc.EncodeToString(chunk))
}

func TestChutesOuterRetryConfirmsSuccess(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		model, err := e2ee.NewChutesSession()
		if err != nil {
			t.Fatal(err)
		}
		defer model.Zero()
		key := model.MLKEMClientPubKeyBase64()
		enc := &recoveringChutesEncryptor{E2EE: chutes.NewE2EE(), failBuilds: chutesMaxAttempts - 1, t: t, reply: make(chan string, 1)}
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, <-enc.reply)
		}))
		s, prov, first := newChutesAuthTestServer(t, upstream.URL, &mockAttester{}, &countingPool{key: key}, key)
		prov.Encryptor = enc
		req := httptest.NewRequest(http.MethodPost, "https://proxy.example/v1/chat/completions", strings.NewReader(`{"model":"chutes:model","stream":true,"messages":[{"role":"user","content":"test"}]}`))
		req.Header.Set("Content-Type", "application/json")
		rec := newInferenceRecorder()
		confirmed := false
		s.endpointHandler(&chatEndpoint, func(o inferenceObservation) { confirmed = o.e2eeConfirmed })(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"choices":[]`) || enc.calls != chutesMaxAttempts {
			t.Fatalf("retry failed: status %d, attempts %d", rec.Code, enc.calls)
		}
		outcome := s.stats.getModelStats(prov.Name, first.key.Model()+"@"+first.key.Authority()).exchange.snapshot()[attestation.FactorE2EEUsable]
		if !confirmed || outcome != (exchangeCounts{Passed: 1}) || s.stats.lastSuccessAt.Load() == 0 {
			t.Error("successful retry retained failed attempt status")
		}
	})
}

type framingPool struct {
	countingPool
	failed, invalidated bool
}

func (p *framingPool) MarkFailed(_, _ string) { p.failed = true }
func (p *framingPool) Invalidate(string)      { p.invalidated = true }

func TestChutesDeliveryFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		flushAt    int
		tail       string
		invalidate bool
	}{
		{"trailing error", 0, "event: error\ndata: private\n\n", false},
		{"data", 1, "", false},
		{"terminal", 2, "", false},
		{"decryption after failed flush", 1, "data: {\"e2e_error\":\"private\"}\n\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
				t.Helper()
				model, err := e2ee.NewChutesSession()
				if err != nil {
					t.Fatal(err)
				}
				defer model.Zero()
				key := model.MLKEMClientPubKeyBase64()
				enc := &recoveringChutesEncryptor{E2EE: chutes.NewE2EE(), t: t, reply: make(chan string, 1)}
				pool := &framingPool{countingPool: countingPool{key: key}}
				upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					body := <-enc.reply
					if tc.invalidate {
						body = strings.TrimSuffix(body, "data: [DONE]\n\n")
					}
					_, _ = io.WriteString(w, body+tc.tail)
				}))
				s, prov, first := newChutesAuthTestServer(t, upstream.URL, &mockAttester{}, pool, key)
				prov.Encryptor = enc
				req := httptest.NewRequest(http.MethodPost, "https://proxy.example/v1/chat/completions", strings.NewReader(`{"model":"chutes:model","stream":true,"messages":[{"role":"user","content":"test"}]}`))
				req.Header.Set("Content-Type", "application/json")
				rec := &deliveryFailureWriter{inferenceRecorder: newInferenceRecorder(), flushAt: tc.flushAt}
				confirmed := false
				s.endpointHandler(&chatEndpoint, func(o inferenceObservation) { confirmed = o.e2eeConfirmed })(rec, req)

				out := rec.Body.String()
				if rec.failed != (tc.flushAt > 0) || tc.flushAt == 0 && !strings.Contains(out, "event: error") || strings.Contains(out, "[DONE]") != (tc.flushAt == 2) || strings.Contains(out, "private") || !strings.Contains(out, `"choices":[]`) {
					t.Error("unexpected client output")
				}
				current, ok := s.authorizations.acquire(first.key)
				stillCurrent := ok && current.generation == first.generation
				if enc.calls != 1 || pool.failed != tc.invalidate || pool.invalidated != tc.invalidate || tc.invalidate == stillCurrent {
					t.Errorf("wrong retry or invalidation on delivery failure: calls=%d failed=%v invalidated=%v stillCurrent=%v", enc.calls, pool.failed, pool.invalidated, stillCurrent)
				}
				outcome := s.stats.getModelStats(prov.Name, first.key.Model()+"@"+first.key.Authority()).exchange.snapshot()[attestation.FactorE2EEUsable]
				if confirmed || outcome.Passed != 0 || s.stats.lastSuccessAt.Load() != 0 {
					t.Error("delivery failure confirmed success")
				}
			})
		})
	}
}
