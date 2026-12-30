package proxy

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestAuthorizedEHBPResponseBoundary(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, tc := range []struct {
			name    string
			size    int
			corrupt bool
			media   string
		}{
			{"exact_limit", 10 << 20, false, "application/json"},
			{"over_limit", (10 << 20) + 1, false, "application/json"},
			{"bad_frame_after_limit", 10 << 20, true, "application/json"},
			{"speech", 128, false, "audio/mpeg"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				private := authorizedTestKey(t)
				upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
					if err != nil {
						t.Error(err)
						return
					}
					_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
					plaintext := bytes.Repeat([]byte(" "), tc.size)
					copy(plaintext, `{}`)
					chunks := [][]byte{plaintext}
					if tc.corrupt {
						chunks = append(chunks, []byte("tail"))
					}
					encrypted, nonce := encryptAuthorizedTestResponse(t, private, encap, chunks)
					if tc.corrupt {
						encrypted[len(encrypted)-1] ^= 1
					}
					w.Header().Set("Ehbp-Response-Nonce", nonce)
					w.Header().Set("Content-Type", tc.media)
					_, _ = w.Write(encrypted)
				}))
				defer upstream.Close()
				server, input, _ := authorizedFailureFixture(t, upstream, private)
				if tc.media == "audio/mpeg" {
					input.endpoint = e2ee.EndpointSpeech
					input.path = "/v1/audio/speech"
				}
				rec := newInferenceRecorder()
				_, err := server.inferAuthorized(t.Context(), rec, input)
				invalid := tc.corrupt || tc.size > 10<<20
				if (err != nil) != invalid {
					t.Fatalf("error=%v, want failure=%v", err, invalid)
				}
				if invalid {
					if rec.Code != http.StatusBadGateway {
						t.Fatalf("status=%d", rec.Code)
					}
				} else {
					if rec.Code != http.StatusOK || rec.Body.Len() != tc.size {
						t.Fatalf("status=%d length=%d", rec.Code, rec.Body.Len())
					}
					if rec.Header().Get("Content-Type") != tc.media {
						t.Fatal("response media type changed")
					}
				}
				_, retained := server.authorizations.acquire(input.key)
				if retained == tc.corrupt {
					t.Fatalf("authorization retained=%v", retained)
				}
			})
		}
	})
}

type failingTailReader struct {
	data []byte
	err  error
}

func (r *failingTailReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	return 0, r.err
}

func TestCopyBounded(t *testing.T) {
	t.Parallel()
	const limit int64 = 4 << 10

	t.Run("below limit succeeds", func(t *testing.T) {
		t.Parallel()
		var dst bytes.Buffer
		src := bytes.Repeat([]byte("a"), int(limit-1))
		n, err := copyBounded(&dst, bytes.NewReader(src), limit)
		if err != nil || n != limit-1 || dst.Len() != int(limit-1) {
			t.Fatalf("copyBounded = (%d, %v), dst=%d; want (%d, nil)", n, err, dst.Len(), limit-1)
		}
	})

	t.Run("exact limit succeeds", func(t *testing.T) {
		t.Parallel()
		var dst bytes.Buffer
		src := bytes.Repeat([]byte("b"), int(limit))
		n, err := copyBounded(&dst, bytes.NewReader(src), limit)
		if err != nil || n != limit || dst.Len() != int(limit) {
			t.Fatalf("copyBounded = (%d, %v), dst=%d; want (%d, nil)", n, err, dst.Len(), limit)
		}
	})

	t.Run("over limit fails closed", func(t *testing.T) {
		t.Parallel()
		var dst bytes.Buffer
		src := bytes.Repeat([]byte("c"), int(limit+1))
		n, err := copyBounded(&dst, bytes.NewReader(src), limit)
		if !errors.Is(err, errUpstreamBodyTooLarge) {
			t.Fatalf("copyBounded err = %v, want errUpstreamBodyTooLarge", err)
		}
		if n != limit || dst.Len() != int(limit) {
			t.Fatalf("wrote %d bytes (dst=%d), want %d", n, dst.Len(), limit)
		}
	})

	t.Run("read error at boundary propagates", func(t *testing.T) {
		t.Parallel()
		var dst bytes.Buffer
		wantErr := errors.New("trailing decryption failed")
		r := &failingTailReader{data: bytes.Repeat([]byte("d"), int(limit)), err: wantErr}
		_, err := copyBounded(&dst, r, limit)
		if !errors.Is(err, wantErr) {
			t.Fatalf("copyBounded err = %v, want %v", err, wantErr)
		}
	})
}

func TestOversizedNon200UpstreamAbortsClientStream(t *testing.T) {
	// 8 KiB exceeds net/http's 4 KiB response buffer so headers and the first
	// chunk flush before copyBounded detects overflow and aborts the stream.
	const limit int64 = 8 << 10
	oversized := bytes.Repeat([]byte("x"), int(limit)+512)

	t.Run("authorized endpoint aborts client stream on overflow", func(t *testing.T) {
		testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
			t.Helper()
			private := authorizedTestKey(t)
			upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(oversized)
			}))
			defer upstream.Close()

			server, input, _ := authorizedFailureFixture(t, upstream, private)
			input.provider.ChatPath = "/v1/chat/completions"
			server.providers = map[string]*provider.Provider{input.provider.Name: input.provider}
			server.errorForwardLimit = limit
			var logBuf bytes.Buffer
			server.logger = slog.New(slog.NewTextHandler(&logBuf, nil))

			done := make(chan struct{})
			handler := server.endpointHandler(&chatEndpoint, nil)
			proxySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				handler(w, r)
			}))
			defer proxySrv.Close()

			resp, err := proxySrv.Client().Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"tinfoil_v3_cloud:model","messages":[{"role":"user","content":"hi"}]}`))
			if err != nil {
				t.Fatalf("client POST: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", resp.StatusCode)
			}
			if _, err := io.ReadAll(resp.Body); err == nil {
				t.Fatal("client read truncated oversized non-200 body without error; want aborted stream")
			}
			<-done
			if got := server.stats.activeNonStream.Load(); got != 0 {
				t.Fatalf("activeNonStream = %d, want 0", got)
			}
			if logs := logBuf.String(); !strings.Contains(logs, "status=upstream_error_too_large") {
				t.Fatalf("logs missing status=upstream_error_too_large: %s", logs)
			}
		})
	})

	t.Run("unpinned authorized provider aborts client stream on overflow", func(t *testing.T) {
		testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
			t.Helper()
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(oversized)
			})

			s, prov := newPublicationTestServer(t, authority, keyAttester{newVeniceSigningKey(t)}, upstream)
			bindTestEvidence(s, prov)
			s.errorForwardLimit = limit
			var logBuf bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logBuf, nil))

			done := make(chan struct{})
			handler := s.endpointHandler(&chatEndpoint, nil)
			proxySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				handler(w, r)
			}))
			defer proxySrv.Close()

			resp, err := proxySrv.Client().Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"nanogpt:model","messages":[{"role":"user","content":"hi"}]}`))
			if err != nil {
				t.Fatalf("client POST: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if _, err := io.ReadAll(resp.Body); err == nil {
				t.Fatal("client read truncated oversized non-200 body without error; want aborted stream")
			}
			<-done
			if got := s.stats.activeNonStream.Load(); got != 0 {
				t.Fatalf("activeNonStream = %d, want 0", got)
			}
			if logs := logBuf.String(); !strings.Contains(logs, "status=upstream_error_too_large") {
				t.Fatalf("logs missing status=upstream_error_too_large: %s", logs)
			}
		})
	})

	t.Run("material pool provider aborts client stream on overflow", func(t *testing.T) {
		testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
			t.Helper()
			model, err := e2ee.NewChutesSession()
			if err != nil {
				t.Fatal(err)
			}
			defer model.Zero()
			pubKey := model.MLKEMClientPubKeyBase64()
			upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(oversized)
			}))
			defer upstream.Close()

			s, _, _ := newChutesAuthTestServer(t, upstream.URL, &mockAttester{}, &countingPool{key: pubKey}, pubKey)
			s.errorForwardLimit = limit
			var logBuf bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logBuf, nil))

			done := make(chan struct{})
			handler := s.endpointHandler(&chatEndpoint, nil)
			proxySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				handler(w, r)
			}))
			defer proxySrv.Close()

			resp, err := proxySrv.Client().Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"chutes:model","messages":[{"role":"user","content":"hi"}]}`))
			if err != nil {
				t.Fatalf("client POST: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}
			if _, err := io.ReadAll(resp.Body); err == nil {
				t.Fatal("client read truncated oversized non-200 body without error; want aborted stream")
			}
			<-done
			if got := s.stats.activeNonStream.Load(); got != 0 {
				t.Fatalf("activeNonStream = %d, want 0", got)
			}
			if logs := logBuf.String(); !strings.Contains(logs, "status=upstream_error_too_large") {
				t.Fatalf("logs missing status=upstream_error_too_large: %s", logs)
			}
		})
	})

	t.Run("loopbackInfer recovers ErrAbortHandler on overflow", func(t *testing.T) {
		testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
			t.Helper()
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(oversized)
			})

			s, prov := newPublicationTestServer(t, authority, keyAttester{newVeniceSigningKey(t)}, upstream)
			bindTestEvidence(s, prov)
			s.errorForwardLimit = limit
			var logBuf bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logBuf, nil))

			body := []byte(`{"model":"nanogpt:model","messages":[{"role":"user","content":"hi"}]}`)
			resp := s.loopbackInfer(t.Context(), "nanogpt:model", body)
			if resp.Error != "upstream error response aborted" {
				t.Fatalf("loopbackInfer error = %q, want %q", resp.Error, "upstream error response aborted")
			}
			if got := s.stats.activeNonStream.Load(); got != 0 {
				t.Fatalf("activeNonStream = %d, want 0", got)
			}
			if logs := logBuf.String(); !strings.Contains(logs, "status=upstream_error_too_large") {
				t.Fatalf("logs missing status=upstream_error_too_large: %s", logs)
			}
		})
	})

	t.Run("authorized endpoint aborts client stream on boundary decryption error", func(t *testing.T) {
		testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
			t.Helper()
			private := authorizedTestKey(t)
			upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
				if err != nil {
					t.Error(err)
					return
				}
				_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
				chunks := [][]byte{bytes.Repeat([]byte("e"), int(limit)), []byte("tail")}
				encrypted, nonce := encryptAuthorizedTestResponse(t, private, encap, chunks)
				encrypted[len(encrypted)-1] ^= 1
				w.Header().Set("Ehbp-Response-Nonce", nonce)
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write(encrypted)
			}))
			defer upstream.Close()

			server, input, _ := authorizedFailureFixture(t, upstream, private)
			input.provider.ChatPath = "/v1/chat/completions"
			server.providers = map[string]*provider.Provider{input.provider.Name: input.provider}
			server.errorForwardLimit = limit

			done := make(chan struct{})
			handler := server.endpointHandler(&chatEndpoint, nil)
			proxySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				handler(w, r)
			}))
			defer proxySrv.Close()

			resp, err := proxySrv.Client().Post(proxySrv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"tinfoil_v3_cloud:model","messages":[{"role":"user","content":"hi"}]}`))
			if err != nil {
				t.Fatalf("client POST: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", resp.StatusCode)
			}
			if _, err := io.ReadAll(resp.Body); err == nil {
				t.Fatal("client read corrupt non-200 body without error; want aborted stream")
			}
			<-done
			if got := server.stats.activeNonStream.Load(); got != 0 {
				t.Fatalf("activeNonStream = %d, want 0", got)
			}
			if _, retained := server.authorizations.acquire(input.key); retained {
				t.Fatal("authorization remained cached after boundary decryption error")
			}
		})
	})
}
