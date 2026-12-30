package aci

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

const liveReceiptID = "rcpt-4d87e97c0a65f672036637e7"

// receiptServer serves the live receipt after notFound answers of HTTP 404,
// and counts the requests.
func receiptServer(t *testing.T, notFound int32, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	body, err := os.ReadFile("testdata/receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != ReceiptsPath+"/"+liveReceiptID || r.Header.Get("Authorization") != "Bearer key" {
			t.Errorf("request %s %s, Authorization %q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		switch {
		case n <= notFound:
			http.NotFound(w, r)
		case status != http.StatusOK:
			w.WriteHeader(status)
		default:
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestFetchReceipt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		notFound  int32
		status    int
		wantErr   string
		wantCalls int32
	}{
		{"first attempt", 0, http.StatusOK, "", 1},
		{"after two 404 answers", 2, http.StatusOK, "", 3},
		{"404 on every attempt", 3, http.StatusOK, "HTTP 404 after 3 attempts", 3},
		{"other status ends the fetch", 0, http.StatusInternalServerError, "HTTP 500", 1},
		{"401 ends the fetch", 0, http.StatusUnauthorized, "HTTP 401", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, calls := receiptServer(t, tc.notFound, tc.status)
			r, err := FetchReceipt(t.Context(), srv.Client(), srv.URL, "key", liveReceiptID)
			if tc.wantErr == "" && (err != nil || r == nil || r.ID != liveReceiptID) {
				t.Fatalf("FetchReceipt = %v, %v", r, err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			// Every HTTP answer that is not a receipt is the gateway's
			// statement (ErrReceiptNotServed).
			if tc.wantErr != "" && !errors.Is(err, ErrReceiptNotServed) {
				t.Errorf("err = %v, want ErrReceiptNotServed", err)
			}
			if got := calls.Load(); got != tc.wantCalls {
				t.Errorf("%d requests, want %d", got, tc.wantCalls)
			}
		})
	}
}

// The route of one id must serve the receipt of that id.
func TestFetchReceiptRefusesOtherReceipt(t *testing.T) {
	srv, _ := receiptServer(t, 0, http.StatusOK)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := os.ReadFile("testdata/receipt.json")
		_, _ = w.Write(body)
	})
	if _, err := FetchReceipt(t.Context(), srv.Client(), srv.URL, "key", "rcpt-other"); err == nil || !strings.Contains(err.Error(), "served receipt") {
		t.Fatalf("err = %v", err)
	}
}

// The caller's deadline ends the wait between attempts.
func TestFetchReceiptStopsAtDeadline(t *testing.T) {
	srv, calls := receiptServer(t, 3, http.StatusOK)
	ctx, cancel := context.WithTimeout(t.Context(), ReceiptRetryDelay/2)
	defer cancel()
	started := time.Now()
	if _, err := FetchReceipt(ctx, srv.Client(), srv.URL, "key", liveReceiptID); err == nil {
		t.Fatal("fetch succeeded after the deadline")
	}
	if calls.Load() != 1 || time.Since(started) >= ReceiptRetryDelay {
		t.Errorf("%d requests in %s, want 1 before the retry delay", calls.Load(), time.Since(started))
	}
}

// A transport failure and the end of the caller's context are not answers
// of the gateway, so they are not ErrReceiptNotServed.
func TestFetchReceiptTransportFailureIsNotAnAnswer(t *testing.T) {
	srv, _ := receiptServer(t, 0, http.StatusOK)
	srv.Config.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	_, err := FetchReceipt(t.Context(), srv.Client(), srv.URL, "key", liveReceiptID)
	if err == nil || errors.Is(err, ErrReceiptNotServed) || errors.Is(err, ErrMalformedReceipt) {
		t.Fatalf("aborted fetch: err = %v, want a transport error", err)
	}
	slow, _ := receiptServer(t, 3, http.StatusOK)
	ctx, cancel := context.WithTimeout(t.Context(), ReceiptRetryDelay/2)
	defer cancel()
	if _, err := FetchReceipt(ctx, slow.Client(), slow.URL, "key", liveReceiptID); err == nil || errors.Is(err, ErrReceiptNotServed) {
		t.Fatalf("fetch at the deadline: err = %v, want the context error", err)
	}
}

func TestFetchReceiptNeedsAPIKey(t *testing.T) {
	srv, calls := receiptServer(t, 0, http.StatusOK)
	if _, err := FetchReceipt(t.Context(), srv.Client(), srv.URL, "", liveReceiptID); err == nil || calls.Load() != 0 {
		t.Fatalf("err = %v, %d requests", err, calls.Load())
	}
}

func TestReceiptID(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		ok     bool
	}{
		{"live form", []string{liveReceiptID}, true},
		{"absent", nil, false},
		{"two values", []string{"a", "b"}, false},
		{"empty", []string{""}, false},
		{"path separator", []string{"rcpt/../x"}, false},
		{"query", []string{"rcpt?x=1"}, false},
		{"too long", []string{strings.Repeat("a", 129)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.values {
				h.Add("X-Receipt-Id", v)
			}
			id, err := ReceiptID(h)
			if (err == nil) != tc.ok || (tc.ok && id != tc.values[0]) {
				t.Fatalf("ReceiptID = %q, %v", id, err)
			}
		})
	}
}

// FetchReceiptUntil retries HTTP 404 past the three attempts of
// FetchReceipt, until its context ends; a receipt that is never served is
// ErrReceiptNotServed at that bound.
func TestFetchReceiptUntil(t *testing.T) {
	srv, calls := receiptServer(t, 5, http.StatusOK)
	r, err := FetchReceiptUntil(t.Context(), srv.Client(), srv.URL, "key", liveReceiptID)
	if err != nil || r == nil || r.ID != liveReceiptID || calls.Load() != 6 {
		t.Fatalf("FetchReceiptUntil = %v, %v after %d requests, want the receipt after 6", r, err, calls.Load())
	}
	never, _ := receiptServer(t, 1<<30, http.StatusOK)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := FetchReceiptUntil(ctx, never.Client(), never.URL, "key", liveReceiptID); !errors.Is(err, ErrReceiptNotServed) {
		t.Fatalf("err = %v, want ErrReceiptNotServed at the bound", err)
	}
}

func TestReceiptDiagnostics(t *testing.T) {
	const marker = "rcpt-private-identifier"
	for _, mode := range []string{"mismatch", "malformed", "missing", "abort", "cancel", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "mismatch":
					b, err := os.ReadFile("testdata/receipt.json")
					if err != nil {
						t.Error("load receipt")
					}
					_, _ = w.Write(b)
				case "malformed":
					_, _ = w.Write([]byte(`{"receipt_id":"` + marker + `"}`))
				case "missing":
					w.WriteHeader(http.StatusNotFound)
				case "abort":
					panic(http.ErrAbortHandler)
				default:
					<-r.Context().Done()
				}
			}))
			defer srv.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var want error
			switch mode {
			case "cancel":
				cancel()
				want = context.Canceled
			case "timeout":
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer stop()
				want = context.DeadlineExceeded
			case "missing":
				want = ErrReceiptNotServed
			case "mismatch", "malformed":
				want = ErrMalformedReceipt
			}
			_, err := FetchReceipt(ctx, srv.Client(), srv.URL, "key", marker)
			if err == nil || (want != nil && !errors.Is(err, want)) || strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), liveReceiptID) {
				t.Error("unsafe or misclassified receipt error")
			}
		})
	}
}

func TestReceiptPinFailure(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		srv := a.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("sent receipt ID over rejected connection") }))
		defer srv.Close()
		authority, err := tlsct.HTTPSOriginAuthority(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		identity, err := tlsct.NewTransportIdentity(authority, strings.Repeat("ab", 32))
		if err != nil {
			t.Fatal(err)
		}
		client, err := tlsct.NewSPKIPinnedHTTPClientWithTransport(0, &http.Transport{Proxy: nil}, identity, tlsct.CTDisabled)
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		_, err = FetchReceipt(t.Context(), client, srv.URL, "test", "private-lookup")
		if !errors.Is(err, tlsct.ErrSPKIMismatch) || !tlsct.IsOriginTrustFailure(err) || strings.Contains(err.Error(), "private-lookup") {
			t.Error("lost pin failure classification or exposed URL")
		}
	})
}
