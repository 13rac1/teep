package attestation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// pocStagedPeer starts a TLS trust-server peer. The first request gets the
// stage 1 handler and every later request gets the stage 2 handler.
func pocStagedPeer(t *testing.T, stage1, stage2 http.HandlerFunc) *httptest.Server {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			stage1(w, r)
			return
		}
		stage2(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func pocStage1OK(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{
		"machineId": "machine-aaa", "moniker": "alice", "nonce": "nonce0",
	})
}

func pocCheck(t *testing.T, srv *httptest.Server, quorum int) *PoCResult {
	t.Helper()
	c := NewPoCClient([]string{srv.URL}, quorum, srv.Client())
	return c.CheckQuote(context.Background(), testHexQuote)
}

func requirePoCRefusal(t *testing.T, res *PoCResult, want string) {
	t.Helper()
	if res.Err == nil || !strings.Contains(res.Err.Error(), want) {
		t.Fatalf("Err = %v, want error containing %q", res.Err, want)
	}
	if res.Registered || res.JWT != "" {
		t.Errorf("refused result is registered or carries a JWT: %+v", res)
	}
}

func TestCheckQuoteRefusesStage1HTTPError(t *testing.T) {
	srv := pocStagedPeer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "overloaded", http.StatusServiceUnavailable)
	}, nil)
	requirePoCRefusal(t, pocCheck(t, srv, 1), "returned HTTP 503")
}

func TestCheckQuoteRefusesStage1MalformedJSON(t *testing.T) {
	srv := pocStagedPeer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}, nil)
	requirePoCRefusal(t, pocCheck(t, srv, 1), "parse response")
}

func TestCheckQuoteRefusesStage1MissingMoniker(t *testing.T) {
	srv := pocStagedPeer(t, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"machineId": "m", "nonce": "n"})
	}, nil)
	requirePoCRefusal(t, pocCheck(t, srv, 1), "missing moniker/nonce")
}

func TestCheckQuoteRefusesStage1TruncatedBody(t *testing.T) {
	srv := pocStagedPeer(t, func(w http.ResponseWriter, _ *http.Request) {
		truncatedBody(w, `{"moniker":`)
	}, nil)
	requirePoCRefusal(t, pocCheck(t, srv, 1), "read response")
}

func TestCheckQuoteRefusesQuorumAboveReachablePeers(t *testing.T) {
	srv := pocStagedPeer(t, pocStage1OK, nil)
	requirePoCRefusal(t, pocCheck(t, srv, 2), "1 of 1 peers responded, need 2; registration not checked")
}

func TestCheckQuoteRefusesInvalidPeerURL(t *testing.T) {
	c := NewPoCClient([]string{"https://peer.invalid\x7f"}, 1, http.DefaultClient)
	res := c.CheckQuote(context.Background(), testHexQuote)
	if _, ok := errors.AsType[*url.Error](res.Err); !ok {
		t.Fatalf("Err = %v, want a *url.Error", res.Err)
	}
	requirePoCRefusal(t, res, "stage 1 POST to")
}

func TestPostJSONRefusesUnmarshalablePayload(t *testing.T) {
	c := NewPoCClient(nil, 1, http.DefaultClient)
	res, err := c.postJSON(context.Background(), "https://peer.invalid", "/get_jwt", make(chan int))
	if err == nil || !strings.Contains(err.Error(), "marshal request") {
		t.Fatalf("res = %v, err = %v, want marshal request error", res, err)
	}
}

func TestCheckQuoteRefusesStage2ConnectionAbort(t *testing.T) {
	srv := pocStagedPeer(t, pocStage1OK, func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	})
	requirePoCRefusal(t, pocCheck(t, srv, 1), "stage 2 POST to")
}

func TestCheckQuoteRefusesStage2MalformedJSON(t *testing.T) {
	srv := pocStagedPeer(t, pocStage1OK, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[1]"))
	})
	requirePoCRefusal(t, pocCheck(t, srv, 1), "stage 2: parse response")
}

func TestCheckQuoteRefusesStage2MalformedPartialSignatures(t *testing.T) {
	srv := pocStagedPeer(t, pocStage1OK, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"alice": 5}`))
	})
	requirePoCRefusal(t, pocCheck(t, srv, 1), "parse partial sigs")
}

func TestCheckQuoteRefusesJWTForOtherQuote(t *testing.T) {
	// The final JWT binds a different quote than the one sent. The client
	// must refuse it and must not report a registration.
	srv := pocStagedPeer(t, pocStage1OK, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"jwt": makePoCJWT("machine-aaa", "label", "11223344"),
		})
	})
	requirePoCRefusal(t, pocCheck(t, srv, 1), "PoC JWT validation")
}

func TestCheckQuoteRefusesJWTOutsideVerificationTime(t *testing.T) {
	// The JWT timestamp is now. A client pinned to a time one hour earlier
	// must refuse it, which shows the pinned time reaches the claim check.
	jwtStr := makePoCJWT("machine-aaa", "label", testHexQuote)
	handler := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"jwt": jwtStr})
	}

	pinned := pocStagedPeer(t, pocStage1OK, handler)
	c := NewPoCClient([]string{pinned.URL}, 1, pinned.Client()).
		WithVerificationTime(time.Now().Add(-time.Hour))
	requirePoCRefusal(t, c.CheckQuote(context.Background(), testHexQuote), "outside")

	live := pocStagedPeer(t, pocStage1OK, handler)
	res := pocCheck(t, live, 1)
	if res.Err != nil || !res.Registered || res.MachineID != "machine-aaa" {
		t.Fatalf("live clock result = %+v, want registered machine-aaa", res)
	}
}

func TestVerifyPoCJWTClaimsRefusesInvalidHexQuote(t *testing.T) {
	token := buildTestJWT(t, map[string]any{
		"exp":        time.Now().Add(time.Hour).Unix(),
		"machine_id": "deadbeef",
		"quote_hash": "00",
		"timestamp":  time.Now().Unix(),
	})
	claims, err := verifyPoCJWTClaims(context.Background(), token, "zz", "deadbeef")
	if err == nil || !strings.Contains(err.Error(), "decode hex quote") {
		t.Fatalf("claims = %v, err = %v, want decode hex quote", claims, err)
	}
}
