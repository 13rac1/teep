package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestAttestationFactorySharedBudget(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		server := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
		var requests atomic.Int32
		var recordings []*capture.RecordingTransport
		factory := NewAttestationClientFactory(false, tlsct.NewSocketBudget(2), func(base http.RoundTripper) http.RoundTripper {
			recorder := capture.WrapRecording(tlsct.WrapCounting(base, func() { requests.Add(1) }, nil))
			recordings = append(recordings, recorder)
			return recorder
		})
		clients := []*http.Client{factory.NewClient(), factory.NewClient(), factory.NewClient()}
		for _, client := range clients {
			t.Cleanup(client.CloseIdleConnections)
		}
		var wg sync.WaitGroup
		for _, client := range clients[:2] {
			wg.Go(func() {
				if _, err := factoryRequest(t, client, server.URL); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if _, err := factoryRequest(t, clients[2], server.URL); !errors.Is(err, tlsct.ErrConnectionCapacity) {
			t.Fatalf("third pool: %v", err)
		}
		if requests.Load() != 3 {
			t.Fatalf("capacity failure retried: %d requests", requests.Load())
		}
		// Metadata can acquire the same address through its independent budget.
		metadata := NewAttestationClient(false)
		defer metadata.CloseIdleConnections()
		if _, err := factoryRequest(t, metadata, server.URL); err != nil {
			t.Fatal(err)
		}
		clients[0].CloseIdleConnections()
		if reused, err := factoryRequest(t, clients[1], server.URL); err != nil || !reused {
			t.Fatalf("other pool lost its connection: reused=%v err=%v", reused, err)
		}
		if _, err := factoryRequest(t, clients[2], server.URL); err != nil {
			t.Fatalf("closed permit was not released: %v", err)
		}
		for i, recorder := range recordings {
			if len(recorder.Snapshot()) == 0 {
				t.Fatalf("pool %d bypassed capture", i)
			}
		}
	})
}

func TestAttestationFactoryFullPooledAllowance(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		server := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
		factory := NewAttestationClientFactory(false, tlsct.NewSocketBudget(tlsct.MaxConnectionsPerHost), nil)
		for range tlsct.MaxConnectionsPerHost {
			client := factory.NewClient()
			t.Cleanup(client.CloseIdleConnections)
			if _, err := factoryRequest(t, client, server.URL); err != nil {
				t.Fatal(err)
			}
		}
		excess := factory.NewClient()
		defer excess.CloseIdleConnections()
		if _, err := factoryRequest(t, excess, server.URL); !errors.Is(err, tlsct.ErrConnectionCapacity) {
			t.Fatalf("excess pool: %v", err)
		}
	})
}

func factoryRequest(t *testing.T, client *http.Client, endpoint string) (bool, error) {
	t.Helper()
	var reused bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return reused, err
}

func TestAttestationFactoryReservesFreshCapacity(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		server := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
		factory := NewAttestationClientFactory(false, tlsct.NewAttestationSocketBudget(2), nil)
		pooled, collateral, fresh, excess := factory.NewClient(), factory.NewClient(), factory.NewFreshClient(), factory.NewFreshClient()
		for _, client := range []*http.Client{pooled, collateral, fresh, excess} {
			t.Cleanup(client.CloseIdleConnections)
		}
		if _, err := factoryRequest(t, pooled, server.URL); err != nil {
			t.Fatal(err)
		}
		if _, err := factoryRequest(t, collateral, server.URL); !errors.Is(err, tlsct.ErrConnectionCapacity) {
			t.Fatalf("pooled share exceeded: %v", err)
		}
		if _, err := factoryRequest(t, fresh, server.URL); err != nil {
			t.Fatalf("reserved fresh capacity unavailable: %v", err)
		}
		if _, err := factoryRequest(t, excess, server.URL); !errors.Is(err, tlsct.ErrConnectionCapacity) {
			t.Fatalf("fresh factories multiplied aggregate capacity: %v", err)
		}
		fresh.CloseIdleConnections()
		if reused, err := factoryRequest(t, pooled, server.URL); err != nil || !reused {
			t.Fatalf("fresh cleanup affected pooled connection: reuse=%v err=%v", reused, err)
		}
		if _, err := factoryRequest(t, collateral, server.URL); !errors.Is(err, tlsct.ErrConnectionCapacity) {
			t.Fatalf("collateral acquired reserved slot: %v", err)
		}
		pooled.CloseIdleConnections()
		if _, err := factoryRequest(t, collateral, server.URL); err != nil {
			t.Fatalf("collateral did not recover after physical close: %v", err)
		}
		if _, err := factoryRequest(t, excess, server.URL); err != nil {
			t.Fatalf("fresh permit not released: %v", err)
		}
	})
}

func TestAttestationFactorySPKIPinnedFreshClient(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		server := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
		u, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		fp := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
		identity, err := tlsct.NewTransportIdentity(u.Host, hex.EncodeToString(fp[:]))
		if err != nil {
			t.Fatal(err)
		}

		var counted atomic.Int32
		factory := NewAttestationClientFactory(true, tlsct.NewAttestationSocketBudget(2), func(base http.RoundTripper) http.RoundTripper {
			return tlsct.WrapCounting(base, func() { counted.Add(1) }, nil)
		})

		pooled := factory.NewClient()
		t.Cleanup(pooled.CloseIdleConnections)
		pinned1, err := factory.NewSPKIPinnedFreshClient(t.Context(), identity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pinned1.CloseIdleConnections)
		pinned2, err := factory.NewSPKIPinnedFreshClient(t.Context(), identity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pinned2.CloseIdleConnections)

		if _, err := factoryRequest(t, pooled, server.URL); err != nil {
			t.Fatal(err)
		}
		// Uses reserved fresh slot while pooled holds slot 1.
		if _, err := factoryRequest(t, pinned1, server.URL); err != nil {
			t.Fatalf("pinned fresh client failed to use reserved slot: %v", err)
		}
		// Aggregate limit (2) is full; pinned2 must fail with ErrConnectionCapacity.
		if _, err := factoryRequest(t, pinned2, server.URL); !errors.Is(err, tlsct.ErrConnectionCapacity) {
			t.Fatalf("second pinned fresh client err = %v, want ErrConnectionCapacity", err)
		}
		if counted.Load() != 3 {
			t.Fatalf("counted requests = %d, want 3", counted.Load())
		}
		// Closing pinned1 releases its permit for pinned2.
		pinned1.CloseIdleConnections()
		if _, err := factoryRequest(t, pinned2, server.URL); err != nil {
			t.Fatalf("pinned2 after release: %v", err)
		}

		// Canceled parent context stops dials on new pinned fresh clients.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		canceledClient, err := factory.NewSPKIPinnedFreshClient(canceledCtx, identity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(canceledClient.CloseIdleConnections)
		if _, err := factoryRequest(t, canceledClient, server.URL); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled pinned fresh client err = %v, want context.Canceled", err)
		}
	})
}
