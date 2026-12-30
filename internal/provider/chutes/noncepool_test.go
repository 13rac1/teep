package chutes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/provider"
)

func TestNoncePool_Take(t *testing.T) {
	chuteID := "test-chute-uuid-0001-0002-000000000001"
	instancesResp := e2eInstancesResponse{
		Instances: []e2eInstance{
			{
				InstanceID: "inst-1",
				E2EPubKey:  "base64pubkey1",
				Nonces:     []string{"nonce-a", "nonce-b", "nonce-c"},
			},
			{
				InstanceID: "inst-2",
				E2EPubKey:  "base64pubkey2",
				Nonces:     []string{"nonce-d", "nonce-e"},
			},
		},
		NonceExpIn: 60,
	}

	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		switch r.URL.Path {
		case "/e2e/instances/" + chuteID:
			json.NewEncoder(w).Encode(instancesResp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	resolver := &fakeResolver{id: chuteID}
	pool := NewNoncePool(srv.URL, "test-key", resolver, srv.Client())

	ctx := context.Background()

	// Take 5 nonces — should consume all from both instances.
	seen := make(map[string]bool)
	for i := range 5 {
		mat, err := pool.Take(ctx, "test-model")
		if err != nil {
			t.Fatalf("Take %d: %v", i, err)
		}
		if mat.ChuteID != chuteID {
			t.Errorf("Take %d: ChuteID = %q, want %q", i, mat.ChuteID, chuteID)
		}
		key := mat.InstanceID + ":" + mat.E2ENonce
		if seen[key] {
			t.Errorf("Take %d: duplicate nonce %q", i, key)
		}
		seen[key] = true
	}

	// Should have fetched instances exactly once.
	if callCount != 1 {
		t.Errorf("API calls = %d, want 1 (nonces should be pooled)", callCount)
	}

	// Take 6th nonce — pool is empty, should trigger refresh.
	mat, err := pool.Take(ctx, "test-model")
	if err != nil {
		t.Fatalf("Take 6: %v", err)
	}
	if callCount != 2 {
		t.Errorf("API calls = %d, want 2 (refresh on empty pool)", callCount)
	}
	_ = mat
}

func TestNoncePool_PrefersHealthyInstances(t *testing.T) {
	chuteID := "test-chute-uuid-0001-0002-000000000002"
	instancesResp := e2eInstancesResponse{
		Instances: []e2eInstance{
			{
				InstanceID: "inst-bad",
				E2EPubKey:  "pk-bad",
				Nonces:     []string{"nonce-1", "nonce-2"},
			},
			{
				InstanceID: "inst-good",
				E2EPubKey:  "pk-good",
				Nonces:     []string{"nonce-3", "nonce-4"},
			},
		},
		NonceExpIn: 60,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(instancesResp)
	}))
	defer srv.Close()

	resolver := &fakeResolver{id: chuteID}
	pool := NewNoncePool(srv.URL, "test-key", resolver, srv.Client())

	ctx := context.Background()

	// Prime the pool.
	_, err := pool.Take(ctx, "test-model")
	if err != nil {
		t.Fatal(err)
	}

	// Mark inst-bad as failed.
	pool.MarkFailed(chuteID, "inst-bad")

	// Next take should prefer inst-good.
	mat, err := pool.Take(ctx, "test-model")
	if err != nil {
		t.Fatal(err)
	}
	if mat.InstanceID != "inst-good" {
		t.Errorf("InstanceID = %q, want inst-good (fewer failures)", mat.InstanceID)
	}
}

func TestNoncePool_ExpiresNonces(t *testing.T) {
	chuteID := "test-chute-uuid-0001-0002-000000000003"
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		json.NewEncoder(w).Encode(e2eInstancesResponse{
			Instances: []e2eInstance{
				{
					InstanceID: "inst-1",
					E2EPubKey:  "pk-1",
					Nonces:     []string{"nonce-1"},
				},
			},
			NonceExpIn: 1, // 1 second TTL
		})
	}))
	defer srv.Close()

	resolver := &fakeResolver{id: chuteID}
	pool := NewNoncePool(srv.URL, "test-key", resolver, srv.Client())

	ctx := context.Background()

	// First take: fetches and uses nonce-1.
	mat, err := pool.Take(ctx, "test-model")
	if err != nil {
		t.Fatal(err)
	}
	if mat.E2ENonce != "nonce-1" {
		t.Errorf("nonce = %q, want nonce-1", mat.E2ENonce)
	}
	if callCount != 1 {
		t.Errorf("calls = %d, want 1", callCount)
	}

	// Wait for expiry (TTL=1s, but we subtract 5s margin so it expires immediately
	// ... the safety margin reduces TTL to negative effectively for TTL <= margin*2).
	// For TTL=1 <= 5*2=10, no margin is subtracted, so it's 1s.
	time.Sleep(1100 * time.Millisecond)

	// Second take: pool expired, should refetch.
	_, err = pool.Take(ctx, "test-model")
	if err != nil {
		t.Fatal(err)
	}
	if callCount != 2 {
		t.Errorf("calls = %d, want 2 (pool should have expired)", callCount)
	}
}

func TestNoncePool_Invalidate(t *testing.T) {
	chuteID := "test-chute-uuid-0001-0002-000000000004"
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		json.NewEncoder(w).Encode(e2eInstancesResponse{
			Instances: []e2eInstance{
				{
					InstanceID: "inst-1",
					E2EPubKey:  "pk-1",
					Nonces:     []string{"nonce-1", "nonce-2"},
				},
			},
			NonceExpIn: 60,
		})
	}))
	defer srv.Close()

	resolver := &fakeResolver{id: chuteID}
	pool := NewNoncePool(srv.URL, "test-key", resolver, srv.Client())

	ctx := context.Background()

	if _, err := pool.Take(ctx, "test-model"); err != nil {
		t.Fatalf("first Take: %v", err)
	}
	if callCount != 1 {
		t.Fatalf("calls = %d, want 1", callCount)
	}

	pool.Invalidate(chuteID)

	if _, err := pool.Take(ctx, "test-model"); err != nil {
		t.Fatalf("second Take after Invalidate: %v", err)
	}
	if callCount != 2 {
		t.Errorf("calls = %d, want 2 (invalidated pool should refetch)", callCount)
	}
}

func TestNoncePool_ConcurrentTake(t *testing.T) {
	chuteID := "test-chute-uuid-0001-0002-000000000005"
	nonces := make([]string, 100)
	for i := range nonces {
		nonces[i] = "nonce-" + string(rune('A'+i%26)) + string(rune('0'+i/26))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(e2eInstancesResponse{
			Instances: []e2eInstance{
				{
					InstanceID: "inst-1",
					E2EPubKey:  "pk-1",
					Nonces:     nonces,
				},
			},
			NonceExpIn: 60,
		})
	}))
	defer srv.Close()

	resolver := &fakeResolver{id: chuteID}
	pool := NewNoncePool(srv.URL, "test-key", resolver, srv.Client())

	ctx := context.Background()
	var mu sync.Mutex
	seen := make(map[string]bool)
	var wg sync.WaitGroup

	for range 50 {
		wg.Go(func() {
			mat, err := pool.Take(ctx, "test-model")
			if err != nil {
				t.Errorf("concurrent Take: %v", err)
				return
			}
			mu.Lock()
			if seen[mat.E2ENonce] {
				t.Errorf("duplicate nonce: %s", mat.E2ENonce)
			}
			seen[mat.E2ENonce] = true
			mu.Unlock()
		})
	}
	wg.Wait()

	mu.Lock()
	if len(seen) != 50 {
		t.Errorf("unique nonces = %d, want 50", len(seen))
	}
	mu.Unlock()
}

func TestNoncePool_CallerCancelDoesNotAbortPeerRefresh(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	var fetches atomic.Int32

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fetches.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"nonce_expires_in": 60,
			"instances": []map[string]any{{
				"instance_id": "inst-1",
				"e2e_pubkey":  "pk-1",
				"nonces":      []string{"n1", "n2"},
			}},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer ts.Close()
	defer unlock()

	pool := NewNoncePool(ts.URL, "key", &fakeResolver{id: "chute-cancel-test"}, ts.Client())

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1Ch := make(chan error, 1)
	go func() {
		_, err := pool.Take(ctx1, "model")
		err1Ch <- err
	}()

	<-started
	mat2Ch := make(chan *provider.E2EEMaterial, 1)
	err2Ch := make(chan error, 1)
	go func() {
		m, err := pool.Take(context.Background(), "model")
		mat2Ch <- m
		err2Ch <- err
	}()

	// Give caller 2 a moment to join singleflight, then cancel caller 1.
	time.Sleep(25 * time.Millisecond)
	cancel1()

	if err := <-err1Ch; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller 1 err = %v, want context.Canceled", err)
	}
	unlock()

	if err := <-err2Ch; err != nil {
		t.Fatalf("caller 2 failed after caller 1 canceled: %v", err)
	}
	if mat := <-mat2Ch; mat == nil || mat.InstanceID != "inst-1" {
		t.Fatalf("caller 2 material = %+v, want inst-1", mat)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1 shared refresh", got)
	}
}

func TestNoncePool_InvalidateMidRefreshDiscardsStaleSnapshot(t *testing.T) {
	const chuteID = "chute-invalidate-race"
	fetch1Started := make(chan struct{})
	releaseFetch1 := make(chan struct{})
	var releaseOnce sync.Once
	unlockFetch1 := func() { releaseOnce.Do(func() { close(releaseFetch1) }) }
	var fetches atomic.Int32

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			close(fetch1Started)
			<-releaseFetch1
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nonce_expires_in": 60,
				"instances": []map[string]any{{
					"instance_id": "inst-stale",
					"e2e_pubkey":  "pk-stale",
					"nonces":      []string{"stale-1", "stale-2"},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nonce_expires_in": 60,
			"instances": []map[string]any{{
				"instance_id": "inst-fresh",
				"e2e_pubkey":  "pk-fresh",
				"nonces":      []string{"fresh-1", "fresh-2"},
			}},
		})
	}))
	defer ts.Close()
	defer unlockFetch1()

	pool := NewNoncePool(ts.URL, "key", &fakeResolver{id: chuteID}, ts.Client())

	type takeResult struct {
		mat *provider.E2EEMaterial
		err error
	}
	res1Ch := make(chan takeResult, 1)
	go func() {
		mat, err := pool.Take(context.Background(), "model")
		res1Ch <- takeResult{mat: mat, err: err}
	}()

	<-fetch1Started
	// Invalidate while fetch #1 is in flight.
	pool.Invalidate(chuteID)
	unlockFetch1()

	res1 := <-res1Ch
	if res1.err == nil {
		t.Fatalf("expected error after invalidated fetch #1 was discarded, got material %+v", res1.mat)
	}
	if res1.mat != nil {
		t.Fatalf("expected nil material for invalidated fetch #1, got %+v", res1.mat)
	}

	// Verify the stale snapshot was not stored and a subsequent Take fetches fresh epoch.
	mat2, err := pool.Take(context.Background(), "model")
	if err != nil {
		t.Fatalf("Take after invalidation failed: %v", err)
	}
	if mat2.InstanceID != "inst-fresh" || mat2.E2ENonce != "fresh-1" {
		t.Fatalf("material = %+v, want inst-fresh/fresh-1", mat2)
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestNoncePool_InvalidateMidRefreshAllowsConcurrentFreshFetchWithoutClobber(t *testing.T) {
	const chuteID = "chute-invalidate-clobber"
	fetch1Started := make(chan struct{})
	releaseFetch1 := make(chan struct{})
	var releaseOnce sync.Once
	unlockFetch1 := func() { releaseOnce.Do(func() { close(releaseFetch1) }) }
	var fetches atomic.Int32

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			close(fetch1Started)
			<-releaseFetch1
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nonce_expires_in": 60,
				"instances": []map[string]any{{
					"instance_id": "inst-stale",
					"e2e_pubkey":  "pk-stale",
					"nonces":      []string{"stale-1", "stale-2"},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nonce_expires_in": 60,
			"instances": []map[string]any{{
				"instance_id": "inst-fresh",
				"e2e_pubkey":  "pk-fresh",
				"nonces":      []string{"fresh-1", "fresh-2", "fresh-3"},
			}},
		})
	}))
	defer ts.Close()
	defer unlockFetch1()

	pool := NewNoncePool(ts.URL, "key", &fakeResolver{id: chuteID}, ts.Client())

	type takeResult struct {
		mat *provider.E2EEMaterial
		err error
	}
	res1Ch := make(chan takeResult, 1)
	go func() {
		mat, err := pool.Take(context.Background(), "model")
		res1Ch <- takeResult{mat: mat, err: err}
	}()

	<-fetch1Started
	// Invalidate while fetch #1 is still blocked; forget allows caller #2 to start fetch #2 immediately.
	pool.Invalidate(chuteID)

	mat2, err := pool.Take(context.Background(), "model")
	if err != nil {
		t.Fatalf("concurrent fresh Take failed: %v", err)
	}
	if mat2.InstanceID != "inst-fresh" {
		t.Fatalf("fresh Take InstanceID = %q, want inst-fresh", mat2.InstanceID)
	}

	// Now let stale fetch #1 finish and verify it does not overwrite fresh nonces.
	unlockFetch1()
	res1 := <-res1Ch
	if res1.err != nil {
		t.Fatalf("caller #1 Take failed despite populated fresh pool: %v", res1.err)
	}
	if res1.mat.InstanceID != "inst-fresh" {
		t.Fatalf("caller #1 received stale material %+v", res1.mat)
	}

	mat3, err := pool.Take(context.Background(), "model")
	if err != nil {
		t.Fatalf("subsequent Take failed: %v", err)
	}
	if mat3.InstanceID != "inst-fresh" {
		t.Fatalf("subsequent Take received clobbered material %+v", mat3)
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestNoncePool_RefreshEpochCapturedBeforeInvalidate(t *testing.T) {
	const chuteID = "chute-epoch-before-worker"
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nonce_expires_in": 60,
			"instances": []map[string]any{{
				"instance_id": "inst-stale",
				"e2e_pubkey":  "pk-stale",
				"nonces":      []string{"stale-1"},
			}},
		})
	}))
	defer ts.Close()

	pool := NewNoncePool(ts.URL, "key", &fakeResolver{id: chuteID}, ts.Client())
	// Simulate flight registered at epoch 0, followed by Invalidate before doRefresh runs.
	pool.mu.Lock()
	registeredEpoch := pool.epochs[chuteID]
	pool.mu.Unlock()
	pool.Invalidate(chuteID)

	if err := pool.doRefresh(context.Background(), chuteID, registeredEpoch); err != nil {
		t.Fatalf("doRefresh returned unexpected error: %v", err)
	}
	if m := pool.take(context.Background(), chuteID); m != nil {
		t.Fatalf("stale refresh published despite pre-worker invalidation: %+v", m)
	}
}

// fakeResolver is a test helper that returns a fixed chute UUID.
type fakeResolver struct {
	id string
}

func (r *fakeResolver) Resolve(_ context.Context, _ string) (string, error) {
	return r.id, nil
}

// ---------------------------------------------------------------------------
// NewNoncePool nil-guard panics
// ---------------------------------------------------------------------------

func TestNewNoncePool_NilResolver(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic for nil resolver")
		}
	}()
	NewNoncePool("http://example.com", "key", nil, &http.Client{})
}

func TestNewNoncePool_NilClient(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic for nil client")
		}
	}()
	NewNoncePool("http://example.com", "key", &fakeResolver{id: "test"}, nil)
}
