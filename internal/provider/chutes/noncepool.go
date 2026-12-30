package chutes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
	"golang.org/x/sync/singleflight"
)

const noncePoolRefreshTimeout = 30 * time.Second

// modelResolver abstracts model name → chute UUID resolution for testing.
type modelResolver interface {
	Resolve(ctx context.Context, model string) (string, error)
}

// NoncePool caches the /e2e/instances/ response and serves nonces from
// the pool without re-fetching. When all nonces are consumed or expired,
// a fresh batch is fetched automatically.
//
// This mirrors the nonce caching strategy in chutesai/e2ee-proxy's
// e2ee_discovery.lua and eliminates the per-request /e2e/instances +
// /chutes/{id}/evidence roundtrips that made E2EE requests slow.
type NoncePool struct {
	baseURL  string
	apiKey   string
	client   *http.Client
	resolver modelResolver

	mu       sync.Mutex
	refresh  singleflight.Group        // per-chute refresh dedup
	pools    map[string]*chutePool     // keyed by chute UUID
	failures map[string]map[string]int // chute UUID → instance ID → failure count
	epochs   map[string]uint64         // per-chute invalidation generation
}

// chutePool holds cached instances and their remaining nonces for one chute.
type chutePool struct {
	instances []poolInstance
	expiresAt time.Time
}

// poolInstance is one instance with remaining nonces.
type poolInstance struct {
	instanceID string
	e2ePubKey  string
	nonces     []string
}

// NewNoncePool creates a NoncePool that fetches from the given base URL.
// Panics if resolver or client is nil (programmer error caught at startup).
func NewNoncePool(baseURL, apiKey string, resolver modelResolver, client *http.Client) *NoncePool {
	if resolver == nil {
		panic("noncepool: resolver must not be nil")
	}
	if client == nil {
		panic("noncepool: client must not be nil")
	}
	return &NoncePool{
		baseURL:  baseURL,
		apiKey:   apiKey,
		client:   client,
		resolver: resolver,
		pools:    make(map[string]*chutePool),
		failures: make(map[string]map[string]int),
		epochs:   make(map[string]uint64),
	}
}

// Take returns E2EE material for one request: a live instance with its
// ML-KEM pubkey and a single-use nonce. The nonce is consumed (removed
// from the pool) atomically. If the pool is empty or expired, a fresh
// batch is fetched from /e2e/instances/{chute}.
func (p *NoncePool) Take(ctx context.Context, model string) (*provider.E2EEMaterial, error) {
	chuteID, err := p.resolver.Resolve(ctx, model)
	if err != nil {
		return nil, fmt.Errorf("nonce pool: resolve model: %w", err)
	}

	// Fast path and flight registration under p.mu so startEpoch is captured
	// atomically with singleflight registration (same lock order as Invalidate:
	// p.mu -> singleflight.Group mutex).
	p.mu.Lock()
	if m := p.takeLocked(ctx, chuteID); m != nil {
		p.mu.Unlock()
		return m, nil
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	startEpoch := p.epochs[chuteID]
	ch := p.refresh.DoChan(chuteID, func() (any, error) {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), noncePoolRefreshTimeout)
		defer cancel()
		return nil, p.doRefresh(refreshCtx, chuteID, startEpoch)
	})
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
	}

	if m := p.take(ctx, chuteID); m != nil {
		return m, nil
	}
	return nil, fmt.Errorf("nonce pool: no nonces available for chute %s after refresh", chuteID)
}

// MarkFailed records that an instance failed, so future Take calls prefer
// other instances. Does not remove the instance — it may recover.
func (p *NoncePool) MarkFailed(chuteID, instanceID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failures[chuteID] == nil {
		p.failures[chuteID] = make(map[string]int)
	}
	p.failures[chuteID][instanceID]++
}

// Invalidate discards cached nonces for a chute, forgets any in-flight
// refresh so new callers start a fresh fetch, and advances the chute's
// invalidation generation so stale in-flight snapshots are discarded.
func (p *NoncePool) Invalidate(chuteID string) {
	p.mu.Lock()
	p.epochs[chuteID]++
	delete(p.pools, chuteID)
	delete(p.failures, chuteID)
	p.refresh.Forget(chuteID)
	p.mu.Unlock()
}

// FetchE2EEMaterial implements provider.E2EEMaterialFetcher.
func (p *NoncePool) FetchE2EEMaterial(ctx context.Context, model string) (*provider.E2EEMaterial, error) {
	return p.Take(ctx, model)
}

// CloseIdleConnections releases idle connections owned by this component.
func (p *NoncePool) CloseIdleConnections() { p.client.CloseIdleConnections() }

// take attempts to consume one nonce from the pool. Returns nil if no nonces
// are available or the pool is expired. Prefers instances with fewer failures.
func (p *NoncePool) take(ctx context.Context, chuteID string) *provider.E2EEMaterial {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.takeLocked(ctx, chuteID)
}

func (p *NoncePool) takeLocked(ctx context.Context, chuteID string) *provider.E2EEMaterial {
	pool, ok := p.pools[chuteID]
	if !ok || time.Now().After(pool.expiresAt) {
		delete(p.pools, chuteID)
		return nil
	}

	// Find the instance with the fewest failures that has nonces.
	chuteFailures := p.failures[chuteID]
	bestIdx := -1
	bestFailures := 0
	for i := range pool.instances {
		if len(pool.instances[i].nonces) == 0 {
			continue
		}
		f := chuteFailures[pool.instances[i].instanceID]
		if bestIdx == -1 || f < bestFailures {
			bestIdx = i
			bestFailures = f
		}
	}
	if bestIdx == -1 {
		// All nonces consumed.
		delete(p.pools, chuteID)
		return nil
	}

	inst := &pool.instances[bestIdx]
	nonce := inst.nonces[0]
	inst.nonces = inst.nonces[1:]

	slog.DebugContext(ctx, "nonce pool: took nonce",
		"chute_id", chuteID,
		"instance_id", inst.instanceID,
		"remaining", len(inst.nonces),
		"failures", bestFailures,
	)

	return &provider.E2EEMaterial{
		InstanceID: inst.instanceID,
		E2EPubKey:  inst.e2ePubKey,
		E2ENonce:   nonce,
		ChuteID:    chuteID,
	}
}

// doRefresh fetches /e2e/instances/{chute} and populates the pool unless the
// chute was invalidated after startEpoch was captured during registration.
func (p *NoncePool) doRefresh(ctx context.Context, chuteID string, startEpoch uint64) error {
	instancesURL, err := url.Parse(p.baseURL + instancesPath + url.PathEscape(chuteID))
	if err != nil {
		return fmt.Errorf("nonce pool: parse instances URL: %w", err)
	}

	slog.DebugContext(ctx, "nonce pool: fetching fresh instances", "chute_id", chuteID)
	body, err := provider.FetchAttestationJSON(ctx, p.client, instancesURL.String(), p.apiKey, maxBodySize)
	if err != nil {
		if errors.Is(err, tlsct.ErrConnectionCapacity) {
			return fmt.Errorf("nonce pool: fetch instances for chute %s failed: %w", chuteID, tlsct.ErrConnectionCapacity)
		}
		// Do not propagate the underlying error because it may include a
		// truncated HTTP response body containing single-use nonce material.
		return fmt.Errorf("nonce pool: fetch instances for chute %s failed", chuteID)
	}

	var resp e2eInstancesResponse
	if _, _, err := jsonstrict.UnmarshalWarn(body, &resp, "chutes nonce pool"); err != nil {
		return fmt.Errorf("nonce pool: unmarshal instances: %w", err)
	}
	if len(resp.Instances) == 0 {
		return fmt.Errorf("nonce pool: no instances available for chute %s", chuteID)
	}
	if len(resp.Instances) > maxInstances {
		return fmt.Errorf("nonce pool: too many instances (%d, max %d)", len(resp.Instances), maxInstances)
	}

	const (
		defaultTTLSeconds = 55   // default from Chutes reference proxy
		maxTTLSeconds     = 300  // clamp provider TTL to 5 minutes
		rejectTTLSeconds  = 3600 // reject absurd provider TTLs
		safetyMargin      = 5
	)

	ttl := resp.NonceExpIn
	switch {
	case ttl <= 0:
		ttl = defaultTTLSeconds
	case ttl > rejectTTLSeconds:
		return fmt.Errorf("nonce pool: provider TTL too large (%d > %d seconds)", ttl, rejectTTLSeconds)
	case ttl > maxTTLSeconds:
		ttl = maxTTLSeconds
	}
	// Subtract a safety margin to avoid using near-expired nonces.
	if ttl > safetyMargin*2 {
		ttl -= safetyMargin
	}

	pool := &chutePool{
		expiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
	}

	totalNonces := 0
	for _, inst := range resp.Instances {
		if inst.E2EPubKey == "" || len(inst.Nonces) == 0 {
			continue
		}
		pi := poolInstance{
			instanceID: inst.InstanceID,
			e2ePubKey:  inst.E2EPubKey,
			nonces:     inst.Nonces,
		}
		pool.instances = append(pool.instances, pi)
		totalNonces += len(inst.Nonces)
	}

	if len(pool.instances) == 0 {
		return fmt.Errorf("nonce pool: no E2EE-capable instances for chute %s", chuteID)
	}

	slog.InfoContext(ctx, "nonce pool: refreshed",
		"chute_id", chuteID,
		"instances", len(pool.instances),
		"nonces", totalNonces,
		"ttl_seconds", ttl,
	)

	p.mu.Lock()
	if p.epochs[chuteID] != startEpoch {
		p.mu.Unlock()
		slog.DebugContext(ctx, "nonce pool: discarding stale refresh after invalidation", "chute_id", chuteID)
		return nil
	}
	p.pools[chuteID] = pool
	p.mu.Unlock()

	return nil
}
