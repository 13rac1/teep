package proxy

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/tlsct"
)

// testPoolIdentity returns an attested identity for a distinct authority.
func testPoolIdentity(t *testing.T, n int) tlsct.TransportIdentity {
	t.Helper()
	identity, err := tlsct.NewTransportIdentity(fmt.Sprintf("h%d.example.com", n), strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func TestEvictOldestLockedKeepsPoolsAtOrBelowLimit(t *testing.T) {
	pools := newPinnedUpstreamPools()
	for i := range maxPinnedUpstreamPools {
		pools.entries[pinnedUpstreamKey{"p", strconv.Itoa(i)}] = &pinnedUpstreamEntry{transport: newUpstreamTransport()}
	}
	if got := pools.evictOldestLocked(pinnedUpstreamKey{}); got != nil {
		t.Fatal("evicted a pool although the cache is at its limit")
	}
	if len(pools.entries) != maxPinnedUpstreamPools {
		t.Fatalf("pools = %d, want %d", len(pools.entries), maxPinnedUpstreamPools)
	}
}

func TestEvictOldestLockedRemovesOldestExceptExcluded(t *testing.T) {
	pools := newPinnedUpstreamPools()
	base := time.Now()
	oldest := pinnedUpstreamKey{"p", "oldest"}
	second := pinnedUpstreamKey{"p", "second"}
	for i := range maxPinnedUpstreamPools - 1 {
		pools.entries[pinnedUpstreamKey{"p", strconv.Itoa(i)}] = &pinnedUpstreamEntry{lastUsed: base.Add(time.Hour + time.Duration(i)*time.Second)}
	}
	pools.entries[oldest] = &pinnedUpstreamEntry{lastUsed: base}
	pools.entries[second] = &pinnedUpstreamEntry{lastUsed: base.Add(time.Minute)}

	// The excluded key is the oldest entry, so the next oldest is evicted.
	evicted := pools.evictOldestLocked(oldest)
	if evicted == nil || !evicted.lastUsed.Equal(base.Add(time.Minute)) {
		t.Fatalf("evicted %v, want the second oldest pool", evicted)
	}
	if _, ok := pools.entries[oldest]; !ok {
		t.Fatal("evicted the excluded pool")
	}
	if _, ok := pools.entries[second]; ok {
		t.Fatal("kept the evicted pool")
	}
	if len(pools.entries) != maxPinnedUpstreamPools {
		t.Fatalf("pools = %d, want %d", len(pools.entries), maxPinnedUpstreamPools)
	}

	// Without the exclusion the oldest entry is evicted.
	extra := pinnedUpstreamKey{"p", "extra"}
	pools.entries[extra] = &pinnedUpstreamEntry{lastUsed: base.Add(2 * time.Hour)}
	if evicted := pools.evictOldestLocked(extra); evicted == nil || !evicted.lastUsed.Equal(base) {
		t.Fatalf("evicted %v, want the oldest pool", evicted)
	}
	if _, ok := pools.entries[oldest]; ok {
		t.Fatal("kept the oldest pool")
	}
}

func TestPinnedClientEvictsOldestPoolAtLimit(t *testing.T) {
	server := newTLSBindingTestServerHandle()
	defer server.Close()
	for i := range maxPinnedUpstreamPools {
		if _, err := server.pinnedClientForIdentity("p", testPoolIdentity(t, i)); err != nil {
			t.Fatal(err)
		}
	}
	// Age the first pool so it is the oldest; the next new identity evicts it.
	first := pinnedUpstreamKey{"p", testPoolIdentity(t, 0).Authority()}
	server.pinnedUpstreams.mu.Lock()
	server.pinnedUpstreams.entries[first].lastUsed = time.Now().Add(-time.Hour)
	server.pinnedUpstreams.mu.Unlock()
	newest := testPoolIdentity(t, maxPinnedUpstreamPools)
	if _, err := server.pinnedClientForIdentity("p", newest); err != nil {
		t.Fatal(err)
	}
	server.pinnedUpstreams.mu.Lock()
	defer server.pinnedUpstreams.mu.Unlock()
	if len(server.pinnedUpstreams.entries) != maxPinnedUpstreamPools {
		t.Fatalf("pools = %d, want %d", len(server.pinnedUpstreams.entries), maxPinnedUpstreamPools)
	}
	if _, ok := server.pinnedUpstreams.entries[first]; ok {
		t.Fatal("kept the oldest pool")
	}
	if _, ok := server.pinnedUpstreams.entries[pinnedUpstreamKey{"p", newest.Authority()}]; !ok {
		t.Fatal("evicted the pool that was just created")
	}
}

func TestPinnedClientConcurrentCreationStaysBounded(t *testing.T) {
	server := newTLSBindingTestServerHandle()
	defer server.Close()
	const total = maxPinnedUpstreamPools + 200
	identities := make([]tlsct.TransportIdentity, total)
	for i := range identities {
		identities[i] = testPoolIdentity(t, i)
	}
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for _, identity := range identities {
		wg.Go(func() {
			if _, err := server.pinnedClientForIdentity("p", identity); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	server.pinnedUpstreams.mu.Lock()
	defer server.pinnedUpstreams.mu.Unlock()
	if len(server.pinnedUpstreams.entries) != maxPinnedUpstreamPools {
		t.Fatalf("pools = %d, want %d", len(server.pinnedUpstreams.entries), maxPinnedUpstreamPools)
	}
}

func TestPinnedClientRefusesMissingIdentity(t *testing.T) {
	server := newTLSBindingTestServerHandle()
	defer server.Close()
	if _, err := server.pinnedClientForIdentity("p", tlsct.TransportIdentity{}); err == nil || !strings.Contains(err.Error(), "missing attested transport identity") {
		t.Fatalf("error = %v, want missing identity", err)
	}
	server.pinnedUpstreams = nil
	if _, err := server.pinnedClientForIdentity("p", testPoolIdentity(t, 1)); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("error = %v, want pools not initialized", err)
	}
}
