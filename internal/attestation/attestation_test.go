package attestation

import (
	"fmt"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// TestNewNonce verifies the nonce is 32 bytes and non-zero.
func TestNewNonce(t *testing.T) {
	n := NewNonce()

	allZero := true
	for _, b := range n {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("NewNonce returned all-zero nonce; crypto/rand may be broken")
	}

	hex := n.Hex()
	if len(hex) != 64 {
		t.Errorf("Nonce.Hex() length: got %d, want 64", len(hex))
	}
}

// TestNewNonceUniqueness verifies two nonces are statistically distinct.
func TestNewNonceUniqueness(t *testing.T) {
	a := NewNonce()
	b := NewNonce()
	if a == b {
		t.Error("two NewNonce calls returned the same value; crypto/rand may be broken")
	}
}

// TestParseNonce tests all ParseNonce paths.
func TestParseNonce(t *testing.T) {
	original := NewNonce()
	hex := original.Hex()

	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "valid 64-char hex",
			input:   hex,
			wantErr: false,
		},
		{
			name:    "all zeros",
			input:   "0000000000000000000000000000000000000000000000000000000000000000",
			wantErr: false,
		},
		{
			name:    "not hex",
			input:   "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
			wantErr: true,
		},
		{
			name:    "too short (62 chars)",
			input:   hex[:62],
			wantErr: true,
		},
		{
			name:    "too long (66 chars)",
			input:   hex + "ff",
			wantErr: true,
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNonce(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Errorf("ParseNonce(%q): expected error, got nil", tc.input)
				}
				return
			}
			if err != nil {
				t.Errorf("ParseNonce(%q): unexpected error: %v", tc.input, err)
				return
			}
			// Round-trip: parsed nonce must hex-encode back to the same string.
			if got.Hex() != tc.input {
				t.Errorf("ParseNonce round-trip: got %q, want %q", got.Hex(), tc.input)
			}
		})
	}

	// Verify the original nonce survives a round-trip.
	parsed, err := ParseNonce(hex)
	if err != nil {
		t.Fatalf("round-trip ParseNonce: %v", err)
	}
	if parsed != original {
		t.Error("round-trip nonce mismatch")
	}
}

// TestNegativeCacheBasic tests the negative cache record and block flow.
func TestNegativeCacheBasic(t *testing.T) {
	c := NewNegativeCache(time.Minute)

	if c.IsBlocked("venice", "test-model") {
		t.Error("IsBlocked on empty cache returned true")
	}

	c.Record("venice", "test-model")

	if !c.IsBlocked("venice", "test-model") {
		t.Error("IsBlocked after Record returned false")
	}

	// Different key must not be blocked.
	if c.IsBlocked("venice", "other-model") {
		t.Error("IsBlocked for different model returned true")
	}
}

func TestNegativeCacheActiveInfo(t *testing.T) {
	ttl := time.Minute
	c := NewNegativeCache(ttl)

	if _, ok := c.ActiveInfo("venice", "test-model"); ok {
		t.Fatal("ActiveInfo on empty cache returned ok=true")
	}

	c.Record("venice", "test-model")
	info, ok := c.ActiveInfo("venice", "test-model")
	if !ok {
		t.Fatal("ActiveInfo after Record returned ok=false")
	}
	if info.Provider != "venice" {
		t.Errorf("Provider = %q, want venice", info.Provider)
	}
	if info.Model != "test-model" {
		t.Errorf("Model = %q, want test-model", info.Model)
	}
	if info.RecordedAt.IsZero() {
		t.Error("RecordedAt is zero")
	}
	if info.TTL != ttl {
		t.Errorf("TTL = %s, want %s", info.TTL, ttl)
	}
	if info.Age < 0 {
		t.Errorf("Age = %s, want non-negative", info.Age)
	}
	if info.Remaining <= 0 || info.Remaining > ttl {
		t.Errorf("Remaining = %s, want within (0, %s]", info.Remaining, ttl)
	}
}

func TestNegativeCacheRecordWithZeroTTL(t *testing.T) {
	c := NewNegativeCache(0)

	record := c.Record("neardirect", "z-ai/glm-5.2@glm-5-2.completions.near.ai")
	if record.Provider != "neardirect" {
		t.Errorf("Provider = %q, want neardirect", record.Provider)
	}
	if record.Model != "z-ai/glm-5.2@glm-5-2.completions.near.ai" {
		t.Errorf("Model = %q", record.Model)
	}
	if record.RecordedAt.IsZero() {
		t.Error("RecordedAt is zero")
	}
	if record.TTL != 0 {
		t.Errorf("TTL = %s, want 0", record.TTL)
	}
	if _, ok := c.ActiveInfo("neardirect", "z-ai/glm-5.2@glm-5-2.completions.near.ai"); ok {
		t.Error("ActiveInfo with zero TTL returned ok=true")
	}
}

// TestNegativeCacheTTLExpiry verifies failure records expire.
func TestNegativeCacheTTLExpiry(t *testing.T) {
	c := NewNegativeCache(time.Nanosecond)
	c.Record("p", "m")

	// Any measurable time > 1ns passes between Record and IsBlocked.
	if c.IsBlocked("p", "m") {
		t.Error("IsBlocked after TTL expiry returned true")
	}
	if _, ok := c.ActiveInfo("p", "m"); ok {
		t.Error("ActiveInfo after TTL expiry returned ok=true")
	}
}

// TestNegativeCacheOverwrite verifies that re-recording refreshes the timestamp.
func TestNegativeCacheOverwrite(t *testing.T) {
	c := NewNegativeCache(time.Minute)
	c.Record("p", "m")

	if !c.IsBlocked("p", "m") {
		t.Error("IsBlocked after Record returned false")
	}

	// Record again — should still be blocked (fresh timestamp).
	c.Record("p", "m")
	if !c.IsBlocked("p", "m") {
		t.Error("IsBlocked after re-Record returned false")
	}
}

// --------------------------------------------------------------------------
// NegativeCache.Len and NegativeCache.Blocked tests
// --------------------------------------------------------------------------

func TestNegativeCacheLen(t *testing.T) {
	c := NewNegativeCache(time.Minute)
	t.Logf("empty negative cache Len = %d", c.Len())
	if c.Len() != 0 {
		t.Errorf("empty Len = %d, want 0", c.Len())
	}

	c.Record("venice", "model-a")
	t.Logf("after 1 Record, Len = %d", c.Len())
	if c.Len() != 1 {
		t.Errorf("Len after 1 Record = %d, want 1", c.Len())
	}

	c.Record("neardirect", "model-b")
	t.Logf("after 2 Records, Len = %d", c.Len())
	if c.Len() != 2 {
		t.Errorf("Len after 2 Records = %d, want 2", c.Len())
	}
}

func TestNegativeCacheBlocked(t *testing.T) {
	c := NewNegativeCache(time.Minute)

	c.Record("venice", "model-a")
	c.Record("chutes", "model-b")

	got := c.Blocked()
	if len(got) != 2 {
		t.Fatalf("Blocked() returned %d entries, want 2", len(got))
	}
	seen := make(map[string]bool)
	for _, b := range got {
		key := b.Provider + "/" + b.Model
		seen[key] = true
		if b.ExpiresAt.Before(time.Now()) {
			t.Errorf("entry %s has ExpiresAt in the past", key)
		}
	}
	if !seen["venice/model-a"] || !seen["chutes/model-b"] {
		t.Errorf("missing expected entries: %v", seen)
	}

	// With nanosecond TTL, entries expire immediately — no sleep needed.
	expired := NewNegativeCache(time.Nanosecond)
	expired.Record("venice", "model-a")
	if got := expired.Blocked(); len(got) != 0 {
		t.Errorf("Blocked() after TTL returned %d entries, want 0", len(got))
	}
}

// --------------------------------------------------------------------------
// NegativeCache eviction tests
// --------------------------------------------------------------------------

func TestNegativeCacheRecordEviction(t *testing.T) {
	c := NewNegativeCache(time.Nanosecond) // Everything expires instantly.
	for i := range 1001 {
		c.Record("p", fmt.Sprintf("m-%d", i))
	}
	t.Logf("negative cache Len before eviction trigger = %d", c.Len())

	// Next Record triggers eviction of all expired entries.
	c.Record("p", "final")
	t.Logf("negative cache Len after eviction = %d", c.Len())

	if c.Len() > 5 {
		t.Errorf("expected most entries evicted, got Len = %d", c.Len())
	}
}

// TestNegativeCacheRecordEviction_AllNonExpired verifies that when all entries
// are within TTL, the negative cache still enforces a hard upper bound.
func TestNegativeCacheRecordEviction_AllNonExpired(t *testing.T) {
	c := NewNegativeCache(time.Hour) // Long TTL — nothing expires.
	for i := range maxCacheEntries + 2 {
		c.Record("p", fmt.Sprintf("m-%d", i))
	}
	if c.Len() > maxCacheEntries {
		t.Errorf("negative cache should enforce hard cap; got Len = %d, want <= %d", c.Len(), maxCacheEntries)
	}
}

// Updating an existing key at capacity must not evict unrelated entries.
func TestNegativeCacheRecord_UpdateAtCapacity(t *testing.T) {
	c := NewNegativeCache(time.Hour)
	for i := range maxCacheEntries {
		c.Record("p", fmt.Sprintf("m-%d", i))
	}
	if c.Len() != maxCacheEntries {
		t.Fatalf("setup: Len = %d, want %d", c.Len(), maxCacheEntries)
	}
	// Update an existing key — should not evict anything.
	c.Record("p", "m-0")
	if c.Len() != maxCacheEntries {
		t.Errorf("update evicted entries: Len = %d, want %d", c.Len(), maxCacheEntries)
	}
}

// --------------------------------------------------------------------------
// Concurrent access tests
// --------------------------------------------------------------------------

func TestNegativeCacheConcurrentAccess(t *testing.T) {
	c := NewNegativeCache(time.Minute)
	var wg sync.WaitGroup

	for i := range 100 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c.Record("p", fmt.Sprintf("m-%d", i))
		}(i)
	}
	for i := range 100 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c.IsBlocked("p", fmt.Sprintf("m-%d", i))
		}(i)
	}
	wg.Wait()
}

func TestNoncePrefix_Long(t *testing.T) {
	hex := "abcdef1234567890"
	got := NoncePrefix(hex)
	if got != "abcdef12" {
		t.Errorf("NoncePrefix(%q) = %q, want %q", hex, got, "abcdef12")
	}
}

func TestNoncePrefix_Short(t *testing.T) {
	hex := "abc"
	got := NoncePrefix(hex)
	if got != "abc" {
		t.Errorf("NoncePrefix(%q) = %q, want %q", hex, got, "abc")
	}
}

func TestNegativeCacheScopedDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const base = 30 * time.Second
		cache := NewNegativeCache(base)
		record := cache.RecordScope("p", "key", "model@host", time.Minute)
		for i := 1; i < maxCacheEntries; i++ {
			cache.Record("p", strconv.Itoa(i))
		}
		time.Sleep(base)
		cache.Record("p", "other")
		info, ok := cache.ActiveInfo("p", "key")
		if !ok || !cache.IsBlocked("p", "key") || record.TTL != time.Minute || info.TTL != record.TTL || info.Remaining != base || cache.Len() != 2 {
			t.Fatalf("unexpected retained entry %+v, size %d", info, cache.Len())
		}
		var found bool
		for _, entry := range cache.Blocked() {
			if entry.Model == "model@host" {
				found = entry.ExpiresAt.Equal(record.RecordedAt.Add(time.Minute))
			}
		}
		if !found {
			t.Fatal("dashboard missing extended expiry")
		}
		time.Sleep(base)
		if _, ok := cache.ActiveInfo("p", "key"); ok || cache.IsBlocked("p", "key") || len(cache.Blocked()) != 0 {
			t.Fatal("cooldown retained after expiry")
		}
		if cache.Record("p", "key").TTL != base {
			t.Fatal("extended subsequent failure")
		}
		disabled := NewNegativeCache(0)
		disabled.RecordScope("p", "key", "model", time.Minute)
		if disabled.IsBlocked("p", "key") {
			t.Fatal("hint enabled disabled cache")
		}
	})
}

func TestNegativeCacheReportFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := NewNegativeCache(30 * time.Second)
		first, started := cache.RecordReportFailure("p", "m", 45*time.Second)
		if !started || first.TTL != 45*time.Second {
			t.Fatalf("initial entry %+v", first)
		}
		time.Sleep(31 * time.Second)
		for _, hint := range []time.Duration{0, time.Minute} {
			retained, changed := cache.RecordReportFailure("p", "m", hint)
			if changed || retained != first {
				t.Fatalf("replaced active entry %+v", retained)
			}
		}
		time.Sleep(14 * time.Second)
		next, started := cache.RecordReportFailure("p", "m", 0)
		if !started || next.TTL != 30*time.Second || !next.RecordedAt.After(first.RecordedAt) {
			t.Fatalf("failed to replace expired entry %+v", next)
		}
		disabled := NewNegativeCache(0)
		disabled.RecordReportFailure("p", "m", time.Minute)
		if disabled.IsBlocked("p", "m") {
			t.Fatal("record enabled disabled cache")
		}
	})
}
