package provider

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAttestationRetryDelay(t *testing.T) {
	now := time.Date(2026, time.December, 25, 10, 0, 0, 0, time.UTC)
	date := func(seconds int) string { return now.Add(time.Duration(seconds) * time.Second).Format(http.TimeFormat) }
	for value, want := range map[string]int{
		"30": 30, "045": 45, "60": 60, "29": 0, "61": 0, "0": 0, "-45": 0, "+45": 0, "45.0": 0, "": 0, "45, 46": 0, "18446744073709551616": 0,
		"Friday, 25-Dec-26 10:00:45 GMT": 45, "Fri Dec 25 10:00:45 2026": 45,
		"Fri, 25 Dec 2026 10:00:45.1 GMT": 0, "Thu, 25 Dec 2026 10:00:45 GMT": 0, "Friday, 25-Dec-26 10:00:45 PST": 0,
		date(-5): 0, date(29): 0, date(30): 30, date(47): 47, date(60): 60, date(61): 0,
	} {
		if got := attestationRetryDelay([]string{value}, now); got != time.Duration(want)*time.Second {
			t.Errorf("delay for %q = %v, want %d seconds", value, got, want)
		}
	}
	for _, values := range [][]string{nil, {"45", "45"}, {"41", "52"}} {
		if got := attestationRetryDelay(values, now); got != 0 {
			t.Errorf("ambiguous delay = %v", got)
		}
	}
}

func TestAttestationCooldown(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "48")
		if r.URL.Path == "/unavailable" {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		_, _ = w.Write([]byte("oversized"))
	}))
	defer ts.Close()
	p := Provider{HonorAttestationRetryAfter: true}
	other := Provider{HonorAttestationRetryAfter: false}
	for path, want := range map[string]time.Duration{"/limited": 48 * time.Second, "/unavailable": 0} {
		_, err := FetchAttestationJSON(t.Context(), ts.Client(), ts.URL+path, "test", 4)
		if err == nil || strings.Contains(err.Error(), "48") || strings.Contains(err.Error(), "oversized") {
			t.Fatal("missing or unsafe response error")
		}
		if p.AttestationCooldown(err) != want || other.AttestationCooldown(err) != 0 {
			t.Errorf("wrong cooldown for %s", path)
		}
	}
}
