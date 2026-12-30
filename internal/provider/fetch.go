package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/13rac1/teep/internal/tlsct"
)

// UserAgent is the User-Agent header sent on outbound requests to external
// APIs (GitHub, etc.). GitHub requires a User-Agent and will return
// 403/blocked responses without one, which previously caused confusing
// rate-limit-style failures.
// Ref: https://docs.github.com/en/rest/using-the-rest-api/getting-started-with-the-rest-api?apiVersion=2026-03-10#user-agent
const UserAgent = tlsct.UserAgent

// SetUserAgent sets the User-Agent header on req to UserAgent. Centralized so
// every outbound HTTP fetch to external services is consistent.
func SetUserAgent(req *http.Request) {
	tlsct.SetUserAgent(req)
}

// FetchAttestationJSON performs a GET to url with a Bearer token, reads up to
// limit bytes, and returns the response body. For non-200 responses, it
// returns the HTTP status code and bounded, printable, API-key-redacted error
// text via UpstreamErrorMessage.
func FetchAttestationJSON(ctx context.Context, client *http.Client, url, apiKey string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build attestation request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	SetUserAgent(req)

	resp, err := tlsct.DoWithoutRedirects(client, req)
	if err != nil {
		// Host+Path only — never include query parameters (may contain nonce).
		return nil, fmt.Errorf("GET %s%s: %w", req.URL.Host, req.URL.Path, err)
	}
	defer resp.Body.Close()

	if tlsct.IsRedirectStatus(resp.StatusCode) {
		return nil, fmt.Errorf("attestation endpoint returned HTTP %d redirect", resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK {
		err := formatAttestationHTTPError(resp, apiKey, limit)
		if resp.StatusCode == http.StatusTooManyRequests {
			if delay := attestationRetryDelay(resp.Header.Values("Retry-After"), time.Now()); delay > 0 {
				return nil, &attestationRateLimitError{error: err, delay: delay}
			}
		}
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read attestation response body: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("attestation response body exceeds size limit %d", limit)
	}

	return body, nil
}

// FetchAttestationWithTLS performs FetchAttestationJSON and additionally
// returns the hex-encoded SHA-256(SPKI) of the TLS peer leaf certificate.
//
// An empty peerSPKIHex is an ERROR CONDITION, not a "skip" signal: it means
// the response was delivered over a transport with no TLS peer state (e.g.
// plain HTTP). Callers MUST treat an empty peerSPKIHex as a hard failure of
// TLS channel binding and fail closed — never warn-and-skip. The only
// legitimate exception is the capture-replay test transport, which synthesizes
// responses without a real TLS handshake; production transports always yield
// non-empty peerSPKIHex for https:// URLs.
func FetchAttestationWithTLS(ctx context.Context, client *http.Client, url, apiKey string, limit int64) (body []byte, peerSPKIHex string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, "", fmt.Errorf("build attestation request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	SetUserAgent(req)

	resp, err := tlsct.DoWithoutRedirects(client, req)
	if err != nil {
		// Host+Path only — never include query parameters (may contain nonce).
		return nil, "", fmt.Errorf("GET %s%s: %w", req.URL.Host, req.URL.Path, err)
	}
	defer resp.Body.Close()

	peerSPKIHex = tlsct.PeerSPKI(resp.TLS)

	if tlsct.IsRedirectStatus(resp.StatusCode) {
		return nil, "", fmt.Errorf("attestation endpoint returned HTTP %d redirect", resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, "", formatAttestationHTTPError(resp, apiKey, limit)
	}

	body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", fmt.Errorf("read attestation response body: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, "", fmt.Errorf("attestation response body exceeds size limit %d", limit)
	}

	return body, peerSPKIHex, nil
}

// formatAttestationHTTPError builds a non-200 attestation fetch error. It reads
// at most min(limit, maxUpstreamRedactionBody)+1 bytes (returning status only
// when limit <= 0) so oversize error bodies are omitted without truncation, and
// sanitizes and redacts error text via UpstreamErrorMessage so echoed API keys
// and control characters never leak.
func formatAttestationHTTPError(resp *http.Response, apiKey string, limit int64) error {
	if limit <= 0 {
		return fmt.Errorf("attestation endpoint returned HTTP %d", resp.StatusCode)
	}
	errLimit := min(limit, int64(maxUpstreamRedactionBody))
	body, err := io.ReadAll(io.LimitReader(resp.Body, errLimit+1))
	if err != nil || int64(len(body)) > errLimit {
		return fmt.Errorf("attestation endpoint returned HTTP %d", resp.StatusCode)
	}
	if msg := UpstreamErrorMessage(body, apiKey, ""); msg != "" {
		return fmt.Errorf("attestation endpoint returned HTTP %d: %s", resp.StatusCode, msg)
	}
	return fmt.Errorf("attestation endpoint returned HTTP %d", resp.StatusCode)
}

type attestationRateLimitError struct {
	error
	delay time.Duration
}

// AttestationCooldown returns the minimum delay requested by a supported
// attestation endpoint. Zero leaves the cache policy unchanged.
func (p *Provider) AttestationCooldown(err error) time.Duration {
	var limit *attestationRateLimitError
	if p.HonorAttestationRetryAfter && errors.As(err, &limit) {
		return limit.delay
	}
	return 0
}

// Only one complete delay or HTTP date can extend the default cooldown.
// Discard excessive values instead of converting them to the maximum.
func attestationRetryDelay(values []string, now time.Time) time.Duration {
	if len(values) != 1 {
		return 0
	}
	value := values[0]
	var delay time.Duration
	if seconds, err := strconv.ParseUint(value, 10, 8); err == nil {
		delay = time.Duration(seconds) * time.Second
	} else {
		date, err := http.ParseTime(value)
		// ParseTime also accepts fractional seconds, arbitrary RFC 850
		// zones and mismatched weekdays. Require an HTTP date on the wire.
		if err != nil || (value != date.Format(http.TimeFormat) &&
			value != date.Format("Monday, 02-Jan-06 15:04:05 GMT") &&
			value != date.Format(time.ANSIC)) {
			return 0
		}
		delay = date.Sub(now)
	}
	if delay < 30*time.Second || delay > time.Minute {
		return 0
	}
	return delay
}
