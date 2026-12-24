package aci

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/tlsct"
)

// The receipt GET sends at most ReceiptAttempts requests, ReceiptRetryDelay
// apart. The gateway can store a receipt after the response ends, so only
// HTTP 404 gets another attempt; every other failure ends the fetch.
const (
	ReceiptAttempts   = 3
	ReceiptRetryDelay = 200 * time.Millisecond
)

// ErrMalformedReceipt marks a receipt that the gateway served but that is
// not a receipt of the requested id.
var ErrMalformedReceipt = errors.New("malformed receipt")

// ErrReceiptNotServed marks an HTTP answer of the receipt route that is not
// a receipt: any status other than 200, a 404 after the last attempt
// included. It is the gateway's answer, unlike a transport error or the end
// of the caller's context.
var ErrReceiptNotServed = errors.New("receipt not served")

// maxReceiptIDLen bounds an X-Receipt-Id value (29 characters on
// 2026-11-01).
const maxReceiptIDLen = 128

// ReceiptID returns the one X-Receipt-Id value of a response (ACI/1 §7.1).
// The value must be 1 to 128 characters of [A-Za-z0-9_-], so that it is
// one path segment of the receipt route.
func ReceiptID(h http.Header) (string, error) {
	values := h.Values("X-Receipt-Id")
	if len(values) != 1 {
		return "", fmt.Errorf("response has %d X-Receipt-Id values, want 1", len(values))
	}
	id := values[0]
	if id == "" || len(id) > maxReceiptIDLen || strings.IndexFunc(id, notReceiptIDChar) >= 0 {
		return "", errors.New("response X-Receipt-Id is not 1 to 128 characters of [A-Za-z0-9_-]")
	}
	return id, nil
}

func notReceiptIDChar(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_'
}

// FetchReceipt gets and parses the receipt id from baseURL with the API key
// of the request that the receipt covers. The caller supplies client, which
// must be the client pinned to the attested TLS key of the gateway. The
// caller's ctx bounds every attempt and every wait.
func FetchReceipt(ctx context.Context, client *http.Client, baseURL, apiKey, id string) (*Receipt, error) {
	return fetchReceipt(ctx, client, baseURL, apiKey, id, ReceiptAttempts, func(int) time.Duration { return ReceiptRetryDelay })
}

// MaxReceiptRetryDelay bounds the delay between receipt GETs of
// FetchReceiptUntil. After a stream that failed or that the client left,
// the gateway can delay publication until its backend reaches its end, so
// that fetch retries HTTP 404 until the caller's ctx ends, with a delay
// that starts at ReceiptRetryDelay and doubles up to this.
const MaxReceiptRetryDelay = 2 * time.Second

// FetchReceiptUntil is FetchReceipt that retries HTTP 404 until ctx ends.
func FetchReceiptUntil(ctx context.Context, client *http.Client, baseURL, apiKey, id string) (*Receipt, error) {
	return fetchReceipt(ctx, client, baseURL, apiKey, id, 0, func(attempt int) time.Duration {
		delay := ReceiptRetryDelay
		for range attempt - 1 {
			delay *= 2
			if delay >= MaxReceiptRetryDelay {
				return MaxReceiptRetryDelay
			}
		}
		return delay
	})
}

// fetchReceipt sends up to attempts GETs (0: until ctx ends), the delay
// before each next one given by wait.
func fetchReceipt(ctx context.Context, client *http.Client, baseURL, apiKey, id string, attempts int, wait func(attempt int) time.Duration) (*Receipt, error) {
	if apiKey == "" {
		return nil, errors.New("receipt fetch needs the API key of the request")
	}
	if id == "" || len(id) > maxReceiptIDLen || strings.IndexFunc(id, notReceiptIDChar) >= 0 {
		return nil, ErrMalformedReceipt
	}
	ctx = tlsct.WithPrivateURL(ctx)
	for attempt := 1; ; attempt++ {
		body, status, err := getReceipt(ctx, client, baseURL+ReceiptsPath+"/"+id, apiKey)
		switch {
		case err != nil:
			return nil, tlsct.PrivateTransportError(err)
		case status == http.StatusOK:
			r, err := ParseReceipt(body)
			if err != nil {
				return nil, ErrMalformedReceipt
			}
			if subtle.ConstantTimeCompare([]byte(r.ID), []byte(id)) != 1 {
				return nil, fmt.Errorf("%w: route served receipt with a different ID", ErrMalformedReceipt)
			}
			return r, nil
		case status != http.StatusNotFound:
			return nil, fmt.Errorf("%w: HTTP %d", ErrReceiptNotServed, status)
		case attempt == attempts:
			return nil, fmt.Errorf("%w: HTTP 404 after %d attempts %s apart", ErrReceiptNotServed, ReceiptAttempts, ReceiptRetryDelay)
		}
		timer := time.NewTimer(wait(attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			if attempts == 0 {
				// The gateway answered 404 until the bound: it did not
				// serve the receipt.
				return nil, fmt.Errorf("%w: HTTP 404 until the fetch bound (%w)", ErrReceiptNotServed, ctx.Err())
			}
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func getReceipt(ctx context.Context, client *http.Client, url, apiKey string) (body []byte, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	tlsct.SetUserAgent(req)
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, MaxReceiptBytes+1))
	if err != nil {
		return nil, 0, err
	}
	return body, http.StatusOK, nil
}
