package aci

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// TestFetchReceiptRefusesUnparseableAnswer checks that an HTTP 200 answer
// that is not a receipt fails with ErrMalformedReceipt and no receipt.
func TestFetchReceiptRefusesUnparseableAnswer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"api_version":"aci/1"}`))
	}))
	defer srv.Close()
	r, err := FetchReceipt(t.Context(), srv.Client(), srv.URL, "key", liveReceiptID)
	if !errors.Is(err, ErrMalformedReceipt) || r != nil {
		t.Fatalf("receipt = %v, err = %v; want ErrMalformedReceipt", r, err)
	}
}

// TestFetchReceiptRefusesBadRequestOrBody checks that a base URL that cannot
// make a request, and a body that ends before its Content-Length, fail with
// an error that is neither a gateway answer nor a malformed receipt.
func TestFetchReceiptRefusesBadRequestOrBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(1000))
		_, _ = w.Write([]byte(`{"api_version"`))
	}))
	defer srv.Close()
	for name, baseURL := range map[string]string{
		"base URL has a control character": "https://gateway.invalid\x7f",
		"body ends early":                  srv.URL,
	} {
		r, err := FetchReceipt(t.Context(), srv.Client(), baseURL, "key", liveReceiptID)
		if err == nil || r != nil || errors.Is(err, ErrReceiptNotServed) || errors.Is(err, ErrMalformedReceipt) || !strings.Contains(err.Error(), liveReceiptID) {
			t.Errorf("%s: receipt = %v, err = %v; want a transport error that names the receipt", name, r, err)
		}
	}
}

// TestSessionReleaseRecordDropsServedRecord checks that ReleaseRecord drops
// the parsed record and the data URI, and keeps the decoded evidence.
func TestSessionReleaseRecordDropsServedRecord(t *testing.T) {
	body, id := withID(t, smallSession(t))
	full, err := ParseSession(body, id)
	if err != nil {
		t.Fatal(err)
	}
	if full.Evidence == nil || full.Evidence.uri == "" || full.value == nil {
		t.Fatal("a parsed record lacks its evidence or value")
	}
	data := string(full.Evidence.Data)
	full.ReleaseRecord()
	if full.value != nil || full.Evidence.uri != "" || string(full.Evidence.Data) != data {
		t.Fatalf("after release: value %v, uri %q, data %q", full.value, full.Evidence.uri, full.Evidence.Data)
	}
	(&Session{}).ReleaseRecord() // A list entry has no evidence and does not panic.
}
