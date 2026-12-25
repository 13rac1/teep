package attestation

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestAttestationResponseLimit(t *testing.T) {
	const limit = 1024
	for _, tc := range []struct {
		status, size int
		wantErr      string
	}{
		{http.StatusOK, limit, ""},
		{http.StatusOK, limit + 1, "response exceeds 1024 bytes"},
		{http.StatusTooManyRequests, limit + 1, "HTTP 429"},
	} {
		resp := &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", tc.size)))}
		body, err := ReadResponse(resp, limit)
		if tc.wantErr == "" {
			if err != nil || len(body) != tc.size {
				t.Errorf("read %d bytes at the limit: %v", len(body), err)
			}
		} else if err == nil || err.Error() != tc.wantErr || body != nil {
			t.Errorf("HTTP %d with %d bytes: expected %q and no body", tc.status, tc.size, tc.wantErr)
		}
	}
}
