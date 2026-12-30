package attestation

import (
	"fmt"
	"io"
	"net/http"
)

// attestationStatusError preserves protocol decisions such as Proof of
// Cloud registration without exposing the status text or response body.
type attestationStatusError int

func (e attestationStatusError) Error() string {
	return fmt.Sprintf("HTTP %d", e)
}

// ReadResponse accepts HTTP 200 with at most limit bytes. For other statuses
// it reports only the numeric status. The caller closes the response body.
func ReadResponse(resp *http.Response, limit int64) ([]byte, error) {
	// The error reaches both reports and logs. Omit upstream error text.
	if resp.StatusCode != http.StatusOK {
		return nil, attestationStatusError(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return body, nil
}
