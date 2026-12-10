package attestation

import "net/http"

// truncatedBody sends headers that promise more bytes than the handler writes,
// so the client sees an unexpected EOF while it reads the body.
func truncatedBody(w http.ResponseWriter, partial string) {
	w.Header().Set("Content-Length", "4096")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(partial))
}
