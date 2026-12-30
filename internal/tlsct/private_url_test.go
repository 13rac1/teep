package tlsct

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPrivateURLLogging(t *testing.T) {
	const id = "test-receipt-marker"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+id {
			t.Error("private path changed")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	var output bytes.Buffer
	client := srv.Client()
	client.Transport = &loggingTransport{base: client.Transport, logger: slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	for _, fail := range []bool{false, true} {
		req, err := http.NewRequestWithContext(WithPrivateURL(t.Context()), http.MethodGet, srv.URL+"/"+id, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if fail {
			req.Header.Set("Invalid Header "+id, "value")
		}
		resp, err := client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		if (err != nil) != fail {
			t.Error("unexpected transport result")
		}
		if !strings.Contains(output.String(), "[private]") || strings.Contains(output.String(), id) {
			t.Error("request debug output missing or private URL disclosed")
		}
		output.Reset()
	}
}
