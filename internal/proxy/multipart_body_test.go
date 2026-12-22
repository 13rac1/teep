package proxy

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

func multipartTestBody(t *testing.T, fields map[string]string) (contentType string, body []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.SetBoundary("testboundary"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"model", "other"} {
		if value, ok := fields[name]; ok {
			if err := mw.WriteField(name, value); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), buf.Bytes()
}

func TestExtractMultipartFieldRefusesBadInput(t *testing.T) {
	contentType, body := multipartTestBody(t, map[string]string{"model": "m", "other": "x"})
	if got, err := extractMultipartField(contentType, body, "other"); err != nil || got != "x" {
		t.Fatalf("other field = %q, %v; want x", got, err)
	}
	for _, tc := range []struct {
		name, contentType, field string
		body                     []byte
		want                     string
	}{
		{"not multipart", "application/json", "model", body, "not multipart content-type"},
		{"no boundary", "multipart/form-data", "model", body, "missing boundary"},
		{"field absent", contentType, "absent", body, `field "absent" not found`},
		// A header line without a colon makes reading the part fail.
		{"truncated header", contentType, "model", []byte("--testboundary\r\nmalformed header line\r\n\r\nvalue\r\n--testboundary--\r\n"), "invalid multipart body"},
		// The body ends inside the value of the wanted field.
		{"truncated value", contentType, "model", []byte("--testboundary\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\npartial"), "invalid multipart body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractMultipartField(tc.contentType, tc.body, tc.field)
			if err == nil || !strings.Contains(err.Error(), tc.want) || got != "" {
				t.Fatalf("got %q, %v; want the matching error and no value (text %q)", got, err, tc.want)
			}
		})
	}
}

func TestRewriteMultipartModelRefusesBadInput(t *testing.T) {
	contentType, body := multipartTestBody(t, map[string]string{"model": "venice:m", "other": "x"})
	rewritten, err := rewriteMultipartModel(contentType, body, "m")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := extractMultipartField(contentType, rewritten, "model"); err != nil || got != "m" {
		t.Fatalf("model after rewrite = %q, %v; want m", got, err)
	}
	if got, err := extractMultipartField(contentType, rewritten, "other"); err != nil || got != "x" {
		t.Fatalf("other field after rewrite = %q, %v; want x", got, err)
	}

	for _, tc := range []struct {
		name, contentType string
		body              []byte
		want              string
	}{
		{"bad content type", "multipart/form-data; boundary", body, "parse content-type"},
		{"no boundary", "multipart/form-data", body, "missing boundary"},
		// The multipart writer limits a boundary to 70 characters.
		{"boundary too long", "multipart/form-data; boundary=" + strings.Repeat("b", 71), body, "set boundary"},
		{"truncated header", contentType, []byte("--testboundary\r\nmalformed header line\r\n\r\nvalue\r\n--testboundary--\r\n"), "invalid multipart body"},
		{"truncated value", contentType, []byte("--testboundary\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\npartial"), "invalid multipart body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rewriteMultipartModel(tc.contentType, tc.body, "m")
			if err == nil || !strings.Contains(err.Error(), tc.want) || got != nil {
				t.Fatalf("got %q, %v; want error containing %q", got, err, tc.want)
			}
			if status := normalizationStatusCode(err); status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", status)
			}
		})
	}
}
