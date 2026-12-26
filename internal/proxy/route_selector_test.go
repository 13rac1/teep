package proxy

import (
	"bytes"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAmbiguousJSONRouteRejectedBeforeSelection(t *testing.T) {
	srv := routeRejectionServer(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/embeddings"} {
		for _, body := range []string{
			`{"model":"venice:m","Model":"venice:test"}`,
			`{"model":"venice:m","model":"venice:test"}`,
			`{"model":"venice:m","mo\u0064el":"venice:test"}`,
			`{"model":"venice:m","stream":false,"Stream":true}`,
			`{"model":"venice:m","stream":null}`,
			`{"model":"venice:m","Prompt_cache_key":"test"}`,
		} {
			resp, err := srv.Client().Post(srv.URL+path, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s returned %d", path, resp.StatusCode)
			}
		}
	}
}

func TestJSONRouteExtension(t *testing.T) {
	for _, ep := range []*endpointConfig{&chatEndpoint, &embeddingsEndpoint} {
		selectors, err := ep.parseRequest(nil, []byte(`{"model":"venice:m","stream":false,"extension":{"Model":"x"}}`))
		if err != nil || selectors.Model != "venice:m" || selectors.Stream {
			t.Fatal("valid route rejected")
		}
	}
}

func TestRouteToolHistoryWithoutContent(t *testing.T) {
	body := []byte(`{"model":"venice:m","messages":[{"role":"assistant","tool_calls":[{"id":"one","type":"function","function":{"name":"test","arguments":"{}"}}]},{"role":"tool","tool_call_id":"one","content":"ok"}]}`)
	selectors, err := parseChatRequest(nil, body)
	if err != nil || selectors.Model != "venice:m" {
		t.Fatal("rejected assistant call without content")
	}
}

func TestAmbiguousMultipartRouteRejectedBeforeSelection(t *testing.T) {
	srv := routeRejectionServer(t)
	for _, path := range []string{"/v1/audio/transcriptions", "/v1/images/edits"} {
		for _, second := range []string{"model", "Model"} {
			var body bytes.Buffer
			w := multipart.NewWriter(&body)
			for _, field := range [][2]string{{"model", "venice:m"}, {"file", "audio"}, {second, "venice:test"}} {
				if err := w.WriteField(field[0], field[1]); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			resp, err := srv.Client().Post(srv.URL+path, w.FormDataContentType(), &body)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s returned %d", path, resp.StatusCode)
			}
		}
	}
}

func routeRejectionServer(t *testing.T) *httptest.Server {
	t.Helper()
	a := newHeldReportAttester(errors.New("unexpected attestation"))
	close(a.release)
	s, p := newReportTestServer(t, a)
	var selections atomic.Int32
	p.ValidateModel = func(string) error { selections.Add(1); return errors.New("unexpected route") }
	srv := httptest.NewTLSServer(s.mux)
	t.Cleanup(func() {
		srv.Close()
		if selections.Load() != 0 || a.calls.Load() != 0 {
			t.Fatalf("unexpected activity: %d route checks, %d attestations", selections.Load(), a.calls.Load())
		}
	})

	return srv
}

func TestMultipartSelectorStructure(t *testing.T) {
	const header = "multipart/form-data; boundary=b"
	const model = "--b\r\nContent-Disposition: form-data; name=model\r\n\r\nm\r\n"
	const file = "--b\r\nContent-Disposition: form-data; name=file; filename=f\r\n\r\nbytes\r\n"
	const end = "--b--\r\n"
	for _, body := range []string{
		model + file, model + "--b\r\n", model + model + end,
		model + file + "data\n--b--\nbytes\r\n--b\r\n",
		model + strings.Replace(file, "name=file", "name=model; name*=utf-8''file", 1) + end,
		model + strings.Replace(file, "name=file", "name=model; name*0=file", 1) + end,
		strings.Replace(model, "name=model", "name=model\r\nContent-Transfer-Encoding: quoted-printable", 1) + end,
		strings.Replace(model, "name=model", "name=model; filename=\"\"", 1) + end,
		strings.Replace(model, "name=model", "name=model\r\nContent-Disposition: form-data; name=file", 1) + end,
	} {
		if _, err := extractMultipartField(header, []byte(body), "model"); err == nil {
			t.Error("accepted invalid multipart selector")
		}
	}
	if got, err := extractMultipartField(header, []byte(model+"--b--"), "model"); err != nil || got != "m" {
		t.Fatal("rejected closing boundary without final newline")
	}
	if got, err := extractMultipartField(header, []byte(file+model+file+end), "model"); err != nil || got != "m" {
		t.Fatal("rejected repeated file fields")
	}
}

func TestMultipartExtendedNameBeforeSelection(t *testing.T) {
	srv := routeRejectionServer(t)
	const header = "multipart/form-data; boundary=b"
	for _, param := range []string{"\u00a0name*=utf-8''model", "\u2003NaMe*0=model", "\u0085name*0*=utf-8''model"} {
		body := []byte("--b\r\nContent-Disposition: form-data; name=file;" + param + "\r\n\r\nvenice:m\r\n--b--\r\n")
		requireMultipartRejection(t, srv, header, body)
		if result, err := rewriteMultipartModel(header, body, "upstream"); err == nil || result != nil {
			t.Error("rewrote ambiguous field")
		}
	}
}

func TestMultipartQuotedNameInFilename(t *testing.T) {
	const header = "multipart/form-data; boundary=b"
	const file = "--b\r\nContent-Disposition: form-data; name=file; filename=\"example;\u00a0name*=test\"\r\n\r\nbytes\r\n"
	const model = "--b\r\nContent-Disposition: form-data; name=model\r\n\r\n"
	body := []byte(file + model + "venice:m\r\n--b--\r\n")
	if got, err := extractMultipartField(header, body, "model"); err != nil || got != "venice:m" {
		t.Fatal("failed to select model with a quoted filename")
	}
	got, err := rewriteMultipartModel(header, body, "m")
	if err != nil || string(got) != file+model+"m\r\n--b--\r\n" {
		t.Fatal("unexpected rewrite with a quoted filename")
	}
}

func TestMultipartBoundaryBeforeSelection(t *testing.T) {
	srv := routeRejectionServer(t)
	for _, n := range []int{70, 71} {
		boundary := strings.Repeat("a", n)
		header := "multipart/form-data; boundary=" + boundary
		body := []byte("--" + boundary + "\r\nContent-Disposition: form-data; name=model\r\n\r\nvenice:m\r\n--" + boundary + "--\r\n")
		if n == 70 {
			if got, err := extractMultipartField(header, body, "model"); err != nil || got != "venice:m" {
				t.Fatal("rejected valid boundary during selection")
			}
			if _, err := rewriteMultipartModel(header, body, "m"); err != nil {
				t.Fatal("rejected valid boundary during rewrite")
			}
			continue
		}
		requireMultipartRejection(t, srv, header, body)
		if result, err := rewriteMultipartModel(header, body, "m"); err == nil || result != nil {
			t.Error("rewrote invalid boundary")
		}
	}
}

func requireMultipartRejection(t *testing.T, srv *httptest.Server, header string, body []byte) {
	t.Helper()
	for _, path := range []string{"/v1/audio/transcriptions", "/v1/images/edits"} {
		resp, err := srv.Client().Post(srv.URL+path, header, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s returned %d", path, resp.StatusCode)
		}
	}
}

func TestMultipartExtendedBoundaryBeforeSelection(t *testing.T) {
	srv := routeRejectionServer(t)
	body := []byte("--b\r\nContent-Disposition: form-data; name=model\r\n\r\nvenice:m\r\n--b--\r\n")
	for _, param := range []string{"boundary*=utf-8''b", "\u00a0BoUnDaRy*0=b"} {
		header := "multipart/form-data; boundary=other; " + param
		requireMultipartRejection(t, srv, header, body)
		if result, err := rewriteMultipartModel(header, body, "m"); err == nil || result != nil {
			t.Error("rewrote ambiguous boundary")
		}
	}
}

func TestMultipartFileClassification(t *testing.T) {
	srv := routeRejectionServer(t)
	const header = "multipart/form-data; boundary=b"
	const start = "--b\r\nContent-Disposition: form-data; name="
	const model = start + "model\r\n\r\n"
	const end = "\r\n--b--\r\n"
	for _, param := range []string{
		"filename*=iso-8859-1''sample",
		"\u00a0FiLeNaMe*0*=iso-8859-1''sample",
		"filename*1=missing",
		"filename*=utf-8''%zz",
		"filename*=utf-8''sample",
		`filename=""`,
	} {
		body := []byte(start + "model; " + param + "\r\n\r\nvenice:m" + end)
		requireMultipartRejection(t, srv, header, body)
		if result, err := rewriteMultipartModel(header, body, "m"); err == nil || result != nil {
			t.Error("rewrote model file as text")
		}
		file := start + "file; " + param + "\r\n\r\nbytes\r\n"
		upload := []byte(file + model + "venice:m" + end)
		if got, err := extractMultipartField(header, upload, "model"); err != nil || got != "venice:m" {
			t.Fatal("rejected ordinary model alongside upload")
		}
		if got, err := rewriteMultipartModel(header, upload, "m"); err != nil || string(got) != file+model+"m"+end {
			t.Fatal("changed unrelated file metadata or content")
		}
	}
	const text = start + `model; description="quoted \"; filename*=literal"` + "\r\n\r\n"
	if got, err := rewriteMultipartModel(header, []byte(text+"venice:m"+end), "m"); err != nil || string(got) != text+"m"+end {
		t.Fatal("treated quoted filename text as a file parameter")
	}
}

func TestMultipartContentTypeBeforeSelection(t *testing.T) {
	srv := routeRejectionServer(t)
	header, body := buildMultipart(t, map[string]string{"model": "venice:m"})
	for _, path := range []string{"/v1/audio/transcriptions", "/v1/images/edits"} {
		for _, extra := range []string{header, "multipart/form-data; boundary=other", "multipart/form-data; boundary*=utf-8''other"} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+path, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Add("Content-Type", header)
			req.Header.Add("Content-Type", extra)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s returned %d", path, resp.StatusCode)
			}
		}
	}
}

func TestMultipartRepeatedParameterBeforeSelection(t *testing.T) {
	srv := routeRejectionServer(t)
	const header = "multipart/form-data; boundary=b"
	const part = "--b\r\nContent-Disposition: form-data; name=model"
	const end = "\r\n\r\nvenice:m\r\n--b--\r\n"
	for _, tc := range []struct{ header, body string }{
		{header + `; Boundary="b"`, part + end},
		{header, part + `; NAME="model"` + end},
	} {
		requireMultipartRejection(t, srv, tc.header, []byte(tc.body))
		if result, err := rewriteMultipartModel(tc.header, []byte(tc.body), "m"); err == nil || result != nil {
			t.Error("rewrote duplicated routing parameter")
		}
	}
}

func TestMultipartWhitespaceBeforeHeaderColonRejected(t *testing.T) {
	srv := routeRejectionServer(t)
	const header = "multipart/form-data; boundary=b"
	for _, body := range []string{
		"--b\r\nContent-Disposition : form-data; name=\"model\"\r\n\r\nvenice:m\r\n--b--\r\n",
		"--b\r\nContent-Disposition\t: form-data; name=\"model\"\r\n\r\nvenice:m\r\n--b--\r\n",
		"--b\r\nContent-Disposition: form-data; name=\"model\"\r\nContent-Transfer-Encoding : 8bit\r\n\r\nvenice:m\r\n--b--\r\n",
		"--b\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nx\n--b--\r\n\r\n--b\r\nContent-Disposition : form-data; name=\"model\"\r\n\r\nvenice:m\r\n--b--\r\n",
	} {
		requireMultipartRejection(t, srv, header, []byte(body))
		if result, err := rewriteMultipartModel(header, []byte(body), "m"); err == nil || result != nil {
			t.Errorf("rewrote multipart part with whitespace before header colon: %q", body)
		}
	}

	// Legitimate CRLF binary body containing LF decoy boundaries and LF-only
	// payloads without a trailing LF must still parse cleanly.
	for name, body := range map[string]string{
		"CRLF body with LF decoy": "--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nx\n--b--\r\ny\n--b\r\nz\r\n--b\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nvenice:m\r\n--b--\r\n",
		"LF without trailing LF":  "--b\nContent-Disposition: form-data; name=\"model\"\n\nvenice:m\n--b--",
	} {
		got, err := extractMultipartField(header, []byte(body), "model")
		if err != nil || got != "venice:m" {
			t.Errorf("%s: extractMultipartField = (%q, %v), want (%q, nil)", name, got, err, "venice:m")
		}
	}
}
