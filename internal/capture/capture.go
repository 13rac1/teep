// Package capture provides HTTP traffic recording and replay for attestation
// verification. RecordingTransport wraps an http.RoundTripper to record every
// request/response pair. ReplayTransport serves saved responses for
// re-verification. Save/Load handle the on-disk format.
package capture

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/tlsct"
)

// RecordedEntry holds metadata for one HTTP request/response pair.
// Body is saved separately as a .body file (not JSON-encoded).
type RecordedEntry struct {
	Method     string `json:"method"`
	URL        string `json:"url"`
	Status     int    `json:"status"`
	Proto      string `json:"proto,omitempty"`
	TLSVersion string `json:"tls_version,omitempty"`
	TLSCipher  string `json:"tls_cipher,omitempty"`
	// PeerSPKIDER is the raw SubjectPublicKeyInfo DER bytes of the TLS peer
	// leaf certificate. Captured so the replay transport can reconstruct
	// resp.TLS for TLS-channel-binding verification (e.g. tinfoil).
	PeerSPKIDER []byte        `json:"peer_spki_der_base64,omitempty"`
	Headers     http.Header   `json:"headers"`
	ReqBody     []byte        `json:"req_body_base64,omitempty"`
	Body        []byte        `json:"-"`
	Duration    time.Duration `json:"-"`

	// Err is the error text of an exchange whose base transport failed
	// (for example a TLS certificate error). Such an entry has no status,
	// headers or body. Replay returns this exact text for the matching
	// request: the text can carry the time of the failure, so replay
	// cannot rebuild it.
	Err string `json:"error,omitempty"`

	// BodyErr is the error text of a response body that stopped with a
	// read error (a reset or a cut stream). Body holds the bytes that
	// arrived. Replay returns them and then this error, so the verifier
	// sees the same failure.
	BodyErr string `json:"body_error,omitempty"`
}

// errorAfter returns body and then err.
func errorAfter(body []byte, err error) io.ReadCloser {
	return io.NopCloser(io.MultiReader(bytes.NewReader(body), bodyErrReader{err}))
}

type bodyErrReader struct{ err error }

func (r bodyErrReader) Read([]byte) (int, error) { return 0, r.err }

// E2EEOutcome records the result of a live E2EE test for capture/replay.
// This is a serializable mirror of attestation.E2EETestResult (which contains
// an error interface and lives in a different package).
type E2EEOutcome struct {
	Attempted bool   `json:"attempted"`
	NoAPIKey  bool   `json:"no_api_key,omitempty"`
	APIKeyEnv string `json:"api_key_env,omitempty"`
	Failed    bool   `json:"failed,omitempty"`
	ErrMsg    string `json:"error,omitempty"`
	Detail    string `json:"detail,omitempty"`
	KeyType   string `json:"key_type,omitempty"`
	// Receipt is the ACI/1 receipt check of the probe, so that a replay
	// states the live verdict of aci_receipt_verified. Nil when the probe
	// did not reach the receipt check.
	Receipt *ReceiptOutcome `json:"receipt,omitempty"`
	// NoReceiptCheck says why a probe that ran did not check the receipt.
	NoReceiptCheck string `json:"no_receipt_check,omitempty"`
}

// ReceiptOutcome records the result of the ACI/1 receipt check of a probe.
// A replay restores it; it does not check the recorded receipt again.
type ReceiptOutcome struct {
	TransformationFailed bool   `json:"transformation_failed,omitempty"`
	Failed               bool   `json:"failed,omitempty"`
	ErrMsg               string `json:"error,omitempty"`
	Detail               string `json:"detail,omitempty"`
	UnknownCount         int    `json:"unknown_count,omitempty"`
}

// TLSInferenceOutcome records a TLS-only probe independently of E2EE.
type TLSInferenceOutcome struct {
	Attempted bool   `json:"attempted"`
	Failed    bool   `json:"failed"`
	Detail    string `json:"detail"`
}

// NearConfig records the effective origin and inference mode even when the probe was skipped.
type NearConfig struct {
	Origin string `json:"origin"`
	E2EE   bool   `json:"e2ee"`
}

// NearRoute records selection metadata. Static routes have no canonical authority or index.
type NearRoute struct {
	Canonical string  `json:"canonical,omitempty"`
	Index     *uint64 `json:"index,omitempty"`
	Authority string  `json:"authority"`
	Mode      string  `json:"mode"`
}

// Manifest holds top-level metadata for a capture directory.
type Manifest struct {
	TLSInference *TLSInferenceOutcome `json:"tls_inference,omitempty"`
	NearConfig   *NearConfig          `json:"near_config,omitempty"`
	NearRoute    *NearRoute           `json:"near_route,omitempty"`
	NearV4       bool                 `json:"near_v4,omitempty"`
	Provider     string               `json:"provider"`
	Model        string               `json:"model"`
	NonceHex     string               `json:"nonce_hex"`
	CapturedAt   time.Time            `json:"captured_at"`
	DurationMS   int64                `json:"duration_ms,omitempty"`
	E2EE         *E2EEOutcome         `json:"e2ee,omitempty"`
	// Error is set when verification failed. May contain provider HTTP response
	// fragments; treat capture directories as potentially sensitive.
	Error string `json:"error,omitempty"`
}

// RecordingTransport wraps a base RoundTripper and records all request/response pairs.
type RecordingTransport struct {
	Base    http.RoundTripper
	mu      sync.Mutex
	entries []RecordedEntry
}

// WrapRecording wraps base with a RecordingTransport. It must be the outermost
// transport in the chain (above RetryTransport) so only the final outcome of
// each request, a response or a transport error, is recorded; intermediate
// retry attempts are invisible to the recorder.
// base must be non-nil.
func WrapRecording(base http.RoundTripper) *RecordingTransport {
	return &RecordingTransport{Base: base}
}

// Snapshot returns an independent copy of completed exchanges. Recording may
// continue after caller cancellation when discovery owns a detached context.
func (t *RecordingTransport) Snapshot() []RecordedEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries := make([]RecordedEntry, len(t.entries))
	for i := range t.entries {
		entry := t.entries[i]
		entry.Headers = entry.Headers.Clone()
		entry.PeerSPKIDER = bytes.Clone(entry.PeerSPKIDER)
		entry.ReqBody = bytes.Clone(entry.ReqBody)
		entry.Body = bytes.Clone(entry.Body)
		entries[i] = entry
	}
	return entries
}

const maxRecordBody = 10 << 20 // 10 MiB

// RoundTrip executes the request via the base transport and records the exchange.
func (t *RecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Read request body for recording (small POST bodies only).
	var reqBody []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		reqBody, err = io.ReadAll(io.LimitReader(req.Body, maxRecordBody+1))
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(reqBody) > maxRecordBody {
			return nil, fmt.Errorf("capture: request body exceeds %d bytes", maxRecordBody)
		}
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}

	start := time.Now()
	resp, err := t.Base.RoundTrip(req)
	elapsed := time.Since(start)
	if err != nil {
		// Record the failed exchange so that replay gives the verifier the
		// same failure. The text is the transport-level error: http.Client
		// adds the "Post \"<url>\": " prefix around it in both live and
		// replay runs. A "(Client.Timeout exceeded ...)" suffix comes from
		// the client's own timer and is not part of this text, so a replayed
		// client timeout does not carry it.
		t.mu.Lock()
		t.entries = append(t.entries, RecordedEntry{
			Method:   req.Method,
			URL:      req.URL.String(),
			ReqBody:  reqBody,
			Err:      recordedError(req, err),
			Duration: elapsed,
		})
		t.mu.Unlock()
		return nil, err
	}

	// Read response body for recording, then replace with a new reader. A
	// body that stops with a read error keeps the bytes that arrived and
	// gives the caller the same error after them, as the live body would.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRecordBody+1))
	resp.Body.Close()
	if len(body) > maxRecordBody {
		return nil, fmt.Errorf("capture: response body exceeds %d bytes", maxRecordBody)
	}
	var bodyErr string
	if err != nil {
		bodyErr = recordedError(req, err)
		resp.Body = errorAfter(body, err)
		resp.ContentLength = -1
	} else {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
	}

	entry := RecordedEntry{
		Method:   req.Method,
		URL:      req.URL.String(),
		Status:   resp.StatusCode,
		Proto:    resp.Proto,
		Headers:  resp.Header.Clone(),
		ReqBody:  reqBody,
		Body:     body,
		BodyErr:  bodyErr,
		Duration: elapsed,
	}
	if resp.TLS != nil {
		entry.TLSVersion = tlsVersionName(resp.TLS.Version)
		entry.TLSCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
		if len(resp.TLS.PeerCertificates) > 0 {
			entry.PeerSPKIDER = resp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
		}
	}

	t.mu.Lock()
	t.entries = append(t.entries, entry)
	t.mu.Unlock()

	return resp, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// ReplayTransport serves saved HTTP responses. GET requests match by
// method+host+path+query. POST requests match by method+host+path plus request
// body SHA-256 (query is ignored because the body already uniquely identifies
// each POST). Unmatched requests return an error (fail-closed).
type replayTransport struct {
	entries []RecordedEntry
}

// NewReplayTransport creates a transport that serves saved responses.
func NewReplayTransport(entries []RecordedEntry) http.RoundTripper {
	return &replayTransport{entries: entries}
}

func (t *replayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var reqBody []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		// Use maxRecordBody (not maxCaptureFile) because request bodies in replay
		// originate from the same recording pipeline and share its size limit.
		reqBody, err = io.ReadAll(io.LimitReader(req.Body, maxRecordBody+1))
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(reqBody) > maxRecordBody {
			return nil, fmt.Errorf("capture: request body exceeds %d bytes", maxRecordBody)
		}
	}

	for i := range t.entries {
		e := &t.entries[i]
		eURL, err := url.Parse(e.URL)
		if err != nil || e.Method != req.Method || eURL.Host != req.URL.Host || eURL.Path != req.URL.Path {
			continue
		}
		// For non-POST requests, also require the query string to match so that
		// two GETs to the same path with different query params don't collide.
		if req.Method != http.MethodPost && eURL.RawQuery != req.URL.RawQuery {
			continue
		}
		if req.Method == http.MethodPost {
			switch {
			case len(e.ReqBody) == 0 && len(reqBody) == 0:
				slog.WarnContext(req.Context(), "replay: POST match with both bodies empty",
					"url", replayURL(req))
			case len(e.ReqBody) == 0 || len(reqBody) == 0:
				continue // Asymmetric body — not a match.
			default:
				a, b := sha256.Sum256(e.ReqBody), sha256.Sum256(reqBody)
				if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
					continue
				}
			}
		}
		if e.Err != "" {
			slog.DebugContext(req.Context(), "replay hit: recorded transport error",
				"method", e.Method,
				"url", replayURL(req),
			)
			return nil, errors.New(e.Err)
		}
		slog.DebugContext(req.Context(), "replay hit",
			"method", e.Method,
			"url", replayURL(req),
			"status", e.Status,
			"body_len", len(e.Body),
		)
		resp := &http.Response{
			StatusCode:    e.Status,
			Status:        fmt.Sprintf("%d %s", e.Status, http.StatusText(e.Status)),
			Proto:         e.Proto,
			Header:        e.Headers.Clone(),
			Body:          io.NopCloser(bytes.NewReader(e.Body)),
			ContentLength: int64(len(e.Body)),
		}
		if e.BodyErr != "" {
			resp.Body = errorAfter(e.Body, errors.New(e.BodyErr))
			resp.ContentLength = -1
		}
		// Reconstruct resp.TLS so TLS-channel-binding verification (e.g.
		// tinfoil's peer SPKI check) works under replay. We synthesize a
		// minimal tls.ConnectionState carrying a certificate whose
		// RawSubjectPublicKeyInfo matches the captured peer SPKI DER.
		if len(e.PeerSPKIDER) > 0 {
			resp.TLS = &tls.ConnectionState{
				Version:           tls.VersionTLS13,
				HandshakeComplete: true,
				PeerCertificates: []*x509.Certificate{
					{RawSubjectPublicKeyInfo: e.PeerSPKIDER},
				},
			}
		}
		return resp, nil
	}
	return nil, fmt.Errorf("replay: no matching entry for %s %s", req.Method, replayURL(req))
}

// Save writes a capture to dir, creating a timestamped subdirectory.
// Returns the path to the created subdirectory.
func Save(dir string, m *Manifest, reportText string, entries []RecordedEntry) (string, error) {
	slug := slugify(m.Model)
	ts := m.CapturedAt.Format("20060102_150405")
	subdir := filepath.Join(dir, fmt.Sprintf("%s_%s_%s", m.Provider, slug, ts))

	respDir := filepath.Join(subdir, "responses")
	if err := os.MkdirAll(respDir, 0o750); err != nil {
		return "", fmt.Errorf("create capture dir: %w", err)
	}

	// Write manifest.
	mJSON, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(subdir, "manifest.json"), mJSON, 0o600); err != nil {
		return "", fmt.Errorf("write manifest: %w", err)
	}

	// Write report.
	if err := os.WriteFile(filepath.Join(subdir, "report.txt"), []byte(reportText), 0o600); err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}

	// Write each response as a .json metadata + .body pair.
	for i := range entries {
		e := &entries[i]
		basename := fmt.Sprintf("%04d_%s", i+1, hostSlug(e.URL))

		// Metadata JSON (without body).
		metaJSON, err := json.MarshalIndent(entryMeta{
			Method:      e.Method,
			URL:         e.URL,
			Status:      e.Status,
			Proto:       e.Proto,
			TLSVersion:  e.TLSVersion,
			TLSCipher:   e.TLSCipher,
			PeerSPKIDER: base64Encode(e.PeerSPKIDER),
			Headers:     e.Headers,
			ReqBody:     base64Encode(e.ReqBody),
			Error:       e.Err,
			BodyError:   e.BodyErr,
			DurationMS:  e.Duration.Milliseconds(),
		}, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshal entry %d: %w", i, err)
		}
		if err := os.WriteFile(filepath.Join(respDir, basename+".json"), metaJSON, 0o600); err != nil {
			return "", fmt.Errorf("write entry %d metadata: %w", i, err)
		}

		// Raw body bytes.
		if err := os.WriteFile(filepath.Join(respDir, basename+".body"), e.Body, 0o600); err != nil {
			return "", fmt.Errorf("write entry %d body: %w", i, err)
		}
	}

	return subdir, nil
}

// entryMeta is the JSON-serialized metadata for one response.
type entryMeta struct {
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	Status      int         `json:"status"`
	Proto       string      `json:"proto,omitempty"`
	TLSVersion  string      `json:"tls_version,omitempty"`
	TLSCipher   string      `json:"tls_cipher,omitempty"`
	PeerSPKIDER string      `json:"peer_spki_der_base64,omitempty"`
	Headers     http.Header `json:"headers"`
	ReqBody     string      `json:"req_body_base64,omitempty"`
	Error       string      `json:"error,omitempty"`
	BodyError   string      `json:"body_error,omitempty"`
	DurationMS  int64       `json:"duration_ms,omitempty"`
}

func base64Encode(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

// maxCaptureFile is the maximum size for any single file read from a capture
// directory. This prevents OOM from a maliciously large file on disk.
const maxCaptureFile = 10 << 20 // 10 MiB

// readFileBounded reads a file up to maxCaptureFile bytes. Returns an error
// if the file exceeds the limit.
func readFileBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // user-provided capture path, bounded by LimitReader below
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCaptureFile+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxCaptureFile {
		return nil, fmt.Errorf("%s: file exceeds %d-byte limit", path, maxCaptureFile)
	}
	return data, nil
}

// Load reads a capture directory and returns the manifest and recorded entries.
func Load(dir string) (Manifest, []RecordedEntry, error) {
	mData, err := readFileBounded(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("read manifest: %w", err)
	}
	var m Manifest
	if _, _, err := jsonstrict.UnmarshalWarn(mData, &m, "capture metadata"); err != nil {
		return Manifest{}, nil, fmt.Errorf("parse manifest: %w", err)
	}

	respDir := filepath.Join(dir, "responses")
	jsonFiles, err := filepath.Glob(filepath.Join(respDir, "*.json"))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("glob responses: %w", err)
	}
	// Lexicographic sort matches numeric order because entries use zero-padded
	// four-digit prefixes (0001_, 0002_, ...).
	sort.Strings(jsonFiles)

	var entries []RecordedEntry
	for _, jf := range jsonFiles {
		metaData, err := readFileBounded(jf)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read %s: %w", jf, err)
		}
		var meta entryMeta
		if _, _, err := jsonstrict.UnmarshalWarn(metaData, &meta, "capture meta file"); err != nil {
			return Manifest{}, nil, fmt.Errorf("parse %s: %w", jf, err)
		}

		bodyFile := strings.TrimSuffix(jf, ".json") + ".body"
		body, err := readFileBounded(bodyFile)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read %s: %w", bodyFile, err)
		}

		var reqBody []byte
		if meta.ReqBody != "" {
			reqBody, err = base64.StdEncoding.DecodeString(meta.ReqBody)
			if err != nil {
				return Manifest{}, nil, fmt.Errorf("decode req_body in %s: %w", jf, err)
			}
		}

		var peerSPKIDER []byte
		if meta.PeerSPKIDER != "" {
			peerSPKIDER, err = base64.StdEncoding.DecodeString(meta.PeerSPKIDER)
			if err != nil {
				return Manifest{}, nil, fmt.Errorf("decode peer_spki_der in %s: %w", jf, err)
			}
		}

		entries = append(entries, RecordedEntry{
			Method:      meta.Method,
			URL:         meta.URL,
			Status:      meta.Status,
			Proto:       meta.Proto,
			TLSVersion:  meta.TLSVersion,
			TLSCipher:   meta.TLSCipher,
			PeerSPKIDER: peerSPKIDER,
			Headers:     meta.Headers,
			ReqBody:     reqBody,
			Err:         meta.Error,
			BodyErr:     meta.BodyError,
			Body:        body,
			Duration:    time.Duration(meta.DurationMS) * time.Millisecond,
		})
	}

	return m, entries, nil
}

// slugify converts a model name to a filesystem-safe slug.
func slugify(s string) string {
	s = strings.ToLower(s)
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, s)
	return s
}

// LoadReport reads the report.txt file from a capture directory.
func LoadReport(dir string) (string, error) {
	data, err := readFileBounded(filepath.Join(dir, "report.txt"))
	if err != nil {
		return "", fmt.Errorf("read report: %w", err)
	}
	return string(data), nil
}

// hostSlug extracts a short filesystem-safe name from a URL.
func hostSlug(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		h := sha256.Sum256([]byte(rawURL))
		return hex.EncodeToString(h[:8])
	}
	host := u.Hostname()
	path := strings.Trim(u.Path, "/")
	path = strings.ReplaceAll(path, "/", "_")
	slug := host
	if path != "" {
		slug += "_" + path
	}
	// Apply a filesystem-safe allowlist (extends slugify with '_' to preserve
	// the path separators already replaced above).
	slug = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' {
			return r
		}
		return '_'
	}, strings.ToLower(slug))
	// Truncate to keep filenames reasonable.
	if len(slug) > 80 {
		slug = slug[:80]
	}
	return slug
}

// CloseIdleConnections forwards transport cleanup through this wrapper.
func (t *RecordingTransport) CloseIdleConnections() {
	if closer, ok := t.Base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func replayURL(req *http.Request) string {
	if tlsct.PrivateURL(req.Context()) {
		return "[private]"
	}
	return req.URL.String()
}

func recordedError(req *http.Request, err error) string {
	if tlsct.PrivateURL(req.Context()) {
		return "private request failed"
	}
	return err.Error()
}
