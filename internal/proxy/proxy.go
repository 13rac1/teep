// Package proxy implements the teep HTTP proxy server. It sits between an
// OpenAI-compatible client and a TEE-capable AI backend (Venice, NEAR AI),
// performing attestation verification and optional E2EE on every request.
//
// Request flow for POST /v1/chat/completions:
//
//  1. Parse model name from request body.
//  2. Resolve model → provider. Unknown model → 400.
//  3. Check negative cache. Blocked → 503.
//  4. Check attestation cache. On miss, start or join the shared fetch + verify + cache.
//  5. Any enforced factor Fail (not in allow_fail) → 502 with report JSON.
//  6. If E2EE and tee_reportdata_binding Pass: encrypt messages, set headers.
//     If E2EE required but binding fails: block request (no plaintext fallback).
//  7. Forward to upstream. Parse streaming SSE or buffer non-streaming body.
//  8. Decrypt each chunk (E2EE). Abort on any decryption failure.
//  9. Re-emit SSE to client (streaming) or return assembled JSON (non-streaming).
//
// 10. Zero session key material.
package proxy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"
	"golang.org/x/sync/singleflight"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/defaults"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	chutesProvider "github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/registry"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/reqid"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/google/go-tdx-guest/verify/trust"
)

const (
	// attestationCacheTTL is how long a VerificationReport is considered fresh.
	// Uses the shared AttestationCacheTTL so all attestation caches expire together.
	attestationCacheTTL = attestation.AttestationCacheTTL

	// negativeCacheTTL is how long a failed attestation blocks retries.
	negativeCacheTTL = 30 * time.Second

	// signingKeyCacheTTL is how long a REPORTDATA-verified signing key is
	// reused for E2EE without re-fetching attestation. Uses the shared
	// AttestationCacheTTL so all attestation caches expire together.
	signingKeyCacheTTL = attestation.AttestationCacheTTL

	// modelsCacheTTL is how long cached /v1/models responses are reused
	// before re-fetching from upstream providers.
	modelsCacheTTL = 10 * time.Minute

	// upstreamNonStreamTimeout is the context deadline for non-streaming
	// upstream requests. Attestation and E2EE setup can
	// consume 20+ seconds before the upstream request even starts, and
	// large models may need minutes to generate a full response.
	upstreamNonStreamTimeout = 5 * time.Minute

	// upstreamStreamTimeout is the context deadline for streaming upstream
	// requests. Streaming responses can run for a long time.
	upstreamStreamTimeout = 30 * time.Minute

	// chutesMaxAttempts is the maximum number of Chutes E2EE upstream
	// attempts. Retries attempt failover to a different instance from the
	// nonce pool when available, with full E2EE re-encryption. Failover is
	// acceptable because every instance's key is verified via TDX attestation
	// before use.
	chutesMaxAttempts = 3
)

// stats holds live operational counters for the status page.
// All fields are read/written atomically — no mutex needed.
type stats struct {
	startTime   time.Time
	requests    atomic.Int64
	errors      atomic.Int64
	streaming   atomic.Int64
	nonStream   atomic.Int64
	e2ee        atomic.Int64
	plaintext   atomic.Int64
	cacheHits   atomic.Int64
	cacheMisses atomic.Int64

	// In-flight request gauges (incremented on entry, decremented on exit).
	activeStreaming atomic.Int64
	activeNonStream atomic.Int64
	// totalChunks is a monotone counter of SSE data chunks relayed across all
	// streams; dashboard clients compute per-second rates from the delta.
	totalChunks atomic.Int64
	// totalBytes is a monotone counter of SSE payload bytes relayed across
	// all streams; dashboard clients compute bytes/s from the delta.
	totalBytes atomic.Int64

	lastRequestAt atomic.Int64 // unix nanos of the most recent request; 0 = never
	lastSuccessAt atomic.Int64 // unix nanos of the most recent successful response; 0 = never

	// HTTP transport counters (reported by countingTransport callbacks).
	httpRequests atomic.Int64
	httpErrors   atomic.Int64

	modelsMu sync.RWMutex
	models   map[string]*modelStats

	// notCovered counts the requests refused because the provider's E2EE
	// does not cover their endpoint.
	notCovered notCoveredStats
}

// notCoveredStats counts, per provider, the requests that teep refused
// because E2EE is enabled and the provider's E2EE does not cover the
// endpoint.
type notCoveredStats struct {
	mu     sync.Mutex
	counts map[string]int64
}

func (n *notCoveredStats) add(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.counts == nil {
		n.counts = make(map[string]int64)
	}
	n.counts[name]++
}

func (n *notCoveredStats) get(name string) int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.counts[name]
}

// modelStats holds per-model counters.
type modelStats struct {
	requests       atomic.Int64
	errors         atomic.Int64
	lastVerifyMs   atomic.Int64 // last verification duration in ms
	lastRequestAt  atomic.Int64 // unix timestamp
	lastThroughput atomic.Pointer[throughputSample]
}

type throughputSample struct {
	tokens     int
	durationMs int64
}

// getModelStats returns (or creates) the modelStats for a provider/model key.
func (st *stats) getModelStats(prov, model string) *modelStats {
	key := prov + "/" + model
	st.modelsMu.RLock()
	if ms, ok := st.models[key]; ok {
		st.modelsMu.RUnlock()
		return ms
	}
	st.modelsMu.RUnlock()

	st.modelsMu.Lock()
	defer st.modelsMu.Unlock()
	if ms, ok := st.models[key]; ok {
		return ms
	}
	ms := &modelStats{}
	st.models[key] = ms
	return ms
}

// recordTokPerSec stores raw token count and duration from StreamStats.
// Tokens/sec is computed at render time in buildDashboardData.
func recordTokPerSec(ms *modelStats, ss e2ee.StreamStats) {
	if ss.Duration <= 0 {
		return
	}
	ms.lastThroughput.Store(&throughputSample{
		tokens:     ss.EffectiveTokens(),
		durationMs: ss.Duration.Milliseconds(),
	})
}

// fmtDur formats a duration as seconds with 3 decimal places (e.g. "4.200s").
func fmtDur(d time.Duration) string {
	return fmt.Sprintf("%.3fs", d.Seconds())
}

func extractMultipartField(contentType string, body []byte, fieldName string) (string, error) {
	return scanMultipartField(contentType, body, fieldName, nil, "")
}

// scanMultipartField uses the same field interpretation for route selection
// and rewriting. When out is nil, it validates the complete form and extracts
// fieldName without re-serializing parts; when out is non-nil, it rewrites
// fieldName to replacement in a single pass.
func scanMultipartField(contentType string, body []byte, fieldName string, out io.Writer, replacement string) (string, error) {
	mediaType, boundary, _, err := parseFormHeader(contentType, "boundary")
	if err != nil || mediaType != "multipart/form-data" {
		return "", errors.New("not multipart content-type")
	}
	if boundary == "" {
		return "", errors.New("missing boundary in content-type")
	}
	var writer *multipart.Writer
	if out != nil {
		writer = multipart.NewWriter(out)
		if err := writer.SetBoundary(boundary); err != nil {
			return "", errors.New("invalid multipart boundary")
		}
	} else if err := multipart.NewWriter(io.Discard).SetBoundary(boundary); err != nil {
		return "", errors.New("invalid multipart boundary")
	}
	nl, err := checkMultipartFormPartHeaders(body, boundary)
	if err != nil {
		return "", errors.New("invalid multipart body")
	}
	mr := multipartFormReader(body, boundary, nl)
	var value string
	var seen bool
	for {
		part, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", errors.New("invalid multipart body")
		}
		match, err := multipartTextField(part, fieldName)
		if err != nil {
			return "", err
		}
		var src io.Reader = part
		if match {
			if seen {
				return "", errors.New("duplicate multipart field")
			}
			seen = true
			const maxFieldSize = 1024
			val, err := io.ReadAll(io.LimitReader(part, maxFieldSize+1))
			if err != nil {
				return "", errors.New("invalid multipart body")
			}
			if len(val) > maxFieldSize {
				return "", fmt.Errorf("field %q exceeds %d bytes", fieldName, maxFieldSize)
			}
			value = string(val)
			src = strings.NewReader(replacement)
		}
		if writer == nil {
			if !match {
				if _, err := io.Copy(io.Discard, part); err != nil {
					return "", errors.New("invalid multipart body")
				}
			}
			continue
		}
		dst, err := writer.CreatePart(part.Header)
		if err != nil {
			return "", errors.New("failed to create multipart part")
		}
		if _, err := io.Copy(dst, src); err != nil {
			return "", errors.New("invalid multipart body")
		}
	}
	if !seen {
		return "", fmt.Errorf("field %q not found in multipart body", fieldName)
	}
	if writer != nil {
		if err := writer.Close(); err != nil {
			return "", errors.New("failed to close multipart writer")
		}
	}
	return value, nil
}

// A physical EOF inside a part header must not look like the EOF that
// multipart.Reader returns after the closing delimiter.
type truncatedForm struct{}

func (truncatedForm) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func multipartFormReader(body []byte, boundary string, nl []byte) *multipart.Reader {
	// The last delimiter can omit its line ending. Complete that line with the
	// active CRLF/LF ending before reporting unexpected EOF if the parser needs
	// more data.
	return multipart.NewReader(io.MultiReader(bytes.NewReader(body), bytes.NewReader(nl), truncatedForm{}), boundary)
}

// checkMultipartFormPartHeaders rejects multipart part header names containing
// whitespace or control characters before the colon (which textproto strips)
// and verifies the closing --<boundary>-- delimiter using the same CRLF/LF
// rules as mime/multipart.Reader. It returns the active line ending.
func checkMultipartFormPartHeaders(body []byte, boundary string) ([]byte, error) {
	dash := []byte("--" + boundary)
	nl := []byte("\r\n")
	pos := 0
	partsSeen := 0
	for {
		idx, lineNL, closing, err := findFormBoundaryLine(body, pos, dash, nl, partsSeen == 0)
		if err != nil {
			return nil, err
		}
		if idx < 0 {
			return nil, errors.New("missing closing multipart boundary")
		}
		if closing {
			return nl, nil
		}
		if partsSeen == 0 {
			nl = lineNL
		}
		partsSeen++
		after := idx + len(dash)
		for after < len(body) && (body[after] == ' ' || body[after] == '\t') {
			after++
		}
		after += len(nl)
		nextPos, err := validateFormHeaderBlock(body, after)
		if err != nil {
			return nil, err
		}
		pos = nextPos
	}
}

func validateFormHeaderBlock(body []byte, start int) (int, error) {
	after := start
	for {
		nl := bytes.IndexByte(body[after:], '\n')
		if nl < 0 {
			return 0, errors.New("truncated multipart part headers")
		}
		line := body[after : after+nl]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		after += nl + 1
		if len(line) == 0 {
			return after, nil
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return 0, errors.New("invalid multipart part header")
		}
		for _, b := range line[:colon] {
			if b == ' ' || b == '\t' || b < 0x21 || b > 0x7e {
				return 0, errors.New("invalid multipart part header name")
			}
		}
	}
}

func findFormBoundaryLine(body []byte, start int, dash, nl []byte, first bool) (idx int, lineNL []byte, closing bool, err error) {
	for pos := start; pos < len(body); {
		rel := bytes.Index(body[pos:], dash)
		if rel < 0 {
			return -1, nil, false, nil
		}
		idx = pos + rel
		anchored := idx == 0 || body[idx-1] == '\n'
		if !first {
			anchored = idx == start || (idx >= start+len(nl) && bytes.HasPrefix(body[idx-len(nl):], nl))
		}
		if anchored {
			matched, lnl, isClose, cerr := classifyFormBoundary(body, idx+len(dash), nl, first)
			if cerr != nil {
				return -1, nil, false, cerr
			}
			if matched {
				return idx, lnl, isClose, nil
			}
		}
		pos = idx + 1
	}
	return -1, nil, false, nil
}

func classifyFormBoundary(body []byte, after int, nl []byte, first bool) (matched bool, lineNL []byte, closing bool, err error) {
	if bytes.HasPrefix(body[after:], []byte("--")) {
		end := after + 2
		for end < len(body) && (body[end] == ' ' || body[end] == '\t') {
			end++
		}
		if end == len(body) || bytes.HasPrefix(body[end:], nl) {
			return true, nl, true, nil
		}
		if !first {
			return false, nil, false, errors.New("malformed closing multipart boundary")
		}
		return false, nil, false, nil
	}
	end := after
	for end < len(body) && (body[end] == ' ' || body[end] == '\t') {
		end++
	}
	if first {
		if bytes.HasPrefix(body[end:], []byte("\r\n")) {
			return true, []byte("\r\n"), false, nil
		}
		if bytes.HasPrefix(body[end:], []byte("\n")) {
			return true, []byte("\n"), false, nil
		}
		return false, nil, false, nil
	}
	if bytes.HasPrefix(body[end:], nl) {
		return true, nl, false, nil
	}
	if after == len(body) || body[after] == ' ' || body[after] == '\t' || body[after] == '\r' || body[after] == '\n' {
		return false, nil, false, errors.New("malformed multipart boundary")
	}
	return false, nil, false, nil
}

// scanFormHeaderParams invokes fn with each lowercase parameter name in a MIME
// header, ignoring semicolons and equals signs inside quoted-string values.
func scanFormHeaderParams(header string, fn func(key string) error) error {
	start := 0
	inQuote := false
	escaped := false
	emit := func(segment string) error {
		key, _, ok := strings.Cut(segment, "=")
		if !ok {
			return nil
		}
		return fn(strings.ToLower(strings.TrimSpace(key)))
	}
	for i := range len(header) {
		c := header[i]
		if inQuote {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case ';':
			if err := emit(header[start:i]); err != nil {
				return err
			}
			start = i + 1
		}
	}
	if inQuote {
		return errors.New("invalid multipart header")
	}
	return emit(header[start:])
}

// ParseMediaType merges extended parameters and can discard a filename
// it cannot decode. Classify the original parameter names before decoding.
// A quoted value can contain semicolons and text that looks like a key.
func parseFormHeader(header, parameter string) (mediaType, value string, file bool, err error) {
	var seen bool
	if err := scanFormHeaderParams(header, func(key string) error {
		// ParseMediaType accepts repeated keys when the values match.
		if key == parameter {
			if seen {
				return errors.New("duplicate multipart parameter")
			}
			seen = true
		}
		if strings.HasPrefix(key, parameter+"*") {
			return errors.New("extended multipart parameter")
		}
		if key == "filename" || strings.HasPrefix(key, "filename*") {
			file = true
		}
		return nil
	}); err != nil {
		return "", "", false, err
	}
	mediaType, params, err := mime.ParseMediaType(header)
	if err != nil {
		return "", "", false, errors.New("invalid multipart header")
	}
	return mediaType, params[parameter], file, nil
}

func multipartTextField(p *multipart.Part, fieldName string) (bool, error) {
	headers := p.Header.Values("Content-Disposition")
	if len(headers) != 1 || len(p.Header.Values("Content-Transfer-Encoding")) != 0 {
		return false, errors.New("invalid multipart body")
	}
	disposition, name, file, err := parseFormHeader(headers[0], "name")
	if err != nil || disposition != "form-data" || name == "" {
		return false, errors.New("invalid multipart body")
	}
	canonical := strings.ToLower(name)
	if canonical != fieldName {
		return false, nil
	}
	if file || name != canonical {
		return false, errors.New("invalid multipart text field")
	}
	return true, nil
}

// rewriteModelInBody replaces the model field in the request body with
// upstreamModel (the provider-stripped model name). For JSON bodies the
// "model" JSON field is rewritten. For multipart bodies (audio transcription)
// the "model" form field is replaced while preserving all other parts and the
// original boundary.
func rewriteModelInBody(contentType string, body []byte, epContentType, upstreamModel string) ([]byte, error) {
	if epContentType == "application/json" {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, newRequestNormalizationError(fmt.Errorf("unmarshal request body: %w", err))
		}
		id, err := json.Marshal(upstreamModel)
		if err != nil {
			return nil, fmt.Errorf("marshal upstream model: %w", err)
		}
		m["model"] = id
		return json.Marshal(m)
	}
	// Audio multipart/form-data: rebuild with model field replaced.
	return rewriteMultipartModel(contentType, body, upstreamModel)
}

type requestNormalizationError struct {
	statusCode int
	err        error
}

func newRequestNormalizationError(err error) error {
	return requestNormalizationError{statusCode: http.StatusBadRequest, err: err}
}

func (e requestNormalizationError) Error() string {
	return e.err.Error()
}

func (e requestNormalizationError) Unwrap() error {
	return e.err
}

func normalizationStatusCode(err error) int {
	if normalizeErr, ok := errors.AsType[requestNormalizationError](err); ok {
		return normalizeErr.statusCode
	}
	return http.StatusInternalServerError
}

// rewriteMultipartModel rebuilds a multipart/form-data body, replacing the
// value of the "model" form field with upstreamModel. All other parts and the
// original boundary are preserved.
func rewriteMultipartModel(contentType string, body []byte, upstreamModel string) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(body))
	if _, err := scanMultipartField(contentType, body, "model", &out, upstreamModel); err != nil {
		return nil, newRequestNormalizationError(err)
	}
	return out.Bytes(), nil
}

// chutesRetryableError returns true if the upstream error or response status
// indicates a Chutes instance-level failure that warrants failover to a
// different instance. Returns false for client-induced cancellations
// (context.Canceled), which would consume retries after the caller is gone.
//
// 429 (Too Many Requests) is not retried. Chutes rate limits are
// account-level, not instance-level, so retrying with a different instance
// amplifies the rate limit and consumes nonces for nothing.
func chutesRetryableError(err error, resp *http.Response) bool {
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, tlsct.ErrConnectionCapacity) {
			return false // client disconnected; retrying is pointless
		}
		return true // connection error, timeout, etc.
	}
	if resp == nil {
		return true
	}
	switch resp.StatusCode {
	case http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	}
	return false
}

// respStatusCode returns the HTTP status code from a response, or 0 if nil.
func respStatusCode(resp *http.Response) int {
	if resp == nil {
		return 0
	}
	return resp.StatusCode
}

// upstreamBody holds the result of buildUpstreamBody: the encrypted (or
// plaintext) body, any E2EE session state, and Chutes instance tracking IDs
// for the retry loop's MarkFailed calls.
type upstreamBody struct {
	Body       []byte
	Session    e2ee.Decryptor
	Meta       *e2ee.ChutesE2EE
	ChuteID    string // For MarkFailed (from raw attestation, not meta)
	InstanceID string // For MarkFailed (from raw attestation, not meta)
	// Report and Publication identify the report publication of the cached
	// signing key that the body is encrypted to. Report is nil if the body
	// uses the attestation of the request's own verification, or no key.
	Report      *attestation.VerificationReport
	Publication uint64
}

// requestSelectors holds the routing fields from one validated request.
type requestSelectors struct {
	Model          string `json:"model"`
	Stream         bool   `json:"stream,omitempty"`
	PromptCacheKey string `json:"prompt_cache_key,omitempty"`
}

// cacheModelCtxKey is the context key for the per-backend cache model name.
// When set, cache operations use this value instead of the upstream model
// name, preventing cache key collisions between enclaves with different
// TLS keys. TLS-binding routes supply the model and resolved authority.
type cacheModelCtxKey struct{}

// withCacheModel stores the per-backend cache model name in the context.
func withCacheModel(ctx context.Context, model string) context.Context {
	return context.WithValue(ctx, cacheModelCtxKey{}, model)
}

// cacheModelFor returns the cache model name from the context, or falls back
// to the given model if not set. Used for attestation report cache, signing
// key cache, negative cache, and e2ee failure tracker keying.
func cacheModelFor(ctx context.Context, model string) string {
	if cm, _ := ctx.Value(cacheModelCtxKey{}).(string); cm != "" {
		return cm
	}
	return model
}

// chatMessage is one message in the chat history.
// Content is json.RawMessage because it may be a string (text) or an array
// (multimodal / vision-language). The proxy never inspects message content.
type chatMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content,omitempty"`
}

// providerModelKey is used as the key in the e2eeFailed sync.Map.
type providerModelKey struct {
	provider string
	model    string
}

// Server is the teep proxy HTTP server.
type Server struct {
	cfg                *config.Config
	apiKey             []byte                        // optional local API key for inference endpoints (immutable after New)
	allowedHosts       map[string]struct{}           // optional normalized Host allowlist for all routes (immutable after New)
	crossOrigin        http.CrossOriginProtection    // always-on CSRF protection for state-changing requests (immutable after New)
	providers          map[string]*provider.Provider // provider name → Provider
	cache              *attestation.Cache
	negCache           *attestation.NegativeCache
	authorizations     *authorizationStore
	signingKeyCache    *attestation.SigningKeyCache
	rekorClient        *attestation.RekorClient
	composeSources     *attestation.ComposeSources
	registryClient     *attestation.RegistryClient
	nvidiaVerifier     *attestation.NVIDIAVerifier
	mux                *http.ServeMux
	attestClient       *http.Client                // for attestation fetches
	gatewaySources     *attestation.GatewaySources // the gateway compose rule
	collateral         trust.HTTPSGetter           // for Intel PCS collateral fetches
	verifyQuote        attestation.TDXVerifier     // constructed from cfg.Offline + collateral
	tinfoilSEVVerifier attestation.SEVVerifier
	sevVerifier        attestation.SEVVerifier // constructed from cfg.Offline + AMD KDS getter
	upstreamClient     *http.Client            // for chat completions forwards
	pinnedUpstreams    *pinnedUpstreamPools    // provider+authority SPKI-pinned pools
	// tailClaimHook runs before a Phala Cloud stream's tail read is
	// claimed. It is nil outside tests, which set it to force the order of
	// the client's end and the claim.
	tailClaimHook func()
	// drainBounds replaces streamDrainTimeout and streamDrainBytes when
	// set; zero keeps them.
	drainBounds drainBounds
	// attemptTimeouts replaces upstreamStreamTimeout and
	// upstreamNonStreamTimeout when set; zero keeps them.
	attemptTimeouts attemptTimeouts
	// errorForwardLimit replaces maxUpstreamErrorForwardBytes when set; zero
	// keeps maxUpstreamErrorForwardBytes (10 MiB).
	errorForwardLimit  int64
	sseConns           atomic.Int64 // active SSE /events connections
	e2eeFailed         sync.Map     // cacheKey → true; tracks provider+model pairs with E2EE decryption failures
	reasoningStripLogs hourlyLogLimiter
	stats              stats
	logger             *slog.Logger      // optional injected logger for s.log() access, routing, and request-logging paths; nil uses slog.Default() (other slog.*Context calls use slog.Default())
	modelsMu           sync.RWMutex      // protects modelsCache and modelsCachedAt
	modelsCache        []json.RawMessage // cached /v1/models response
	modelsCachedAt     time.Time         // when modelsCache was populated
	modelsFlight       singleflight.Group
	reportFlight       singleflight.Group          // one report cache verification per provider and model
	reportAdmission    chan struct{}               // limits in-flight report cache verifications
	reportMu           sync.Mutex                  // orders report cache publication and invalidation
	reportEpochs       map[providerModelKey]uint64 // report cache invalidation counts; protected by reportMu
	reportPubs         map[providerModelKey]uint64 // current report publication numbers; protected by reportMu
}

// New builds a Server from cfg. Providers are given their Attester and
// Preparer implementations based on provider name.
func New(cfg *config.Config) (*Server, error) {
	apiKey, allowedHosts, err := initLocalAccess(cfg)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:             cfg,
		apiKey:          apiKey,
		allowedHosts:    allowedHosts,
		providers:       make(map[string]*provider.Provider, len(cfg.Providers)),
		cache:           attestation.NewCache(attestationCacheTTL),
		negCache:        attestation.NewNegativeCache(negativeCacheTTL),
		signingKeyCache: attestation.NewSigningKeyCache(signingKeyCacheTTL),
		authorizations:  newAuthorizationStore(maxAuthorizations, maxAuthorizationVerifications, authorizationVerificationTimeout),
		// A separate admission channel, so the authorization store's providers
		// keep their full verification capacity.
		reportAdmission: make(chan struct{}, maxAuthorizationVerifications),
		reportEpochs:    make(map[providerModelKey]uint64),
		reportPubs:      make(map[providerModelKey]uint64),
		mux:             http.NewServeMux(),
		stats:           stats{startTime: time.Now(), models: make(map[string]*modelStats)},
	}

	onReq := func() { s.stats.httpRequests.Add(1) }
	onErr := func() { s.stats.httpErrors.Add(1) }

	attestFactory := config.NewAttestationClientFactory(cfg.Offline,
		tlsct.NewAttestationSocketBudget(tlsct.MaxConnectionsPerHost), func(base http.RoundTripper) http.RoundTripper {
			return tlsct.WrapCounting(base, onReq, onErr)
		})
	attestClient := attestFactory.NewClient()
	s.attestClient = attestClient
	s.gatewaySources = attestation.NewGatewaySources(s.authorizations.lifecycle.Done(), attestClient, cfg.Offline)

	upstreamTransport := newUpstreamTransport()
	upstreamClient := tlsct.NewHTTPClientWithTransport(0, upstreamTransport, tlsct.CTModeForOffline(cfg.Offline))
	upstreamClient.Transport = tlsct.WrapCounting(
		tlsct.WrapLogging(upstreamClient.Transport),
		onReq, onErr)
	s.upstreamClient = upstreamClient
	s.pinnedUpstreams = newPinnedUpstreamPools()

	s.rekorClient = attestation.NewRekorClient(attestClient)
	s.composeSources = attestation.NewComposeSources(attestClient, cfg.Offline)
	s.registryClient = attestation.NewRegistryClient(attestClient)
	s.nvidiaVerifier = attestation.DefaultNVIDIAVerifier()
	s.collateral = attestation.NewCollateralGetter(s.attestClient)
	// Zero time.Time means "use the real wall clock": passing a zero verifyTime
	// makes tdxTimeSet return nil, so go-tdx-guest uses its default TimeSet
	// (effectively time.Now()) for collateral/cert currency checks.
	s.verifyQuote = attestation.NewTDXVerifier(cfg.Offline, s.collateral, time.Time{})
	s.sevVerifier = attestation.NewSEVVerifier(cfg.Offline, attestation.NewSEVCertGetter(s.attestClient))
	s.tinfoilSEVVerifier = attestation.NewSEVVerifier(cfg.Offline, tinfoil.NewSEVCertGetter(s.attestClient))

	for name, cp := range cfg.Providers {
		if cp == nil {
			return nil, fmt.Errorf("provider %q: config is nil", name)
		}
		if strings.Contains(name, ":") {
			return nil, fmt.Errorf("provider map key %q must not contain ':'", name)
		}
		if cp.Name == "" {
			return nil, fmt.Errorf("provider %q has empty name", name)
		}
		if strings.Contains(cp.Name, ":") {
			return nil, fmt.Errorf("provider %q has invalid name %q: must not contain ':'", name, cp.Name)
		}
		if cp.Name != name {
			return nil, fmt.Errorf("provider map key %q does not match provider name %q", name, cp.Name)
		}
		mDefaults, gwDefaults := defaults.MeasurementDefaults(name)
		mergedPolicy := config.MergedMeasurementPolicy(name, cfg, mDefaults)
		mergedGWPolicy := config.MergedGatewayMeasurementPolicy(name, cfg, gwDefaults)
		p, err := registry.New(cp, cfg.Offline, mergedPolicy, mergedGWPolicy)
		if err != nil {
			return nil, fmt.Errorf("provider %q: %w", name, err)
		}
		switch setter := p.Attester.(type) {
		case interface{ SetClientFactory(func() *http.Client) }:
			setter.SetClientFactory(attestFactory.NewFreshClient)
		case interface{ SetClient(*http.Client) }:
			setter.SetClient(attestFactory.NewClient())
		}
		if setter, ok := p.Attester.(interface{ SetMetadataClient(*http.Client) }); ok {
			metadataFactory := config.NewAttestationClientFactory(cfg.Offline,
				tlsct.NewSocketBudget(tlsct.MaxConnectionsPerHost), func(base http.RoundTripper) http.RoundTripper {
					return tlsct.WrapCounting(base, onReq, onErr)
				})
			setter.SetMetadataClient(metadataFactory.NewClient())
		}
		s.providers[name] = p
		slog.Info("registered provider", "provider", name, "base_url", cp.BaseURL, "api_key", config.RedactKey(cp.APIKey), "e2ee", cp.E2EE)
	}

	if len(s.providers) == 0 {
		return nil, errors.New("no providers configured")
	}

	// Monitoring endpoints (/, /health, /events, /metrics) and metadata endpoints
	// are not protected by api_key; inference endpoints require api_key when set.
	// When allowed_hosts is set, Host header enforcement applies to all routes.
	s.mux.HandleFunc("GET /{$}", s.handleIndex)
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /events", s.handleEvents)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("POST /v1/chat/completions", s.handleEndpoint(&chatEndpoint))
	s.mux.HandleFunc("POST /v1/embeddings", s.handleEndpoint(&embeddingsEndpoint))
	s.mux.HandleFunc("POST /v1/audio/transcriptions", s.handleEndpoint(&audioEndpoint))
	s.mux.HandleFunc("POST /v1/images/generations", s.handleEndpoint(&imagesEndpoint))
	s.mux.HandleFunc("POST /v1/rerank", s.handleEndpoint(&rerankEndpoint))
	s.mux.HandleFunc("POST /v1/score", s.handleEndpoint(&scoreEndpoint))
	s.mux.HandleFunc("POST /v1/completions", s.handleEndpoint(&completionsEndpoint))
	s.mux.HandleFunc("POST /v1/privacy/classify", s.handleEndpoint(&privacyClassifyEndpoint))
	s.mux.HandleFunc("POST /v1/privacy/redact", s.handleEndpoint(&privacyRedactEndpoint))
	s.mux.HandleFunc("POST /v1/images/edits", s.handleEndpoint(&imagesEditsEndpoint))
	s.mux.HandleFunc("POST /v1/responses", s.handleEndpoint(&responsesEndpoint))
	s.mux.HandleFunc("POST /v1/audio/speech", s.handleEndpoint(&speechEndpoint))
	s.mux.HandleFunc("GET /v1/{$}", handleV1Help)
	s.mux.HandleFunc("GET /v1/models", s.handleModels)
	s.mux.HandleFunc("GET /v1/tee/report", s.handleReport)
	s.mux.HandleFunc("GET /explore", s.handleExplorePage)
	s.mux.HandleFunc("POST /explore/attest", s.handleExploreAttest)
	s.mux.HandleFunc("POST /explore/infer", s.requireAPIKey(s.handleExploreInfer))

	return s, nil
}

// ListenAndServe starts the proxy HTTP server on the configured listen address.
// It blocks until ctx is cancelled (e.g. via signal.NotifyContext), then
// initiates a graceful shutdown with a 5-second deadline to drain in-flight
// requests (which zeros any active E2EE sessions via their defers).
func (s *Server) ListenAndServe(ctx context.Context) error {
	defer s.Close()
	if s.cfg.MaxConns <= 0 {
		return fmt.Errorf("max_conns must be positive, got %d", s.cfg.MaxConns)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	ln = &monitoredListener{
		Listener: netutil.LimitListener(ln, s.cfg.MaxConns),
		maxConns: s.cfg.MaxConns,
	}

	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       120 * time.Second,
	}
	slog.Info("teep proxy listening",
		"addr", s.cfg.ListenAddr,
		"max_conns", s.cfg.MaxConns,
		"api_key_auth", len(s.apiKey) > 0,
		"host_allowlist", len(s.allowedHosts) > 0,
	)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		slog.Info("shutting down")
		s.authorizations.close()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// monitoredListener wraps netutil.LimitListener to log a rate-throttled warning
// when the connection limit is reached. The active counter tracks open connections
// so the check before each Accept is best-effort (racy but sufficient for logging).
type monitoredListener struct {
	net.Listener
	maxConns int
	active   atomic.Int64
	lastWarn atomic.Int64
}

func (m *monitoredListener) Accept() (net.Conn, error) {
	if m.active.Load() >= int64(m.maxConns) {
		now := time.Now().Unix()
		if last := m.lastWarn.Load(); now-last >= 60 && m.lastWarn.CompareAndSwap(last, now) {
			slog.Warn("connection limit reached; new connections are queuing",
				"max_conns", m.maxConns)
		}
	}
	c, err := m.Listener.Accept()
	if err != nil {
		return nil, err
	}
	m.active.Add(1)
	return &monitoredConn{Conn: c, active: &m.active}, nil
}

// monitoredConn decrements the active connection counter exactly once on Close.
type monitoredConn struct {
	net.Conn
	once   sync.Once
	active *atomic.Int64
}

func (c *monitoredConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.active.Add(-1) })
	return err
}

// ServeHTTP implements http.Handler so Server can be used with httptest.NewServer.
// A 404 from a request that matches no route is logged as an unmatched route.
// A 404 that a matched handler writes (for example "no cached report") is
// that handler's own response and is not logged here.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.checkHost(w, r) {
		return
	}
	if !s.checkCrossOrigin(w, r) {
		return
	}
	rec := &statusRecorder{ResponseWriter: w}
	s.mux.ServeHTTP(rec, r)
	if rec.status != http.StatusNotFound {
		return
	}
	if _, pattern := s.mux.Handler(r); pattern == "" {
		ctx := reqid.WithID(r.Context(), reqid.New())
		// Log a standard method or "other", and the query-stripped path when it
		// is a bounded printable non-space ASCII token (else its byte length).
		s.log().WarnContext(ctx, "unmatched route",
			slog.String("method", logMethod(r.Method)), logPathAttr(r.URL.Path))
	}
}

// maxUpstreamErrorForwardBytes bounds non-200 upstream error bodies forwarded
// to proxy clients.
const maxUpstreamErrorForwardBytes = 10 << 20

func (s *Server) upstreamErrorForwardLimit() int64 {
	if s.errorForwardLimit > 0 {
		return s.errorForwardLimit
	}
	return maxUpstreamErrorForwardBytes
}

var errUpstreamBodyTooLarge = errors.New("upstream response body exceeds maximum size")

// forwardNon200Upstream writes a non-200 upstream status and bounded body to w,
// returning the completion status and whether the caller must abort the stream.
func (s *Server) forwardNon200Upstream(ctx context.Context, w http.ResponseWriter, providerName, model string, resp *http.Response) (string, bool) {
	status := fmt.Sprintf("upstream_%d", resp.StatusCode)
	w.WriteHeader(resp.StatusCode)
	_, copyErr := copyBounded(w, resp.Body, s.upstreamErrorForwardLimit())
	if copyErr == nil {
		return status, false
	}
	exceeded := errors.Is(copyErr, errUpstreamBodyTooLarge)
	if exceeded {
		status = "upstream_error_too_large"
	}
	s.log().WarnContext(ctx, "upstream error response forwarding failed",
		"provider", providerName, "model", model,
		"status", resp.StatusCode,
		"exceeded_limit", exceeded)
	return status, true
}

// copyBounded copies up to limit bytes from r to w and fails closed with
// errUpstreamBodyTooLarge if r yields more than limit bytes, rather than
// silently truncating via a bare io.LimitReader.
func copyBounded(w io.Writer, r io.Reader, limit int64) (int64, error) {
	n, err := io.Copy(w, io.LimitReader(r, limit))
	if err != nil {
		return n, err
	}
	if n < limit {
		return n, nil
	}
	var extra [1]byte
	_, err = io.ReadFull(r, extra[:])
	if err == nil {
		return n, fmt.Errorf("%w (%d bytes)", errUpstreamBodyTooLarge, limit)
	}
	if !errors.Is(err, io.EOF) {
		return n, err
	}
	return n, nil
}

// abortIfRequested aborts an already-committed HTTP response via
// http.ErrAbortHandler so the client receives a broken stream rather than a
// silently truncated body.
func abortIfRequested(abort bool) {
	if abort {
		panic(http.ErrAbortHandler)
	}
}

// logMetadataToken reports whether s is a non-empty printable non-space ASCII
// token within config.MaxLogMetadataTokenBytes, so prose, control characters,
// and oversized values are logged by length only.
func logMetadataToken(s string) (string, bool) {
	if !config.IsBoundedLogMetadataToken(s) {
		return "", false
	}
	return s, true
}

// logPathAttr returns path as a "path" attribute when it is a bounded
// printable non-space ASCII token (r.URL.Path excludes query parameters), or
// falls back to "path_bytes" otherwise.
func logPathAttr(path string) slog.Attr {
	if tok, ok := logMetadataToken(path); ok {
		return slog.String("path", tok)
	}
	return slog.Int("path_bytes", len(path))
}

// logMethod returns method when it is a method that RFC 9110 or RFC 5789
// defines, and "other" for any other value.
func logMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return method
	}
	return "other"
}

// statusRecorder wraps http.ResponseWriter to capture the status code.
// It implements http.Flusher by delegating to the underlying writer.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// FlushError preserves downstream failures for ResponseController callers.
func (r *statusRecorder) FlushError() error {
	return http.NewResponseController(r.ResponseWriter).Flush()
}

func (r *statusRecorder) Flush() {
	_ = r.FlushError()
}

// resolveModel parses a client model string of the form "provider:model" and
// returns the matching provider and upstream model name. Both the provider
// prefix and the model segment must be non-empty. Unknown provider names and
// missing separators are rejected (returns false).
func (s *Server) resolveModel(clientModel string) (*provider.Provider, string, bool) {
	provName, upstreamModel, ok := strings.Cut(clientModel, ":")
	if !ok || provName == "" || upstreamModel == "" {
		return nil, "", false
	}
	p, found := s.providers[provName]
	if !found {
		return nil, "", false
	}
	return p, upstreamModel, true
}

// fetchAndVerify fetches attestation from the provider and runs all
// verification factors. Only eligible failures start a cooldown. Returns (nil, nil) on fetch error.
//
// The raw attestation is returned alongside the report so callers can reuse
// it for E2EE key exchange without a second round-trip. The REPORTDATA
// binding has already been verified against the raw's signing key.
func (s *Server) fetchAndVerify(ctx context.Context, prov *provider.Provider, upstreamModel string) (*attestation.VerificationReport, *attestation.RawAttestation) {
	report, raw, _, _ := s.fetchVerified(ctx, prov, upstreamModel, func(action string, err error) {
		s.recordNegativeCache(ctx, prov, upstreamModel, action, nil, err)
	})
	return report, raw
}

func (s *Server) fetchVerified(ctx context.Context, prov *provider.Provider, upstreamModel string, failure func(string, error)) (*attestation.VerificationReport, *attestation.RawAttestation, attestation.AdmissionTime, error) {
	if prov.Attester == nil {
		err := errors.New("provider has no Attester")
		slog.ErrorContext(ctx, "provider has no Attester", "provider", prov.Name, "model", upstreamModel, "err", err)
		failure("missing_attester", err)
		return nil, nil, attestation.AdmissionTime{}, err
	}

	totalStart := time.Now()
	nonce := attestation.NewNonce()

	slog.DebugContext(ctx, "attestation fetch starting", "provider", prov.Name, "model", upstreamModel)
	fetchStart := time.Now()
	raw, err := prov.Attester.FetchAttestation(ctx, upstreamModel, nonce)
	if err != nil {
		slog.ErrorContext(ctx, "attestation fetch failed", "provider", prov.Name, "model", upstreamModel, "err", err)
		failure("attestation_fetch_failed", err)
		return nil, nil, attestation.AdmissionTime{}, err
	}
	fetchDur := time.Since(fetchStart)
	slog.DebugContext(ctx, "attestation fetch complete", "provider", prov.Name, "elapsed", fetchDur)

	shared := &instanceShared{supplyChain: attestation.NewSupplyChainMemo()}
	report, admission, err := s.verifyAttestation(ctx, prov, upstreamModel, raw, nonce, shared, failure)
	if err != nil {
		return nil, nil, attestation.AdmissionTime{}, err
	}
	report, admission, err = s.verifyReplicas(ctx, prov, upstreamModel, raw, nonce, shared, report, admission, failure)
	if err != nil {
		return nil, nil, attestation.AdmissionTime{}, err
	}
	totalDur := time.Since(totalStart)
	slog.InfoContext(ctx, "attestation complete", "provider", prov.Name, "model", upstreamModel,
		"total", fmtDur(totalDur), "fetch", fmtDur(fetchDur), "model_reports", 1+len(raw.Replicas))
	ms := s.stats.getModelStats(prov.Name, cacheModelFor(ctx, upstreamModel))
	ms.lastVerifyMs.Store(totalDur.Milliseconds())
	return report, raw, admission, nil
}

// verifyReplicas verifies every additional model report, including
// reports from the same VM. A factor must pass for all reports because
// the gateway selects the serving proxy.
func (s *Server) verifyReplicas(ctx context.Context, prov *provider.Provider, upstreamModel string,
	raw *attestation.RawAttestation, nonce attestation.Nonce, shared *instanceShared, report *attestation.VerificationReport,
	admission attestation.AdmissionTime, failure func(string, error),
) (*attestation.VerificationReport, attestation.AdmissionTime, error) {
	if len(raw.Replicas) == 0 {
		return report, admission, nil
	}
	report.LabelInstance(raw.ModelInstanceID)
	ids := []string{raw.ModelInstanceID}
	for _, replica := range raw.Replicas {
		other, otherAdmission, err := s.verifyAttestation(ctx, prov, upstreamModel, replica, nonce, shared, failure)
		if err != nil {
			// verifyAttestation reports its failure through the callback,
			// for a replica as for the first instance.
			return nil, attestation.AdmissionTime{}, err
		}
		if err := report.MergeReplica(replica.ModelInstanceID, other); err != nil {
			slog.ErrorContext(ctx, "instance reports differ", "provider", prov.Name, "model", upstreamModel, "err", err)
			failure("instance_report_mismatch", err)
			return nil, attestation.AdmissionTime{}, err
		}
		admission = admission.Intersect(otherAdmission)
		ids = append(ids, replica.ModelInstanceID)
	}
	report.SetInstances(ids)
	return report, admission, nil
}

// instanceShared holds the results that the instances of one model share
// in one verification: the gateway evidence, which is the same for every
// instance, and the Sigstore and Rekor results by image digest. It keeps the
// requests to external services at one set for the gateway and one for each
// digest, whatever the number of instances.
type instanceShared struct {
	gateway     attestation.GatewayMemo
	supplyChain *attestation.SupplyChainMemo
}

// verifyAttestation verifies the evidence of one model instance and builds
// its report.
func (s *Server) verifyAttestation(ctx context.Context, prov *provider.Provider, upstreamModel string,
	raw *attestation.RawAttestation, nonce attestation.Nonce, shared *instanceShared, failure func(string, error),
) (*attestation.VerificationReport, attestation.AdmissionTime, error) {
	totalStart := time.Now()
	tdxResult, tdxDur := s.verifyTDX(ctx, raw, nonce, prov)
	sevResult, sevDur := s.verifySEV(ctx, raw, nonce, prov)
	gatewaySEVResult := s.verifyGatewaySEV(ctx, raw, nonce, prov)
	gw := shared.gateway.Get(raw, func() attestation.GatewayResults {
		var g attestation.GatewayResults
		g.TDX, g.Compose, g.PoC = s.verifyGatewayTDX(ctx, raw, nonce, prov)
		return g
	})
	gatewayTDXResult, gatewayComposeResult, gatewayPoCResult := gw.TDX, gw.Compose, gw.PoC
	gatewaySource := s.gatewaySources.Check(ctx, raw.GatewayAppCompose, gatewayTDXResult, gatewayComposeResult, prov.GatewayMeasurementPolicy)
	nvidiaResult, nvidiaDur := verifyNVIDIA(ctx, raw, nonce, prov.Name)
	nrasResult, nrasDur := s.verifyNVIDIAOnline(ctx, raw, nonce, prov.Name)
	pocResult, pocDur := s.verifyPoC(ctx, raw, prov.Name)
	sc, composeDur := s.verifySupplyChain(ctx, raw, tdxResult, gatewayComposeResult, prov.SupplyChainPolicy, shared.supplyChain)
	scSEV := attestation.SupplyChainSEVResult(sevResult, gatewaySEVResult)
	tinfoilSC, tinfoilSCDur := s.verifyTinfoilSupplyChain(ctx, raw, tdxResult, scSEV, prov, upstreamModel)

	totalDur := time.Since(totalStart)
	slog.InfoContext(ctx, "verification complete",
		"provider", prov.Name,
		"model", upstreamModel,
		"instance", raw.ModelInstanceID,
		"instance_total", fmtDur(totalDur),
		"tdx", fmtDur(tdxDur),
		"sev", fmtDur(sevDur),
		"nvidia", fmtDur(nvidiaDur),
		"nras", fmtDur(nrasDur),
		"poc", fmtDur(pocDur),
		"compose", fmtDur(composeDur),
		"tinfoil_sc", fmtDur(tinfoilSCDur),
	)

	input := &attestation.ReportInput{
		Provider:                  prov.Name,
		Model:                     upstreamModel,
		Raw:                       raw,
		Nonce:                     nonce,
		AllowFail:                 config.MergedAllowFail(prov.Name, raw.BackendFormat, s.cfg, s.cfg.Offline),
		Policy:                    prov.MeasurementPolicy,
		GatewayPolicy:             prov.GatewayMeasurementPolicy,
		SupplyChainPolicy:         prov.SupplyChainPolicy,
		ImageRepos:                sc.ImageRepos,
		GatewayImageRepos:         sc.GatewayImageRepos,
		Inventory:                 sc.Inventory,
		TDX:                       tdxResult,
		SEV:                       sevResult,
		GatewaySEV:                gatewaySEVResult,
		GatewayTDX:                gatewayTDXResult,
		GatewayCompose:            gatewayComposeResult,
		GatewaySource:             gatewaySource,
		GatewayPoC:                gatewayPoCResult,
		GatewayNonceHex:           raw.GatewayNonceHex,
		GatewayNonce:              nonce,
		GatewayEventLog:           raw.GatewayEventLog,
		Nvidia:                    nvidiaResult,
		NvidiaNRAS:                nrasResult,
		PoC:                       pocResult,
		Compose:                   sc.Compose,
		ComposeManager:            attestation.VerifyComposeManager(ctx, raw, tdxResult, nonce, s.verifyQuote, s.composeSources),
		Sigstore:                  sc.Sigstore,
		Rekor:                     sc.Rekor,
		TinfoilSC:                 tinfoilSC,
		ACIKeyset:                 aci.VerifyKeyset(raw, time.Time{}, aci.GatewayPins()),
		ACISessions:               s.auditACISessions(ctx, prov, raw),
		E2EEConfigured:            prov.E2EE,
		Inapplicable:              prov.Inapplicable,
		ProviderUsesTLSBinding:    prov.UsesTLSBinding,
		RequireGatewayAttestation: prov.RequiresGatewayAttestation,
		E2EEKeyBoundByGateway:     prov.GatewayBindsE2EEKey(raw.BackendFormat),
	}
	report := attestation.BuildReport(input)
	if report.Blocked() && !s.cfg.Force && errors.Is(input.VerificationErrors(), tlsct.ErrConnectionCapacity) {
		failure("attestation_capacity", tlsct.ErrConnectionCapacity)
		return nil, attestation.AdmissionTime{}, tlsct.ErrConnectionCapacity
	}
	return report, attestation.NVIDIAAdmission(nrasResult), nil
}

// auditACISessions audits the attested sessions of a canonical ACI/1 report
// of Phala Cloud with the server's quote verifier. It returns nil for every
// other provider and format.
func (s *Server) auditACISessions(ctx context.Context, prov *provider.Provider, raw *attestation.RawAttestation) *attestation.ACISessionResult {
	if !prov.ACISessions || !raw.ACICanonicalReport {
		return nil
	}
	return phalacloud.AuditSessions(ctx, phalacloud.SessionAuditor{TDX: s.verifyQuote, Offline: s.cfg.Offline}, raw)
}

// verifyTDX runs TDX quote verification and REPORTDATA binding.
func (s *Server) verifyTDX(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	prov *provider.Provider,
) (*attestation.TDXVerifyResult, time.Duration) {
	if raw.IntelQuote == "" {
		return nil, 0
	}
	slog.DebugContext(ctx, "TDX verification starting", "provider", prov.Name)
	start := time.Now()
	result := s.verifyQuote(ctx, raw.IntelQuote)
	if prov.ReportDataVerifier != nil && result.ParseErr == nil {
		detail, err := prov.ReportDataVerifier.VerifyReportData(result.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.DebugContext(ctx, "no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			result.ReportDataBindingErr = err
			result.ReportDataBindingDetail = detail
		}
	}
	dur := time.Since(start)
	slog.DebugContext(ctx, "TDX verification complete", "provider", prov.Name, "elapsed", dur)
	return result, dur
}

// verifySEV runs SEV-SNP report verification and REPORTDATA binding.
func (s *Server) verifySEV(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	prov *provider.Provider,
) (*attestation.SEVVerifyResult, time.Duration) {
	if len(raw.SEVReportBytes) == 0 {
		return nil, 0
	}
	slog.DebugContext(ctx, "SEV-SNP verification starting", "provider", prov.Name)
	start := time.Now()
	result := s.sevVerifierFor(prov)(ctx, raw.SEVReportBytes)
	if prov.ReportDataVerifier != nil && result.ParseErr == nil {
		detail, err := prov.ReportDataVerifier.VerifyReportData(result.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.DebugContext(ctx, "no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			result.ReportDataBindingErr = err
			result.ReportDataBindingDetail = detail
		}
	}
	dur := time.Since(start)
	slog.DebugContext(ctx, "SEV-SNP verification complete", "provider", prov.Name, "elapsed", dur)
	return result, dur
}

// verifyGatewaySEV verifies a SEV-SNP report from an attested gateway.
//
// A gateway provider carries its quote in the gateway fields, so verifySEV
// above finds nothing to do. Without this the report would omit Tier 4
// entirely and the provider would forward traffic having verified no quote.
func (s *Server) verifyGatewaySEV(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	prov *provider.Provider,
) *attestation.SEVVerifyResult {
	if len(raw.GatewaySEVReportBytes) == 0 {
		return nil
	}
	slog.DebugContext(ctx, "gateway SEV-SNP verification starting", "provider", prov.Name)
	result := s.sevVerifierFor(prov)(ctx, raw.GatewaySEVReportBytes)
	if prov.ReportDataVerifier != nil && result.ParseErr == nil {
		detail, err := prov.ReportDataVerifier.VerifyReportData(result.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.DebugContext(ctx, "no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			result.ReportDataBindingErr = err
			result.ReportDataBindingDetail = detail
		}
	}
	slog.DebugContext(ctx, "gateway SEV-SNP verification complete", "provider", prov.Name)
	return result
}

// verifyGatewayTDX runs gateway TDX verification, REPORTDATA binding, compose
// binding, and Proof of Cloud for providers that populate GatewayIntelQuote.
// The REPORTDATA binding scheme is per-provider (prov.GatewayReportDataVerifier);
// with no verifier configured the binding detail stays empty and
// evalGatewayReportDataBinding fails closed.
//
// SYNC: verify.verifyGatewayTDX does the same for teep verify. Without
// this the proxy supplies gateway evidence it never verified, and
// unverifiedEvidence blocks the provider outright.
func (s *Server) verifyGatewayTDX(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	prov *provider.Provider,
) (*attestation.TDXVerifyResult, *attestation.ComposeBindingResult, *attestation.PoCResult) {
	if raw.GatewayIntelQuote == "" {
		return nil, nil, nil
	}
	slog.DebugContext(ctx, "gateway TDX verification starting", "provider", prov.Name)
	tdx := s.verifyQuote(ctx, raw.GatewayIntelQuote)
	if tdx.ParseErr == nil && prov.GatewayReportDataVerifier != nil {
		detail, err := prov.GatewayReportDataVerifier.VerifyReportData(tdx.ReportData, raw, nonce)
		tdx.ReportDataBindingErr = err
		tdx.ReportDataBindingDetail = detail
	}
	var compose *attestation.ComposeBindingResult
	if raw.GatewayAppCompose != "" && tdx.ParseErr == nil {
		compose = &attestation.ComposeBindingResult{Checked: true}
		compose.Err = attestation.VerifyGatewayComposeBinding(raw.GatewayAppCompose, raw.GatewayEventLog, tdx.MRConfigID)
	}
	var poc *attestation.PoCResult
	if !s.cfg.Offline {
		poc = attestation.NewPoCClient(attestation.PoCPeers, attestation.PoCQuorum, s.attestClient).
			CheckQuote(ctx, raw.GatewayIntelQuote)
	}
	slog.DebugContext(ctx, "gateway TDX verification complete", "provider", prov.Name)
	return tdx, compose, poc
}

// verifyNVIDIA runs offline NVIDIA payload or GPU direct verification.
func verifyNVIDIA(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	provName string,
) (*attestation.NvidiaVerifyResult, time.Duration) {
	if raw.NvidiaPayload != "" {
		slog.DebugContext(ctx, "NVIDIA verification starting", "provider", provName)
		start := time.Now()
		result := attestation.VerifyNVIDIAPayload(ctx, raw.NvidiaPayload, nonce)
		dur := time.Since(start)
		slog.DebugContext(ctx, "NVIDIA verification complete", "provider", provName, "elapsed", dur)
		return result, dur
	}
	if len(raw.GPUEvidence) > 0 {
		slog.DebugContext(ctx, "NVIDIA GPU direct verification starting", "provider", provName, "gpus", len(raw.GPUEvidence))
		requesterNonce, err := chutesProvider.GPURequesterNonce(nonce, raw.SigningKey)
		if err != nil {
			return &attestation.NvidiaVerifyResult{
				SignatureErr: fmt.Errorf("GPU requester nonce: %w", err),
			}, 0
		}
		start := time.Now()
		result := attestation.VerifyNVIDIAGPUDirect(ctx, raw.GPUEvidence, nonce, requesterNonce)
		dur := time.Since(start)
		slog.DebugContext(ctx, "NVIDIA GPU direct verification complete", "provider", provName, "elapsed", dur)
		return result, dur
	}
	return nil, 0
}

// verifyNVIDIAOnline runs NVIDIA NRAS online verification.
func (s *Server) verifyNVIDIAOnline(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	provName string,
) (*attestation.NvidiaVerifyResult, time.Duration) {
	if s.cfg.Offline {
		return nil, 0
	}
	if raw.NvidiaPayload != "" && raw.NvidiaPayload[0] == '{' {
		slog.DebugContext(ctx, "NVIDIA NRAS verification starting", "provider", provName)
		start := time.Now()
		result := s.nvidiaVerifier.VerifyNRAS(ctx, raw.NvidiaPayload, s.attestClient)
		dur := time.Since(start)
		slog.DebugContext(ctx, "NVIDIA NRAS verification complete", "provider", provName, "elapsed", dur)
		return result, dur
	}
	if len(raw.GPUEvidence) > 0 {
		slog.DebugContext(ctx, "NVIDIA NRAS verification starting (synthesized EAT)", "provider", provName)
		requesterNonce, err := chutesProvider.GPURequesterNonce(nonce, raw.SigningKey)
		if err != nil {
			return &attestation.NvidiaVerifyResult{SignatureErr: fmt.Errorf("GPU requester nonce: %w", err)}, 0
		}
		eatJSON := attestation.GPUEvidenceToEAT(raw.GPUEvidence, requesterNonce.Hex())
		start := time.Now()
		result := s.nvidiaVerifier.VerifyNRAS(ctx, eatJSON, s.attestClient)
		dur := time.Since(start)
		slog.DebugContext(ctx, "NVIDIA NRAS verification complete (synthesized EAT)", "provider", provName, "elapsed", dur)
		return result, dur
	}
	return nil, 0
}

// verifyPoC runs the Proof of Cloud check against quorum peers.
func (s *Server) verifyPoC(
	ctx context.Context,
	raw *attestation.RawAttestation,
	provName string,
) (*attestation.PoCResult, time.Duration) {
	if s.cfg.Offline || raw.IntelQuote == "" {
		return nil, 0
	}
	slog.DebugContext(ctx, "Proof of Cloud check starting", "provider", provName)
	start := time.Now()
	poc := attestation.NewPoCClient(attestation.PoCPeers, attestation.PoCQuorum, s.attestClient)
	result := poc.CheckQuote(ctx, raw.IntelQuote)
	dur := time.Since(start)
	slog.DebugContext(ctx, "Proof of Cloud check complete", "provider", provName, "elapsed", dur,
		"registered", result != nil && result.Registered)
	return result, dur
}

// supplyChainResult holds the outputs of compose binding, sigstore, and rekor
// verification. Zero value is safe to use (nil slices/maps/pointers).
type supplyChainResult struct {
	Compose           *attestation.ComposeBindingResult
	Sigstore          []attestation.SigstoreResult
	ImageRepos        []string
	GatewayImageRepos []string
	Inventory         attestation.ComposeInventory
	Rekor             []attestation.RekorProvenance
}

// verifySupplyChain runs compose binding, sigstore digest, and rekor provenance checks.
//
// scPolicy must be non-nil (set at config load, SEE: registry.New). A nil
// here is a teep internal error; the panic stops the request (net/http
// recovers it) instead of serving unvalidated compose data (GH #118,
// commit 766cb3f).
func (s *Server) verifySupplyChain(
	ctx context.Context,
	raw *attestation.RawAttestation,
	tdxResult *attestation.TDXVerifyResult,
	gatewayCompose *attestation.ComposeBindingResult,
	scPolicy *attestation.SupplyChainPolicy,
	memo *attestation.SupplyChainMemo,
) (supplyChainResult, time.Duration) {
	if scPolicy == nil {
		panic("verifySupplyChain: nil SupplyChainPolicy; provider must supply a real policy or attestation.NoSupplyChainPolicy()")
	}
	start := time.Now()
	var sc supplyChainResult

	// Model-tier compose binding and digest extraction.
	var modelCD attestation.ComposeDigests
	switch {
	case raw.AppCompose != "" && tdxResult != nil && tdxResult.ParseErr == nil:
		sc.Compose = &attestation.ComposeBindingResult{Checked: true}
		sc.Compose.Err = attestation.VerifyComposeBinding(raw.AppCompose, tdxResult.MRConfigID)
		if sc.Compose.Err == nil {
			modelCD = attestation.ExtractComposeDigests(raw.AppCompose)
			sc.ImageRepos = modelCD.Repos
		}
	case tdxResult != nil && tdxResult.ParseErr != nil:
		slog.WarnContext(ctx, "supply chain verification skipped: TDX quote parse failed",
			"parse_err", tdxResult.ParseErr)
	default:
		slog.DebugContext(ctx, "model supply chain verification skipped",
			"has_compose", raw.AppCompose != "",
			"has_tdx", tdxResult != nil)
	}

	// Gateway-tier digest extraction. Digests count only after the gateway
	// compose binding verified — an unbound manifest proves nothing.
	var gatewayCD attestation.ComposeDigests
	if gatewayCompose != nil && gatewayCompose.Err == nil && raw.GatewayAppCompose != "" {
		gatewayCD = attestation.ExtractComposeDigests(raw.GatewayAppCompose)
		sc.GatewayImageRepos = gatewayCD.Repos
	}

	sc.Inventory = attestation.ComposeComponents(&modelCD, &gatewayCD, scPolicy)
	if !s.cfg.Offline {
		sc.Sigstore, sc.Rekor = sc.Inventory.LookUp(func(batch attestation.ImageBatch) ([]attestation.SigstoreResult, []attestation.RekorProvenance) {
			results := memo.CheckSigstoreDigests(ctx, s.rekorClient, batch.Digests)
			results = memo.ResolveSignedIndexes(ctx, s.rekorClient, s.registryClient, results, batch.Repositories, batch.Gateways, scPolicy)
			return results, memo.FetchRekorForResults(ctx, s.rekorClient, results, batch.Repositories, batch.Gateways, scPolicy)
		})
	}
	return sc, time.Since(start)
}

// verifyTinfoilSupplyChain performs Tinfoil-specific Sigstore supply chain
// verification and code/hardware measurement comparison. Returns nil for
// non-Tinfoil providers.
func (s *Server) verifyTinfoilSupplyChain(
	ctx context.Context,
	raw *attestation.RawAttestation,
	tdxResult *attestation.TDXVerifyResult,
	sevResult *attestation.SEVVerifyResult,
	prov *provider.Provider,
	upstreamModel string,
) (*attestation.TinfoilSupplyChainResult, time.Duration) {
	if raw.BackendFormat != attestation.FormatTinfoil {
		return nil, 0
	}
	sigstoreRepo := prov.StaticRoute.SupplyChainRepo()
	if sigstoreRepo == "" {
		return &attestation.TinfoilSupplyChainResult{
			SigstoreErr: fmt.Errorf("no Tinfoil Sigstore repo for model %q", upstreamModel),
		}, 0
	}
	start := time.Now()
	result := &attestation.TinfoilSupplyChainResult{}

	// Check GPU hash bound from REPORTDATA verification detail.
	bindingDetail := ""
	if tdxResult != nil {
		bindingDetail = tdxResult.ReportDataBindingDetail
	} else if sevResult != nil {
		bindingDetail = sevResult.ReportDataBindingDetail
	}
	result.GPUHashBound = strings.Contains(bindingDetail, "gpu_bound=true")
	result.NVSwitchHashBound = strings.Contains(bindingDetail, "nvswitch_bound=true")
	result.NVSwitchExpected = strings.Contains(bindingDetail, "nvswitch_bound=")

	// TDX policy checks.
	if tdxResult != nil && tdxResult.ParseErr == nil {
		pol := tinfoil.CheckTDXPolicy(tdxResult, prov.MeasurementPolicy.MRSeamAllow)
		result.TDXPolicyErr = pol.Err()
		if result.TDXPolicyErr == nil {
			result.TDXPolicyDetail = "Tinfoil TDX policy: TD_ATTRIBUTES, XFAM, MR_SEAM, MR registers, RTMR3, TEE_TCB_SVN all pass"
		} else {
			result.TDXPolicyDetail = fmt.Sprintf("Tinfoil TDX policy checks failed: %v", result.TDXPolicyErr)
		}
	}

	// Sigstore DSSE bundle verification.
	sv := tinfoil.NewSigstoreVerifier(s.attestClient)
	predicateBytes, predicateType, signer, err := sv.FetchAndVerify(ctx, sigstoreRepo)
	if err != nil {
		result.SigstoreErr = err
		result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: sigstoreRepo, SigstoreErr: err})
		slog.WarnContext(ctx, "Tinfoil Sigstore verification failed",
			"repo", sigstoreRepo, "err", err)
		return result, time.Since(start)
	}
	result.SigstoreVerified = true
	result.Components = append(result.Components, attestation.TinfoilComponentResult{
		Repo: sigstoreRepo, SigstoreVerified: true,
		OIDCIssuer: signer.OIDCIssuer, SAN: signer.SAN,
	})
	result.SigstoreDetail = fmt.Sprintf("Sigstore DSSE verified for %s (predicate: %s)", sigstoreRepo, predicateType)

	// Parse code measurements from the verified predicate.
	if predicateType != tinfoil.PredicateMultiPlatform {
		result.CodeMatchErr = fmt.Errorf("unexpected predicate type %q, want %q", predicateType, tinfoil.PredicateMultiPlatform)
		return result, time.Since(start)
	}
	codeMeasurements, err := tinfoil.ParseMultiPlatformPredicate(predicateBytes)
	if err != nil {
		result.CodeMatchErr = fmt.Errorf("parse multi-platform predicate: %w", err)
		return result, time.Since(start)
	}

	// Build enclave measurements and compare.
	switch {
	case tdxResult != nil && tdxResult.ParseErr == nil:
		enclave := tinfoil.EnclaveMeasurementsFromTDX(tdxResult)
		if err := tinfoil.CompareMultiPlatformTDX(codeMeasurements, enclave); err != nil {
			result.CodeMatchErr = err
		} else {
			result.CodeMatch = true
			result.CodeMatchDetail = fmt.Sprintf("TDX code measurements match Sigstore predicate (RTMR1=%s..., RTMR2=%s...)",
				truncTo(codeMeasurements.RTMR1, 16), truncTo(codeMeasurements.RTMR2, 16))
		}

		// Hardware measurement match (TDX only).
		hwPredBytes, hwPredType, hwSigner, hwErr := sv.FetchAndVerify(ctx, tinfoil.HardwareMeasurementsRepo)
		switch {
		case hwErr != nil:
			result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: tinfoil.HardwareMeasurementsRepo, SigstoreErr: hwErr})
			result.HWMatchErr = fmt.Errorf("fetch hardware measurements: %w", hwErr)
		case hwPredType != tinfoil.PredicateHardwareMeasurements:
			result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: tinfoil.HardwareMeasurementsRepo, SigstoreErr: fmt.Errorf("unexpected hardware predicate type %q", hwPredType)})
			result.HWMatchErr = fmt.Errorf("unexpected hardware predicate type %q", hwPredType)
		default:
			result.Components = append(result.Components, attestation.TinfoilComponentResult{
				Repo: tinfoil.HardwareMeasurementsRepo, SigstoreVerified: true,
				OIDCIssuer: hwSigner.OIDCIssuer, SAN: hwSigner.SAN,
			})
			entries, parseErr := tinfoil.ParseHardwareMeasurements(hwPredBytes)
			if parseErr != nil {
				result.HWMatchErr = fmt.Errorf("parse hardware measurements: %w", parseErr)
			} else if matchID, matchErr := tinfoil.MatchHardwareMeasurements(entries, enclave); matchErr != nil {
				result.HWMatchErr = matchErr
			} else {
				result.HWMatch = matchID
			}
		}

	case sevResult != nil && sevResult.ParseErr == nil:
		enclave := tinfoil.EnclaveMeasurementsFromSEV(sevResult)
		if err := tinfoil.CompareMultiPlatformSEVSNP(codeMeasurements, enclave); err != nil {
			result.CodeMatchErr = err
		} else {
			result.CodeMatch = true
			result.CodeMatchDetail = fmt.Sprintf("SEV-SNP code measurement matches Sigstore predicate (%s...)",
				truncTo(codeMeasurements.SNPMeasurement, 16))
		}

	default:
		result.CodeMatchErr = errors.New("no parseable TDX or SEV-SNP result for code measurement comparison")
	}

	return result, time.Since(start)
}

// truncTo returns the first n characters of s, or s itself if shorter.
func truncTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// --------------------------------------------------------------------------
// Endpoint handler factory
// --------------------------------------------------------------------------

// endpointConfig configures a proxy endpoint handler via the handleEndpoint factory.
type endpointConfig struct {
	// name is the endpoint name for logging (e.g. "chat", "embeddings").
	name string

	// endpointType is the canonical proxy route kind (EndpointChat, EndpointEmbeddings, etc.).
	// This canonicalizes endpoint identification across E2EE relay code.
	endpointType e2ee.EndpointType

	// endpointPath returns the upstream API path for this endpoint type from
	// the given provider. Returns "" if the provider doesn't support this endpoint.
	endpointPath func(*provider.Provider) string

	// unsupported is the human-readable description of this endpoint type,
	// used in error messages when the provider doesn't support it.
	// Empty string means the path is always required (chat).
	unsupported string

	// parseRequest extracts the model name and streaming flag from the request
	// body. For JSON endpoints, this unmarshals and reads the model field.
	// For multipart (audio), this extracts the model from form data.
	parseRequest func(r *http.Request, body []byte) (requestSelectors, error)

	// contentType is the default Content-Type for upstream requests.
	// If empty, the original request's Content-Type is preserved.
	contentType string
}

// routedEndpoints lists every endpoint that teep routes, in display order.
func routedEndpoints() []*endpointConfig {
	return []*endpointConfig{&chatEndpoint, &completionsEndpoint, &responsesEndpoint, &embeddingsEndpoint, &imagesEndpoint, &imagesEditsEndpoint,
		&rerankEndpoint, &scoreEndpoint, &audioEndpoint, &speechEndpoint, &privacyClassifyEndpoint, &privacyRedactEndpoint}
}

// e2eeCoverage splits the endpoints that prov serves into those its E2EE
// covers and those it does not. Both are nil when E2EE is off.
func e2eeCoverage(prov *provider.Provider) (covered, notCovered []string) {
	if !prov.E2EE {
		return nil, nil
	}
	for _, ep := range routedEndpoints() {
		path := ep.endpointPath(prov)
		if path == "" {
			continue
		}
		if endpointCovered(prov, ep) {
			covered = append(covered, path)
		} else {
			notCovered = append(notCovered, path)
		}
	}
	return covered, notCovered
}

// endpointCovered reports whether prov sends ep: E2EE is off, or its
// encryptor covers the endpoint. With E2EE on, a provider without an
// encryptor covers no endpoint.
func endpointCovered(prov *provider.Provider, ep *endpointConfig) bool {
	if !prov.E2EE {
		return true
	}
	return prov.Encryptor != nil && prov.Encryptor.CoversE2EE(ep.endpointType)
}

// notCoveredMessage is the refusal message for an endpoint outside the
// provider's E2EE coverage. It states the transport that the request uses
// without E2EE: attested TLS only for a provider that uses TLS binding.
func notCoveredMessage(prov *provider.Provider, path string) string {
	transport := " The request then goes over a TLS connection that attestation does not bind."
	if prov.UsesTLSBinding {
		transport = " The request then goes over the attested TLS connection."
	}
	return "teep did not send this request. E2EE is enabled for provider " + prov.Name +
		", and its end-to-end encryption does not cover " + path +
		". Nothing is wrong with teep or with the provider: you asked for end-to-end encryption, and this endpoint cannot be encrypted end to end." +
		" To send it without E2EE, set e2ee = false for the provider in your teep config, and add e2ee_usable to its allow_fail list if its policy enforces that factor." +
		transport
}

// refuseUncoveredEndpoint refuses, with HTTP 403, a request whose endpoint
// the provider's E2EE does not cover while E2EE is enabled, and reports
// whether it did. The request is not sent. The log holds no request content.
func (s *Server) refuseUncoveredEndpoint(ctx context.Context, w http.ResponseWriter, path string, ep *endpointConfig, prov *provider.Provider, upstreamModel string) bool {
	if endpointCovered(prov, ep) {
		return false
	}
	s.stats.notCovered.add(prov.Name)
	s.logInferenceBlock(ctx, "e2ee_not_covered", path, prov.Name, upstreamModel, http.StatusForbidden,
		errors.New("E2EE enabled, endpoint not covered by the provider's E2EE, not sent"))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	if err := json.NewEncoder(w).Encode(notCoveredError{Error: notCoveredDetail{
		Message:  notCoveredMessage(prov, path),
		Type:     "e2ee_not_covered",
		Provider: prov.Name,
		Endpoint: path,
	}}); err != nil {
		slog.ErrorContext(ctx, "e2ee_not_covered response encode", "err", err)
	}
	return true
}

// notCoveredError is the JSON body of an e2ee_not_covered refusal.
type notCoveredError struct {
	Error notCoveredDetail `json:"error"`
}

type notCoveredDetail struct {
	Message  string `json:"message"`
	Type     string `json:"type"`
	Provider string `json:"provider"`
	Endpoint string `json:"endpoint"`
}

// Parse the original JSON before selecting a provider or rewriting the model.
// Other request fields belong to the endpoint and pass through unchanged.
func parseChatRequest(_ *http.Request, body []byte) (requestSelectors, error) {
	var req struct {
		requestSelectors
		Messages []chatMessage `json:"messages,omitempty"`
	}
	if _, err := jsonstrict.UnmarshalObject(body, &req, "request"); err != nil {
		return requestSelectors{}, errors.New("invalid JSON body")
	}
	return req.requestSelectors, nil
}

// parseJSONModelRequest serves endpoints without streaming support.
func parseJSONModelRequest(_ *http.Request, body []byte) (requestSelectors, error) {
	var req requestSelectors
	if _, err := jsonstrict.UnmarshalObject(body, &req, "request"); err != nil {
		return requestSelectors{}, errors.New("invalid JSON body")
	}
	req.Stream = false
	return req, nil
}

// parseAudioModelRequest extracts the model field from a multipart/form-data body.
func parseAudioModelRequest(r *http.Request, body []byte) (requestSelectors, error) {
	types := r.Header.Values("Content-Type")
	if len(types) != 1 {
		return requestSelectors{}, errors.New("expected exactly one multipart Content-Type header")
	}
	model, err := extractMultipartField(types[0], body, "model")
	if err != nil {
		return requestSelectors{}, fmt.Errorf("extracting model from multipart body: %w", err)
	}
	if model == "" {
		return requestSelectors{}, errors.New(`"model" form field is empty`)
	}
	return requestSelectors{Model: model}, nil
}

// Endpoint configurations for each proxy route.
var (
	chatEndpoint = endpointConfig{
		name:         "chat",
		endpointType: e2ee.EndpointChat,
		endpointPath: func(p *provider.Provider) string { return p.ChatPath },
		parseRequest: parseChatRequest,
		contentType:  "application/json",
	}
	embeddingsEndpoint = endpointConfig{
		name:         "embeddings",
		endpointType: e2ee.EndpointEmbeddings,
		endpointPath: func(p *provider.Provider) string { return p.EmbeddingsPath },
		unsupported:  "embeddings",
		parseRequest: parseJSONModelRequest,
		contentType:  "application/json",
	}
	imagesEndpoint = endpointConfig{
		name:         "images",
		endpointType: e2ee.EndpointImages,
		endpointPath: func(p *provider.Provider) string { return p.ImagesPath },
		unsupported:  "image generation",
		parseRequest: parseJSONModelRequest,
		contentType:  "application/json",
	}
	rerankEndpoint = endpointConfig{
		name:         "rerank",
		endpointType: e2ee.EndpointRerank,
		endpointPath: func(p *provider.Provider) string { return p.RerankPath },
		unsupported:  "reranking",
		parseRequest: parseJSONModelRequest,
		contentType:  "application/json",
	}
	scoreEndpoint = endpointConfig{
		name:         "score",
		endpointType: e2ee.EndpointScore,
		endpointPath: func(p *provider.Provider) string { return p.ScorePath },
		unsupported:  "score",
		parseRequest: parseJSONModelRequest,
		contentType:  "application/json",
	}
	audioEndpoint = endpointConfig{
		name:         "audio",
		endpointType: e2ee.EndpointAudio,
		endpointPath: func(p *provider.Provider) string { return p.AudioPath },
		unsupported:  "audio transcription",
		parseRequest: parseAudioModelRequest,
	}
	privacyClassifyEndpoint = endpointConfig{
		name:         "privacy_classify",
		endpointType: e2ee.EndpointPrivacy,
		endpointPath: func(p *provider.Provider) string { return p.PrivacyClassifyPath },
		unsupported:  "privacy classification",
		parseRequest: parseJSONModelRequest,
		contentType:  "application/json",
	}
	privacyRedactEndpoint = endpointConfig{
		name:         "privacy_redact",
		endpointType: e2ee.EndpointPrivacy,
		endpointPath: func(p *provider.Provider) string { return p.PrivacyRedactPath },
		unsupported:  "privacy redaction",
		parseRequest: parseJSONModelRequest,
		contentType:  "application/json",
	}
	imagesEditsEndpoint = endpointConfig{
		name:         "images_edits",
		endpointType: e2ee.EndpointImagesEdits,
		endpointPath: func(p *provider.Provider) string { return p.ImagesEditsPath },
		unsupported:  "image edits",
		parseRequest: parseAudioModelRequest, // multipart with a model field, as audio
	}
	completionsEndpoint = endpointConfig{
		name:         "completions",
		endpointType: e2ee.EndpointCompletions,
		endpointPath: func(p *provider.Provider) string { return p.CompletionsPath },
		unsupported:  "completions",
		parseRequest: parseChatRequest,
		contentType:  "application/json",
	}
	responsesEndpoint = endpointConfig{
		name:         "responses",
		endpointType: e2ee.EndpointResponses,
		endpointPath: func(p *provider.Provider) string { return p.ResponsesPath },
		unsupported:  "responses",
		parseRequest: parseChatRequest,
		contentType:  "application/json",
	}
	speechEndpoint = endpointConfig{
		name:         "speech",
		endpointType: e2ee.EndpointSpeech,
		endpointPath: func(p *provider.Provider) string { return p.SpeechPath },
		unsupported:  "text-to-speech",
		parseRequest: parseJSONModelRequest,
		contentType:  "application/json",
	}
)

// handleEndpoint returns an http.HandlerFunc that handles requests for the
// given endpoint configuration. The returned handler performs:
// body reading → model parsing → provider resolution → attestation → E2EE → relay.
func (s *Server) handleEndpoint(ep *endpointConfig) http.HandlerFunc {
	return s.requireAPIKey(s.endpointHandler(ep, nil))
}

func (s *Server) writeUnknownModel(ctx context.Context, w http.ResponseWriter, endpointName, model string) {
	if tok, valid := logMetadataToken(model); valid {
		s.logInferenceBlock(ctx, "resolve_model", endpointName, "", tok, http.StatusBadRequest, fmt.Errorf("unknown model %q", tok))
	} else {
		s.logInferenceBlock(ctx, "resolve_model", endpointName, "", "", http.StatusBadRequest, fmt.Errorf("unknown model (%d bytes)", len(model)))
	}
	http.Error(w, fmt.Sprintf("unknown model %q: use provider:model format (e.g. venice:qwen3-5b)", model), http.StatusBadRequest)
}

func (s *Server) writeMissingEndpointPath(ctx context.Context, w http.ResponseWriter, ep *endpointConfig, providerName, upstreamModel string) {
	if ep.unsupported != "" {
		s.logInferenceBlock(ctx, "unsupported_endpoint", ep.name, providerName, upstreamModel, http.StatusBadRequest,
			fmt.Errorf("provider %q does not support %s", providerName, ep.unsupported))
		http.Error(w, fmt.Sprintf("provider %q does not support %s", providerName, ep.unsupported), http.StatusBadRequest)
		return
	}
	s.logInferenceBlock(ctx, "missing_endpoint_path", ep.name, providerName, upstreamModel, http.StatusInternalServerError,
		fmt.Errorf("provider %q has no path configured for %s", providerName, ep.name))
	http.Error(w, fmt.Sprintf("provider %q has no path configured for %s", providerName, ep.name), http.StatusInternalServerError)
}

// endpointHandler shares request normalization, routing, accounting, and
// inference with Explore. The optional observer belongs to that one request
// and receives its E2EE outcome. TLS-binding providers also return the
// authorization report used by the final attempt.
func (s *Server) endpointHandler(ep *endpointConfig, observe func(*attestation.VerificationReport, bool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := reqid.WithID(r.Context(), reqid.New())
		requestStart := time.Now()

		r.Body = http.MaxBytesReader(w, r.Body, 50<<20) // 50 MiB max
		defer r.Body.Close()

		body, err := io.ReadAll(r.Body)
		if err != nil {
			s.logInferenceBlock(ctx, "read_request_body", ep.name, "", "", http.StatusBadRequest, err)
			http.Error(w, "request body too large or unreadable", http.StatusBadRequest)
			return
		}

		selectors, err := ep.parseRequest(r, body)
		model, stream := selectors.Model, selectors.Stream
		if err != nil {
			s.logInferenceBlock(ctx, "parse_request", ep.name, "", "", http.StatusBadRequest, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if model == "" {
			s.logInferenceBlock(ctx, "missing_model", ep.name, "", "", http.StatusBadRequest, errors.New("model field is required"))
			http.Error(w, `"model" field is required`, http.StatusBadRequest)
			return
		}

		prov, upstreamModel, ok := s.resolveModel(model)
		if prov != nil && prov.ValidateModel != nil {
			if err := prov.ValidateModel(upstreamModel); err != nil {
				s.logInferenceBlock(ctx, "validate_model", ep.name, prov.Name, "", http.StatusBadRequest, err)
				writeRouteError(w, err)
				return
			}
		}
		if !ok {
			s.writeUnknownModel(ctx, w, ep.name, model)
			return
		}

		// Extract prompt_cache_key for cache-aware backend selection.
		// When present, the resolver uses hash-based sticky routing to
		// select a backend enclave domain, maximizing vLLM APC hit rates.
		promptCacheKey := selectors.PromptCacheKey
		ctx = tinfoil.WithPromptCacheKey(ctx, promptCacheKey)

		if ep.contentType == "application/json" || upstreamModel != model {
			body, err = rewriteModelInBody(r.Header.Get("Content-Type"), body, ep.contentType, upstreamModel)
		}
		if err != nil {
			// This error log is the WARN+ block record for request normalization failures.
			s.log().ErrorContext(ctx, "rewrite model in body", "provider", prov.Name, "model", upstreamModel, "err", err)
			http.Error(w, "failed to normalize request body", normalizationStatusCode(err))
			return
		}
		var reasoningRepair *reasoningPreservationRepair
		var reasoningStats *chatRequestLogStats
		if ep.endpointType == e2ee.EndpointChat {
			body, reasoningStats, reasoningRepair, err = repairChatReasoningPreservationWithStats(model, upstreamModel, body)
			if err != nil {
				slog.ErrorContext(ctx, "repair chat reasoning preservation", "provider", prov.Name, "model", upstreamModel, "err", err)
				http.Error(w, "failed to normalize request body", normalizationStatusCode(err))
				return
			}
		}

		endpointPath := ep.endpointPath(prov)
		if endpointPath == "" {
			s.writeMissingEndpointPath(ctx, w, ep, prov.Name, upstreamModel)
			return
		}
		if ep.endpointType == e2ee.EndpointChat {
			logChatRequestStats(ctx, &s.reasoningStripLogs, model, prov.Name, upstreamModel, r.URL.Path, body, reasoningStats, reasoningRepair)
		}

		if s.refuseUncoveredEndpoint(ctx, w, r.URL.Path, ep, prov, upstreamModel) {
			return
		}

		var attestDur, e2eeDur, upstreamDur time.Duration
		var status string
		var completionDiagnostics []slog.Attr
		defer func() {
			attrs := make([]slog.Attr, 0, 18+len(completionDiagnostics))
			attrs = append(attrs,
				slog.String("endpoint", ep.name),
				slog.String("provider", prov.Name),
				slog.String("model", upstreamModel),
				slog.Bool("stream", stream),
				slog.String("status", status),
				slog.String("attest", fmtDur(attestDur)),
				slog.String("e2ee", fmtDur(e2eeDur)),
				slog.String("upstream", fmtDur(upstreamDur)),
				slog.String("total", fmtDur(time.Since(requestStart))),
			)
			s.log().LogAttrs(ctx, slog.LevelInfo, "request complete", append(attrs, completionDiagnostics...)...)
		}()

		s.stats.requests.Add(1)
		s.stats.lastRequestAt.Store(requestStart.UnixNano())
		var route provider.ResolvedRoute
		var key provider.AuthorizationKey
		if prov.UsesTLSBinding {
			var routeErr error
			route, key, routeErr = resolveRequestRoute(ctx, prov, upstreamModel)
			if routeErr != nil {
				status = "route_failed"
				s.stats.errors.Add(1)
				code, _ := routeErrorResponse(routeErr)
				s.logInferenceBlock(ctx, "resolve_route", ep.name, prov.Name, upstreamModel, code, routeErr)
				writeRouteError(w, routeErr)
				return
			}
			ctx = withCacheModel(ctx, key.Model()+"@"+key.Authority())
		}
		ms := s.stats.getModelStats(prov.Name, cacheModelFor(ctx, upstreamModel))
		ms.requests.Add(1)
		ms.lastRequestAt.Store(requestStart.Unix())
		if stream {
			s.stats.streaming.Add(1)
			s.stats.activeStreaming.Add(1)
			defer s.stats.activeStreaming.Add(-1)
			ctx = e2ee.WithChunkCallback(ctx, func(n int) {
				s.stats.totalChunks.Add(1)
				s.stats.totalBytes.Add(int64(n))
			})
		} else {
			s.stats.nonStream.Add(1)
			s.stats.activeNonStream.Add(1)
			defer s.stats.activeNonStream.Add(-1)
		}

		if prov.UsesTLSBinding {
			contentType := ep.contentType
			if contentType == "" {
				contentType = r.Header.Get("Content-Type")
			}
			outcome := s.handleAuthorizedEndpoint(ctx, w, &authorizedRequest{provider: prov, route: route, key: key, body: body, model: upstreamModel, stream: stream, path: endpointPath, endpoint: ep.endpointType, contentType: contentType})
			if observe != nil {
				observe(outcome.report, outcome.e2eeConfirmed)
			}
			status, attestDur, e2eeDur, upstreamDur = outcome.status, outcome.attestDur, outcome.e2eeDur, outcome.upstreamDur
			completionDiagnostics = outcome.summary
			abortIfRequested(outcome.abortResponse)
			return
		}

		cacheModel := cacheModelFor(ctx, upstreamModel)
		if negInfo, blocked := s.negCache.ActiveInfo(prov.Name, cacheModel); blocked {
			status = "neg_cached"
			s.stats.errors.Add(1)
			ms.errors.Add(1)
			if cached, ok := s.cache.Get(prov.Name, cacheModel); ok {
				s.logNegativeCacheHit(ctx, ep.name, prov, upstreamModel, &negInfo, cached)
			} else {
				s.logNegativeCacheHit(ctx, ep.name, prov, upstreamModel, &negInfo, nil)
			}
			http.Error(w,
				fmt.Sprintf("attestation recently failed for %s/%s; try again later", prov.Name, upstreamModel),
				http.StatusServiceUnavailable)
			return
		}

		ar, failStatus := s.attestAndCache(ctx, w, prov, upstreamModel, ms)
		attestDur = ar.AttestDur
		if failStatus != "" {
			status = failStatus
			return
		}
		if ar.E2EEActive {
			if ok := s.checkE2EEFailure(ctx, w, prov, upstreamModel, ar, ms); !ok {
				status = "e2ee_recovery_pending"
				return
			}
		}

		ct := ep.contentType
		if ct == "" {
			ct = r.Header.Get("Content-Type")
		}
		rr := s.relayWithRetry(ctx, w, prov, upstreamModel, body, ar, ms, stream, endpointPath, ep.endpointType, ct)
		e2eeDur += rr.e2eeDur
		upstreamDur += rr.upstreamDur
		if rr.status != "" {
			status = rr.status
			abortIfRequested(rr.abortResponse)
			return
		}

		encrypted := ar.E2EEActive && !rr.e2eeUnconfirmed
		if observe != nil {
			observe(nil, encrypted)
		}
		if encrypted {
			s.markReportE2EEUsable(providerModelKey{prov.Name, cacheModelFor(ctx, upstreamModel)}, ar.Publication, ar.Report)
		}
		s.stats.lastSuccessAt.Store(time.Now().UnixNano())
		status = "ok"
	}
}

// relayResult holds the outcome of relayWithRetry.
type relayResult struct {
	status      string        // non-empty on terminal failure
	e2eeDur     time.Duration // accumulated E2EE key-exchange time
	upstreamDur time.Duration // accumulated upstream + relay time
	// e2eeUnconfirmed is true when the relay succeeded but decrypted no
	// field that proves E2EE (SEE: e2eeConfirmed).
	e2eeUnconfirmed bool
	// abortResponse tells endpointHandler to abort the already-committed HTTP
	// stream via http.ErrAbortHandler after defer logging completes.
	abortResponse bool
}

// e2eeConfirmed reports whether a relayed response shows that E2EE worked.
// Field-encryption replies can contain only structural fields (such as a role
// chunk or an empty data/choices/results list), so field encryption confirms
// E2EE only if the relay decrypted at least one response field. Whole-response
// encryption is authenticated by the relay itself.
func e2eeConfirmed(session e2ee.Decryptor, endpoint e2ee.EndpointType) bool {
	switch s := session.(type) {
	case *e2ee.ACIv2Session:
		return s.DecryptedFields() > 0
	case *e2ee.NearCloudSession:
		// Score responses carry only a plaintext numeric field
		// (IsResponseFieldEncrypted); all other NEAR field-encryption
		// endpoints encrypt response fields.
		return endpoint == e2ee.EndpointScore || s.DecryptedFields() > 0
	case *e2ee.VeniceSession:
		return s.DecryptedFields() > 0
	default:
		return true
	}
}

// decryptedFields returns the number of response fields that a NEAR session
// decrypted, and 0 for any other session. A request that the caller cancels
// confirms E2EE only with a count above 0, so the sessions of other providers
// never confirm it on a cancel. ACI/1 E2EE v2 is excluded although it counts
// its fields: its success path also requires a receipt check, which a
// canceled request may not complete. After a complete relay, e2eeConfirmed
// decides instead.
func decryptedFields(session e2ee.Decryptor) int64 {
	if s, ok := session.(*e2ee.NearCloudSession); ok {
		return s.DecryptedFields()
	}
	return 0
}

// relayWithRetry performs the upstream roundtrip and E2EE relay, retrying on
// Chutes instance-level decryption failures. For non-Chutes providers the
// loop executes exactly once.
// The endpoint parameter identifies the proxy route kind (for E2EE relay).
// The endpointPath parameter is the actual upstream provider path.
func (s *Server) relayWithRetry(
	ctx context.Context,
	w http.ResponseWriter,
	prov *provider.Provider,
	upstreamModel string,
	body []byte,
	ar *attestResult,
	ms *modelStats,
	stream bool,
	endpointPath string,
	endpoint e2ee.EndpointType,
	contentType string,
) relayResult {
	chutesE2EE := isChutesE2EE(prov, ar.E2EEActive)
	maxRelayAttempts := 1
	if chutesE2EE {
		maxRelayAttempts = chutesMaxAttempts
	}

	ri, riWriter := newResponseInterceptor(w)
	var ss e2ee.StreamStats
	var relayErr error
	var lastChuteID string // track for post-loop nonce pool invalidation
	var result relayResult

	for relayAttempt := range maxRelayAttempts {
		// On retry, clear raw so doUpstreamRoundtrip uses the nonce pool
		// (different instance) instead of the initial attestation.
		attemptRaw := ar.Raw
		if relayAttempt > 0 {
			attemptRaw = nil
		}

		ur, err := s.doUpstreamRoundtrip(ctx, prov, body, upstreamModel, ar.E2EEActive, attemptRaw, stream, endpointPath, contentType, endpoint)
		result.e2eeDur += ur.E2EEDur
		result.upstreamDur += ur.UpstreamDur
		if err != nil {
			statusStr, code, msg := classifyUpstreamError(err)
			result.status = statusStr
			// For Chutes, upstream failures (transport) are already retried
			// inside doUpstreamRoundtrip. If we get here, all transport
			// retries are exhausted. Continue to the next relay attempt
			// only if we haven't written headers yet.
			if relayAttempt < maxRelayAttempts-1 && !ri.headerSent && !errors.Is(err, tlsct.ErrConnectionCapacity) {
				slog.WarnContext(ctx, "chutes: upstream failed, trying relay attempt with new instance",
					"provider", prov.Name, "model", upstreamModel, "relay_attempt", relayAttempt+1, "err", err)
				continue
			}
			s.stats.errors.Add(1)
			ms.errors.Add(1)
			s.logUpstreamRoundtripFailure(ctx, prov.Name, upstreamModel, endpointPath, code, err)
			if !ri.headerSent {
				if errors.Is(err, tlsct.ErrConnectionCapacity) {
					w.Header().Set("Retry-After", "1")
				}
				http.Error(w, msg, code)
				return result
			}
			return result
		}
		ar.useKeyPublication(ur)
		resp := ur.Resp
		session := ur.Session
		meta := ur.Meta
		lastChuteID = cmp.Or(chuteIDOf(meta), lastChuteID)

		// cleanupAttempt drains (unless aborting an oversized body) and closes
		// the response body and zeros crypto.
		cleanupAttempt := func() {
			if !result.abortResponse {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 10<<20))
			}
			resp.Body.Close()
			ur.Cancel()
			e2ee.ZeroSessions(nil, session, meta, nil)
		}

		if err := refuseUncheckedRelaySuccess(ctx, ar, prov.Name, upstreamModel, resp.StatusCode); err != nil {
			cleanupAttempt()
			relayErr = err
			break
		}

		if resp.StatusCode != http.StatusOK {
			// Non-200 upstream: for Chutes, this may be instance-level.
			// doUpstreamRoundtrip already handles retryable HTTP codes, so
			// reaching here means the code is not retryable. Forward as-is.
			s.logUpstreamStatus(ctx, prov.Name, upstreamModel, endpointPath, resp.StatusCode)
			if !ri.headerSent {
				result.status, result.abortResponse = s.forwardNon200Upstream(ctx, w, prov.Name, upstreamModel, resp)
			}
			cleanupAttempt()
			return result
		}

		// Fail closed: if Chutes E2EE metadata was populated (meta != nil)
		// but the session is missing, key encapsulation failed. Forwarding
		// ciphertext as plaintext would leak data.
		if meta != nil && meta.Session == nil {
			cleanupAttempt()
			if relayAttempt < maxRelayAttempts-1 && !ri.headerSent && !errors.Is(err, tlsct.ErrConnectionCapacity) {
				slog.WarnContext(ctx, "chutes: e2ee session missing, trying new instance",
					"provider", prov.Name, "model", upstreamModel, "relay_attempt", relayAttempt+1)
				continue
			}
			result.status = "e2ee_session_missing"
			s.stats.errors.Add(1)
			if ms != nil {
				ms.errors.Add(1)
			}
			// This error log is the WARN+ block record for missing E2EE sessions.
			slog.ErrorContext(ctx, "e2ee session missing; aborting response",
				"provider", prov.Name, "model", upstreamModel,
				"factor", attestation.FactorE2EEUsable,
				"tier", attestation.TierBinding,
				"detail", "E2EE metadata present without an established session",
				"status", result.status)
			if !ri.headerSent {
				http.Error(w, "e2ee session not established", http.StatusInternalServerError)
				return result
			}
			return result
		}

		upstreamRelayStart := time.Now()
		ss, relayErr = relayResponse(ctx, riWriter, resp.Body, session, meta, stream, endpoint)
		result.upstreamDur += time.Since(upstreamRelayStart)
		recordTokPerSec(ms, ss)

		// Always drain body and clean up crypto material from this attempt.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 10<<20))
		resp.Body.Close()
		ur.Cancel()
		e2ee.ZeroSessions(nil, session, meta, nil)

		if relayErr == nil {
			// Relay succeeded.
			result.e2eeUnconfirmed = !e2eeConfirmed(session, endpoint)
			break
		}

		// Relay returned a decryption error.
		if !errors.Is(relayErr, e2ee.ErrDecryptionFailed) {
			break // Non-decryption error; don't retry.
		}

		if chutesE2EE && ur.Meta != nil {
			// Mark the specific Chutes instance as failed so the nonce pool
			// deprioritises it on subsequent requests.
			if ur.Meta.InstanceID != "" && prov.E2EEMaterialFetcher != nil {
				prov.E2EEMaterialFetcher.MarkFailed(ur.Meta.ChuteID, ur.Meta.InstanceID)
				slog.WarnContext(ctx, "chutes: instance E2EE decryption failed, marked unusable",
					"provider", prov.Name, "model", upstreamModel,
					"instance_id", ur.Meta.InstanceID, "chute_id", ur.Meta.ChuteID,
					"relay_attempt", relayAttempt+1, "err", relayErr)
			}
		}

		// Can only retry if we haven't written response headers to the client.
		if relayAttempt < maxRelayAttempts-1 && !ri.headerSent {
			slog.WarnContext(ctx, "chutes: relay decryption failed before headers, retrying with new instance",
				"provider", prov.Name, "model", upstreamModel, "relay_attempt", relayAttempt+1)
			continue
		}
		break
	}

	result.status = s.classifyRelayOutcome(ctx, relayErr, ar, prov, upstreamModel, ms, chutesE2EE, lastChuteID)
	// Chutes relay functions do not write HTTP error responses for pre-header
	// decryption failures (allowing the retry loop to attempt new instances).
	// Write the error response here after all retries are exhausted.
	if result.status != "" && !ri.headerSent {
		writeRelayFailure(riWriter, relayErr)
	}
	return result
}

// refuseUncheckedRelaySuccess refuses an E2EE response with a 2xx status
// other than 200. teep decrypts a response only for 200, and a client takes
// any 2xx for success, so such a response would reach the client unchecked.
// The returned error wraps errUncheckedSuccess, and so ends the publication
// as a decryption failure does.
func refuseUncheckedRelaySuccess(ctx context.Context, ar *attestResult, provName, upstreamModel string, status int) error {
	if !ar.E2EEActive || !isUncheckedSuccess(status) {
		return nil
	}
	slog.WarnContext(ctx, "response authorization rejected",
		"provider", provName, "model", upstreamModel,
		"reason", "unexpected_success_status", "upstream_status_code", status)
	return fmt.Errorf("%w: upstream answered HTTP %d; an encrypted response must be HTTP 200 to be checked",
		errUncheckedSuccess, status)
}

// writeRelayFailure writes the error response of a relay that failed before
// the response headers were sent.
func writeRelayFailure(w http.ResponseWriter, relayErr error) {
	switch {
	case errors.Is(relayErr, errUncheckedSuccess):
		http.Error(w, "upstream answered an unexpected success status", http.StatusBadGateway)
	case errors.Is(relayErr, e2ee.ErrDecryptionFailed):
		http.Error(w, "response decryption failed", http.StatusBadGateway)
	default:
		http.Error(w, "relay failed", http.StatusBadGateway)
	}
}

// errUncheckedSuccess marks an E2EE response with a 2xx status other than
// 200. It wraps e2ee.ErrDecryptionFailed, so the response ends the
// publication as a decryption failure does.
var errUncheckedSuccess = fmt.Errorf("unexpected success status: %w", e2ee.ErrDecryptionFailed)

// classifyRelayOutcome handles post-loop relay errors, returning the status
// string (empty on success).
func (s *Server) classifyRelayOutcome(
	ctx context.Context,
	relayErr error,
	ar *attestResult,
	prov *provider.Provider,
	upstreamModel string,
	ms *modelStats,
	chutesE2EE bool,
	lastChuteID string,
) string {
	if relayErr == nil {
		return ""
	}
	// Post-relay enforcement: handle decryption failures that could not be retried.
	if errors.Is(relayErr, e2ee.ErrDecryptionFailed) && ar.E2EEActive {
		status := s.handleE2EEDecryptionFailure(ctx, prov, upstreamModel, ar.Publication, ms, chutesE2EE, lastChuteID, relayErr)
		if errors.Is(relayErr, errUncheckedSuccess) {
			return "unexpected_success_status"
		}
		return status
	}
	// Non-decryption relay errors (e.g. streaming unsupported, empty
	// upstream, read failures): the error response has already been written
	// to the client. Set status so the caller does not promote e2ee_usable.
	s.stats.errors.Add(1)
	ms.errors.Add(1)
	// This error log is the WARN+ block record for non-decryption relay failures.
	slog.ErrorContext(ctx, "relay failed", "provider", prov.Name, "model", upstreamModel, "err", relayErr)
	return "relay_failed"
}

// handleE2EEDecryptionFailure records an unretriable E2EE decryption failure,
// invalidates caches, and returns the status string for request logging.
// publication is the publication number of the report that the failing
// request used. If that report is no longer the current publication for the
// provider and model, the function changes no report state: a later
// verification published a replacement, or an invalidation already ended the
// report and a verification of a later epoch can publish. A report that
// expired without a replacement is still current.
func (s *Server) handleE2EEDecryptionFailure(
	ctx context.Context,
	prov *provider.Provider,
	upstreamModel string,
	publication uint64,
	ms *modelStats,
	chutesE2EE bool,
	lastChuteID string,
	relayErr error,
) string {
	s.stats.errors.Add(1)
	ms.errors.Add(1)

	// For Chutes, per-instance failures are already handled via
	// MarkFailed. Invalidate the nonce pool for this chute so the
	// next request fetches fresh instances.
	if chutesE2EE && prov.E2EEMaterialFetcher != nil && lastChuteID != "" {
		prov.E2EEMaterialFetcher.Invalidate(lastChuteID)
	}

	key := providerModelKey{prov.Name, cacheModelFor(ctx, upstreamModel)}
	// A shared report verification publishes under the same lock, so it
	// cannot publish evidence from before this invalidation.
	s.reportMu.Lock()
	if current, ok := s.reportPubs[key]; !ok || current != publication {
		s.reportMu.Unlock()
		// This warning is the WARN+ block record for a failure on an earlier publication.
		slog.WarnContext(ctx, "E2EE decryption failed on an earlier attestation report; current report kept",
			"provider", prov.Name, "model", upstreamModel,
			"factor", attestation.FactorE2EEUsable,
			"err", relayErr)
		return "e2ee_decrypt_failed"
	}
	if !chutesE2EE {
		// Non-Chutes: mark the provider+model pair as globally failed.
		// This is a stronger signal — possible MITM or server-side E2EE
		// breakage. Block all subsequent requests until re-attestation.
		s.e2eeFailed.Store(key, true)
	}

	// Invalidate caches to force full re-attestation on the next request.
	s.cache.Delete(key.provider, key.model)
	s.signingKeyCache.Delete(key.provider, key.model)
	// Chutes records no failure, but the deletion above still requires
	// attestation fetched after this failure. A verification that started
	// earlier must not publish or give waiters evidence from before it.
	s.invalidateReportLocked(key)
	s.reportMu.Unlock()

	// This error log is the WARN+ block record for the e2ee_usable failure.
	slog.ErrorContext(ctx, "E2EE decryption failed; caches invalidated",
		"provider", prov.Name, "model", upstreamModel,
		"factor", attestation.FactorE2EEUsable,
		"tier", attestation.TierBinding,
		"detail", "E2EE decryption failed (see server logs, req="+reqid.FromContext(ctx)+")",
		"err", relayErr)
	return "e2ee_decrypt_failed"
}

// chuteIDOf returns the chute of Chutes E2EE metadata, or "" without it.
func chuteIDOf(meta *e2ee.ChutesE2EE) string {
	if meta == nil {
		return ""
	}
	return meta.ChuteID
}

// attestResult holds the outcome of attestAndCache on success. Publication is
// the report cache publication number of Report. Request outcomes change
// report state only for this publication. Outcomes compare publication
// numbers, not report pointers: a copy that records e2ee_usable keeps the number.
type attestResult struct {
	Report      *attestation.VerificationReport
	Raw         *attestation.RawAttestation
	Publication uint64
	E2EEActive  bool
	AttestDur   time.Duration
}

// useKeyPublication makes the request outcome apply to the publication of the
// cached signing key that the request used, if it used one.
func (ar *attestResult) useKeyPublication(ur *upstreamResult) {
	if ur.Report != nil {
		ar.Report, ar.Publication = ur.Report, ur.Publication
	}
}

// attestAndCache checks the attestation cache, starts or joins the shared
// verification on miss, enforces the report, caches the signing key, and
// determines E2EE status.
// On failure it writes the HTTP error response, increments error stats, and
// returns a non-empty status string. On success it returns (result, "").
func (s *Server) attestAndCache(
	ctx context.Context,
	w http.ResponseWriter,
	prov *provider.Provider,
	upstreamModel string,
	ms *modelStats,
) (result *attestResult, failStatus string) {
	attestStart := time.Now()
	var raw *attestation.RawAttestation
	report, publication, cached := s.cache.GetPublication(prov.Name, cacheModelFor(ctx, upstreamModel))
	if cached {
		s.stats.cacheHits.Add(1)
	} else {
		s.stats.cacheMisses.Add(1)
		var err error
		report, raw, publication, err = s.loadReport(ctx, prov, upstreamModel)
		if err != nil {
			s.stats.errors.Add(1)
			ms.errors.Add(1)
			return &attestResult{AttestDur: time.Since(attestStart)}, writeReportLoadError(ctx, w, prov, upstreamModel, err)
		}
	}

	if !s.enforceReport(ctx, w, report, prov, upstreamModel) {
		s.stats.errors.Add(1)
		ms.errors.Add(1)
		return &attestResult{AttestDur: time.Since(attestStart)}, "blocked"
	}

	e2eeActive := prov.E2EE && report.ReportDataBindingPassed()
	if e2eeActive {
		s.stats.e2ee.Add(1)
	} else {
		s.stats.plaintext.Add(1)
	}

	return &attestResult{
		Report:      report,
		Raw:         raw,
		Publication: publication,
		E2EEActive:  e2eeActive,
		AttestDur:   time.Since(attestStart),
	}, ""
}

// enforceReport checks whether a verification report is blocked. If --force is
// set, logs a warning and returns true (proceed). Otherwise writes a 502 JSON
// response and returns false (request handled). Returns true for nil reports.
func (s *Server) enforceReport(ctx context.Context, w http.ResponseWriter,
	report *attestation.VerificationReport, prov *provider.Provider, model string,
) bool {
	if report == nil || !report.Blocked() {
		return true
	}
	if s.cfg.Force {
		s.logReportBlockedFactors(ctx, report, prov, model, "force_bypass")
		slog.WarnContext(ctx, "--force: bypassing blocked attestation",
			"provider", prov.Name, "model", model,
			"e2ee_will_activate", report.ReportDataBindingPassed())
		return true
	}
	s.logReportBlockedFactors(ctx, report, prov, model, "block_inference")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	if err := json.NewEncoder(w).Encode(report); err != nil {
		slog.ErrorContext(ctx, "encode response", "error", err)
	}
	return false
}

// A local admission failure or stopped verification does not establish
// a provider failure. A provider timeout can occur while ctx is still live.
func shouldRecordCooldown(ctx context.Context, err error) bool {
	return ctx.Err() == nil && !errors.Is(err, tlsct.ErrConnectionCapacity)
}

func (s *Server) recordNegativeCache(
	ctx context.Context,
	prov *provider.Provider,
	model string,
	action string,
	report *attestation.VerificationReport,
	err error,
) {
	if prov == nil {
		panic("recordNegativeCache called with nil provider")
	}
	if !shouldRecordCooldown(ctx, err) {
		slog.WarnContext(ctx, "attestation stopped without cooldown", "provider", prov.Name, "model", model, "action", action, "err", err)
		return
	}
	cacheModel := cacheModelFor(ctx, model)
	record := s.negCache.Record(prov.Name, cacheModel)
	attrs := negativeCacheRecordLogAttrs(action, prov, model, &record, report)
	if err != nil {
		attrs = append(attrs, "err", err)
	}
	slog.WarnContext(ctx, "negative cache recorded", attrs...)
}

func (s *Server) logNegativeCacheHit(
	ctx context.Context,
	endpoint string,
	prov *provider.Provider,
	model string,
	info *attestation.NegativeCacheInfo,
	report *attestation.VerificationReport,
) {
	attrs := negativeCacheLogAttrs("endpoint", endpoint, prov, model, info, report)
	attrs = append(attrs,
		"action", "negative_cache_block",
		"status_code", http.StatusServiceUnavailable,
		"err", errors.New("attestation recently failed"),
	)
	slog.WarnContext(ctx, "negative cache hit", attrs...)
}

func negativeCacheRecordLogAttrs(
	action string,
	prov *provider.Provider,
	model string,
	record *attestation.NegativeCacheRecord,
	report *attestation.VerificationReport,
) []any {
	providerName := ""
	cacheModel := ""
	var ttl time.Duration
	if prov != nil {
		providerName = prov.Name
	}
	if record != nil {
		cacheModel = record.Model
		ttl = record.TTL
	}
	attrs := []any{
		"action", action,
		"provider", providerName,
		"model", model,
		"cache_model", cacheModel,
		"ttl", ttl,
	}
	return appendNegativeCacheReportAttrs(attrs, report)
}

func negativeCacheLogAttrs(
	labelKey string,
	labelValue string,
	prov *provider.Provider,
	model string,
	info *attestation.NegativeCacheInfo,
	report *attestation.VerificationReport,
) []any {
	providerName := ""
	if prov != nil {
		providerName = prov.Name
	}
	cacheModel := ""
	var age time.Duration
	var ttl time.Duration
	var remaining time.Duration
	if info != nil {
		cacheModel = info.Model
		age = info.Age
		ttl = info.TTL
		remaining = info.Remaining
	}
	attrs := []any{
		labelKey, labelValue,
		"provider", providerName,
		"model", model,
		"cache_model", cacheModel,
		"age", age,
		"ttl", ttl,
		"remaining", remaining,
	}
	return appendNegativeCacheReportAttrs(attrs, report)
}

func appendNegativeCacheReportAttrs(attrs []any, report *attestation.VerificationReport) []any {
	if report != nil {
		attrs = append(attrs,
			"report_provider", report.Provider,
			"report_model", report.Model,
			"blocked_factors", blockedFactorNames(report),
			"blocked_factor_results", report.BlockedFactors(),
			"enforced_failed", report.EnforcedFailed,
		)
	}
	return attrs
}

func blockedFactorNames(report *attestation.VerificationReport) []string {
	if report == nil {
		return nil
	}
	// Keep the primary summary compact and readable at a glance. The same log record
	// also carries blocked_factor_results when callers need tier/detail fields.
	blocked := report.BlockedFactors()
	names := make([]string, len(blocked))
	for i, f := range blocked {
		names[i] = f.Name
	}
	return names
}

func (s *Server) logReportBlockedFactors(
	ctx context.Context,
	report *attestation.VerificationReport,
	prov *provider.Provider,
	model string,
	action string,
) {
	if report == nil {
		return
	}
	for _, f := range report.BlockedFactors() {
		s.logRuntimeFactorBlock(ctx, prov, model, action, f)
	}
}

// logReportAllowedFailures warns for each factor that failed but is allowed
// to fail by policy. The request proceeds, so this warning is the only signal
// that the factor stopped holding: an unlisted Tinfoil component repo, for
// example, fails only the allow-fail component_recognition factor.
//
// Called once per fresh attestation, not per request, so a cached report does
// not repeat the warning on every forwarded request.
func (s *Server) logReportAllowedFailures(
	ctx context.Context,
	report *attestation.VerificationReport,
	prov *provider.Provider,
	model string,
) {
	if report == nil {
		return
	}
	providerName := ""
	if prov != nil {
		providerName = prov.Name
	}
	for _, f := range report.AllowedFailedFactors() {
		slog.WarnContext(ctx, "verification factor failed but is allowed to fail by policy",
			"action", "allow_fail",
			"provider", providerName,
			"model", model,
			"factor", f.Name,
			"tier", f.Tier,
			"detail", f.Detail,
		)
	}
}

func (s *Server) logRuntimeFactorBlock(
	ctx context.Context,
	prov *provider.Provider,
	model string,
	action string,
	f attestation.FactorResult,
) {
	providerName := ""
	if prov != nil {
		providerName = prov.Name
	}
	slog.WarnContext(ctx, "enforced verification factor failed",
		"action", action,
		"provider", providerName,
		"model", model,
		"factor", f.Name,
		"tier", f.Tier,
		"detail", f.Detail,
	)
}

func (s *Server) log() *slog.Logger {
	if s.logger != nil {
		return s.logger
	}
	return slog.Default()
}

func (s *Server) logInferenceBlock(
	ctx context.Context,
	action string,
	endpoint string,
	providerName string,
	model string,
	statusCode int,
	err error,
) {
	attrs := []any{
		"action", action,
		"endpoint", endpoint,
		"provider", providerName,
		"model", model,
		"status", statusCode,
	}
	if err != nil {
		attrs = append(attrs, "err", err)
	}
	if statusCode == http.StatusTooManyRequests {
		s.log().InfoContext(ctx, "inference blocked", attrs...)
		return
	}
	s.log().WarnContext(ctx, "inference blocked", attrs...)
}

func (s *Server) logUpstreamStatus(ctx context.Context, providerName, model, path string, statusCode int) {
	s.logInferenceBlock(ctx, "upstream_status", path, providerName, model, statusCode,
		fmt.Errorf("upstream returned HTTP %d", statusCode))
}

func (s *Server) logUpstreamRoundtripFailure(ctx context.Context, providerName, model, path string, statusCode int, err error) {
	s.logInferenceBlock(ctx, "upstream_roundtrip_failed", path, providerName, model, statusCode, err)
}

// relayResponse dispatches the upstream response to the correct relay function
// based on E2EE session type (Chutes meta, Venice/NearCloud session, or
// plaintext) and streaming mode. Returns StreamStats and any decryption error.
// The endpoint parameter identifies the proxy route kind.
func relayResponse(ctx context.Context, w http.ResponseWriter, body io.Reader,
	session e2ee.Decryptor, meta *e2ee.ChutesE2EE, stream bool, endpoint e2ee.EndpointType,
) (e2ee.StreamStats, error) {
	switch {
	case meta != nil && meta.Session != nil && stream:
		return e2ee.RelayStreamChutes(ctx, slog.Default(), w, body, meta.Session)
	case meta != nil && meta.Session != nil:
		return e2ee.RelayNonStreamChutes(ctx, w, body, meta.Session)
	case session != nil && stream:
		return e2ee.RelayStream(ctx, w, body, session, endpoint)
	case session != nil && endpoint == e2ee.EndpointChat:
		return e2ee.RelayReassembledNonStream(ctx, w, body, session, endpoint)
	case session != nil:
		return e2ee.RelayNonStreamForEndpoint(ctx, w, body, session, endpoint)
	case stream:
		return e2ee.RelayStream(ctx, w, body, nil, endpoint)
	default:
		return e2ee.RelayNonStreamForEndpoint(ctx, w, body, nil, endpoint)
	}
}

// responseInterceptor wraps an http.ResponseWriter to detect whether headers
// have been flushed to the client. Used by the Chutes E2EE retry loop to
// determine if a failed streaming relay can be retried.
//
// It only satisfies http.Flusher when the underlying ResponseWriter does,
// so relay code's `w.(http.Flusher)` check correctly reflects the real
// writer's capability.
type responseInterceptor struct {
	http.ResponseWriter
	headerSent   bool
	bytesWritten int64
}

// Unwrap lets ResponseController reach the server's deadline support.
func (ri *responseInterceptor) Unwrap() http.ResponseWriter { return ri.ResponseWriter }

func (ri *responseInterceptor) WriteHeader(code int) {
	ri.headerSent = true
	ri.ResponseWriter.WriteHeader(code)
}

func (ri *responseInterceptor) Write(b []byte) (int, error) {
	ri.headerSent = true
	n, err := ri.ResponseWriter.Write(b)
	ri.bytesWritten += int64(n)
	return n, err
}

// responseInterceptorFlusher extends responseInterceptor with Flush support.
// Returned by newResponseInterceptor when the underlying writer is flushable.
type responseInterceptorFlusher struct {
	*responseInterceptor
}

func (rif *responseInterceptorFlusher) Flush() {
	_ = rif.FlushError()
}

// FlushError preserves downstream failures for ResponseController callers.
func (rif *responseInterceptorFlusher) FlushError() error {
	rif.headerSent = true
	return http.NewResponseController(rif.ResponseWriter).Flush()
}

// newResponseInterceptor wraps w in a responseInterceptor. The returned writer
// satisfies http.Flusher only if w does.
func newResponseInterceptor(w http.ResponseWriter) (*responseInterceptor, http.ResponseWriter) {
	ri := &responseInterceptor{ResponseWriter: w}
	if _, ok := w.(http.Flusher); ok {
		return ri, &responseInterceptorFlusher{responseInterceptor: ri}
	}
	return ri, ri
}

// isChutesE2EE returns true if the request uses Chutes E2EE (has a nonce pool
// for instance failover).
func isChutesE2EE(prov *provider.Provider, e2eeActive bool) bool {
	return e2eeActive && prov.E2EEMaterialFetcher != nil && prov.SkipSigningKeyCache
}

// classifyUpstreamError returns a status string, HTTP code, and user-facing
// message for an error from doUpstreamRoundtrip.
func classifyUpstreamError(err error) (status string, code int, msg string) {
	status = "upstream_failed"
	code = http.StatusBadGateway
	msg = "upstream request failed"
	if he := (*httpError)(nil); errors.As(err, &he) {
		status = he.status
		code = he.code
		if he.status == "e2ee_failed" {
			msg = "failed to prepare encrypted request"
		}
	}
	if errors.Is(err, tlsct.ErrConnectionCapacity) {
		status, code, msg = "upstream_overloaded", http.StatusServiceUnavailable, "outbound connection capacity exhausted"
	}
	return
}

// httpError wraps an error with an HTTP status code for doUpstreamRoundtrip.
type httpError struct {
	code   int
	status string // metric status, e.g. "e2ee_failed", "upstream_failed"
	err    error
}

func (e *httpError) Error() string { return e.err.Error() }
func (e *httpError) Unwrap() error { return e.err }

// upstreamResult holds the outcome of doUpstreamRoundtrip. Always returned
// (even on error) so callers can extract partial timing for metrics.
type upstreamResult struct {
	Request *http.Request
	Resp    *http.Response
	Session e2ee.Decryptor
	Meta    *e2ee.ChutesE2EE
	EHBP    *e2ee.EHBPSession
	// RequestHash is the request hash that a receipt must state, or nil
	// when teep cannot reproduce it (SEE: provider.ReceiptRequestHash).
	RequestHash *[32]byte
	Cancel      context.CancelFunc
	// RelayDeadline bounds the relay and the downstream writes. The
	// upstream request may run later than it, by the receipt check's
	// tail read (SEE: authorizedRoundtrip). Zero means the request's own
	// deadline.
	RelayDeadline time.Time
	// MarkContent records that content reached the client; nil when the
	// attempt is not read to its end after the client leaves. Draining
	// reports whether the client left after content, so that teep reads
	// the rest of the stream for the receipt check.
	MarkContent func()
	Draining    func() bool
	// ClientEnded moves a drainable attempt to the drain when the handler
	// sees the client's end before the hold's watch does, and reports
	// whether teep drains. Nil when the attempt is not drained.
	ClientEnded func() bool
	// EnterTail moves the attempt to the tail read after a relay failure
	// that is not the client's, so that the client's end no longer stops
	// it. It reports false when the client's end came first. Nil when the
	// attempt has no such hold.
	EnterTail   func() bool
	E2EEDur     time.Duration
	UpstreamDur time.Duration
	// Report and Publication are the fields of the same name of the
	// upstreamBody that the request sent.
	Report      *attestation.VerificationReport
	Publication uint64
}

type upstreamSendResult struct {
	resp *http.Response
	err  error
}

// sendUpstreamRequest sends non-TLS-binding traffic through the shared client
// and rejects upstream redirects before returning a response for relay.
func (s *Server) sendUpstreamRequest(req *http.Request) (upstreamSendResult, *httpError) {
	resp, err := s.upstreamClient.Do(req)
	if err == nil && resp != nil && tlsct.IsRedirectStatus(resp.StatusCode) {
		resp.Body.Close()
		return upstreamSendResult{}, &httpError{http.StatusBadGateway, "upstream_redirect",
			errors.New("upstream returned an unexpected redirect")}
	}
	return upstreamSendResult{resp: resp, err: err}, nil
}

// doUpstreamRoundtrip builds the upstream body, sends it, and handles Chutes
// retry/failover. On error it cleans up all resources (crypto material, response
// bodies, contexts) and returns the error. On success the caller owns cleanup.
func (s *Server) doUpstreamRoundtrip(
	ctx context.Context,
	prov *provider.Provider,
	body []byte,
	upstreamModel string,
	e2eeActive bool,
	raw *attestation.RawAttestation,
	stream bool,
	endpointPath string,
	contentType string,
	endpoint e2ee.EndpointType,
) (*upstreamResult, error) {
	upstreamURL := prov.BaseURL + endpointPath
	upstreamTimeout := upstreamStreamTimeout
	if !stream {
		upstreamTimeout = upstreamNonStreamTimeout
	}

	chutesRetry := e2eeActive && prov.E2EEMaterialFetcher != nil && prov.SkipSigningKeyCache
	maxAttempts := 1
	if chutesRetry {
		maxAttempts = chutesMaxAttempts
	}

	var (
		session     e2ee.Decryptor
		meta        *e2ee.ChutesE2EE
		resp        *http.Response
		cancel      context.CancelFunc
		err         error
		e2eeDur     time.Duration
		upstreamDur time.Duration
		report      *attestation.VerificationReport
		publication uint64
	)

	for attempt := range maxAttempts {
		// On retry, force buildUpstreamBody to use the nonce pool (different
		// instance) instead of the raw attestation from the initial fetch.
		freshRaw := raw
		if attempt > 0 {
			freshRaw = nil
		}

		e2eeStart := time.Now()
		ub, buildErr := s.buildUpstreamBody(ctx, body, upstreamModel, e2eeActive, prov, freshRaw, endpoint)
		e2eeDur += time.Since(e2eeStart)

		if buildErr != nil {
			err = buildErr
			if attempt < maxAttempts-1 && chutesRetryableError(err, nil) {
				slog.WarnContext(ctx, "chutes: E2EE body build failed, retrying",
					"provider", prov.Name, "model", upstreamModel, "attempt", attempt+1, "err", err)
				continue
			}
			return &upstreamResult{E2EEDur: e2eeDur, UpstreamDur: upstreamDur},
				&httpError{http.StatusInternalServerError, "e2ee_failed", fmt.Errorf("build upstream body: %w", err)}
		}

		session = ub.Session
		meta = ub.Meta
		report, publication = ub.Report, ub.Publication

		var attemptCtx context.Context
		attemptCtx, cancel = context.WithTimeout(ctx, upstreamTimeout)

		upstreamReq, reqErr := http.NewRequestWithContext(attemptCtx, http.MethodPost, upstreamURL, bytes.NewReader(ub.Body))
		if reqErr != nil {
			cancel()
			e2ee.ZeroSessions(nil, session, meta, nil)
			return &upstreamResult{E2EEDur: e2eeDur, UpstreamDur: upstreamDur},
				&httpError{http.StatusInternalServerError, "e2ee_failed", fmt.Errorf("build upstream request: %w", reqErr)}
		}
		upstreamReq.GetBody = nil
		upstreamReq.Header.Set("Content-Type", contentType)
		provider.SetUserAgent(upstreamReq)

		if prepErr := provider.PrepareInferenceHeaders(upstreamReq, prov, session, meta, stream, endpointPath, provider.PreparationData{}); prepErr != nil {
			cancel()
			e2ee.ZeroSessions(nil, session, meta, nil)
			return &upstreamResult{E2EEDur: e2eeDur, UpstreamDur: upstreamDur},
				&httpError{http.StatusInternalServerError, "e2ee_failed", fmt.Errorf("prepare upstream headers: %w", prepErr)}
		}

		upstreamDoStart := time.Now()
		sent, sendErr := s.sendUpstreamRequest(upstreamReq)
		upstreamDur += time.Since(upstreamDoStart)
		if sendErr != nil {
			cancel()
			e2ee.ZeroSessions(nil, session, meta, nil)
			return &upstreamResult{E2EEDur: e2eeDur, UpstreamDur: upstreamDur}, sendErr
		}
		resp, err = sent.resp, sent.err

		retryable := chutesRetryableError(err, resp)

		// Mark the instance as failed so the nonce pool deprioritises it
		// on subsequent requests, even on the final attempt.
		if retryable && ub.InstanceID != "" && prov.E2EEMaterialFetcher != nil {
			prov.E2EEMaterialFetcher.MarkFailed(ub.ChuteID, ub.InstanceID)
		}

		if attempt < maxAttempts-1 && retryable {
			cancel()
			if ub.InstanceID != "" {
				slog.WarnContext(ctx, "chutes: upstream attempt failed, trying different instance",
					"provider", prov.Name, "model", upstreamModel,
					"instance_id", ub.InstanceID, "attempt", attempt+1,
					"err", err, "status", respStatusCode(resp))
			}
			e2ee.ZeroSessions(nil, session, meta, nil)
			if resp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 10<<20))
				resp.Body.Close()
				resp = nil
			}
			continue
		}
		break
	}

	if err != nil {
		if cancel != nil {
			cancel()
		}
		e2ee.ZeroSessions(nil, session, meta, nil)
		if resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 10<<20))
			resp.Body.Close()
		}
		return &upstreamResult{E2EEDur: e2eeDur, UpstreamDur: upstreamDur},
			&httpError{http.StatusBadGateway, "upstream_failed", fmt.Errorf("upstream request: %w", err)}
	}

	return &upstreamResult{
		Resp:        resp,
		Session:     session,
		Meta:        meta,
		Cancel:      cancel,
		E2EEDur:     e2eeDur,
		UpstreamDur: upstreamDur,
		Report:      report,
		Publication: publication,
	}, nil
}

// buildUpstreamBody constructs the body to forward upstream. If e2eeActive is
// true it delegates encryption to the provider's Encryptor.
//
// When freshRaw is non-nil (cache miss path), its signing key is reused — the
// REPORTDATA binding was already verified by fetchAndVerify. When freshRaw is
// nil (cache hit), the request uses the cached signing key. If no usable key
// is cached, the request starts or joins a full verification.
func (s *Server) buildUpstreamBody(
	ctx context.Context,
	rawBody []byte,
	upstreamModel string,
	e2eeActive bool,
	prov *provider.Provider,
	freshRaw *attestation.RawAttestation,
	endpoint e2ee.EndpointType,
) (*upstreamBody, error) {
	if !e2eeActive {
		if prov.E2EE {
			return nil, fmt.Errorf("E2EE required for %s but tee_reportdata_binding not passed; refusing plaintext", prov.Name)
		}
		return &upstreamBody{Body: rawBody}, nil
	}

	raw := freshRaw
	// used is the cached signing key that the request uses and the publication
	// that it belongs to.
	var used keyPublication
	if raw == nil {
		// Cache hit path: use the signing key cache.
		// Some providers (e.g. Chutes) need fresh instance/nonce data per request.
		// stale is a cached key that the nonce pool cannot use, with the
		// publication that the request read it with.
		var stale keyPublication

		// Fast path: providers with a nonce pool (Chutes) can get E2EE
		// material without full re-attestation. The pool provides a fresh
		// instance ID, ML-KEM pubkey, and single-use nonce from cached
		// /e2e/instances data. Full attestation (evidence + TDX verify)
		// was already done in fetchAndVerify and is cached in the report.
		//
		// Only consume from the nonce pool if we already have a cached
		// signing key. This avoids wasting nonces when the signing key
		// cache is cold (full verification is needed anyway). The pool
		// key must match the attested key via constant-time comparison
		// to keep ML-KEM bound to a verified TDX quote.
		if prov.E2EEMaterialFetcher != nil {
			if current, ok := s.currentSigningKey(providerModelKey{prov.Name, cacheModelFor(ctx, upstreamModel)}); !ok {
				slog.DebugContext(ctx, "E2EE key exchange: no cached signing key; skipping nonce pool",
					"provider", prov.Name, "model", upstreamModel,
				)
				// Fall through to full verification below.
			} else {
				cachedKey := current.signingKey
				mat, err := prov.E2EEMaterialFetcher.FetchE2EEMaterial(ctx, upstreamModel)
				switch {
				case err != nil:
					slog.ErrorContext(ctx, "E2EE key exchange: failed to fetch nonce pool material; starting full verification",
						"provider", prov.Name, "model", upstreamModel,
					)
					stale = current
					// Fall through to full verification below (raw remains nil).
				case subtle.ConstantTimeCompare([]byte(cachedKey), []byte(mat.E2EPubKey)) != 1:
					slog.DebugContext(ctx, "E2EE key exchange: nonce pool key mismatch; invalidating pool",
						"provider", prov.Name, "model", upstreamModel,
						"instance_id", mat.InstanceID,
					)
					prov.E2EEMaterialFetcher.Invalidate(mat.ChuteID)
					stale = current
					// Fall through to full verification below.
				default:
					slog.DebugContext(ctx, "E2EE key exchange: using nonce pool",
						"provider", prov.Name, "model", upstreamModel,
						"instance_id", mat.InstanceID,
					)
					raw = &attestation.RawAttestation{
						SigningKey: mat.E2EPubKey,
						InstanceID: mat.InstanceID,
						E2ENonce:   mat.E2ENonce,
						ChuteID:    mat.ChuteID,
					}
					used = current
				}
			}
		} else if !prov.SkipSigningKeyCache {
			if current, ok := s.currentSigningKey(providerModelKey{prov.Name, cacheModelFor(ctx, upstreamModel)}); ok {
				slog.DebugContext(ctx, "E2EE key exchange: using cached signing key", "provider", prov.Name, "model", upstreamModel)
				raw = current.raw()
				used = current
			}
		}
		if raw == nil {
			// A report without a usable signing key is a cache miss.
			var err error
			if raw, used, err = s.loadSigningKey(ctx, prov, upstreamModel, stale); err != nil {
				return nil, err
			}
		}
	} else {
		slog.DebugContext(ctx, "E2EE key exchange: reusing attestation from verification (cache miss path)", "provider", prov.Name, "model", upstreamModel)
	}

	if raw.SigningKey == "" {
		return nil, errors.New("attestation response missing signing_key")
	}

	result, err := prov.Encryptor.EncryptRequest(rawBody, raw, endpoint)
	if err != nil {
		return nil, err
	}
	if result.EHBP != nil || result.BodyReader != nil {
		e2ee.ZeroSessions(nil, result.Session, result.Chutes, result.EHBP)
		return nil, errors.New("streaming request encryption requires authorized inference")
	}
	return &upstreamBody{
		Body:        result.Body,
		Session:     result.Session,
		Meta:        result.Chutes,
		ChuteID:     raw.ChuteID,
		InstanceID:  raw.InstanceID,
		Report:      used.report,
		Publication: used.publication,
	}, nil
}

// checkE2EEFailure fails closed and writes an HTTP error if an E2EE
// decryption failure is recorded for the provider and model. A passing shared
// verification clears the failure when it publishes its report, so a recorded
// failure means that the request's report predates the failure. The request
// deletes the cached report and signing key only if the cache still holds the
// publication of the report that it used; it must not delete a replacement.
// Returns true if the caller should proceed.
func (s *Server) checkE2EEFailure(
	ctx context.Context,
	w http.ResponseWriter,
	prov *provider.Provider,
	upstreamModel string,
	ar *attestResult,
	ms *modelStats,
) bool {
	key := providerModelKey{prov.Name, cacheModelFor(ctx, upstreamModel)}
	_, failed := s.e2eeFailed.Load(key)
	if !failed {
		return true
	}
	s.reportMu.Lock()
	if _, publication, ok := s.cache.GetPublication(key.provider, key.model); ok && publication == ar.Publication {
		s.cache.Delete(key.provider, key.model)
		s.signingKeyCache.Delete(key.provider, key.model)
		// A later decryption failure on the deleted publication is not current.
		delete(s.reportPubs, key)
	}
	s.reportMu.Unlock()
	// This error log is the WARN+ block record for stale e2ee_usable failures.
	slog.ErrorContext(ctx, "E2EE previously failed; cached attestation insufficient for recovery",
		"provider", prov.Name, "model", upstreamModel,
		"factor", attestation.FactorE2EEUsable,
		"tier", attestation.TierBinding,
		"detail", "previous E2EE decryption failure requires fresh re-attestation")
	s.stats.errors.Add(1)
	ms.errors.Add(1)
	http.Error(w, "E2EE previously failed; re-attestation required", http.StatusServiceUnavailable)
	return false
}

type modelsListResponse struct {
	Object string            `json:"object"`
	Data   []json.RawMessage `json:"data"`
}

// modelsTimeout is the context deadline for upstream model listing calls.
const modelsTimeout = 30 * time.Second

// cachedModels returns the cached /v1/models response if still within TTL,
// or nil if the cache is empty or expired. The returned slice is immutable;
// callers must not modify it.
func (s *Server) cachedModels() []json.RawMessage {
	s.modelsMu.RLock()
	defer s.modelsMu.RUnlock()
	if s.modelsCache == nil || time.Since(s.modelsCachedAt) > modelsCacheTTL {
		return nil
	}
	return s.modelsCache
}

// storeModelsCache stores the assembled model list under write lock. The
// stored slice must not be modified after this call. Empty or nil results
// are not cached to avoid masking transient upstream failures for the full
// cache TTL.
func (s *Server) storeModelsCache(models []json.RawMessage) {
	if len(models) == 0 {
		return
	}
	s.modelsMu.Lock()
	defer s.modelsMu.Unlock()
	s.modelsCache = models
	s.modelsCachedAt = time.Now()
}

// writeModelsResponse encodes the model list as JSON to the response writer.
// A nil models slice is normalized to an empty array so the response always
// contains "data": [] (never "data": null), matching OpenAI API conventions.
func writeModelsResponse(ctx context.Context, w http.ResponseWriter, models []json.RawMessage) {
	if models == nil {
		models = []json.RawMessage{}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(modelsListResponse{Object: "list", Data: models}); err != nil {
		slog.ErrorContext(ctx, "encoding models response", "err", err)
	}
}

// fetchModels fans out to all providers, collects models in deterministic
// order, and caches the assembled result. Individual provider failures are
// logged and skipped (partial success).
func (s *Server) fetchModels() []json.RawMessage {
	ctx, cancel := context.WithTimeout(reqid.WithID(context.Background(), reqid.New()), modelsTimeout)
	defer cancel()

	provNames := make([]string, 0, len(s.providers))
	for name := range s.providers {
		provNames = append(provNames, name)
	}
	slices.Sort(provNames)

	// Fan out model listing to all providers concurrently.
	// Results are collected in provNames order for deterministic output.
	results := make([][]json.RawMessage, len(provNames))
	var wg sync.WaitGroup
	for i, name := range provNames {
		prov := s.providers[name]
		if prov.ModelLister == nil {
			continue
		}
		wg.Add(1)
		go func(i int, name string, prov *provider.Provider) {
			defer wg.Done()
			models, err := prov.ModelLister.ListModels(ctx)
			if err != nil {
				slog.WarnContext(ctx, "model listing failed", "provider", prov.Name, "err", err)
				return
			}
			teep := modelTeepMember(prov)
			for _, raw := range models {
				annotated, err := annotateModel(name, teep, raw)
				if err != nil {
					slog.WarnContext(ctx, "model entry rewrite failed", "provider", name, "err", err)
					continue
				}
				results[i] = append(results[i], annotated)
			}
		}(i, name, prov)
	}
	wg.Wait()

	var all []json.RawMessage
	for _, r := range results {
		all = append(all, r...)
	}

	s.storeModelsCache(all)
	return all
}

// handleModels returns available models from all configured providers in
// deterministic (sorted) provider order. Each model's "id" field is rewritten
// to "provider:upstreamID" so clients can route requests back to the correct
// provider, and a "teep" member states the provider's E2EE coverage. All
// other upstream model fields are preserved semantically.
// Partial-success: a provider that fails listing is logged and skipped.
// Results are cached for modelsCacheTTL to avoid redundant upstream fetches.
// Concurrent requests coalesce via singleflight to prevent thundering herd.
func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if cached := s.cachedModels(); cached != nil {
		writeModelsResponse(ctx, w, cached)
		return
	}

	v, _, _ := s.modelsFlight.Do("models", func() (any, error) { //nolint:contextcheck // fetchModels uses context.Background intentionally
		// Double-check: another goroutine may have populated the cache
		// while we were waiting for the singleflight lock.
		if cached := s.cachedModels(); cached != nil {
			return cached, nil
		}
		return s.fetchModels(), nil
	})
	models, _ := v.([]json.RawMessage)
	writeModelsResponse(ctx, w, models)
}

// teepModelInfo is the "teep" member of each /v1/models entry: whether E2EE
// is enabled for the entry's provider, and the endpoints that its E2EE covers
// and does not cover, from the same declarations as the dashboard. Both
// lists are empty when E2EE is off, because then teep refuses no endpoint for
// coverage. The coverage is the provider's: it does not state that each
// listed model serves every covered endpoint.
type teepModelInfo struct {
	E2EEEnabled      bool     `json:"e2ee_enabled"`
	E2EECovers       []string `json:"e2ee_covers"`
	E2EEDoesNotCover []string `json:"e2ee_does_not_cover"`
}

// modelTeepMember returns the encoded "teep" member for prov's models.
func modelTeepMember(prov *provider.Provider) json.RawMessage {
	covered, notCovered := e2eeCoverage(prov)
	// Empty, not nil, slices: the lists encode as [] and never as null.
	info := teepModelInfo{E2EEEnabled: prov.E2EE, E2EECovers: []string{}, E2EEDoesNotCover: []string{}}
	info.E2EECovers = append(info.E2EECovers, covered...)
	info.E2EEDoesNotCover = append(info.E2EEDoesNotCover, notCovered...)
	b, err := json.Marshal(info)
	if err != nil {
		panic("encode teep model member: " + err.Error()) // a struct of a bool and strings always encodes
	}
	return b
}

// annotateModel rewrites the "id" field of a JSON model object to
// "providerName:originalID" and sets its "teep" member to teep, replacing any
// "teep" member from the upstream, so only teep states the coverage. It
// preserves all other fields. Returns an error if the object cannot be parsed
// or the "id" field is missing or not a string.
func annotateModel(providerName string, teep, raw json.RawMessage) (json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	idRaw, ok := obj["id"]
	if !ok {
		return nil, errors.New("model object missing 'id' field")
	}
	var id string
	if err := json.Unmarshal(idRaw, &id); err != nil {
		return nil, fmt.Errorf("model 'id' is not a string: %w", err)
	}
	prefixed, err := json.Marshal(providerName + ":" + id)
	if err != nil {
		return nil, err
	}
	obj["id"] = prefixed
	obj["teep"] = teep
	return json.Marshal(obj)
}

// handleReport returns a cached report. An explicit authority selects the exact
// TLS authorization scope without discovery or verification.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["provider"]) != 1 || len(query["model"]) != 1 || len(query["authority"]) > 1 || query.Get("provider") == "" || query.Get("model") == "" {
		http.Error(w, "expected one provider, one model, and at most one authority", http.StatusBadRequest)
		return
	}
	provName, model := query.Get("provider"), query.Get("model")
	var selected provider.ResolvedRoute
	if authorities, specified := query["authority"]; specified {
		selected, err = provider.NewResolvedRoute("https://"+authorities[0], "")
		prov := s.providers[provName]
		if err != nil || prov == nil || !prov.UsesTLSBinding {
			http.Error(w, "authority requires a valid HTTPS authority and a TLS-bound provider", http.StatusBadRequest)
			return
		}
	}

	var report *attestation.VerificationReport
	var ok bool
	if prov := s.providers[provName]; prov != nil && prov.UsesTLSBinding {
		var key provider.AuthorizationKey
		switch {
		case selected.Authority() != "":
			key, err = selected.AuthorizationKey(prov, model)
		case prov.ReportRoute == provider.ReportRouteEstablished:
			lookup, exists := prov.Attester.(interface {
				LookupRoute(string) (provider.ResolvedRoute, bool)
			})
			if !exists {
				http.Error(w, "no established report route", http.StatusNotFound)
				return
			}
			route, found := lookup.LookupRoute(model)
			if !found {
				http.Error(w, "no established report route", http.StatusNotFound)
				return
			}
			key, err = route.AuthorizationKey(prov, model)
		case prov.ReportRoute == provider.ReportRouteStatic:
			key, err = prov.StaticRoute.AuthorizationKey(prov, model)
		default:
			_, key, err = resolveRequestRoute(r.Context(), prov, model)
		}
		if err != nil {
			slog.WarnContext(r.Context(), "resolve report route failed", "provider", provName, "model", model, "err", err)
			http.Error(w, "resolve report route failed", http.StatusBadGateway)
			return
		}
		report, ok = s.authorizations.reportSnapshot(key)
	} else {
		report, ok = s.cache.Get(provName, model)
	}
	if !ok {
		http.Error(w, fmt.Sprintf("no cached report for provider=%q model=%q", provName, model), http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(report); err != nil {
		slog.Error("encode response", "error", err)
	}
}

// sevVerifierFor selects the collateral source without changing verification policy.
func (s *Server) sevVerifierFor(prov *provider.Provider) attestation.SEVVerifier {
	if prov.SEVCertsFromProvider {
		return s.tinfoilSEVVerifier
	}
	return s.sevVerifier
}
