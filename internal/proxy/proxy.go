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
	"context"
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
	"github.com/13rac1/teep/internal/attestpipeline"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/defaults"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/registry"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/reqid"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/google/go-tdx-guest/verify/trust"
)

const (
	// negativeCacheTTL is how long a failed attestation blocks retries.
	negativeCacheTTL = 30 * time.Second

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
	exchange       exchangeStats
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
		if errors.Is(err, context.Canceled) ||
			errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, tlsct.ErrConnectionCapacity) ||
			tlsct.IsTrustFailure(err) ||
			tlsct.IsProxyFailure(err) {
			return false
		}
		return true // connection error, etc.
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

// Server is the teep proxy HTTP server.
type Server struct {
	cfg                *config.Config
	apiKey             []byte                        // optional local API key for inference endpoints (immutable after New)
	allowedHosts       map[string]struct{}           // optional normalized Host allowlist for all routes (immutable after New)
	crossOrigin        http.CrossOriginProtection    // always-on CSRF protection for state-changing requests (immutable after New)
	providers          map[string]*provider.Provider // provider name → Provider
	negCache           *attestation.NegativeCache
	authorizations     *authorizationStore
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
	reasoningStripLogs hourlyLogLimiter
	stats              stats
	logger             *slog.Logger      // optional injected logger for s.log() access, routing, and request-logging paths; nil uses slog.Default() (other slog.*Context calls use slog.Default())
	modelsMu           sync.RWMutex      // protects modelsCache and modelsCachedAt
	modelsCache        []json.RawMessage // cached /v1/models response
	modelsCachedAt     time.Time         // when modelsCache was populated
	modelsFlight       singleflight.Group
}

// New builds a Server from cfg. Providers are given their Attester and
// Preparer implementations based on provider name.
func New(cfg *config.Config) (*Server, error) {
	apiKey, allowedHosts, err := initLocalAccess(cfg)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:            cfg,
		apiKey:         apiKey,
		allowedHosts:   allowedHosts,
		providers:      make(map[string]*provider.Provider, len(cfg.Providers)),
		negCache:       attestation.NewNegativeCache(negativeCacheTTL),
		authorizations: newAuthorizationStore(maxAuthorizations, maxAuthorizationVerifications, authorizationVerificationTimeout),
		mux:            http.NewServeMux(),
		stats:          stats{startTime: time.Now(), models: make(map[string]*modelStats)},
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
		if setter, ok := p.Attester.(interface {
			SetSessionClientFactory(func(tlsct.TransportIdentity) (*http.Client, error))
		}); ok {
			setter.SetSessionClientFactory(func(identity tlsct.TransportIdentity) (*http.Client, error) {
				return attestFactory.NewSPKIPinnedFreshClient(s.authorizations.lifecycle, identity)
			})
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

func (s *Server) fetchVerified(ctx context.Context, prov *provider.Provider, upstreamModel string, failure func(string, error)) (*attestation.VerificationReport, *attestation.RawAttestation, attestation.AdmissionTime, error) {
	if failure == nil {
		failure = func(string, error) {}
	}
	prov = registry.ForModel(prov, s.cfg, upstreamModel)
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

	res, err := s.pipeline().Verify(ctx, &attestpipeline.InstanceRequest{
		Provider:       prov,
		Model:          upstreamModel,
		Raw:            raw,
		Nonce:          nonce,
		E2EEConfigured: prov.E2EE,
	})
	if err != nil {
		switch {
		case errors.Is(err, tlsct.ErrConnectionCapacity):
			failure("attestation_capacity", tlsct.ErrConnectionCapacity)
		case errors.Is(err, attestpipeline.ErrReplicaMismatch):
			slog.ErrorContext(ctx, "instance reports differ", "provider", prov.Name, "model", upstreamModel, "err", err)
			failure("instance_report_mismatch", err)
		default:
			failure("attestation_verify_failed", err)
		}
		return nil, nil, attestation.AdmissionTime{}, err
	}
	report, admission := res.Report, res.Admission
	totalDur := time.Since(totalStart)
	slog.InfoContext(ctx, "attestation complete", "provider", prov.Name, "model", upstreamModel,
		"total", fmtDur(totalDur), "fetch", fmtDur(fetchDur), "model_reports", 1+len(raw.Replicas))
	ms := s.stats.getModelStats(prov.Name, cacheModelFor(ctx, upstreamModel))
	ms.lastVerifyMs.Store(totalDur.Milliseconds())
	return report, raw, admission, nil
}

func (s *Server) pipeline() *attestpipeline.Verifier {
	offline := s.cfg != nil && s.cfg.Offline
	force := s.cfg != nil && s.cfg.Force
	return &attestpipeline.Verifier{
		Config:             s.cfg,
		Offline:            offline,
		Force:              force,
		TDX:                s.verifyQuote,
		SEVFor:             s.sevVerifierFor,
		NVIDIA:             s.nvidiaVerifier,
		AttestClient:       s.attestClient,
		RekorClient:        s.rekorClient,
		RegistryClient:     s.registryClient,
		ComposeSources:     s.composeSources,
		GatewaySources:     s.gatewaySources,
		NewTinfoilSigstore: tinfoil.NewSigstoreVerifier,
		CheckCapacity:      true,
	}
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
func e2eeCoverage(prov *provider.Provider, model string) (covered, notCovered []string) {
	if !prov.E2EE {
		return nil, nil
	}
	for _, ep := range routedEndpoints() {
		path := ep.endpointPath(prov)
		if path == "" {
			continue
		}
		if endpointCovered(prov, ep, model) {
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
func endpointCovered(prov *provider.Provider, ep *endpointConfig, model string) bool {
	if prov.UsesNearV4(model) {
		return ep.endpointType == e2ee.EndpointChat
	}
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
	if endpointCovered(prov, ep, upstreamModel) {
		return false
	}
	s.stats.notCovered.add(prov.Name)
	s.logInferenceBlock(ctx, "e2ee_not_covered", path, prov.Name, upstreamModel, http.StatusForbidden,
		errors.New("E2EE enabled, endpoint not covered by the provider's E2EE, not sent"))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	message := notCoveredMessage(prov, path)
	if prov.UsesNearV4(upstreamModel) {
		message = "NEAR v4 only supports chat completions. Teep did not send this request."
	}
	if err := json.NewEncoder(w).Encode(notCoveredError{Error: notCoveredDetail{
		Message:  message,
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

// Validate the original encrypted chat request before model rewriting
// can collapse duplicate members or replace invalid Unicode.
func (ep *endpointConfig) normalizeModel(prov *provider.Provider, contentType string, body []byte, model string) ([]byte, error) {
	if prov.E2EE && ep.endpointType == e2ee.EndpointChat && prov.SingleChatRequestOnly {
		if err := e2ee.CheckSingleChatRequest(body); err != nil {
			return nil, newRequestNormalizationError(err)
		}
	}
	if prov.ACISessions && prov.E2EE && ep.endpointType == e2ee.EndpointChat {
		if err := e2ee.ValidateACIJSON(body); err != nil {
			return nil, newRequestNormalizationError(errors.New("invalid ACI chat request"))
		}
	}
	return rewriteModelInBody(contentType, body, ep.contentType, model)
}

// inferenceObservation belongs to one request. Only a local attestation
// refusal sets blocked. An upstream failure can also have a report.
type inferenceObservation struct {
	report        *attestation.VerificationReport
	blocked       bool
	e2eeConfirmed bool
}

type inferenceObserver func(inferenceObservation)

func (observe inferenceObserver) record(result inferenceObservation) {
	if observe != nil {
		observe(result)
	}
}

// endpointHandler shares request normalization, routing, accounting and
// inference with Explore. The observer receives the final attempt's outcome.
func (s *Server) endpointHandler(ep *endpointConfig, observe inferenceObserver) http.HandlerFunc {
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
			// Log an unrouted model token when it is bounded printable
			// non-space ASCII; log only its byte length for prose, control
			// characters, or oversized values.
			if tok, valid := logMetadataToken(model); valid {
				s.logInferenceBlock(ctx, "resolve_model", ep.name, "", tok, http.StatusBadRequest, fmt.Errorf("unknown model %q", tok))
			} else {
				s.logInferenceBlock(ctx, "resolve_model", ep.name, "", "", http.StatusBadRequest, fmt.Errorf("unknown model (%d bytes)", len(model)))
			}
			http.Error(w, fmt.Sprintf("unknown model %q: use provider:model format (e.g. venice:qwen3-5b)", model), http.StatusBadRequest)
			return
		}

		// Extract prompt_cache_key for cache-aware backend selection.
		// When present, the resolver uses hash-based sticky routing to
		// select a backend enclave domain, maximizing vLLM APC hit rates.
		promptCacheKey := selectors.PromptCacheKey
		ctx = tinfoil.WithPromptCacheKey(ctx, promptCacheKey)

		if ep.contentType == "application/json" || upstreamModel != model {
			body, err = ep.normalizeModel(prov, r.Header.Get("Content-Type"), body, upstreamModel)
		}
		if err != nil {
			// This error log is the WARN+ block record for request normalization failures.
			s.log().ErrorContext(ctx, "rewrite model in body", "provider", prov.Name, "model", upstreamModel, "err", err)
			http.Error(w, "failed to normalize request body", normalizationStatusCode(err))
			return
		}
		var reasoningRepair *reasoningPreservationRepair
		var reasoningStats *chatRequestLogStats
		if ep.endpointType == e2ee.EndpointChat && !prov.UsesStrictChatSchema() {
			body, reasoningStats, reasoningRepair, err = repairChatReasoningPreservationWithStats(model, upstreamModel, body)
			if err != nil {
				slog.ErrorContext(ctx, "repair chat reasoning preservation", "provider", prov.Name, "model", upstreamModel, "err", err)
				http.Error(w, "failed to normalize request body", normalizationStatusCode(err))
				return
			}
		}

		endpointPath := ep.endpointPath(prov)
		if endpointPath == "" {
			if ep.unsupported != "" {
				s.logInferenceBlock(ctx, "unsupported_endpoint", ep.name, prov.Name, upstreamModel, http.StatusBadRequest,
					fmt.Errorf("provider %q does not support %s", prov.Name, ep.unsupported))
				http.Error(w, fmt.Sprintf("provider %q does not support %s", prov.Name, ep.unsupported), http.StatusBadRequest)
			} else {
				s.logInferenceBlock(ctx, "missing_endpoint_path", ep.name, prov.Name, upstreamModel, http.StatusInternalServerError,
					fmt.Errorf("provider %q has no path configured for %s", prov.Name, ep.name))
				http.Error(w, fmt.Sprintf("provider %q has no path configured for %s", prov.Name, ep.name), http.StatusInternalServerError)
			}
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
		route, key, routeErr := resolveRequestRoute(ctx, prov, upstreamModel)
		if routeErr != nil {
			status = "route_failed"
			s.stats.errors.Add(1)
			code, _ := routeErrorResponse(routeErr)
			s.logInferenceBlock(ctx, "resolve_route", ep.name, prov.Name, upstreamModel, code, routeErr)
			writeRouteError(w, routeErr)
			return
		}
		ctx = withCacheModel(ctx, key.Model()+"@"+key.Authority())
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

		contentType := ep.contentType
		if contentType == "" {
			contentType = r.Header.Get("Content-Type")
		}
		outcome := s.handleAuthorizedEndpoint(ctx, w, &authorizedRequest{provider: prov, route: route, key: key, body: body, model: upstreamModel, stream: stream, path: endpointPath, endpoint: ep.endpointType, contentType: contentType})
		observe.record(outcome.inferenceObservation)
		status, attestDur, e2eeDur, upstreamDur = outcome.status, outcome.attestDur, outcome.e2eeDur, outcome.upstreamDur
		completionDiagnostics = outcome.summary
		abortIfRequested(outcome.abortResponse)
	}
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

// chuteIDOf returns the chute of Chutes E2EE metadata, or "" without it.
func chuteIDOf(meta *e2ee.ChutesE2EE) string {
	if meta == nil {
		return ""
	}
	return meta.ChuteID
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

// finishRelay orders terminal failure handling for authorization responses. The caller decides whether a retry is still possible first.
// Retire only the generation or publication used by this attempt before
// downstream error delivery can block.
func finishRelay(w http.ResponseWriter, err error, classify func()) {
	if err == nil {
		return
	}
	classify()
	e2ee.WriteRelayError(w, err)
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

// httpError wraps an error with an HTTP status code.
type httpError struct {
	code   int
	status string // metric status, e.g. "neg_cached", "e2ee_recovery_pending"
	err    error
}

func (e *httpError) Error() string { return e.err.Error() }
func (e *httpError) Unwrap() error { return e.err }

// upstreamResult holds the outcome of preparing and sending an upstream request.
type upstreamResult struct {
	NearV4  *e2ee.NearV4
	Request *http.Request
	Resp    *http.Response
	Session e2ee.Decryptor
	Meta    *e2ee.ChutesE2EE
	EHBP    *e2ee.EHBPSession
	// RequestHash is the request hash that a receipt must state, or nil
	// when teep cannot reproduce it (SEE: provider.ReceiptRequestHash).
	RequestHash   *[32]byte
	ForwardedHash *[32]byte
	Cancel        context.CancelFunc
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
}

// A Chutes stream can end after only plaintext usage metadata.
// The relay counts only authenticated chunks. For a buffered Chutes
// response the relay authenticates the entire body before it succeeds.
func (ur *upstreamResult) confirmedE2EE(endpoint e2ee.EndpointType, stream bool, stats e2ee.StreamStats) bool {
	if ur.Meta != nil && stream {
		return stats.Chunks > 0
	}
	return e2eeConfirmed(ur.Session, endpoint)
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

			for _, raw := range models {
				annotated, err := annotateModel(prov, raw)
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
// and does not cover, including model selections. Both
// lists are empty when E2EE is off, because then teep refuses no endpoint for
// coverage. The lists do not state that each
// listed model serves every covered endpoint.
type teepModelInfo struct {
	E2EEEnabled      bool     `json:"e2ee_enabled"`
	E2EECovers       []string `json:"e2ee_covers"`
	E2EEDoesNotCover []string `json:"e2ee_does_not_cover"`
}

// modelTeepMember returns the encoded "teep" member for prov's models.
func modelTeepMember(prov *provider.Provider, model string) json.RawMessage {
	covered, notCovered := e2eeCoverage(prov, model)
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
// "providerName:originalID" and sets its "teep" member, replacing any
// "teep" member from the upstream, so only teep states the coverage. It
// preserves all other fields. Returns an error if the object cannot be parsed
// or the "id" field is missing or not a string.
func annotateModel(prov *provider.Provider, raw json.RawMessage) (json.RawMessage, error) {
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
	prefixed, err := json.Marshal(prov.Name + ":" + id)
	if err != nil {
		return nil, err
	}
	obj["id"] = prefixed
	obj["teep"] = modelTeepMember(prov, id)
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
	if prov := s.providers[provName]; prov != nil && prov.ValidateModel != nil {
		if err := prov.ValidateModel(model); err != nil {
			writeRouteError(w, err)
			return
		}
	}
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
	if prov := s.providers[provName]; prov != nil {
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
