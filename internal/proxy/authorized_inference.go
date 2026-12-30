package proxy

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
)

type authorizedRequest struct {
	provider *provider.Provider
	route    provider.ResolvedRoute
	key      provider.AuthorizationKey
	body     []byte
	// model is the upstream model that teep resolved and wrote into body
	// (rewriteModelInBody); the receipt check compares it.
	model       string
	stream      bool
	path        string
	contentType string
	endpoint    e2ee.EndpointType
}

type authorizedOutcome struct {
	inferenceObservation
	status                          string
	summary                         []slog.Attr // Completion summary: INFO for every request, also appended to failure warnings.
	trace                           *tlsct.InferenceAttempt
	diagnostics                     []slog.Attr // Warning-only detail; caller cancellation moves it into summary.
	attestDur, e2eeDur, upstreamDur time.Duration
	// abortResponse tells endpointHandler to abort the already-committed HTTP
	// stream via http.ErrAbortHandler after defer logging completes.
	abortResponse bool
}

type authorizedResponse struct {
	outcome          authorizedOutcome
	authorization    *authorization
	upstream         *upstreamResult
	blocked          *attestation.VerificationReport
	relayDiagnostics []slog.Attr
	streamStats      e2ee.StreamStats
	retryReason      string
}

// A Phala Cloud stream that the client leaves after content reached it is
// read to its end for the receipt check, within these bounds from the
// client's end (SEE: tailHold).
const (
	streamDrainTimeout = 2 * time.Minute
	streamDrainBytes   = 16 << 20
)

// drainBounds replaces streamDrainTimeout and streamDrainBytes when set.
type drainBounds struct {
	timeout time.Duration
	bytes   int64
}

func (s *Server) drainTimeout() time.Duration {
	if s.drainBounds.timeout > 0 {
		return s.drainBounds.timeout
	}
	return streamDrainTimeout
}

func (s *Server) drainBytes() int64 {
	if s.drainBounds.bytes > 0 {
		return s.drainBounds.bytes
	}
	return streamDrainBytes
}

// attemptTimeouts are the attempt deadlines for stream and non-stream
// requests.
type attemptTimeouts struct {
	stream, nonStream time.Duration
}

// attemptTimeout returns the attempt timeout for a stream or a non-stream
// request.
func (s *Server) attemptTimeout(stream bool) time.Duration {
	switch {
	case stream && s.attemptTimeouts.stream > 0:
		return s.attemptTimeouts.stream
	case stream:
		return upstreamStreamTimeout
	case s.attemptTimeouts.nonStream > 0:
		return s.attemptTimeouts.nonStream
	default:
		return upstreamNonStreamTimeout
	}
}

func (s *Server) authorizedRoundtrip(ctx context.Context, input *authorizedRequest) (authorizedResponse, error) {
	// The upstream attempt does not run on the client's context: hold
	// stops it when the client's request ends while teep relays, as
	// before, but not during the bounded tail read after a gateway failure
	// (SEE: tailHold).
	//
	// teep's own attempt deadline bounds the relay and the downstream
	// writes (RelayDeadline). The upstream request runs receiptCheckTimeout
	// longer, so that a stream that teep's deadline cut can still be read
	// to its end for the receipt check. A deadline that the caller set
	// bounds both: teep serve sets none on the incoming request. With a
	// caller deadline, logical and the client's context expire on separate
	// timers at the same instant, so an ending at that deadline can be
	// classified as either side's; serve does not reach this.
	//
	// A Phala Cloud stream is read to its end after the client leaves
	// (drainable), so its upstream request also outlives a caller deadline,
	// by the drain bound.
	drainable := input.provider.ACISessions && input.stream
	attemptDeadline := time.Now().Add(s.attemptTimeout(input.stream))
	callerBound := false
	if clientDeadline, ok := ctx.Deadline(); ok && clientDeadline.Before(attemptDeadline) {
		attemptDeadline, callerBound = clientDeadline, true
	}
	upstreamDeadline := attemptDeadline.Add(receiptCheckTimeout)
	switch {
	case drainable:
		upstreamDeadline = attemptDeadline.Add(max(receiptCheckTimeout, s.drainTimeout()))
	case callerBound:
		upstreamDeadline = attemptDeadline
	}
	logical, cancel := context.WithDeadline(context.WithoutCancel(ctx), upstreamDeadline)
	hold := newTailHold(ctx, func() {
		// Without a drain, logical has the caller's deadline already and
		// expires with the same error; only a cancellation needs passing
		// on.
		if drainable || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			cancel()
		}
	}, drainTimer(s.drainTimeout(), cancel))
	budget := max(0, time.Until(attemptDeadline))
	var attestDur, e2eeDur, upstreamDur time.Duration
	var suite provider.ACISuiteRequirement
	attempts := 0
	lastRetry := ""
	result, err := tlsct.RunInferenceAttempts(logical, func(attemptCtx context.Context) (authorizedResponse, bool, error) {
		attempts++
		result, retry, err := s.authorizedAttempt(attemptCtx, input, &suite)
		retry = retry && input.provider.AllowAuthorizedRetry
		if retry && attempts < 2 && attemptCtx.Err() == nil {
			lastRetry = result.retryReason
			s.logAuthorizedRetry(attemptCtx, input, &result, attempts, err)
		}
		attestDur += result.outcome.attestDur
		e2eeDur += result.outcome.e2eeDur
		upstreamDur += result.outcome.upstreamDur
		return result, retry, err
	})
	result.outcome.attestDur, result.outcome.e2eeDur, result.outcome.upstreamDur = attestDur, e2eeDur, upstreamDur
	result.outcome.summary = append(result.outcome.summary, slog.Int("inference_attempts", attempts), slog.Duration("inference_timeout_budget", budget))
	if lastRetry != "" {
		result.outcome.summary = append(result.outcome.summary, slog.String("retry_reason", lastRetry))
	}
	if result.upstream == nil {
		hold.release()
		cancel()
	} else {
		attemptCancel := result.upstream.Cancel
		result.upstream.Cancel = func() { hold.release(); attemptCancel(); cancel() }
		result.upstream.EnterTail = hold.enterTail
		if drainable {
			result.upstream.MarkContent = hold.markContent
			result.upstream.Draining = hold.draining
			result.upstream.ClientEnded = hold.clientEnded
		}
		result.upstream.RelayDeadline = attemptDeadline
	}
	return result, err
}

func (s *Server) authorizedAttempt(ctx context.Context, input *authorizedRequest, suite *provider.ACISuiteRequirement) (result authorizedResponse, retry bool, err error) {
	started := time.Now()
	value, blocked, err := s.loadAuthorization(ctx, input.provider, input.route, input.key)
	result = authorizedResponse{authorization: value, blocked: blocked, outcome: authorizedOutcome{status: "authorization_failed", attestDur: time.Since(started)}}
	if err != nil || blocked != nil {
		return result, false, err
	}
	if input.provider.StickyE2EEFailure && input.provider.E2EE && s.authorizations.hasStickyFailure(input.key) {
		s.authorizations.deleteGeneration(input.key, value.generation)
		return result, false, &httpError{http.StatusServiceUnavailable, "e2ee_recovery_pending", errors.New("E2EE previously failed; re-attestation required")}
	}
	result.outcome.diagnostics = authorizationIdentityDiagnostics(value)
	if input.provider.ACISessions && input.provider.E2EE {
		if err := suite.Check(value.report); err != nil {
			return result, false, err
		}
	}
	result.outcome.status = "upstream_failed"
	attemptCtx, cancel := context.WithCancel(ctx)
	trace := &tlsct.InferenceAttempt{}
	result.outcome.trace = trace
	started = time.Now()
	ur, err := s.prepareAuthorizedRequest(trace.Context(attemptCtx), input, value)
	result.outcome.e2eeDur = time.Since(started)
	if err != nil {
		cancel()
		return result, false, err
	}
	started = time.Now()
	defer func() { result.outcome.upstreamDur = time.Since(started) }()
	ur.Cancel = cancel
	result.upstream = ur
	client, err := s.authorizedClient(input.provider, value)
	if err == nil {
		if expiredErr := s.rejectExpiredKeysetBeforeDispatch(ctx, input, value, ur); expiredErr != nil {
			result.upstream = nil
			result.retryReason = "keyset_expired"
			return result, true, expiredErr
		}
		ur.Resp, err = tlsct.DoWithoutRedirects(client, ur.Request) //nolint:bodyclose // cleanupAuthorized closes rejected attempts; inferAuthorized owns successful responses.
		err = tlsct.SanitizeTransportError(err)
	}
	if err != nil {
		retry := trace.RetryConnectionFailure(attemptCtx, err)
		if retry {
			result.retryReason = "connection_establishment"
		}
		if tlsct.IsOriginTrustFailure(err) {
			removed := s.authorizations.deleteGeneration(input.key, value.generation)
			result.outcome.diagnostics = authorizationFailureDiagnostics(value, err, removed)
		}
		cleanupAuthorized(ur)
		result.upstream = nil
		return result, retry, err
	}
	trace.ResponseHeadersReceived(ur.Resp.Proto)
	result.outcome.summary = append(result.outcome.summary, slog.Int("upstream_status_code", ur.Resp.StatusCode))
	if tlsct.IsRedirectStatus(ur.Resp.StatusCode) {
		err = errors.New("upstream returned an unexpected redirect")
	} else if ur.NearV4 != nil || ur.Session != nil || ur.EHBP != nil || input.provider.ACISessions || (input.provider.RoutesByModelKey && input.path == "/v1/chat/completions" && ur.Resp.StatusCode == http.StatusMisdirectedRequest) {
		var rejected bool
		rejected, err = provider.InferenceRejection(ur.Resp, input.provider, input.path, input.key.Model())
		if rejected {
			reason := "model_key_rejected"
			if input.provider.ACISessions {
				reason = "session_not_accepted"
			}
			removed := s.authorizations.deleteGeneration(input.key, value.generation)
			s.logAuthorizationRejection(ctx, input, value, reason, removed, false)
			result.retryReason = reason
			if !input.provider.E2EE {
				return result, false, nil
			}
			cleanupAuthorized(ur)
			result.upstream = nil
			if input.provider.ACISessions {
				return result, true, errors.New("upstream refused the pinned attested sessions")
			}
			return result, true, errors.New("upstream rejected the attested model key")
		}
	}
	if err == nil {
		_, err = s.refuseUncheckedSuccess(ctx, input, value, ur.Resp.StatusCode)
	}
	if err == nil && ur.Resp.StatusCode == http.StatusOK {
		err = s.checkAuthorizedKeyset(ctx, input, value, ur.Resp.Header)
	}
	if err != nil {
		cleanupAuthorized(ur)
		result.upstream = nil
		return result, false, err
	}
	return result, false, nil
}

// refuseUncheckedSuccess refuses a response with a 2xx status other than 200
// from an E2EE provider or from Phala Cloud. teep decrypts and authenticates
// an E2EE response body, and checks the Phala Cloud keyset digest and
// receipt, only for 200, and a client takes any 2xx for success, so such a
// response would reach the client unchecked. It is refused before anything
// is relayed, and the generation ends with the failure cooldown, as for a
// response that fails authentication.
func (s *Server) refuseUncheckedSuccess(ctx context.Context, input *authorizedRequest, value *authorization, status int) (bool, error) {
	if !refusesUncheckedSuccess(input.provider, status) {
		return false, nil
	}
	removed := s.rejectResponseAuthorization(input.key, value.generation)
	s.logAuthorizationRejection(ctx, input, value, "unexpected_success_status", removed, removed)
	return removed, fmt.Errorf("upstream answered HTTP %d; the response must be HTTP 200 to be checked", status)
}

// rejectExpiredKeysetBeforeDispatch rechecks the ACI/1 workload keyset
// not_after immediately before sending the upstream request so a delayed
// preparation or client lookup cannot dispatch a new send past not_after.
func (s *Server) rejectExpiredKeysetBeforeDispatch(ctx context.Context, input *authorizedRequest, value *authorization, ur *upstreamResult) error {
	if !value.report.ACIKeysetExpired(s.authorizations.now()) {
		return nil
	}
	removed := s.authorizations.deleteGeneration(input.key, value.generation)
	s.logAuthorizationRejection(ctx, input, value, "keyset_expired", removed, false)
	cleanupAuthorized(ur)
	return errors.New("ACI workload keyset expired before dispatch")
}

// refusesUncheckedSuccess reports whether teep refuses status from p: a 2xx
// status other than 200 from an E2EE provider or from Phala Cloud, with or
// without E2EE.
func refusesUncheckedSuccess(p *provider.Provider, status int) bool {
	return (p.E2EE || p.ACISessions) && isUncheckedSuccess(status)
}

// isUncheckedSuccess reports whether status is a 2xx status other than 200.
func isUncheckedSuccess(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices && status != http.StatusOK
}

// checkAuthorizedKeyset checks the X-ACI-Keyset-Digest of a successful
// response against the keyset that the authorization's canonical ACI/1
// report binds; an error response is relayed as on the unpinned path. A
// response without exactly one matching digest, fails before teep
// relays it, and the authorization generation ends. ACI/1 §5.2 lets the
// gateway finish a response in flight under a new keyset, but its receipt
// is signed under keys that teep has not verified. The next send verifies
// again: a member of the same renewal family keeps continuity, another
// family becomes a new authorization (§3.1).
func (s *Server) checkAuthorizedKeyset(ctx context.Context, input *authorizedRequest, value *authorization, header http.Header) error {
	differs, err := attestation.CheckServedKeysetDigest(header, value.report)
	if !differs && err == nil {
		return nil
	}
	removed := s.authorizations.deleteGeneration(input.key, value.generation)
	if err != nil {
		s.logAuthorizationRejection(ctx, input, value, "keyset_digest_invalid", removed, false)
		return err
	}
	s.logAuthorizationRejection(ctx, input, value, "keyset_digest_changed", removed, false)
	return errors.New("the response served another keyset digest; its receipt is signed under a keyset that teep has not verified")
}

// authorizedClient selects transport from the route policy. A missing TLS
// identity can never switch a pinned request to the shared client.
func (s *Server) authorizedClient(prov *provider.Provider, value *authorization) (*http.Client, error) {
	if prov.UsesTLSBinding {
		return s.pinnedClientForIdentity(prov.Name, value.identity)
	}
	if value.usesTLSBinding {
		return nil, errors.New("unpinned provider received TLS-bound authorization")
	}
	if s.upstreamClient == nil {
		return nil, errors.New("unpinned inference requires a pooled TLS client")
	}
	return s.upstreamClient, nil
}

func (s *Server) prepareAuthorizedRequest(ctx context.Context, input *authorizedRequest, value *authorization) (*upstreamResult, error) {
	return s.prepareAuthorizedRequestWithMaterial(ctx, input, value, nil)
}

func (s *Server) prepareAuthorizedRequestWithMaterial(ctx context.Context, input *authorizedRequest, value *authorization, mat *provider.E2EEMaterial) (*upstreamResult, error) {
	in := &provider.InferenceInput{
		Model: input.key.Model(), Body: input.body, SigningKey: value.signingKey, BackendFormat: value.report.BackendFormat,
		ModelKey: value.modelKey, ChutesMaterial: mat, Path: input.path, ContentType: input.contentType, Stream: input.stream, Endpoint: input.endpoint,
	}
	if aciState := value.report.ACI; aciState != nil {
		in.ACIV2Permitted = aciState.V2Permitted
		in.ACIV21Key, in.ACIV21KeyID = aciState.V21Key, aciState.V21KeyID
		in.ACISessionIDs = aciState.SessionIDs
	}
	req, encrypted, err := provider.PrepareInference(ctx, input.provider, input.route, in)
	if err != nil {
		return nil, err
	}
	return &upstreamResult{Request: req, NearV4: encrypted.NearV4, Session: encrypted.Session, Meta: encrypted.Chutes, EHBP: encrypted.EHBP, RequestHash: provider.ReceiptRequestHash(&encrypted), ForwardedHash: encrypted.ACIForwardedHash}, nil
}

func hasMaterialPool(prov *provider.Provider) bool {
	return prov != nil && prov.E2EE && prov.E2EEMaterialFetcher != nil && prov.SkipSigningKeyCache
}

// confirmE2EE records a successful E2EE round trip in the report and the
// authorization generation that the request used.
func (s *Server) confirmE2EE(input *authorizedRequest, value *authorization, ur *upstreamResult) {
	detail := "E2EE roundtrip succeeded via proxy"
	if ur.NearV4 != nil {
		detail = "NEAR v4 verified the sealed chat response"
	}
	s.authorizedStats(input).exchange.record(attestation.FactorE2EEUsable, true, false)
	value.report.MarkE2EEUsable(detail)
	s.authorizations.promote(input.key, value.generation, detail)
}

func cleanupAuthorized(ur *upstreamResult) {
	if ur.Resp != nil {
		ur.Resp.Body.Close()
	}
	e2ee.ZeroSessions(ur.NearV4, ur.Session, ur.Meta, ur.EHBP)
	if ur.Cancel != nil {
		ur.Cancel()
	}
}

// inferAuthorized returns the report from the attempt actually used, including
// after retry. It never recovers a report through another discovery lookup.
func (s *Server) inferAuthorized(ctx context.Context, w http.ResponseWriter, input *authorizedRequest) (authorizedOutcome, error) {
	dw, writer := asDownstreamWriter(w)
	return s.inferAuthorizedWithWriter(ctx, writer, dw, input)
}

func (s *Server) inferAuthorizedWithWriter(ctx context.Context, w http.ResponseWriter, dw *downstreamWriter, input *authorizedRequest) (out authorizedOutcome, err error) {
	if hasMaterialPool(input.provider) {
		return s.inferMaterialPool(ctx, w, dw, input)
	}
	result, err := s.authorizedRoundtrip(ctx, input)
	out = result.outcome
	if err != nil {
		return out, err
	}
	if result.blocked != nil {
		s.enforceReport(ctx, w, result.blocked, input.provider, input.key.Model())
		out.inferenceObservation = inferenceObservation{report: result.blocked, blocked: true}
		out.status = "attestation_blocked"
		return out, errors.New("attestation blocked")
	}
	defer cleanupAuthorized(result.upstream)
	if input.provider.E2EE {
		s.stats.e2ee.Add(1)
	} else {
		s.stats.plaintext.Add(1)
	}
	value := result.authorization
	out.report = value.report
	started := time.Now()
	defer func() { out.upstreamDur += time.Since(started) }()
	// The relay and the downstream writes stop at teep's attempt deadline
	// and when the client's request ends; the upstream request may run
	// longer (SEE: authorizedRoundtrip).
	relayCtx, cancelRelay := context.WithCancel(result.upstream.Request.Context())
	defer cancelRelay()
	if !result.upstream.RelayDeadline.IsZero() {
		var cancelDeadline context.CancelFunc
		relayCtx, cancelDeadline = context.WithDeadline(relayCtx, result.upstream.RelayDeadline)
		defer cancelDeadline()
	}
	defer context.AfterFunc(ctx, cancelRelay)()
	err = s.relayAuthorized(ctx, relayCtx, w, input, &result)
	// Publish ACI throughput only after the receipt and client writes succeed.
	if err == nil || !input.provider.ACISessions {
		recordTokPerSec(s.authorizedStats(input), result.streamStats)
	}
	if err != nil {
		out.summary = append(out.summary, result.relayDiagnostics...)
		out.abortResponse = result.outcome.abortResponse
		// A client that ends a NEAR request after teep decrypted a
		// response field, but before teep reads the end of the upstream
		// stream, leaves the same evidence of E2EE use as a complete
		// response: a field encrypted to this request's key, read over
		// the attested TLS connection.
		if input.provider.E2EE && callerCanceledOnly(ctx, err) && decryptedFields(result.upstream.Session) > 0 {
			s.confirmE2EE(input, value, result.upstream)
		}
		return out, err
	}
	s.authorizedStats(input).compatibilityResponse(ctx, s.log(), value.report)
	out.e2eeConfirmed = input.provider.E2EE && result.upstream.confirmedE2EE(input.endpoint, input.stream, result.streamStats)
	if out.e2eeConfirmed {
		s.confirmE2EE(input, value, result.upstream)
	}
	out.status = "ok"
	out.summary = append(out.summary, authorizationIdentityDiagnostics(value)...)
	return out, nil
}

var errMaterialClaimedByPeer = errors.New("verified E2EE material went to another request")

// acquireMaterialPoolEntry selects single-use E2EE material for one material-pool
// attempt. Attempt 0 uses the leader verification's single-use material when
// claimed; cache hits and failover attempts fetch from E2EEMaterialFetcher and
// constant-time compare E2EPubKey against the authorized signing key, forcing
// fresh verification on fetch error or key mismatch.
func (s *Server) acquireMaterialPoolEntry(ctx context.Context, input *authorizedRequest, value *authorization, forcePool bool) (*provider.E2EEMaterial, *authorization, *attestation.VerificationReport, error) {
	if !forcePool && value.initialMaterial != nil {
		return value.initialMaterial, value, nil, nil
	}
	mat, err := input.provider.E2EEMaterialFetcher.FetchE2EEMaterial(ctx, input.key.Model())
	chuteMatches := value.chuteID == "" || mat != nil && mat.ChuteID == value.chuteID
	if err == nil && chuteMatches && subtle.ConstantTimeCompare([]byte(value.signingKey), []byte(mat.E2EPubKey)) == 1 {
		return mat, value, nil, nil
	}
	if err != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, tlsct.ErrConnectionCapacity)) {
		return nil, value, nil, err
	}
	removed := s.authorizations.deleteGeneration(input.key, value.generation)
	if removed && err == nil {
		if value.chuteID != "" {
			input.provider.E2EEMaterialFetcher.Invalidate(value.chuteID)
		}
		if mat.ChuteID != "" && mat.ChuteID != value.chuteID {
			input.provider.E2EEMaterialFetcher.Invalidate(mat.ChuteID)
		}
	}
	refreshed, blocked, loadErr := s.loadAuthorization(ctx, input.provider, input.route, input.key)
	if loadErr != nil || blocked != nil {
		return nil, nil, blocked, loadErr
	}
	if refreshed.initialMaterial != nil {
		return refreshed.initialMaterial, refreshed, nil, nil
	}
	return nil, refreshed, nil, errMaterialClaimedByPeer
}

// inferMaterialPool runs up to chutesMaxAttempts instance-failover attempts for
// providers with a single-use material pool (Chutes E2EE), sharing the same
// authorizationStore, PrepareInference, and relayAuthorized pipeline under one
// logical timeout budget.
func (s *Server) inferMaterialPool(ctx context.Context, w http.ResponseWriter, dw *downstreamWriter, input *authorizedRequest) (out authorizedOutcome, err error) {
	attemptDeadline := time.Now().Add(s.attemptTimeout(input.stream))
	if clientDeadline, ok := ctx.Deadline(); ok && clientDeadline.Before(attemptDeadline) {
		attemptDeadline = clientDeadline
	}
	budget := max(0, time.Until(attemptDeadline))
	logical, cancelLogical := context.WithDeadline(ctx, attemptDeadline)
	defer cancelLogical()

	var lastErr error
	attempts := 0
	lastStatusCode := 0
	defer func() {
		out.summary = append(out.summary,
			slog.Int("inference_attempts", attempts),
			slog.Duration("inference_timeout_budget", budget),
		)
		if lastStatusCode != 0 {
			out.summary = append(out.summary, slog.Int("upstream_status_code", lastStatusCode))
		}
	}()
	s.stats.e2ee.Add(1)
	for attempt := range chutesMaxAttempts {
		attempts++
		value, mat, blocked, acqErr := s.acquireMaterialPoolAuthorization(logical, input, &out, attempt > 0)
		if blocked != nil {
			s.enforceReport(ctx, w, blocked, input.provider, input.key.Model())
			out.inferenceObservation = inferenceObservation{report: blocked, blocked: true}
			out.status = "attestation_blocked"
			return out, errors.New("attestation blocked")
		}
		if acqErr != nil {
			lastErr = acqErr
			if errors.Is(acqErr, errMaterialClaimedByPeer) && attempt < chutesMaxAttempts-1 && !dw.headerSent && logical.Err() == nil {
				continue
			}
			return out, acqErr
		}
		out.report = value.report
		out.diagnostics = authorizationIdentityDiagnostics(value)

		retry, statusCode, attemptErr := s.runMaterialPoolAttempt(ctx, logical, w, dw, input, value, mat, &out, attempt < chutesMaxAttempts-1)
		if statusCode != 0 {
			lastStatusCode = statusCode
		}
		if retry {
			if logical.Err() == nil {
				lastErr = attemptErr
				continue
			}
			if errors.Is(attemptErr, e2ee.ErrDecryptionFailed) {
				removed := s.authorizations.deleteGeneration(input.key, value.generation)
				if removed && mat.ChuteID != "" {
					input.provider.E2EEMaterialFetcher.Invalidate(mat.ChuteID)
				}
				s.logAuthorizationRejection(logical, input, value, "response_decryption", removed, false)
			}
			out.status = cmp.Or(out.status, "upstream_failed")
			return out, errors.Join(attemptErr, logical.Err())
		}
		return out, attemptErr
	}
	out.status = "upstream_failed"
	return out, cmp.Or(lastErr, errors.New("material pool attempts exhausted"))
}

func (s *Server) acquireMaterialPoolAuthorization(ctx context.Context, input *authorizedRequest, out *authorizedOutcome, forcePool bool) (*authorization, *provider.E2EEMaterial, *attestation.VerificationReport, error) {
	attestStart := time.Now()
	value, blocked, err := s.loadAuthorization(ctx, input.provider, input.route, input.key)
	out.attestDur += time.Since(attestStart)
	if err != nil {
		out.status = "authorization_failed"
		return nil, nil, nil, err
	}
	if blocked != nil {
		return nil, nil, blocked, nil
	}
	e2eeStart := time.Now()
	mat, value, blocked, err := s.acquireMaterialPoolEntry(ctx, input, value, forcePool)
	out.e2eeDur += time.Since(e2eeStart)
	if blocked != nil {
		return nil, nil, blocked, nil
	}
	if err != nil {
		out.status = "e2ee_failed"
		return nil, nil, nil, err
	}
	return value, mat, nil, nil
}

func (s *Server) runMaterialPoolAttempt(clientCtx, logicalCtx context.Context, w http.ResponseWriter, dw *downstreamWriter, input *authorizedRequest, value *authorization, mat *provider.E2EEMaterial, out *authorizedOutcome, canRetryAttempt bool) (retry bool, status int, err error) {
	canRetry := func() bool { return canRetryAttempt && !dw.headerSent && logicalCtx.Err() == nil }
	attemptCtx, cancel := context.WithCancel(logicalCtx)
	trace := &tlsct.InferenceAttempt{}
	out.trace = trace
	prepStart := time.Now()
	ur, err := s.prepareAuthorizedRequestWithMaterial(trace.Context(attemptCtx), input, value, mat)
	out.e2eeDur += time.Since(prepStart)
	if err != nil {
		cancel()
		if canRetry() && chutesRetryableError(err, nil) {
			return true, 0, err
		}
		out.status = "e2ee_failed"
		return false, 0, err
	}
	ur.Cancel = cancel
	defer cleanupAuthorized(ur)

	client, err := s.authorizedClient(input.provider, value)
	if err != nil {
		out.status = "upstream_failed"
		return false, 0, err
	}
	doStart := time.Now()
	resp, err := tlsct.DoWithoutRedirects(client, ur.Request)
	err = tlsct.SanitizeTransportError(err)
	out.upstreamDur += time.Since(doStart)
	if resp != nil {
		status = resp.StatusCode
		ur.Resp = resp
		defer func() {
			resp.Body.Close()
			ur.Resp = nil
		}()
	}
	if err != nil && tlsct.IsOriginTrustFailure(err) {
		removed := s.authorizations.deleteGeneration(input.key, value.generation)
		out.diagnostics = authorizationFailureDiagnostics(value, err, removed)
		out.status = "upstream_failed"
		return false, status, err
	}
	if err == nil && tlsct.IsRedirectStatus(resp.StatusCode) {
		out.status = "upstream_failed"
		return false, status, errors.New("upstream returned an unexpected redirect")
	}
	if chutesRetryableError(err, resp) {
		if mat.InstanceID != "" {
			input.provider.E2EEMaterialFetcher.MarkFailed(mat.ChuteID, mat.InstanceID)
		}
		if canRetry() {
			if err == nil && resp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 10<<20))
				return true, status, fmt.Errorf("upstream returned HTTP %d", status)
			}
			return true, status, err
		}
	}
	if err != nil {
		out.status = "upstream_failed"
		return false, status, err
	}
	trace.ResponseHeadersReceived(resp.Proto)
	if removed, err := s.refuseUncheckedSuccess(logicalCtx, input, value, resp.StatusCode); err != nil {
		if removed && mat.ChuteID != "" {
			input.provider.E2EEMaterialFetcher.Invalidate(mat.ChuteID)
		}
		out.status = "upstream_failed"
		return false, status, err
	}

	res := authorizedResponse{authorization: value, upstream: ur}
	skippedInvalidation := false
	canRetryPreHeader := func() bool {
		if canRetry() {
			skippedInvalidation = true
			return true
		}
		return false
	}
	relayStart := time.Now()
	relayErr := s.relayAuthorizedWithRetry(clientCtx, ur.Request.Context(), w, input, &res, canRetryPreHeader)
	out.upstreamDur += time.Since(relayStart)
	recordTokPerSec(s.authorizedStats(input), res.streamStats)
	if relayErr != nil {
		if errors.Is(relayErr, e2ee.ErrDecryptionFailed) && mat.InstanceID != "" {
			input.provider.E2EEMaterialFetcher.MarkFailed(mat.ChuteID, mat.InstanceID)
		}
		if errors.Is(relayErr, e2ee.ErrDecryptionFailed) && canRetry() {
			return true, status, relayErr
		}
		if errors.Is(relayErr, e2ee.ErrDecryptionFailed) && skippedInvalidation {
			s.invalidateAuthorizedResponse(logicalCtx, input, &res, "response_decryption")
		}
		out.summary = append(out.summary, res.relayDiagnostics...)
		out.abortResponse = res.outcome.abortResponse
		out.status = "upstream_failed"
		return false, status, relayErr
	}
	confirmed := ur.confirmedE2EE(input.endpoint, input.stream, res.streamStats)
	out.e2eeConfirmed = confirmed
	if confirmed {
		s.confirmE2EE(input, value, ur)
	}
	out.status = "ok"
	out.summary = append(out.summary, authorizationIdentityDiagnostics(value)...)
	return false, status, nil
}

// Pinned TLS without field encryption has no encryption headers.
func checkACIResponseHeaders(ur *upstreamResult) error {
	if ur.Session == nil {
		return nil
	}
	session, ok := ur.Session.(*e2ee.ACIv2Session)
	if !ok {
		return errors.New("unexpected session for ACI response")
	}
	return session.CheckResponseHeaders(ur.Resp.Header)
}

// relayAuthorized relays the response of one attempt. ctx is the attempt
// context, which teep's own stream deadline bounds; clientCtx is the context
// of the client's request, the only signal that the client side ended.
func (s *Server) relayAuthorized(clientCtx, ctx context.Context, w http.ResponseWriter, input *authorizedRequest, result *authorizedResponse) error {
	return s.relayAuthorizedWithRetry(clientCtx, ctx, w, input, result, nil)
}

// relayAuthorizedWithRetry relays the response of one attempt. When
// canRetryPreHeader is non-nil and returns true after a decryption failure,
// the failure is returned without writing an error response or invalidating
// the whole authorization so a material-pool failover attempt can retry.
func (s *Server) relayAuthorizedWithRetry(clientCtx, ctx context.Context, w http.ResponseWriter, input *authorizedRequest, result *authorizedResponse, canRetryPreHeader func() bool) (retErr error) {
	ur := result.upstream
	writer, downstream := asDownstreamWriter(w)
	if err := writer.startAttempt(clientCtx, ctx, ur.MarkContent); err != nil {
		return err
	}
	defer func() {
		for _, err := range []error{writer.err, writer.contextErr()} {
			if err != nil && !errors.Is(retErr, err) {
				retErr = errors.Join(retErr, err)
			}
		}
		writer.endAttempt()
	}()
	w = downstream
	resp := ur.Resp
	invalidate := func(reason string) {
		s.invalidateAuthorizedResponse(ctx, input, result, reason)
	}
	body, receipt, closePlain, err := s.prepareAuthorizedRelayBody(ctx, input, result, invalidate)
	if err != nil {
		return err
	}
	if closePlain != nil {
		defer closePlain()
	}
	// The upstream headers go to the client only for a response that
	// passed the checks above; a refused response sends none of them.
	progress := &responseReadProgress{Reader: body}
	body = responseLifetimeReader{Reader: progress, check: writer.check}
	if resp.StatusCode != http.StatusOK {
		copyAuthorizedHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, err := copyBounded(w, body, s.upstreamErrorForwardLimit())
		if errors.Is(err, e2ee.ErrDecryptionFailed) {
			invalidate("response_decryption")
		}
		if err != nil {
			result.outcome.abortResponse = true
		}
		result.relayDiagnostics = responseFailureDiagnostics(progress, writer)
		return errors.Join(fmt.Errorf("upstream returned HTTP %d", resp.StatusCode), err)
	}
	started := time.Now()
	// The relay of a 200 response writes a 2xx status only for upstream
	// content; any other status is teep's own error (a stream whose first
	// read fails), which rolls back staged upstream headers.
	writer.stageUpstreamHeaders(resp.Header)
	target := w
	var held *heldResponse
	if receipt != nil && !input.stream {
		held = &heldResponse{header: w.Header()}
		target = held
	}
	var streamStats e2ee.StreamStats
	if ur.NearV4 != nil {
		streamStats, err = ur.NearV4.Relay(ctx, target, body)
	} else {
		streamStats, err = relayResponse(ctx, target, body, ur.Session, ur.Meta, input.stream, input.endpoint)
	}
	// Check any delivered stream with its original receipt pins after
	// recording a decryption failure and its cooldown. Skip writing an HTTP
	// error into held (it is discarded on error and handleAuthorizedEndpoint
	// writes the client error once).
	if canRetryPreHeader == nil || !canRetryPreHeader() || !errors.Is(err, e2ee.ErrDecryptionFailed) {
		if held != nil {
			if errors.Is(err, e2ee.ErrDecryptionFailed) {
				invalidate("response_decryption")
			}
		} else {
			finishRelay(target, err, func() {
				if errors.Is(err, e2ee.ErrDecryptionFailed) {
					invalidate("response_decryption")
				}
			})
		}
	}
	// The upstream stream can finish before the final client flush
	// fails. Select receipt polling only after checking delivery.
	streamOutput := input.stream && (streamStats.Chunks > 0 || streamStats.Forwarded > 0)
	if streamOutput {
		err = cmp.Or(err, writer.check())
	}
	switch {
	case receipt == nil:
	case err == nil:
		err = s.checkReceipt(ctx, input, result, receipt)
		if err == nil && held != nil {
			err = held.release(w)
		}
	case streamOutput:
		// The stream failed after content reached the client: the check
		// must still run, or the gateway could skip it.
		s.checkReceiptAfterRelayFailure(clientCtx, input, result, receipt, relayEnding{err: err, downstream: writer.err, upstreamBody: resp.Body, enterTail: ur.EnterTail, draining: ur.Draining, clientEnded: ur.ClientEnded})
	}
	if err != nil || writer.check() != nil {
		if input.stream {
			result.relayDiagnostics = streamFailureDiagnostics(started, streamStats, progress, writer)
		} else {
			result.relayDiagnostics = responseFailureDiagnostics(progress, writer)
		}
	}
	result.streamStats = streamStats
	return err
}

func (s *Server) prepareAuthorizedRelayBody(ctx context.Context, input *authorizedRequest, result *authorizedResponse, invalidate func(string)) (io.Reader, *receiptRelay, func(), error) {
	ur := result.upstream
	resp := ur.Resp
	var body io.Reader = resp.Body
	var closePlain func()
	// EHBP permits plaintext non-success diagnostics. Attested TLS still
	// authenticates the peer; these errors do not establish E2EE success.
	if ur.EHBP != nil && e2ee.RequiresEHBPDecryption(resp) {
		plain, err := ur.EHBP.DecryptResponse(resp.Body, resp.Header)
		if errors.Is(err, e2ee.ErrEHBPNonceCount) {
			invalidate("response_nonce_count")
			return nil, nil, nil, err
		}
		if err != nil {
			invalidate("response_authentication")
			return nil, nil, nil, errors.New("EHBP response authentication failed")
		}
		closePlain = func() { _ = plain.Close() }
		body = plain
	}
	var receipt *receiptRelay
	if input.provider.ACISessions && resp.StatusCode == http.StatusOK {
		if err := checkACIResponseHeaders(ur); err != nil {
			if closePlain != nil {
				closePlain()
			}
			invalidate("response_encryption_headers")
			return nil, nil, nil, err
		}
		var err error
		// Every successful Phala Cloud response must have a receipt that
		// verifies; a non-stream response is held until it does.
		receipt, err = newReceiptRelay(resp.Header, body)
		if err != nil {
			if closePlain != nil {
				closePlain()
			}
			return nil, nil, nil, s.receiptFailed(ctx, input, result, "receipt_id_invalid", err, true)
		}
		body = receipt.wire
	}
	return body, receipt, closePlain, nil
}

func (s *Server) invalidateAuthorizedResponse(ctx context.Context, input *authorizedRequest, result *authorizedResponse, reason string) {
	s.authorizedStats(input).exchangeFailure(ctx, s.authorizations.log(), input.provider.Name, input.key.Model(), attestation.FactorE2EEUsable, exchangeEnforced(result.authorization.report, attestation.FactorE2EEUsable))
	if hasMaterialPool(input.provider) {
		removed := s.authorizations.deleteGeneration(input.key, result.authorization.generation)
		if removed {
			if chuteID := chuteIDOf(result.upstream.Meta); chuteID != "" {
				input.provider.E2EEMaterialFetcher.Invalidate(chuteID)
			}
		}
		s.logAuthorizationRejection(ctx, input, result.authorization, reason, removed, false)
		return
	}
	removed := s.rejectResponseAuthorization(input.key, result.authorization.generation)
	s.logAuthorizationRejection(ctx, input, result.authorization, reason, removed, removed)
}

// handleAuthorizedEndpoint writes summary attributes to the INFO completion
// record for every request. Warning-only diagnostics go to the WARN record for
// an independent failure; caller cancellation moves them into summary instead.
func (s *Server) handleAuthorizedEndpoint(ctx context.Context, w http.ResponseWriter, input *authorizedRequest) authorizedOutcome {
	dw, writer := newDownstreamWriter(w)
	out, err := s.inferAuthorizedWithWriter(ctx, writer, dw, input)
	out.summary = append(out.summary, slog.Bool("downstream_headers_committed", dw.headerSent))
	if err != nil {
		out.summary = append(out.summary, slog.Int64("downstream_bytes_written", dw.bytesWritten))
		if len(out.diagnostics) == 0 {
			out.diagnostics = []slog.Attr{slog.String("authority", input.key.Authority())}
		}
		warn := classifyAuthorizedFailure(ctx, err, &out)
		if out.trace != nil {
			out.summary = append(out.summary, out.trace.TimingDiagnostics()...)
			connection := out.trace.ConnectionDiagnostics()
			if warn {
				out.diagnostics = append(out.diagnostics, connection...)
			} else {
				out.summary = append(out.summary, connection...)
			}
		} else {
			out.summary = append(out.summary, slog.String("failure_phase", "authorization"))
		}
		if !warn {
			out.summary = append(out.summary, out.diagnostics...)
		}
		if warn {
			attrs := make([]slog.Attr, 0, 3+len(out.diagnostics)+len(out.summary))
			attrs = append(attrs, slog.String("provider", input.provider.Name), slog.String("model", input.key.Model()), slog.Any("err", err))
			attrs = append(attrs, out.diagnostics...)
			attrs = append(attrs, out.summary...)
			s.authorizations.log().LogAttrs(ctx, slog.LevelWarn, "authorized inference failed", attrs...)
		}
		s.stats.errors.Add(1)
		s.authorizedStats(input).errors.Add(1)
		if !dw.headerSent {
			// Clear staged upstream headers before writing teep's own error.
			clear(w.Header())
			code := http.StatusBadGateway
			if _, ok := errors.AsType[*verificationOverloadError](err); ok || errors.Is(err, tlsct.ErrConnectionCapacity) {
				code = http.StatusServiceUnavailable
			}
			if httpErr, ok := errors.AsType[*httpError](err); ok {
				code = httpErr.code
				if httpErr.status != "" {
					out.status = httpErr.status
				}
			}
			if code == http.StatusServiceUnavailable {
				w.Header().Set("Retry-After", "1")
			}
			http.Error(w, "inference authorization or upstream request failed; see server logs", code)
			return out
		}
		if errors.Is(err, errUpstreamBodyTooLarge) {
			out.status = "upstream_error_too_large"
			out.abortResponse = true
		}
	} else {
		s.stats.lastSuccessAt.Store(time.Now().UnixNano())
	}
	return out
}

func copyAuthorizedHeaders(dst, src http.Header) {
	excluded := map[string]bool{"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Content-Length": true, "Content-Encoding": true}
	for _, line := range src.Values("Connection") {
		for name := range strings.SplitSeq(line, ",") {
			excluded[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	for name, values := range src {
		if !excluded[http.CanonicalHeaderKey(name)] {
			dst[name] = append([]string(nil), values...)
		}
	}
}

// rejectResponseAuthorization records the cooldown before releasing the store
// lock. No acquisition can observe the removal before the cooldown, and a late
// response from an older generation cannot extend it or affect a replacement.
func (s *Server) rejectResponseAuthorization(key provider.AuthorizationKey, generation authorizationGeneration) bool {
	key = key.EvidenceScope()
	store := s.authorizations
	store.mu.Lock()
	defer store.mu.Unlock()
	record, ok := store.entries[key]
	if !ok || record.value.generation != generation {
		return false
	}
	if record.value.stickyE2EEFailure && record.value.signingKey != "" {
		store.stickyFailed[key] = struct{}{}
	}
	s.recordAuthorizationCooldown(key, 0)
	delete(store.entries, key)
	return true
}

// authorizationFailureDiagnostics describes the generation actually used by the
// failed attempt, even when another caller has already published a replacement.
func authorizationFailureDiagnostics(value *authorization, err error, removed bool) []slog.Attr {
	attrs := append(authorizationIdentityDiagnostics(value), slog.Bool("authorization_removed", removed))
	if mismatch, ok := errors.AsType[*tlsct.SPKIMismatchError](err); ok {
		attrs = append(attrs, slog.String("tls_authority", mismatch.Authority), slog.String("tls_sni", mismatch.ServerName), slog.String("expected_spki", mismatch.Expected), slog.String("observed_spki", mismatch.Observed))
	}
	return attrs
}

func (s *Server) logAuthorizationRejection(ctx context.Context, input *authorizedRequest, value *authorization, reason string, removed, cooldown bool) {
	attrs := make([]slog.Attr, 0, 8)
	attrs = append(attrs, slog.String("provider", input.provider.Name), slog.String("model", input.key.Model()), slog.String("reason", reason), slog.Bool("cooldown_recorded", cooldown))
	attrs = append(attrs, authorizationFailureDiagnostics(value, nil, removed)...)
	s.authorizations.log().LogAttrs(ctx, slog.LevelWarn, "response authorization rejected", attrs...)
}

func authorizationIdentityDiagnostics(value *authorization) []slog.Attr {
	return []slog.Attr{slog.String("authority", value.key.Authority()), slog.Uint64("authorization_generation", uint64(value.generation)), slog.Time("authorization_published_at", value.publishedAt)}
}

func (s *Server) logAuthorizedRetry(ctx context.Context, input *authorizedRequest, result *authorizedResponse, attempt int, err error) {
	attrs := []slog.Attr{slog.String("provider", input.provider.Name), slog.String("model", input.key.Model()), slog.Int("inference_attempt", attempt), slog.String("retry_reason", result.retryReason), slog.Any("err", err)}
	attrs = append(attrs, result.outcome.diagnostics...)
	attrs = append(attrs, result.outcome.summary...)
	if result.outcome.trace != nil {
		attrs = append(attrs, result.outcome.trace.TimingDiagnostics()...)
		attrs = append(attrs, result.outcome.trace.ConnectionDiagnostics()...)
	}
	s.authorizations.log().LogAttrs(ctx, slog.LevelWarn, "authorized inference retry scheduled", attrs...)
}
