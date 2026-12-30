package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
)

func standaloneAttesterForRoute(ctx context.Context, opts *Options, attester provider.Attester, route *provider.ResolvedRoute) (provider.Attester, error) {
	if route.Authority() == "" {
		var err error
		if resolver, ok := attester.(interface {
			ResolveRoute(context.Context, string) (provider.ResolvedRoute, error)
		}); ok {
			*route, err = resolver.ResolveRoute(ctx, opts.ModelName)
		} else {
			// A provider without route resolution has the static route
			// that construction sets.
			if opts.prov.StaticRoute.Authority() == "" {
				return nil, errors.New("provider has neither route resolution nor a static route")
			}
			*route = opts.prov.StaticRoute
		}
		if err != nil {
			return nil, err
		}
	}
	if opts.nearRoute == nil && !opts.replay {
		if err := recordNearSelection(opts, attester); err != nil {
			return nil, err
		}
	}
	if scoped, ok := attester.(provider.RouteAttester); ok {
		return provider.AttesterForRoute(scoped, *route)
	}
	if opts.prov.StaticRoute.Authority() == "" {
		return nil, errors.New("dynamic provider has no route attester")
	}
	if opts.prov.StaticRoute.Authority() != route.Authority() {
		return nil, errors.New("static attester authority differs from probe route")
	}
	return attester, nil
}

func (opts *Options) usesAuthorization() bool {
	return opts.prov.UsesAuthorization(!nearTLSOnly(opts))
}

// pendingKeyProbe reports whether an unpinned provider should run a live
// encrypted diagnostic probe after evidence verification. The standalone
// diagnostic always encrypts, even when proxy E2EE is off.
func (opts *Options) pendingKeyProbe() bool {
	return !opts.prov.UsesTLSBinding && !opts.Offline && !opts.replay && opts.CapturedE2EE == nil && opts.Provider.APIKey != ""
}

func (opts *Options) probeNow() time.Time {
	if !opts.VerificationTime.IsZero() {
		return opts.VerificationTime
	}
	return time.Now()
}

func runVerification(ctx context.Context, opts *Options, route *provider.ResolvedRoute) (verificationOutcome, error) {
	logical, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	current, err := runEvidence(logical, opts, route)
	if nearTLSOnly(opts) {
		current.e2ee = nil
		current.tlsInference = opts.CapturedTLSInference
		if current.tlsInference == nil {
			current.tlsInference = &attestation.TLSInferenceResult{Detail: "TLS-only streaming chat probe skipped"}
		}
		if current.report != nil {
			current.report.MarkTLSInference(current.tlsInference)
		}
	}
	if err != nil {
		return current, err
	}
	if opts.prov.UsesTLSBinding {
		if !admitStandaloneAuthorization(opts, &current) {
			return current, nil
		}
		markBlockedProbe(current.report)
		if markUnprobedModel(opts, current.report) {
			return current, nil
		}
		if opts.Offline || opts.replay || opts.CapturedE2EE != nil || opts.Provider.APIKey == "" || current.report.Blocked() {
			return current, nil
		}
		return runProbeAttempts(logical, opts, route, current, opts.probeNow, runEvidence)
	}
	if !opts.pendingKeyProbe() {
		if opts.replay || opts.CapturedE2EE != nil {
			admitUnpinnedCapturedE2EE(opts, route, &current)
		}
		return current, nil
	}
	if isFailure, checkErr := opts.checkKeyProbe(route, current.raw, current.report, opts.probeNow()); checkErr != nil {
		slog.WarnContext(logical, "E2EE probe refused", "provider", opts.ProviderName, "reason", checkErr)
		if isFailure {
			current.e2ee = &attestation.E2EETestResult{Err: checkErr}
		} else {
			current.e2ee = &attestation.E2EETestResult{Detail: checkErr.Error()}
		}
		current.e2ee.KeyType = current.raw.E2EEKeyType()
		current.report.FinalizeE2EEProbe(current.e2ee)
		return current, nil
	}
	if opts.prov.UsesNearV4(opts.ModelName) {
		current.modelKey, err = e2ee.ParseNearModelKey(current.raw.SigningKey)
		if err != nil {
			current.e2ee = &attestation.E2EETestResult{Err: err, KeyType: current.raw.E2EEKeyType()}
			current.report.FinalizeE2EEProbe(current.e2ee)
			return current, nil
		}
	}
	return runProbeAttempts(logical, opts, route, current, opts.probeNow, runEvidence)
}

// admitUnpinnedCapturedE2EE verifies key-binding, compatibility custody,
// keyset expiry, and NEAR v4 key parsing for an unpinned provider carrying a
// captured passing E2EE outcome, demoting e2ee_usable to Fail when current
// verification rejects the key.
func admitUnpinnedCapturedE2EE(opts *Options, route *provider.ResolvedRoute, current *verificationOutcome) {
	if current.report == nil || current.raw == nil {
		return
	}
	if opts.CapturedE2EE == nil || !opts.CapturedE2EE.Attempted || opts.CapturedE2EE.Err != nil {
		return
	}
	if err := opts.checkCapturedKeyAdmission(route, current.raw, current.report, opts.probeNow()); err != nil {
		current.e2ee = &attestation.E2EETestResult{
			Attempted: true,
			Err:       err,
			KeyType:   current.raw.E2EEKeyType(),
		}
		current.report.MarkE2EEFailed(err.Error())
	}
}

func (opts *Options) checkCapturedKeyAdmission(route *provider.ResolvedRoute, raw *attestation.RawAttestation, report *attestation.VerificationReport, now time.Time) error {
	if raw.SigningKey == "" {
		return errors.New("E2EE probe needs an attested key")
	}
	policy := attestation.AdmissionPolicy{
		Force:             true,
		RequireE2EE:       true,
		RequireKeyBinding: true,
	}
	switch {
	case opts.usesAuthorization():
		if route == nil {
			return errors.New("missing E2EE probe route")
		}
		if opts.ModelName == "" || raw.Model != opts.ModelName {
			return errors.New("E2EE probe model mismatch")
		}
		policy.ExpectedModel = opts.ModelName
	case opts.prov.E2EETest == provider.E2EETestACIv2:
		if !raw.IsACICompatibility() {
			return errors.New("ACI probe requires compatibility evidence")
		}
	case opts.prov.E2EETest == provider.E2EETestChutes:
		if raw.BackendFormat != attestation.FormatChutes {
			return errors.New("encryption probe requires Chutes evidence")
		}
	default:
		return errors.New("no E2EE probe for this evidence")
	}
	if err := attestation.Admit(report, attestation.AdmissionTime{}, policy, now); err != nil {
		return err
	}
	if opts.prov.UsesNearV4(opts.ModelName) {
		if _, err := e2ee.ParseNearModelKey(raw.SigningKey); err != nil {
			return err
		}
	}
	return nil
}

// checkKeyProbe validates unpinned probe eligibility. It returns isFailure=true
// when verification passed policy enforcement but the key, keyset, or custody
// check actively refused E2EE use, so e2ee_usable records Fail instead of Skip.
func (opts *Options) checkKeyProbe(route *provider.ResolvedRoute, raw *attestation.RawAttestation, report *attestation.VerificationReport, now time.Time) (isFailure bool, err error) {
	switch {
	case opts.usesAuthorization():
		if route == nil {
			return !report.Blocked(), errors.New("missing E2EE probe route")
		}
		return !report.Blocked(), checkKeyOnlyAdmission(opts.ModelName, raw, report, attestation.AdmissionTime{}, now)
	case opts.prov.E2EETest == provider.E2EETestACIv2:
		if !raw.IsACICompatibility() {
			return false, errors.New("ACI probe requires compatibility evidence")
		}
	case opts.prov.E2EETest == provider.E2EETestChutes:
		if raw.BackendFormat != attestation.FormatChutes {
			return false, errors.New("encryption probe requires Chutes evidence")
		}
	default:
		return false, errors.New("no E2EE probe for this evidence")
	}
	return !report.Blocked(), checkProbeKey(raw, report, now)
}

func checkKeyOnlyAdmission(model string, raw *attestation.RawAttestation, report *attestation.VerificationReport, admission attestation.AdmissionTime, now time.Time) error {
	if model == "" || raw.Model != model {
		return errors.New("E2EE probe model mismatch")
	}
	if raw.SigningKey == "" {
		return errors.New("E2EE probe needs an attested key")
	}
	return attestation.Admit(report, admission, attestation.AdmissionPolicy{
		RequireE2EE:       true,
		RequireKeyBinding: true,
		ExpectedModel:     model,
	}, now)
}

func checkProbeKey(raw *attestation.RawAttestation, report *attestation.VerificationReport, now time.Time) error {
	if raw.SigningKey == "" {
		return errors.New("E2EE probe needs an attested key")
	}
	return attestation.Admit(report, attestation.AdmissionTime{}, attestation.AdmissionPolicy{
		RequireE2EE:       true,
		RequireKeyBinding: true,
	}, now)
}

func runProbeAttempts(logical context.Context, opts *Options, route *provider.ResolvedRoute, current verificationOutcome, now func() time.Time, evidence func(context.Context, *Options, *provider.ResolvedRoute) (verificationOutcome, error)) (verificationOutcome, error) {
	var err error
	var client *http.Client
	var identity tlsct.TransportIdentity
	defer func() {
		if client != nil {
			client.CloseIdleConnections()
		}
	}()
	var suite provider.ACISuiteRequirement
	refresh := false
	result, err := tlsct.RunInferenceAttempts(logical, func(attemptCtx context.Context) (verificationOutcome, bool, error) {
		if refresh {
			opts.Nonce = attestation.NewNonce()
			current, err = evidence(attemptCtx, opts, route)
			if err != nil {
				return current, false, err
			}
			if err := validateStandaloneAuthorization(opts, &current); err != nil {
				return current, false, err
			}
		}
		report := current.report
		var adm attestation.AdmissionTime
		if current.admission != nil {
			adm = *current.admission
		}
		policy := attestation.AdmissionPolicy{
			RequireE2EE:        !nearTLSOnly(opts),
			RequireKeyBinding:  !nearTLSOnly(opts) || opts.prov.RoutesByModelKey,
			RequireACISuite:    opts.prov.ACISessions && !nearTLSOnly(opts),
			RequireTLSIdentity: opts.prov.UsesTLSBinding,
		}
		if opts.prov.UsesTLSBinding {
			policy.ExpectedAuthority = route.Authority()
		} else if opts.prov.KeyOnlyAuthorization {
			policy.ExpectedModel = opts.ModelName
		}
		if err := attestation.Admit(report, adm, policy, now()); err != nil {
			return current, false, err
		}
		if opts.prov.ACISessions {
			if err := suite.Check(report); err != nil {
				return current, false, err
			}
		}
		if opts.prov.UsesTLSBinding {
			selected, identityErr := report.TransportIdentity()
			if identityErr != nil {
				return current, false, identityErr
			}
			if client == nil || !identity.Equal(selected) {
				if client != nil {
					client.CloseIdleConnections()
				}
				client, err = tlsct.NewSPKIPinnedProbeClient(logical, 0, selected, tlsct.CTModeForOffline(opts.Offline))
				if err != nil {
					return current, false, err
				}
				identity = selected
			}
		} else if client == nil {
			client = e2eeTestClient(logical)
		}
		var retry bool
		probe, canRetry, probeErr := testStandaloneInference(attemptCtx, opts, *route, current.raw, current.modelKey, current.report, client)
		retry, err = canRetry, probeErr
		if probe != nil {
			current.e2ee = probe.e2ee
			current.tlsInference = probe.tlsInference
		}
		if contextErr := attemptCtx.Err(); contextErr != nil {
			err = contextErr
			if current.e2ee != nil {
				current.e2ee.Err = contextErr
			}
		}
		_, refresh = errors.AsType[*standaloneKeyRejectionError](err)
		if current.e2ee != nil {
			current.e2ee.KeyType = current.raw.E2EEKeyType()
		}
		if current.e2ee != nil && current.e2ee.Err != nil {
			err = current.e2ee.Err
		}
		return current, retry, err
	})
	completeStandaloneInference(opts, &result, err)
	// A failed inference test is represented by the factor report, as in the
	// other standalone verification paths.
	if result.report != nil {
		return result, nil
	}
	return result, err
}

// markBlockedProbe states in aci_receipt_verified that teep sends no probe:
// the probe is an inference request, which a blocked report does not
// authorize.
func markBlockedProbe(report *attestation.VerificationReport) {
	if report != nil && report.Blocked() {
		report.MarkACIReceipt(nil, "no probe: the report blocks inference requests")
	}
}

// unprobedDetail is the e2ee_usable detail for a model that serves an
// endpoint of the given kind, which the chat probe does not cover.
func unprobedDetail(kind string) string {
	return "not probed: the model serves " + kind + "; the verify probe sends a chat completion"
}

// The report defers active key-only probes and canonical probes even
// when the operator disables proxy encryption.
func (opts *Options) deferEncryptionCheck() bool {
	if !opts.prov.UsesTLSBinding {
		return opts.pendingKeyProbe()
	}
	return opts.Provider.E2EE || opts.prov.ACISessions
}

// markUnprobedModel states in the deferred e2ee_usable Skip, and in the
// deferred aci_receipt_verified Skip, why no probe runs, and reports true, for a model that the provider's unprobed-model
// table lists: a model that serves an endpoint the chat probe does not cover.
// Blocked reports and captured outcomes keep their original results.
func markUnprobedModel(opts *Options, report *attestation.VerificationReport) bool {
	if report == nil || report.Blocked() || nearTLSOnly(opts) || opts.CapturedE2EE != nil {
		return false
	}
	kind, ok := opts.prov.UnprobedModels(opts.ModelName)
	if !ok {
		return false
	}
	detail := unprobedDetail(kind)
	slog.Warn("E2EE probe skipped: the model serves an endpoint the chat probe does not cover",
		"provider", opts.ProviderName, "model", opts.ModelName, "detail", detail)
	report.MarkE2EENotProbed(detail)
	// The receipt factor of an ACI/1 report checks the probe's receipt; no
	// probe means no receipt. A report without the factor does not change.
	report.MarkACIReceipt(nil, "no probe: the model serves "+kind+"; the verify probe sends a chat completion")
	return true
}

// completeTLSInference stores the same final outcome in the report and capture,
// including failures before an encrypted response is available.
func completeTLSInference(result *verificationOutcome, err error) {
	if result.report == nil {
		return
	}
	if err != nil {
		if result.e2ee == nil {
			result.e2ee = &attestation.E2EETestResult{}
		}
		result.e2ee.Err = fmt.Errorf("E2EE test failed: %w", err)
		if result.raw != nil {
			result.e2ee.KeyType = result.raw.E2EEKeyType()
		}
		result.report.MarkE2EEFailed(result.e2ee.Err.Error())
	} else if result.e2ee != nil && result.e2ee.Attempted {
		result.report.MarkE2EEUsable(result.e2ee.Detail)
	}
	// BuildReport ran before the probe, so the receipt check of the probe
	// sets aci_receipt_verified here.
	if result.e2ee != nil {
		result.report.MarkACIReceipt(result.e2ee, "")
	}
}

// testStandaloneInference uses the same encryption, headers, framing, and
// rejection recognition as the proxy, while retaining standalone report output.
type standaloneProbe struct {
	e2ee         *attestation.E2EETestResult
	tlsInference *attestation.TLSInferenceResult
}

func probeACIKeysetExpired(opts *Options, raw *attestation.RawAttestation, report *attestation.VerificationReport) bool {
	if report != nil && report.ACI != nil {
		notAfter := report.ACI.KeysetNotAfter
		if notAfter <= 0 && raw != nil {
			notAfter = raw.ACIKeysetNotAfter
		}
		probeReport := &attestation.VerificationReport{
			BackendFormat: attestation.FormatACI1,
			ACI:           &attestation.ACIReportState{KeysetNotAfter: notAfter},
		}
		return probeReport.ACIKeysetExpired(opts.currentTime())
	}
	if raw == nil || raw.BackendFormat != attestation.FormatACI1 || !raw.ACICanonicalReport {
		return false
	}
	probeReport := &attestation.VerificationReport{
		BackendFormat: raw.BackendFormat,
		ACI:           &attestation.ACIReportState{KeysetNotAfter: raw.ACIKeysetNotAfter},
	}
	return probeReport.ACIKeysetExpired(opts.currentTime())
}

func testStandaloneInference(ctx context.Context, opts *Options, route provider.ResolvedRoute, raw *attestation.RawAttestation, modelKey e2ee.NearModelKey, report *attestation.VerificationReport, client *http.Client) (*standaloneProbe, bool, error) {
	if !opts.prov.UsesTLSBinding && route.Authority() != opts.prov.StaticRoute.Authority() {
		return nil, false, errors.New("key-only probe requires the configured authority")
	}
	prov := *opts.prov
	prov.E2EE = !nearTLSOnly(opts)
	request := map[string]any{"model": opts.ModelName, "messages": []map[string]string{{"role": "user", "content": "Say hello"}}, "stream": true}
	if prov.ACISessions || prov.E2EETest == provider.E2EETestACIv2 {
		// max_tokens bounds the run time of a reasoning model and the cost of
		// the probe to the provider.
		request["max_tokens"] = aciv2ProbeMaxTokens
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, false, err
	}
	input := &provider.InferenceInput{Model: opts.ModelName, Body: body, SigningKey: raw.SigningKey, BackendFormat: raw.BackendFormat, ModelKey: modelKey, Path: prov.ChatPath, ContentType: "application/json", Stream: true, Endpoint: e2ee.EndpointChat}
	if raw.BackendFormat == attestation.FormatChutes {
		input.ChutesMaterial = &provider.E2EEMaterial{
			ChuteID:    raw.ChuteID,
			InstanceID: raw.InstanceID,
			E2ENonce:   raw.E2ENonce,
		}
	}
	if prov.ACISessions {
		if report == nil {
			return nil, false, errors.New("missing canonical ACI authorization")
		}
		if err := report.ValidateACISuite(); err != nil {
			return nil, false, err
		}
		input.ACIV2Permitted = report.ACI.V2Permitted
		input.ACIV21Key, input.ACIV21KeyID = report.ACI.V21Key, report.ACI.V21KeyID
		for _, session := range report.ACI.PinnedSessions {
			input.ACISessionIDs = append(input.ACISessionIDs, session.ID)
		}
	}
	phase := &tlsct.InferenceAttempt{}
	req, encrypted, err := provider.PrepareInference(phase.Context(ctx), &prov, route, input)
	if err != nil {
		return nil, false, err
	}
	defer encrypted.Zero()
	if opts.capture != nil {
		// The recording wraps the selected transport without changing TLS checks.
		recorded := *client
		recorded.Transport = opts.capture.recordE2EE(client.Transport)
		client = &recorded
	}
	if probeACIKeysetExpired(opts, raw, report) {
		return nil, false, errors.New("ACI workload keyset expired before probe dispatch")
	}
	resp, err := tlsct.DoWithoutRedirects(client, req)
	if err != nil {
		return nil, prov.AllowAuthorizedRetry && phase.RetryConnectionFailure(ctx, err), err
	}
	defer func() {
		if ctx.Err() == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		}
		resp.Body.Close()
	}()
	if tlsct.IsRedirectStatus(resp.StatusCode) {
		return nil, false, fmt.Errorf("upstream returned HTTP %d redirect", resp.StatusCode)
	}
	rejected, err := standaloneKeyRejection(resp, opts, prov.E2EE)
	if err != nil {
		return nil, false, err
	}
	if rejected {
		return nil, prov.AllowAuthorizedRetry && prov.E2EE, &standaloneKeyRejectionError{sessions: prov.ACISessions}
	}
	if resp.StatusCode != http.StatusOK {
		if !prov.UsesTLSBinding {
			return nil, false, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil, false, standaloneInferenceError(resp, encrypted.EHBP, opts.Provider.APIKey)
	}
	if !prov.E2EE {
		if err := verifyTLSOnlyStream(resp); err != nil {
			return nil, false, err
		}
		return &standaloneProbe{tlsInference: &attestation.TLSInferenceResult{Attempted: true, Detail: "TLS-only streaming chat probe succeeded; no E2EE test performed"}}, false, nil
	}
	if v := encrypted.NearV4; v != nil {
		check := &attestation.E2EETestResult{Attempted: true, Err: v.VerifyStream(resp.Body)}
		if check.Err == nil {
			check.Detail = "NEAR v4 verified the sealed chat stream"
		}
		return &standaloneProbe{e2ee: check}, false, nil
	}
	if encrypted.EHBP != nil {
		return &standaloneProbe{e2ee: verifyEHBPStreamResponse(resp, encrypted.EHBP)}, false, nil
	}
	if encrypted.Chutes != nil {
		return &standaloneProbe{e2ee: verifyChutesProbe(resp, encrypted.Chutes.Session, opts.Provider.APIKey, opts.log())}, false, nil
	}
	if v2, ok := encrypted.Session.(*e2ee.ACIv2Session); ok {
		if prov.ACISessions {
			pr := &probeReceipt{client: client, route: route, pinned: report.ACI.PinnedSessions, requestHash: provider.ReceiptRequestHash(&encrypted), forwardedHash: encrypted.ACIForwardedHash}
			return &standaloneProbe{e2ee: verifyPhalaProbe(ctx, opts, raw, resp, v2, pr)}, false, nil
		}
		return &standaloneProbe{e2ee: verifyACIv2StreamResponse(resp, v2, raw)}, false, nil
	}
	return &standaloneProbe{e2ee: verifyE2EEStreamResponse(resp, encrypted.Session, opts.ProviderName, opts.log())}, false, nil
}

func standaloneInferenceError(resp *http.Response, session *e2ee.EHBPSession, apiKey string) error {
	var body io.Reader = resp.Body
	if session != nil && e2ee.RequiresEHBPDecryption(resp) {
		plain, err := session.DecryptResponse(body, resp.Header)
		if err != nil {
			return err
		}
		defer plain.Close()
		body = plain
	}
	const maxStandaloneErrorBody = 64 << 10
	data, err := io.ReadAll(io.LimitReader(body, maxStandaloneErrorBody+1))
	if err != nil {
		return err
	}
	if len(data) > maxStandaloneErrorBody {
		return fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
	}
	// The probe request is teep's own text, so the provider's message can
	// name the cause (an account permission, a rate limit) in the report.
	// UpstreamErrorMessage redacts any echoed API key before and after
	// sanitization and before applying the 200-rune bound.
	var redacted string
	if apiKey != "" {
		redacted = config.RedactKey(apiKey)
	}
	if message := provider.UpstreamErrorMessage(data, apiKey, redacted); message != "" {
		return fmt.Errorf("upstream returned HTTP %d: %s", resp.StatusCode, message)
	}
	return fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
}

// standaloneKeyRejectionError is a refusal that ends the authorization and
// makes the probe verify again. For Phala Cloud it is session_not_accepted:
// the gateway refused the pinned attested sessions, not a key.
type standaloneKeyRejectionError struct {
	sessions bool
}

func (e *standaloneKeyRejectionError) Error() string {
	if e.sessions {
		return "upstream refused the pinned attested sessions (session_not_accepted)"
	}
	return "upstream rejected attested encryption key"
}

func standaloneKeyRejection(resp *http.Response, opts *Options, encrypted bool) (bool, error) {
	if !encrypted && (!opts.prov.RoutesByModelKey || resp.StatusCode != http.StatusMisdirectedRequest) {
		return false, nil
	}
	return provider.InferenceRejection(resp, opts.prov, opts.prov.ChatPath, opts.ModelName)
}

// Captured inference success cannot authorize a key that current verification rejects.
func validateStandaloneAuthorization(opts *Options, result *verificationOutcome) error {
	if result.report == nil || result.raw == nil {
		return errors.New("standalone verification has no attestation result")
	}
	if err := attestation.Admit(result.report, attestation.AdmissionTime{}, attestation.AdmissionPolicy{
		Force:             true,
		RequireKeyBinding: !nearTLSOnly(opts) || opts.prov.RoutesByModelKey,
	}, time.Time{}); err != nil {
		return err
	}
	if opts.prov.AuthorizationKey == provider.AuthorizationKeyNearModel && (opts.prov.RoutesByModelKey || opts.Provider.E2EE) {
		var err error
		result.modelKey, err = e2ee.ParseNearModelKey(result.raw.SigningKey)
		return err
	}
	return nil
}

func admitStandaloneAuthorization(opts *Options, result *verificationOutcome) bool {
	if err := validateStandaloneAuthorization(opts, result); err != nil {
		completeStandaloneInference(opts, result, err)
		return false
	}
	return true
}

func completeStandaloneInference(opts *Options, result *verificationOutcome, err error) {
	if nearTLSOnly(opts) {
		completeTLSOnlyInference(result, err)
		return
	}
	if !opts.prov.UsesTLSBinding {
		if err != nil {
			if result.e2ee == nil {
				result.e2ee = &attestation.E2EETestResult{Attempted: true}
			}
			if result.e2ee.Err == nil {
				result.e2ee.Err = err
			}
		}
		if result.e2ee != nil && result.raw != nil && result.e2ee.KeyType == "" {
			result.e2ee.KeyType = result.raw.E2EEKeyType()
		}
		if result.report != nil {
			result.report.FinalizeE2EEProbe(result.e2ee)
		}
		return
	}
	completeTLSInference(result, err)
}
