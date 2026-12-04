package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/trustedrouter"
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
			origin, repo := opts.Provider.BaseURL, tinfoil.RouterRepo
			switch opts.ProviderName {
			case "nearcloud":
				origin, repo = "https://"+nearcloud.GatewayHost(), ""
			case "phalacloud":
				// The base URL host serves the canonical report and the
				// inference requests; the keyset lists its TLS key.
				origin, repo = opts.Provider.BaseURL, ""
			case "trustedrouter":
				origin, repo = opts.Provider.BaseURL, ""
			}
			*route, err = provider.NewResolvedRoute(origin, repo)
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
	if opts.ProviderName != "tinfoil_v3_cloud" && opts.ProviderName != "nearcloud" && opts.ProviderName != "phalacloud" && opts.ProviderName != "trustedrouter" {
		return nil, errors.New("dynamic provider has no route attester")
	}
	return attester, nil
}

func runTLSVerification(ctx context.Context, opts *Options, route *provider.ResolvedRoute) (verificationOutcome, error) {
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
	if err == nil && !admitStandaloneAuthorization(opts, &current) {
		return current, nil
	}

	if err == nil {
		markBlockedProbe(current.report)
		if markUnprobedModel(opts, current.report) {
			return current, nil
		}
	}
	if err != nil || opts.Offline || opts.replay || opts.CapturedE2EE != nil || opts.Provider.APIKey == "" || current.report.Blocked() {
		return current, err
	}
	var client *http.Client
	var identity tlsct.TransportIdentity
	defer func() {
		if client != nil {
			client.CloseIdleConnections()
		}
	}()
	refresh := false
	result, err := tlsct.RunInferenceAttempts(logical, func(attemptCtx context.Context) (verificationOutcome, bool, error) {
		if refresh {
			opts.Nonce = attestation.NewNonce()
			current, err = runEvidence(attemptCtx, opts, route)
			if err != nil {
				return current, false, err
			}
			if err := validateStandaloneAuthorization(opts, &current); err != nil {
				return current, false, err
			}
		}
		report := current.report
		if report.Blocked() {
			return current, false, errors.New("attestation does not authorize the configured inference mode")
		}
		selected, identityErr := report.TransportIdentity()
		if identityErr != nil || selected.Authority() != route.Authority() {
			return current, false, errors.New("attested identity does not match resolved route")
		}
		if client == nil || !identity.Equal(selected) {
			if client != nil {
				client.CloseIdleConnections()
			}
			client, err = tlsct.NewSPKIPinnedHTTPClientWithTransport(0, tlsct.NewPooledTransport(), selected, !opts.Offline)
			if err != nil {
				return current, false, err
			}
			identity = selected
		}
		var retry bool
		probe, canRetry, probeErr := testStandaloneInference(attemptCtx, opts, *route, current.raw, current.modelKey, current.report.ACIPinnedSessions, client)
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

// markUnprobedModel states in the deferred e2ee_usable Skip, and in the
// deferred aci_receipt_verified Skip, why no probe runs, and reports true, for a model that the provider's unprobed-model
// table lists: a model that serves an endpoint the chat probe does not cover.
// A blocked report keeps its result: no probe runs for it either way. With
// E2EE off, and in a replay with a captured probe outcome, the path does not
// change.
func markUnprobedModel(opts *Options, report *attestation.VerificationReport) bool {
	if report == nil || report.Blocked() || !opts.Provider.E2EE || opts.CapturedE2EE != nil {
		return false
	}
	kindOf := unprobedModels(opts.ProviderName)
	if kindOf == nil {
		return false
	}
	kind, ok := kindOf(opts.ModelName)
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

func testStandaloneInference(ctx context.Context, opts *Options, route provider.ResolvedRoute, raw *attestation.RawAttestation, modelKey e2ee.NearModelKey, pinned []attestation.ACIPinnedSession, client *http.Client) (*standaloneProbe, bool, error) {
	prov := &provider.Provider{Name: opts.ProviderName, E2EE: !nearTLSOnly(opts)}
	switch opts.ProviderName {
	case "nearcloud":
		prov.Encryptor, prov.Preparer = neardirect.NewE2EE(), nearcloud.NewPreparer(opts.Provider.APIKey)
	case "neardirect":
		prov.Encryptor, prov.Preparer = neardirect.NewE2EE(), neardirect.NewPreparer(opts.Provider.APIKey)
	case "tinfoil_v3_cloud", "tinfoil_v3_direct":
		prov.Encryptor, prov.Preparer = tinfoil.NewE2EE(), tinfoil.NewPreparer(opts.Provider.APIKey)
	case "phalacloud":
		prov.Encryptor, prov.Preparer = aci.NewE2EE(), phalacloud.NewPreparer(opts.Provider.APIKey)
	case "trustedrouter":
		prov.Preparer = trustedrouter.NewPreparer(opts.Provider.APIKey)
	default:
		return nil, false, errors.New("unsupported TLS-binding inference provider")
	}
	request := map[string]any{"model": opts.ModelName, "messages": []map[string]string{{"role": "user", "content": "Say hello"}}, "stream": true}
	if opts.ProviderName == "phalacloud" {
		// As in testE2EEACIv2: max_tokens bounds the run time of a reasoning
		// model and the cost of the probe to the provider.
		request["max_tokens"] = aciv2ProbeMaxTokens
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, false, err
	}
	sessionIDs := make([]string, 0, len(pinned))
	for _, s := range pinned {
		sessionIDs = append(sessionIDs, s.ID)
	}
	phase := &tlsct.InferenceAttempt{}
	req, encrypted, err := provider.PrepareInference(phase.Context(ctx), prov, route, &provider.InferenceInput{Body: body, SigningKey: raw.SigningKey, BackendFormat: raw.BackendFormat, ACISessionIDs: sessionIDs, ModelKey: modelKey, Path: "/v1/chat/completions", ContentType: "application/json", Stream: true, Endpoint: e2ee.EndpointChat})
	if err != nil {
		return nil, false, err
	}
	defer e2ee.ZeroSessions(encrypted.Session, encrypted.Chutes, encrypted.EHBP)
	if opts.capture != nil {
		// Record the exchange around the pinned transport, which still
		// checks the attested SPKI before it sends the request.
		recorded := *client
		recorded.Transport = opts.capture.recordE2EE(client.Transport)
		client = &recorded
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, phase.RetryConnectionFailure(ctx, err), err
	}
	defer func() { resp.Body.Close() }()
	rejected, err := standaloneKeyRejection(resp, opts, prov.E2EE)
	if err != nil {
		return nil, false, err
	}
	if rejected {
		return nil, prov.E2EE, &standaloneKeyRejectionError{sessions: opts.ProviderName == "phalacloud"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, standaloneInferenceError(resp, encrypted.EHBP, opts.Provider.APIKey)
	}
	if !prov.E2EE {
		if err := verifyTLSOnlyStream(resp); err != nil {
			return nil, false, err
		}
		return &standaloneProbe{tlsInference: &attestation.TLSInferenceResult{Attempted: true, Detail: "TLS-only streaming chat probe succeeded; no E2EE test performed"}}, false, nil
	}
	if encrypted.EHBP != nil {
		return &standaloneProbe{e2ee: verifyEHBPStreamResponse(resp, encrypted.EHBP)}, false, nil
	}
	if v2, ok := encrypted.Session.(*e2ee.ACIv2Session); ok && opts.ProviderName == "phalacloud" {
		pr := &probeReceipt{client: client, route: route, pinned: pinned, requestHash: provider.ReceiptRequestHash(encrypted)}
		return &standaloneProbe{e2ee: verifyPhalaProbe(ctx, opts, raw, resp, v2, pr)}, false, nil
	}
	return &standaloneProbe{e2ee: verifyE2EEStreamResponse(resp, encrypted.Session, opts.ProviderName, slog.Default())}, false, nil
}

func standaloneInferenceError(resp *http.Response, session *e2ee.EHBPSession, apiKey string) error {
	var body io.Reader = resp.Body
	if nonce := resp.Header.Get("Ehbp-Response-Nonce"); session != nil && len(resp.Header.Values("Ehbp-Response-Nonce")) != 0 {
		plain, err := session.DecryptResponse(body, nonce)
		if err != nil {
			return err
		}
		defer plain.Close()
		body = plain
	}
	data, err := io.ReadAll(io.LimitReader(body, 64<<10))
	if err != nil {
		return err
	}
	// The probe request is teep's own text, so the provider's message can
	// name the cause (an account permission, a rate limit) in the report. A
	// provider that quotes the API key in its error gets it redacted.
	if message := provider.UpstreamErrorMessage(data); message != "" {
		if apiKey != "" {
			message = strings.ReplaceAll(message, apiKey, config.RedactKey(apiKey))
		}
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
	if !encrypted && (opts.ProviderName != "nearcloud" || resp.StatusCode != http.StatusMisdirectedRequest) {
		return false, nil
	}
	return provider.KeyRejection(resp, opts.ProviderName, "/v1/chat/completions")
}

// Captured inference success cannot authorize a key that current verification rejects.
func validateStandaloneAuthorization(opts *Options, result *verificationOutcome) error {
	if result.report == nil || result.raw == nil {
		return errors.New("standalone verification has no attestation result")
	}
	if opts.ProviderName == "trustedrouter" {
		if opts.Provider.E2EE {
			return errors.New("trustedrouter does not support E2EE; set e2ee = false")
		}
		if !reportFactorPassed(result.report, attestation.FactorGWReportData) {
			return errors.New("attestation does not authenticate the gateway TLS certificate")
		}
		return nil
	}
	if (!nearTLSOnly(opts) || opts.ProviderName == "nearcloud") && !result.report.ReportDataBindingPassed() {
		return errors.New("attestation does not authenticate the model key")
	}
	if opts.ProviderName == "nearcloud" || (opts.ProviderName == "neardirect" && opts.Provider.E2EE) {
		var err error
		result.modelKey, err = e2ee.ParseNearModelKey(result.raw.SigningKey)
		return err
	}
	return nil
}

func reportFactorPassed(report *attestation.VerificationReport, name string) bool {
	if report == nil {
		return false
	}
	for _, f := range report.Factors {
		if f.Name == name {
			return f.Status == attestation.Pass
		}
	}
	return false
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
	} else {
		completeTLSInference(result, err)
	}
}
