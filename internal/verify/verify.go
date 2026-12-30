package verify

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/defaults"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/registry"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/tlsct"
)

// Options holds all parameters for Run.
type Options struct {
	Config                   *config.Config
	Provider                 *config.Provider
	ProviderName             string
	ModelName                string
	CaptureDir               string
	Offline                  bool
	Client                   *http.Client        // nil = use default
	AttestationClientFactory func() *http.Client // creates an independent NearDirect fetch pool
	MetadataClient           *http.Client        // nil = use a separately owned metadata pool
	Nonce                    attestation.Nonce   // zero = generate new
	CapturedTLSInference     *attestation.TLSInferenceResult
	CapturedE2EE             *attestation.E2EETestResult // nil = run live test
	NVIDIAVerifier           *attestation.NVIDIAVerifier // nil = use default
	// VerificationTime is the time used for cryptographic validity checks
	// during replay. Zero means use the verifier's live wall clock. It must
	// not affect context deadlines, HTTP timeouts, cache TTLs, or timing logs.
	VerificationTime time.Time
	// Logger receives verification diagnostics when non-nil; nil uses slog.Default().
	Logger *slog.Logger

	capture     *verificationCapture
	nearConfig  *capture.NearConfig
	nearRoute   *capture.NearRoute
	replayRoute provider.ResolvedRoute
	replay      bool
	now         func() time.Time
	// prov is the provider as teep serve constructs it. Run sets it; the
	// verification reads its fields in place of the provider name. Its
	// Attester never attests and starts no route resolution:
	// initializeClients only asks which clients it accepts, and each
	// evidence attempt constructs and stops its own attester (runEvidence).
	prov *provider.Provider
}

func (o *Options) currentTime() time.Time {
	if o != nil && o.now != nil {
		return o.now()
	}
	if o != nil && !o.VerificationTime.IsZero() {
		return o.VerificationTime
	}
	return time.Now()
}

func (o *Options) log() *slog.Logger {
	if o != nil && o.Logger != nil {
		return o.Logger
	}
	return slog.Default()
}

// newProvider constructs the provider with registry.New, as teep serve does,
// with the measurement policies merged from the configuration.
func (o *Options) newProvider() (*provider.Provider, error) {
	if o.Provider == nil || o.Provider.Name != o.ProviderName {
		return nil, fmt.Errorf("provider %q: configuration does not name the provider", o.ProviderName)
	}
	if o.Config == nil {
		return nil, fmt.Errorf("provider %q: no configuration for the measurement policies", o.ProviderName)
	}
	mDefaults, gwDefaults := defaults.MeasurementDefaults(o.ProviderName)
	policy := config.MergedMeasurementPolicy(o.ProviderName, o.Config, mDefaults)
	gatewayPolicy := config.MergedGatewayMeasurementPolicy(o.ProviderName, o.Config, gwDefaults)
	p, err := registry.New(o.Provider, o.Offline, policy, gatewayPolicy)
	if err != nil {
		return nil, fmt.Errorf("provider %q: %w", o.ProviderName, err)
	}
	return p, nil
}

// CfgLoader loads config and provider for the named provider.
type CfgLoader func(providerName string) (*config.Config, *config.Provider, error)

// Run loads the attester, fetches attestation, verifies TDX/NVIDIA/PoC,
// runs E2EE test, builds and returns the report.
//
// When opts.CaptureDir is non-empty, route discovery and the final attestation
// attempt are recorded and saved there. The E2EE self-test uses its own
// transport and is not captured. When opts.Client is non-nil, it replaces the default attestation
// client (used for replay). When opts.Nonce is non-zero, it replaces the
// generated nonce.
func Run(ctx context.Context, opts *Options) (report *attestation.VerificationReport, retErr error) {
	local := *opts
	if opts.CapturedE2EE != nil {
		value := *opts.CapturedE2EE
		local.CapturedE2EE = &value
	}
	if opts.CapturedTLSInference != nil {
		value := *opts.CapturedTLSInference
		local.CapturedTLSInference = &value
	}
	var err error
	if local.prov, err = local.newProvider(); err != nil {
		return nil, err
	}
	if local.prov.AuthorizationKey == provider.AuthorizationKeyNearModel {
		local.nearConfig, err = nearCaptureConfig(local.prov, local.Provider)
		if err != nil {
			return nil, err
		}
	}
	defer local.initializeClients()()
	if nonceIsZero(local.Nonce) {
		local.Nonce = attestation.NewNonce()
	}
	var result verificationOutcome
	if local.CaptureDir != "" {
		local.capture = &verificationCapture{
			attestation:          local.Client.Transport,
			attestationDiscovery: capture.WrapRecording(local.Client.Transport),
		}
		if local.MetadataClient != nil {
			local.capture.discovery = capture.WrapRecording(local.MetadataClient.Transport)
			metadata := *local.MetadataClient
			metadata.Transport = local.capture.discovery
			local.MetadataClient = &metadata
		}
		client := *local.Client
		client.Transport = local.capture.attestationDiscovery
		local.Client = &client
		defer func() {
			local.CapturedTLSInference = result.tlsInference
			retErr = saveCapture(ctx, &local, local.capture.entries(), local.Nonce, result.e2ee, report, retErr)
		}()
	}
	route := local.replayRoute
	if local.prov.UsesTLSBinding {
		result, retErr = runTLSVerification(ctx, &local, &route)
	} else {
		result, retErr = runEvidence(ctx, &local, &route)
	}
	return result.report, retErr
}

type verificationOutcome struct {
	modelKey     e2ee.NearModelKey
	report       *attestation.VerificationReport
	raw          *attestation.RawAttestation
	e2ee         *attestation.E2EETestResult
	tlsInference *attestation.TLSInferenceResult
}

func runEvidence(ctx context.Context, opts *Options, route *provider.ResolvedRoute) (out verificationOutcome, retErr error) {
	var report *attestation.VerificationReport

	// Each attempt constructs a new attester: an attester stops its route
	// resolution when the attempt ends.
	attempt, err := opts.newProvider()
	if err != nil {
		return verificationOutcome{}, fmt.Errorf("attester init: %w", err)
	}
	attester := attempt.Attester

	if stopper, ok := attester.(interface{ StopResolution() }); ok {
		defer stopper.StopResolution()
	}

	client := opts.Client

	nonce := opts.Nonce

	var e2eeResult *attestation.E2EETestResult

	// Build per-call verifiers so concurrent Run calls don't race on a global.
	verifier := attestation.NewTDXVerifier(opts.Offline, attestation.NewCollateralGetter(client), opts.VerificationTime)
	sevGetter := attestation.NewSEVCertGetter(client)
	if opts.prov.SEVCertsFromProvider {
		sevGetter = tinfoil.NewSEVCertGetter(client)
	}
	sevVerifier := attestation.NewSEVVerifier(opts.Offline, sevGetter)

	if err := configureAttestationClient(ctx, attester, opts, client); err != nil {
		return verificationOutcome{}, err
	}
	if setter, ok := attester.(interface{ SetMetadataClient(*http.Client) }); ok {
		setter.SetMetadataClient(opts.MetadataClient)
	}

	if opts.prov.UsesTLSBinding {
		attester, err = standaloneAttesterForRoute(ctx, opts, attester, route)
		if err != nil {
			return verificationOutcome{}, err
		}
	}

	if opts.capture != nil {
		opts.capture.beginEvidence(client)
	}

	slog.Debug("nonce generated", "provider", opts.ProviderName, "model", opts.ModelName, "nonce", nonce.Hex()[:16]+"...")

	raw, err := fetchAttestation(ctx, attester, opts.ProviderName, opts.ModelName, nonce)
	if err != nil {
		return verificationOutcome{}, fmt.Errorf("fetch attestation: %w", err)
	}

	ev := evidenceVerifier{opts: opts, nonce: nonce, client: client, tdx: verifier, sev: sevVerifier,
		supplyChain: attestation.NewSupplyChainMemo(), composeSources: attestation.NewComposeSources(client, opts.Offline),
		gatewaySources: attestation.NewGatewaySources(ctx.Done(), client, opts.Offline)}
	report, nrasResult := ev.report(ctx, raw, func() *attestation.E2EETestResult {
		e2eeResult = evidenceE2EEOutcome(ctx, opts, raw)
		if e2eeResult != nil && e2eeResult.KeyType == "" {
			e2eeResult.KeyType = raw.E2EEKeyType()
		}
		return e2eeResult
	})
	admission := attestation.NVIDIAAdmission(nrasResult)
	report, admission, err = ev.mergeReplicas(ctx, raw, report, admission, e2eeResult)
	if err != nil {
		return verificationOutcome{}, err
	}

	if opts.prov.UsesTLSBinding && !report.Blocked() {
		admissionNow := opts.VerificationTime
		if admissionNow.IsZero() {
			admissionNow = time.Now()
		}
		if err := admission.Check(admissionNow); err != nil {
			slog.WarnContext(ctx, "attestation admission failed", "provider", opts.ProviderName, "model", opts.ModelName, "err", err)
			return verificationOutcome{}, err
		}
	}
	return verificationOutcome{report: report, raw: raw, e2ee: e2eeResult}, nil
}

// evidenceVerifier verifies the evidence of the instances of one model. The
// instances share the gateway evidence and the image digests, so the gateway
// checks run once and each digest is looked up once.
type evidenceVerifier struct {
	opts           *Options
	nonce          attestation.Nonce
	client         *http.Client
	tdx            attestation.TDXVerifier
	sev            attestation.SEVVerifier
	gateway        attestation.GatewayMemo
	supplyChain    *attestation.SupplyChainMemo
	composeSources *attestation.ComposeSources
	// gatewaySources applies the gateway compose rule.
	gatewaySources *attestation.GatewaySources
}

// mergeReplicas verifies every other instance of the model in raw and merges
// each report into report, so that a factor passes only if it passes for
// every instance. The instances share the signing key, so the E2EE result of
// the first instance applies to each.
func (ev *evidenceVerifier) mergeReplicas(ctx context.Context, raw *attestation.RawAttestation, report *attestation.VerificationReport,
	admission attestation.AdmissionTime, e2eeResult *attestation.E2EETestResult,
) (*attestation.VerificationReport, attestation.AdmissionTime, error) {
	if len(raw.Replicas) == 0 {
		return report, admission, nil
	}
	report.LabelInstance(raw.ModelInstanceID)
	ids := []string{raw.ModelInstanceID}
	for _, replica := range raw.Replicas {
		other, nrasResult := ev.report(ctx, replica, func() *attestation.E2EETestResult { return e2eeResult })
		if err := report.MergeReplica(replica.ModelInstanceID, other); err != nil {
			return nil, attestation.AdmissionTime{}, fmt.Errorf("instance reports differ: %w", err)
		}
		admission = admission.Intersect(attestation.NVIDIAAdmission(nrasResult))
		ids = append(ids, replica.ModelInstanceID)
	}
	report.SetInstances(ids)
	return report, admission, nil
}

// report verifies the evidence of one instance and builds its report. It
// calls e2eeProbe for the E2EE result after the supply chain checks, so the
// probe request follows the supply chain requests in a capture.
func (ev *evidenceVerifier) report(ctx context.Context, raw *attestation.RawAttestation,
	e2eeProbe func() *attestation.E2EETestResult,
) (*attestation.VerificationReport, *attestation.NvidiaVerifyResult) {
	prov := ev.opts.prov
	tdxResult := verifyTDX(ctx, raw, ev.nonce, prov.ReportDataVerifier, ev.tdx)
	sevResult := verifySEV(ctx, raw, ev.nonce, prov.ReportDataVerifier, ev.sev)
	gatewaySEVResult := verifyGatewaySEV(ctx, raw, ev.nonce, prov.ReportDataVerifier, ev.sev)
	nv := ev.opts.NVIDIAVerifier
	if nv == nil {
		nv = attestation.DefaultNVIDIAVerifier()
	}
	nvidiaResult, nrasResult := verifyNVIDIA(ctx, raw, ev.nonce, ev.client, ev.opts.Offline, nv, nrasJWTParserOptions(ev.opts.VerificationTime)...)
	pocResult := checkPoC(ctx, raw.IntelQuote, ev.client, ev.opts.Offline, ev.opts.VerificationTime)

	// Model compose evidence (requires a parsed TDX quote).
	var composeResult *attestation.ComposeBindingResult
	var modelCD attestation.ComposeDigests
	if raw.AppCompose != "" && tdxResult != nil && tdxResult.ParseErr == nil {
		composeResult = &attestation.ComposeBindingResult{Checked: true}
		composeResult.Err = attestation.VerifyComposeBinding(raw.AppCompose, tdxResult.MRConfigID)
		if composeResult.Err == nil {
			slog.Info("compose binding verified", "mr_config_id", hex.EncodeToString(tdxResult.MRConfigID[:min(33, len(tdxResult.MRConfigID))]))
			modelCD = attestation.ExtractComposeDigests(raw.AppCompose)
		} else {
			slog.Warn("compose binding failed", "err", composeResult.Err)
		}
	}

	// Gateway verification for providers that populate GatewayIntelQuote.
	gw := ev.gateway.Get(raw, func() attestation.GatewayResults {
		var g attestation.GatewayResults
		g.TDX, g.Compose, g.PoC = verifyGatewayTDX(ctx, raw, ev.nonce, ev.client, ev.opts.Offline, ev.tdx,
			prov.GatewayReportDataVerifier, ev.opts.VerificationTime)
		return g
	})
	gatewayTDX, gatewayCompose, gatewayPoCResult := gw.TDX, gw.Compose, gw.PoC
	var gatewayCD attestation.ComposeDigests
	if gatewayCompose != nil && gatewayCompose.Err == nil {
		gatewayCD = attestation.ExtractComposeDigests(raw.GatewayAppCompose)
	}

	inventory := attestation.ComposeComponents(&modelCD, &gatewayCD, prov.SupplyChainPolicy)
	// registry.New validated the policy.
	scPolicy := prov.SupplyChainPolicy
	sigstoreResults, rekorResults := inventory.LookUp(func(batch attestation.ImageBatch) ([]attestation.SigstoreResult, []attestation.RekorProvenance) {
		return checkSigstore(ctx, batch.Digests, batch.Repositories, batch.Gateways, scPolicy, ev.client, ev.opts.Offline, ev.supplyChain)
	})

	e2eeResult := e2eeProbe()

	mergedPolicy, mergedGWPolicy := prov.MeasurementPolicy, prov.GatewayMeasurementPolicy
	gatewaySource := ev.gatewaySources.Check(ctx, raw.GatewayAppCompose, gatewayTDX, gatewayCompose, mergedGWPolicy)

	scSEV := attestation.SupplyChainSEVResult(sevResult, gatewaySEVResult)
	tinfoilSC := verifyTinfoilSupplyChain(ctx, raw, tdxResult, scSEV, prov.RouterEvidence, ev.opts.ModelName, mergedPolicy, ev.opts.Offline, ev.client, sigstoreVerifierFor(ev.opts))
	aciSessions := auditACISessions(ctx, prov, raw, phalacloud.SessionAuditor{TDX: ev.tdx, Offline: ev.opts.Offline})

	report := attestation.BuildReport(&attestation.ReportInput{
		Provider:                  ev.opts.ProviderName,
		Model:                     ev.opts.ModelName,
		Raw:                       raw,
		Nonce:                     ev.nonce,
		AllowFail:                 config.MergedAllowFail(ev.opts.ProviderName, raw.BackendFormat, ev.opts.Config, ev.opts.Offline),
		Policy:                    mergedPolicy,
		GatewayPolicy:             mergedGWPolicy,
		SupplyChainPolicy:         scPolicy,
		TDX:                       tdxResult,
		SEV:                       sevResult,
		Nvidia:                    nvidiaResult,
		NvidiaNRAS:                nrasResult,
		PoC:                       pocResult,
		Compose:                   composeResult,
		ComposeManager:            attestation.VerifyComposeManager(ctx, raw, tdxResult, ev.nonce, ev.tdx, ev.composeSources),
		ImageRepos:                modelCD.Repos,
		GatewayImageRepos:         gatewayCD.Repos,
		Inventory:                 inventory,
		Sigstore:                  sigstoreResults,
		Rekor:                     rekorResults,
		GatewayTDX:                gatewayTDX,
		GatewaySEV:                gatewaySEVResult,
		GatewayPoC:                gatewayPoCResult,
		GatewayNonceHex:           raw.GatewayNonceHex,
		GatewayNonce:              ev.nonce,
		GatewayCompose:            gatewayCompose,
		GatewaySource:             gatewaySource,
		GatewayEventLog:           raw.GatewayEventLog,
		TinfoilSC:                 tinfoilSC,
		ACIKeyset:                 aci.VerifyKeyset(raw, ev.opts.VerificationTime, aci.GatewayPins()),
		ACISessions:               aciSessions,
		E2EETest:                  e2eeResult,
		E2EEConfigured:            prov.UsesTLSBinding && ev.opts.Provider.E2EE,
		Inapplicable:              prov.Inapplicable,
		ProviderUsesTLSBinding:    prov.UsesTLSBinding,
		RequireGatewayAttestation: prov.RequiresGatewayAttestation,
		E2EEKeyBoundByGateway:     prov.GatewayBindsE2EEKey(raw.BackendFormat),
	})

	return report, nrasResult
}

// auditACISessions audits the attested sessions of a canonical ACI/1 report
// of a provider with ACI/1 sessions. It returns nil for every other provider
// and format.
func auditACISessions(ctx context.Context, prov *provider.Provider, raw *attestation.RawAttestation, auditor phalacloud.SessionAuditor) *attestation.ACISessionResult {
	if !prov.ACISessions || !raw.ACICanonicalReport {
		return nil
	}
	return phalacloud.AuditSessions(ctx, auditor, raw)
}

// ReplayResult is the result of a verification that Replay ran on a capture.
type ReplayResult struct {
	// Report is nil when the verification ended with an error.
	Report *attestation.VerificationReport
	// Text is the formatted report, or the error text that a capture of the
	// same outcome stores in place of a report.
	Text string
	// CapturedAt is the time of the capture, and VerificationTime the time
	// that the replay uses for the validity checks that take one.
	CapturedAt       time.Time
	VerificationTime time.Time
}

// Replay loads a capture directory, replays all HTTP traffic, and returns the
// result. When the verification ended with an error, Replay returns the error
// and a result with the error text. The result is nil when the verification
// did not start.
func Replay(ctx context.Context, captureDir string, cfgLoader CfgLoader) (*ReplayResult, error) {
	manifest, entries, err := capture.Load(captureDir)
	if err != nil {
		return nil, fmt.Errorf("load capture: %w", err)
	}
	slog.Info("replaying capture",
		"provider", manifest.Provider,
		"model", manifest.Model,
		"captured_at", manifest.CapturedAt.Format(time.RFC3339),
		"responses", len(entries),
	)

	nonce, err := attestation.ParseNonce(manifest.NonceHex)
	if err != nil {
		return nil, fmt.Errorf("invalid nonce in manifest: %w", err)
	}

	cfg, cp, err := cfgLoader(manifest.Provider)
	if err != nil {
		return nil, fmt.Errorf("load config for replay: %w", err)
	}

	replayProv, err := (&Options{Config: cfg, Provider: cp, ProviderName: manifest.Provider}).newProvider()
	if err != nil {
		return nil, err
	}
	replayRoute, err := validateNearReplay(&manifest, replayProv, cp, entries)
	if err != nil {
		return nil, err
	}
	replayClient := &http.Client{
		CheckRedirect: tlsct.RejectRedirect,
		Transport:     capture.NewReplayTransport(entries),
		Timeout:       config.AttestationTimeout,
	}

	capturedE2EE := e2eeResultFromOutcome(manifest.E2EE)
	result := &ReplayResult{CapturedAt: manifest.CapturedAt, VerificationTime: verificationTimeForCapture(&manifest)}
	report, err := Run(ctx, &Options{
		replay:         true,
		replayRoute:    replayRoute,
		Config:         cfg,
		Provider:       cp,
		ProviderName:   manifest.Provider,
		ModelName:      manifest.Model,
		Offline:        false,
		Client:         replayClient,
		MetadataClient: replayClient,
		AttestationClientFactory: func() *http.Client {
			return &http.Client{Transport: replayClient.Transport, Timeout: config.AttestationTimeout, CheckRedirect: tlsct.RejectRedirect}
		},
		Nonce:                nonce,
		CapturedTLSInference: tlsInferenceFromCapture(manifest.TLSInference),
		CapturedE2EE:         capturedE2EE,
		VerificationTime:     result.VerificationTime,
	})
	if err != nil {
		result.Text = errorText(err)
		return result, fmt.Errorf("replay verification: %w", err)
	}
	result.Report, result.Text = report, FormatReport(report)
	return result, nil
}

// errorText is the text that a capture stores in place of a report when the
// verification ended with err.
func errorText(err error) string {
	return "Error: " + err.Error() + "\n"
}

func verificationTimeForCapture(manifest *capture.Manifest) time.Time {
	if manifest == nil || manifest.CapturedAt.IsZero() {
		return time.Time{}
	}
	if manifest.DurationMS <= 0 {
		return manifest.CapturedAt
	}
	return manifest.CapturedAt.Add(time.Duration(manifest.DurationMS) * time.Millisecond)
}

// saveCapture writes the capture to disk and returns the error to set as retErr.
// It preserves a pre-existing run error over a save error so the caller always
// sees the primary failure.
func saveCapture(
	ctx context.Context,
	opts *Options,
	entries []capture.RecordedEntry,
	nonce attestation.Nonce,
	e2eeResult *attestation.E2EETestResult,
	report *attestation.VerificationReport,
	runErr error,
) error {
	reportText := ""
	if report != nil {
		reportText = FormatReport(report)
	} else if runErr != nil {
		reportText = errorText(runErr)
	}
	errMsg := ""
	if runErr != nil {
		errMsg = runErr.Error()
	}
	var totalDuration time.Duration
	for i := range entries {
		totalDuration += entries[i].Duration
	}
	capturedAt := time.Now().UTC()
	if !opts.VerificationTime.IsZero() {
		capturedAt = opts.VerificationTime.Add(-totalDuration).UTC()
	}
	subdir, saveErr := capture.Save(opts.CaptureDir, &capture.Manifest{
		TLSInference: tlsInferenceToCapture(opts.CapturedTLSInference),
		NearConfig:   opts.nearConfig,
		NearRoute:    opts.nearRoute,
		Provider:     opts.ProviderName,
		Model:        opts.ModelName,
		NonceHex:     nonce.Hex(),
		CapturedAt:   capturedAt,
		DurationMS:   totalDuration.Milliseconds(),
		E2EE:         outcomeFromE2EEResult(e2eeResult),
		Error:        errMsg,
	}, reportText, entries)
	if saveErr != nil {
		slog.Error("save capture failed", "err", saveErr)
		if runErr == nil {
			return fmt.Errorf("save capture: %w", saveErr)
		}
		return runErr
	}
	if errMsg != "" {
		slog.Info("capture saved on error", "dir", subdir, "responses", len(entries))
	} else {
		slog.Info("capture saved", "dir", subdir, "responses", len(entries))
	}
	// Self-check only on success — partial captures can't round-trip.
	if runErr != nil {
		return runErr
	}
	cfgLoader := func(_ string) (*config.Config, *config.Provider, error) {
		return opts.Config, opts.Provider, nil
	}
	if err := verifyCapture(ctx, subdir, reportText, cfgLoader); err != nil {
		return fmt.Errorf("capture self-check: %w", err)
	}
	return nil
}

// verifyCapture loads a just-saved capture and re-verifies it to confirm the
// capture round-trips cleanly.
func verifyCapture(ctx context.Context, captureDir, originalReport string, cfgLoader CfgLoader) error {
	result, err := Replay(ctx, captureDir, cfgLoader)
	if err != nil {
		return fmt.Errorf("verify capture: %w", err)
	}
	if err := CompareReports(originalReport, result.Text); err != nil {
		return err
	}
	slog.Info("capture verified", "dir", captureDir)
	return nil
}

const reportFactorNameWidth = 33

// writeAttestedModel states the attested model name when it is not the
// requested model. The name is the provider's assertion.
func writeAttestedModel(b *strings.Builder, r *attestation.VerificationReport) {
	switch r.AttestedModelMatch {
	case "contains":
		fmt.Fprintf(b, "Attested model: %s (requested %s; one name contains the other)\n\n", r.AttestedModel, r.Model)
	case "differs":
		fmt.Fprintf(b, "Attested model: %s (requested %s; neither name contains the other)\n\n", r.AttestedModel, r.Model)
	}
}

// FormatReport renders a VerificationReport as a human-readable string.
func FormatReport(r *attestation.VerificationReport) string {
	var b strings.Builder

	title := r.Title
	if title == "" {
		title = "Attestation Report"
	}
	header := fmt.Sprintf("%s: %s / %s", title, r.Provider, r.Model)
	separator := strings.Repeat("\u2550", utf8.RuneCountInString(header)) // U+2550 BOX DRAWINGS DOUBLE HORIZONTAL

	b.WriteString(header)
	b.WriteString("\n")
	b.WriteString(separator)
	b.WriteString("\n\n")
	writeAttestedModel(&b, r)

	if len(r.Metadata) > 0 {
		writeMetadataBlock(&b, r.Metadata)
		b.WriteString("\n")
	}

	var currentTier string
	for _, f := range r.Factors {
		if f.Tier != currentTier {
			if currentTier != "" {
				b.WriteString("\n")
			}
			b.WriteString(f.Tier)
			b.WriteString("\n")
			currentTier = f.Tier
		}
		icon := statusIcon(f.Status)
		line := fmt.Sprintf("  %s %-*s %s", icon, reportFactorNameWidth, f.Name, f.Detail)
		switch {
		case f.Status == attestation.NotApplicable:
			// no enforcement tag for N/A factors
		case f.Enforced:
			line += "  [ENFORCED]"
		default:
			line += "  [ALLOWED]"
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	b.WriteString("\n")

	total := r.Passed + r.Failed + r.Skipped
	fmt.Fprintf(&b, "Score: %d/%d passed, %d skipped, %d failed",
		r.Passed, total, r.Skipped, r.Failed)
	if r.Failed > 0 {
		fmt.Fprintf(&b, " (%d enforced, %d allowed)", r.EnforcedFailed, r.AllowedFailed)
	}
	if r.NotApplicableCount > 0 {
		fmt.Fprintf(&b, ", %d n/a", r.NotApplicableCount)
	}
	b.WriteString("\n")
	b.WriteString("\nRun 'teep help tiers' for scoring or 'teep help factors' for details.\n")

	return b.String()
}

// statusIcon returns the display character for a factor's status.
func statusIcon(s attestation.Status) string {
	switch s {
	case attestation.Pass:
		return "\u2713" // ✓
	case attestation.Fail:
		return "\u2717" // ✗
	case attestation.Skip:
		return "-"
	case attestation.NotApplicable:
		return "\u2014" // — (em dash)
	}
	return "?"
}

// metadataDisplayOrder defines the order and labels for the metadata block.
var metadataDisplayOrder = []struct {
	key   string
	label string
}{
	{"hardware", "Hardware"},
	{"upstream", "Upstream"},
	{"app", "App"},
	{"compose_hash", "Compose hash"},
	{"os_image", "OS image"},
	{"device", "Device"},
	{"ppid", "PPID"},
	{"nonce_source", "Nonce source"},
	{"candidates", "Candidates"},
	{"instances", "Instances"},
	{"event_log", "Event log"},
	{"gateway_downstream_tls", "Gateway downstream TLS"},
	// Self-check metadata
	{"version", "Version"},
	{"commit", "Commit"},
	{"vcs_revision", "VCS revision"},
	{"vcs_time", "VCS time"},
	{"go_version", "Go version"},
	{"module", "Module"},
	{"binary", "Binary"},
}

// writeMetadataBlock renders the metadata key-value pairs into b. Only keys
// present in the metadata map are printed, in the order defined above. Long
// hash values are truncated to keep lines under 80 columns.
func writeMetadataBlock(b *strings.Builder, meta map[string]string) {
	for _, entry := range metadataDisplayOrder {
		val, ok := meta[entry.key]
		if !ok {
			continue
		}
		// Truncate long hex hashes for display.
		if (entry.key == "compose_hash" || entry.key == "os_image" || entry.key == "device" || entry.key == "ppid" || entry.key == "commit" || entry.key == "vcs_revision") && len(val) > 16 {
			val = val[:16] + "..."
		}
		fmt.Fprintf(b, "  %-14s %s\n", entry.label+":", val)
	}
}

// CompareReports compares two formatted report strings exactly.
// On mismatch, prints a line-by-line diff to stderr and returns an error.
func CompareReports(captured, reverify string) error {
	if captured == reverify {
		return nil
	}
	fmt.Fprintln(os.Stderr, "--- MISMATCH: reverify report differs from capture ---")
	PrintReportDiff(captured, reverify)
	return errors.New("reverify report differs from capture")
}

// PrintReportDiff prints a positional line-by-line diff. This is correct
// because both reports are produced by FormatReport over the same factor
// list — lines cannot shift, only change in content.
func PrintReportDiff(a, b string) {
	aLines := strings.Split(a, "\n")
	bLines := strings.Split(b, "\n")
	for i := range max(len(aLines), len(bLines)) {
		var aLine, bLine string
		if i < len(aLines) {
			aLine = aLines[i]
		}
		if i < len(bLines) {
			bLine = bLines[i]
		}
		if aLine != bLine {
			if aLine != "" {
				fmt.Fprintf(os.Stderr, "- %s\n", aLine)
			}
			if bLine != "" {
				fmt.Fprintf(os.Stderr, "+ %s\n", bLine)
			}
		}
	}
}

func nonceIsZero(nonce attestation.Nonce) bool {
	var zero attestation.Nonce
	return subtle.ConstantTimeCompare(nonce[:], zero[:]) == 1
}

// sessionClientFactory returns the session clients of a Phala Cloud
// verification. A live client is pinned to the report's TLS key before it
// sends, and a capture records its exchanges. A run that replays a capture
// (as runTLSVerification decides: replay, or a captured E2EE outcome)
// answers from the capture through client, and the attester checks the
// recorded TLS key of each response.
func sessionClientFactory(ctx context.Context, opts *Options, client *http.Client) func(tlsct.TransportIdentity) (*http.Client, error) {
	return func(identity tlsct.TransportIdentity) (*http.Client, error) {
		if opts.replay || opts.CapturedE2EE != nil {
			return client, nil
		}
		pinned, err := tlsct.NewSPKIPinnedProbeClient(ctx, config.AttestationTimeout, identity, tlsct.CTModeForOffline(opts.Offline))
		if err != nil {
			return nil, err
		}
		if opts.capture != nil {
			pinned.Transport = opts.capture.recordSessions(pinned.Transport)
		}
		return pinned, nil
	}
}

func configureAttestationClient(ctx context.Context, attester provider.Attester, opts *Options, client *http.Client) error {
	// Inject shared client into attester for capture/replay.
	type clientSetter interface{ SetClient(*http.Client) }
	if cs, ok := attester.(clientSetter); ok {
		cs.SetClient(client)
	}

	if setter, ok := attester.(interface {
		SetSessionClientFactory(func(tlsct.TransportIdentity) (*http.Client, error))
	}); ok {
		setter.SetSessionClientFactory(sessionClientFactory(ctx, opts, client))
	}

	if setter, ok := attester.(interface{ SetClientFactory(func() *http.Client) }); ok {
		if opts.AttestationClientFactory == nil {
			return errors.New("NearDirect verification requires an explicit attestation client factory")
		}
		setter.SetClientFactory(func() *http.Client {
			fresh := opts.AttestationClientFactory()
			if opts.capture != nil {
				fresh.Transport = opts.capture.recordFreshEvidence(fresh.Transport)
			}
			return fresh
		})
	}
	return nil
}

func evidenceE2EEOutcome(ctx context.Context, opts *Options, raw *attestation.RawAttestation) *attestation.E2EETestResult {
	if opts.CapturedE2EE != nil {
		return opts.CapturedE2EE
	}
	if !nearTLSOnly(opts) && (!opts.prov.UsesTLSBinding || opts.Offline || opts.Provider.APIKey == "") {
		if opts.capture != nil {
			ctx = withE2EERecorder(ctx, opts.capture.recordE2EE)
		}
		result := testE2EE(ctx, raw, opts.prov, opts.Provider, opts.ModelName, opts.Offline)
		// testE2EE sends no probe offline, so there is no receipt to check.
		if opts.Offline && raw != nil && raw.ACICanonicalReport && result != nil && result.Receipt == nil {
			result.NoReceiptCheck = "not checked: teep verify --offline sends no probe"
		}
		return result
	}
	return nil
}
