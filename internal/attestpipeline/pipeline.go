// Package attestpipeline orchestrates hardware, GPU, gateway, and supply-chain
// attestation verification for both the proxy server and standalone CLI
// verification. Callers supply tlsct-constructed HTTP clients and verifiers so
// transport ownership, socket budgets, and capture/replay wrapping remain owned
// by the caller.
package attestpipeline

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/tlsct"
)

// ErrReplicaMismatch indicates that two model instances in one attestation
// response produced incompatible reports that could not be merged.
var ErrReplicaMismatch = errors.New("instance reports differ")

// Verifier holds the shared verifiers, clients, and mode flags for one or more
// attestation verification runs.
type Verifier struct {
	Config             *config.Config
	Offline            bool
	Force              bool
	VerificationTime   time.Time
	TDX                attestation.TDXVerifier
	SEVFor             func(*provider.Provider) attestation.SEVVerifier
	NVIDIA             *attestation.NVIDIAVerifier
	AttestClient       *http.Client
	RekorClient        *attestation.RekorClient
	RegistryClient     *attestation.RegistryClient
	ComposeSources     *attestation.ComposeSources
	GatewaySources     *attestation.GatewaySources
	NewTinfoilSigstore func(*http.Client) *tinfoil.SigstoreVerifier
	CheckCapacity      bool
}

// InstanceRequest bundles the per-model inputs for Verify.
type InstanceRequest struct {
	Provider       *provider.Provider
	Model          string
	Raw            *attestation.RawAttestation
	Nonce          attestation.Nonce
	E2EETest       *attestation.E2EETestResult
	E2EEConfigured bool
}

// Result holds the merged report and admission window across the primary
// attestation and all replicas.
type Result struct {
	Report    *attestation.VerificationReport
	Admission attestation.AdmissionTime
}

// SupplyChainResult holds compose binding, Sigstore, and Rekor verification
// outputs for one model instance.
type SupplyChainResult struct {
	Compose   *attestation.ComposeBindingResult
	Sigstore  []attestation.SigstoreResult
	Inventory attestation.ComposeInventory
	Rekor     []attestation.RekorProvenance
}

type instanceMemo struct {
	gateway     attestation.GatewayMemo
	supplyChain *attestation.SupplyChainMemo
}

// Verify runs all verification stages over req.Raw and every replica in
// req.Raw.Replicas, sharing gateway and supply-chain lookup memos across
// instances of the same verification.
func (v *Verifier) Verify(ctx context.Context, req *InstanceRequest) (Result, error) {
	memo := &instanceMemo{supplyChain: attestation.NewSupplyChainMemo()}
	report, admission, err := v.verifyInstance(ctx, req, memo)
	if err != nil {
		return Result{}, err
	}
	if len(req.Raw.Replicas) == 0 {
		return Result{Report: report, Admission: admission}, nil
	}
	report.LabelInstance(req.Raw.ModelInstanceID)
	ids := []string{req.Raw.ModelInstanceID}
	for _, replica := range req.Raw.Replicas {
		replicaReq := *req
		replicaReq.Raw = replica
		other, otherAdmission, err := v.verifyInstance(ctx, &replicaReq, memo)
		if err != nil {
			return Result{}, err
		}
		if err := report.MergeReplica(replica.ModelInstanceID, other); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrReplicaMismatch, err)
		}
		admission = admission.Intersect(otherAdmission)
		ids = append(ids, replica.ModelInstanceID)
	}
	report.SetInstances(ids)
	return Result{Report: report, Admission: admission}, nil
}

func (v *Verifier) verifyInstance(ctx context.Context, req *InstanceRequest, memo *instanceMemo) (*attestation.VerificationReport, attestation.AdmissionTime, error) {
	prov := req.Provider
	raw := req.Raw
	totalStart := time.Now()

	tdxStart := time.Now()
	tdxResult := VerifyTDX(ctx, raw, req.Nonce, prov.ReportDataVerifier, v.TDX)
	tdxDur := time.Since(tdxStart)

	sevStart := time.Now()
	var sevVerifier attestation.SEVVerifier
	if v.SEVFor != nil {
		sevVerifier = v.SEVFor(prov)
	}
	sevResult := VerifySEV(ctx, raw, req.Nonce, prov.ReportDataVerifier, sevVerifier)
	gatewaySEVResult := VerifyGatewaySEV(ctx, raw, req.Nonce, prov.ReportDataVerifier, sevVerifier)
	sevDur := time.Since(sevStart)

	gw := memo.gateway.Get(raw, func() attestation.GatewayResults {
		var g attestation.GatewayResults
		g.TDX, g.Compose, g.PoC = VerifyGatewayTDX(ctx, raw, req.Nonce, v.AttestClient, v.Offline, v.TDX, prov.GatewayReportDataVerifier, v.VerificationTime)
		return g
	})
	gatewayTDXResult, gatewayComposeResult, gatewayPoCResult := gw.TDX, gw.Compose, gw.PoC

	var gatewaySource *attestation.GatewaySourceResult
	if v.GatewaySources != nil {
		gatewaySource = v.GatewaySources.Check(ctx, raw.GatewayAppCompose, gatewayTDXResult, gatewayComposeResult, prov.GatewayMeasurementPolicy)
	}

	nvidiaStart := time.Now()
	nv := v.NVIDIA
	if nv == nil {
		nv = attestation.DefaultNVIDIAVerifier()
	}
	nvidiaResult, nrasResult := VerifyNVIDIA(ctx, raw, req.Nonce, v.AttestClient, v.Offline, nv, NRASJWTParserOptions(v.VerificationTime)...)
	nvidiaDur := time.Since(nvidiaStart)

	pocStart := time.Now()
	pocResult := CheckPoC(ctx, raw.IntelQuote, v.AttestClient, v.Offline, v.VerificationTime)
	pocDur := time.Since(pocStart)

	composeStart := time.Now()
	sc := VerifySupplyChain(ctx, raw, tdxResult, gatewayComposeResult, prov.SupplyChainPolicy, v.rekorClient(), v.registryClient(), v.Offline, memo.supplyChain)
	composeDur := time.Since(composeStart)

	tinfoilStart := time.Now()
	scSEV := attestation.SupplyChainSEVResult(sevResult, gatewaySEVResult)
	tinfoilSC := VerifyTinfoilSupplyChain(ctx, raw, tdxResult, scSEV, prov, req.Model, v.Offline, v.AttestClient, v.tinfoilSigstoreFactory())
	tinfoilSCDur := time.Since(tinfoilStart)

	var composeManager *attestation.ComposeManagerResult
	if v.ComposeSources != nil {
		composeManager = attestation.VerifyComposeManager(ctx, raw, sc.Compose, &sc.Inventory, tdxResult, req.Nonce, v.TDX, v.ComposeSources)
	}

	slog.InfoContext(ctx, "verification complete",
		"provider", prov.Name,
		"model", req.Model,
		"instance", raw.ModelInstanceID,
		"instance_total", fmtDur(time.Since(totalStart)),
		"tdx", fmtDur(tdxDur),
		"sev", fmtDur(sevDur),
		"nvidia", fmtDur(nvidiaDur),
		"poc", fmtDur(pocDur),
		"compose", fmtDur(composeDur),
		"tinfoil_sc", fmtDur(tinfoilSCDur),
	)

	input := &attestation.ReportInput{
		Provider:                  prov.Name,
		Model:                     req.Model,
		Raw:                       raw,
		Nonce:                     req.Nonce,
		AllowFail:                 config.MergedAllowFail(prov.Name, raw.BackendFormat, v.Config, v.Offline),
		Policy:                    prov.MeasurementPolicy,
		GatewayPolicy:             prov.GatewayMeasurementPolicy,
		SupplyChainPolicy:         prov.SupplyChainPolicy,
		Inventory:                 sc.Inventory,
		TDX:                       tdxResult,
		SEV:                       sevResult,
		GatewaySEV:                gatewaySEVResult,
		GatewayTDX:                gatewayTDXResult,
		GatewayCompose:            gatewayComposeResult,
		GatewaySource:             gatewaySource,
		GatewayPoC:                gatewayPoCResult,
		GatewayNonceHex:           raw.GatewayNonceHex,
		GatewayNonce:              req.Nonce,
		GatewayEventLog:           raw.GatewayEventLog,
		Nvidia:                    nvidiaResult,
		NvidiaNRAS:                nrasResult,
		PoC:                       pocResult,
		Compose:                   sc.Compose,
		ComposeManager:            composeManager,
		Sigstore:                  sc.Sigstore,
		Rekor:                     sc.Rekor,
		TinfoilSC:                 tinfoilSC,
		ACIKeyset:                 aci.VerifyKeyset(raw, v.VerificationTime, aci.GatewayPins()),
		ACISessions:               AuditACISessions(ctx, prov, raw, phalacloud.SessionAuditor{TDX: v.TDX, Offline: v.Offline}),
		E2EETest:                  req.E2EETest,
		E2EEConfigured:            req.E2EEConfigured,
		Inapplicable:              prov.Inapplicable,
		ProviderUsesTLSBinding:    prov.UsesTLSBinding,
		RequireGatewayAttestation: prov.RequiresGatewayAttestation,
		E2EEKeyBoundByGateway:     prov.GatewayBindsE2EEKey(raw.BackendFormat),
	}
	report := attestation.BuildReport(input)
	if v.CheckCapacity && report.Blocked() && !v.Force && errors.Is(input.VerificationErrors(), tlsct.ErrConnectionCapacity) {
		return nil, attestation.AdmissionTime{}, tlsct.ErrConnectionCapacity
	}
	return report, attestation.NVIDIAAdmission(nrasResult), nil
}

func (v *Verifier) rekorClient() *attestation.RekorClient {
	if v.RekorClient != nil {
		return v.RekorClient
	}
	return attestation.NewRekorClient(v.AttestClient)
}

func (v *Verifier) registryClient() *attestation.RegistryClient {
	if v.RegistryClient != nil {
		return v.RegistryClient
	}
	return attestation.NewRegistryClient(v.AttestClient)
}

func (v *Verifier) tinfoilSigstoreFactory() func(*http.Client) *tinfoil.SigstoreVerifier {
	if v.NewTinfoilSigstore != nil {
		return v.NewTinfoilSigstore
	}
	return tinfoil.NewSigstoreVerifier
}

// AuditACISessions audits the attested sessions of a canonical ACI/1 report
// for providers with ACISessions enabled. Returns nil otherwise.
func AuditACISessions(ctx context.Context, prov *provider.Provider, raw *attestation.RawAttestation, auditor phalacloud.SessionAuditor) *attestation.ACISessionResult {
	if !prov.ACISessions || !raw.ACICanonicalReport {
		return nil
	}
	return phalacloud.AuditSessions(ctx, auditor, raw)
}

// VerifyTDX runs TDX quote verification and REPORTDATA binding.
// Returns nil if no intel_quote is present.
func VerifyTDX(ctx context.Context, raw *attestation.RawAttestation, nonce attestation.Nonce, rdVerifier provider.ReportDataVerifier, verifier attestation.TDXVerifier) *attestation.TDXVerifyResult {
	if raw.IntelQuote == "" {
		return nil
	}
	slog.DebugContext(ctx, "TDX verification starting", "quote_len", len(raw.IntelQuote))
	start := time.Now()
	result := verifier(ctx, raw.IntelQuote)
	if rdVerifier != nil && result.ParseErr == nil {
		detail, err := rdVerifier.VerifyReportData(result.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.DebugContext(ctx, "no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			result.ReportDataBindingErr = err
			result.ReportDataBindingDetail = detail
		}
	}
	slog.DebugContext(ctx, "TDX verification complete", "elapsed", time.Since(start))
	return result
}

// VerifySEV runs SEV-SNP report verification and REPORTDATA binding.
// Returns nil if no SEV report is present.
func VerifySEV(ctx context.Context, raw *attestation.RawAttestation, nonce attestation.Nonce, rdVerifier provider.ReportDataVerifier, verifier attestation.SEVVerifier) *attestation.SEVVerifyResult {
	if len(raw.SEVReportBytes) == 0 {
		return nil
	}
	slog.DebugContext(ctx, "SEV-SNP verification starting", "report_len", len(raw.SEVReportBytes))
	start := time.Now()
	result := verifier(ctx, raw.SEVReportBytes)
	if rdVerifier != nil && result.ParseErr == nil {
		detail, err := rdVerifier.VerifyReportData(result.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.DebugContext(ctx, "no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			result.ReportDataBindingErr = err
			result.ReportDataBindingDetail = detail
		}
	}
	slog.DebugContext(ctx, "SEV-SNP verification complete", "elapsed", time.Since(start))
	return result
}

// VerifyGatewaySEV verifies a SEV-SNP gateway report for providers that attest
// an intermediary rather than the model endpoint.
func VerifyGatewaySEV(ctx context.Context, raw *attestation.RawAttestation, nonce attestation.Nonce, rdVerifier provider.ReportDataVerifier, verifier attestation.SEVVerifier) *attestation.SEVVerifyResult {
	if len(raw.GatewaySEVReportBytes) == 0 {
		return nil
	}
	slog.DebugContext(ctx, "gateway SEV-SNP verification starting", "report_len", len(raw.GatewaySEVReportBytes))
	result := verifier(ctx, raw.GatewaySEVReportBytes)
	if rdVerifier != nil && result.ParseErr == nil {
		detail, err := rdVerifier.VerifyReportData(result.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.DebugContext(ctx, "no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			result.ReportDataBindingErr = err
			result.ReportDataBindingDetail = detail
		}
	}
	slog.DebugContext(ctx, "gateway SEV-SNP verification complete")
	return result
}

// VerifyGatewayTDX runs gateway TDX verification, REPORTDATA binding, compose
// binding, and Proof of Cloud for providers that populate GatewayIntelQuote.
func VerifyGatewayTDX(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	client *http.Client,
	offline bool,
	verifier attestation.TDXVerifier,
	rdVerifier provider.ReportDataVerifier,
	verificationTime time.Time,
) (tdx *attestation.TDXVerifyResult, compose *attestation.ComposeBindingResult, poc *attestation.PoCResult) {
	if raw.GatewayIntelQuote == "" {
		return nil, nil, nil
	}
	slog.DebugContext(ctx, "gateway TDX verification starting", "quote_len", len(raw.GatewayIntelQuote))
	tdx = verifier(ctx, raw.GatewayIntelQuote)
	if tdx.ParseErr == nil && rdVerifier != nil {
		detail, rdErr := rdVerifier.VerifyReportData(tdx.ReportData, raw, nonce)
		tdx.ReportDataBindingErr = rdErr
		tdx.ReportDataBindingDetail = detail
	}
	if raw.GatewayAppCompose != "" && tdx.ParseErr == nil {
		compose = &attestation.ComposeBindingResult{Checked: true}
		compose.Err = attestation.VerifyGatewayComposeBinding(raw.GatewayAppCompose, raw.GatewayEventLog, tdx.MRConfigID)
	}
	poc = CheckPoC(ctx, raw.GatewayIntelQuote, client, offline, verificationTime)
	slog.DebugContext(ctx, "gateway TDX verification complete")
	return tdx, compose, poc
}

// VerifyNVIDIA runs offline NVIDIA EAT/SPDM verification and, when online,
// NVIDIA NRAS verification.
func VerifyNVIDIA(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	client *http.Client,
	offline bool,
	nv *attestation.NVIDIAVerifier,
	nrasJWTOpts ...jwt.ParserOption,
) (eat, nras *attestation.NvidiaVerifyResult) {
	if raw.NvidiaPayload != "" {
		slog.DebugContext(ctx, "NVIDIA verification starting", "payload_len", len(raw.NvidiaPayload))
		start := time.Now()
		eat = attestation.VerifyNVIDIAPayload(ctx, raw.NvidiaPayload, nonce)
		slog.DebugContext(ctx, "NVIDIA verification complete", "elapsed", time.Since(start))
	} else if len(raw.GPUEvidence) > 0 {
		requesterNonce, err := chutes.GPURequesterNonce(nonce, raw.SigningKey)
		if err != nil {
			eat = &attestation.NvidiaVerifyResult{SignatureErr: fmt.Errorf("GPU requester nonce: %w", err)}
			return eat, nil
		}
		slog.DebugContext(ctx, "NVIDIA GPU direct verification starting", "gpus", len(raw.GPUEvidence))
		start := time.Now()
		eat = attestation.VerifyNVIDIAGPUDirect(ctx, raw.GPUEvidence, nonce, requesterNonce)
		slog.DebugContext(ctx, "NVIDIA GPU direct verification complete", "elapsed", time.Since(start))
	}
	if offline {
		return eat, nil
	}
	if raw.NvidiaPayload != "" && raw.NvidiaPayload[0] == '{' {
		slog.DebugContext(ctx, "NVIDIA NRAS verification starting")
		start := time.Now()
		nras = nv.VerifyNRAS(ctx, raw.NvidiaPayload, client, nrasJWTOpts...)
		slog.DebugContext(ctx, "NVIDIA NRAS verification complete", "elapsed", time.Since(start))
	} else if len(raw.GPUEvidence) > 0 {
		requesterNonce, err := chutes.GPURequesterNonce(nonce, raw.SigningKey)
		if err != nil {
			return eat, &attestation.NvidiaVerifyResult{SignatureErr: fmt.Errorf("GPU requester nonce: %w", err)}
		}
		eatJSON := attestation.GPUEvidenceToEAT(raw.GPUEvidence, requesterNonce.Hex())
		slog.DebugContext(ctx, "NVIDIA NRAS verification starting (synthesized EAT)")
		start := time.Now()
		nras = nv.VerifyNRAS(ctx, eatJSON, client, nrasJWTOpts...)
		slog.DebugContext(ctx, "NVIDIA NRAS verification complete (synthesized EAT)", "elapsed", time.Since(start))
	}
	return eat, nras
}

// NRASJWTParserOptions returns JWT parser options pinned to verificationTime
// for capture replay, or nil for live wall-clock verification.
func NRASJWTParserOptions(verificationTime time.Time) []jwt.ParserOption {
	if verificationTime.IsZero() {
		return nil
	}
	return []jwt.ParserOption{
		jwt.WithTimeFunc(func() time.Time { return verificationTime }),
		jwt.WithLeeway(10 * time.Second),
	}
}

// CheckPoC runs a Proof of Cloud check for quote. Returns nil if offline or
// quote is empty.
func CheckPoC(ctx context.Context, quote string, client *http.Client, offline bool, verificationTime time.Time) *attestation.PoCResult {
	if offline || quote == "" {
		return nil
	}
	slog.DebugContext(ctx, "Proof of Cloud check starting")
	start := time.Now()
	poc := attestation.NewPoCClient(attestation.PoCPeers, attestation.PoCQuorum, client).
		WithVerificationTime(verificationTime)
	result := poc.CheckQuote(ctx, quote)
	slog.DebugContext(ctx, "Proof of Cloud check complete", "elapsed", time.Since(start),
		"registered", result != nil && result.Registered)
	return result
}

// VerifySupplyChain runs model and gateway compose binding, image enumeration,
// and (when online) Sigstore and Rekor lookups.
//
// scPolicy must be non-nil (set at config load, SEE: registry.New).
func VerifySupplyChain(
	ctx context.Context,
	raw *attestation.RawAttestation,
	tdxResult *attestation.TDXVerifyResult,
	gatewayCompose *attestation.ComposeBindingResult,
	scPolicy *attestation.SupplyChainPolicy,
	rc *attestation.RekorClient,
	reg *attestation.RegistryClient,
	offline bool,
	memo *attestation.SupplyChainMemo,
) SupplyChainResult {
	if scPolicy == nil {
		panic("verifySupplyChain: nil SupplyChainPolicy; provider must supply a real policy or attestation.NoSupplyChainPolicy()")
	}
	var sc SupplyChainResult

	var modelCD attestation.ComposeDigests
	switch {
	case raw.AppCompose != "" && tdxResult != nil && tdxResult.ParseErr == nil:
		sc.Compose = &attestation.ComposeBindingResult{Checked: true}
		sc.Compose.Err = attestation.VerifyComposeBinding(raw.AppCompose, tdxResult.MRConfigID)
		if sc.Compose.Err == nil {
			slog.InfoContext(ctx, "compose binding verified", "mr_config_id", hex.EncodeToString(tdxResult.MRConfigID[:min(33, len(tdxResult.MRConfigID))]))
			modelCD = attestation.ExtractComposeDigests(raw.AppCompose)
		} else {
			slog.WarnContext(ctx, "compose binding failed", "err", sc.Compose.Err)
		}
	case tdxResult != nil && tdxResult.ParseErr != nil:
		slog.WarnContext(ctx, "supply chain verification skipped: TDX quote parse failed",
			"parse_err", tdxResult.ParseErr)
	default:
		slog.DebugContext(ctx, "model supply chain verification skipped",
			"has_compose", raw.AppCompose != "",
			"has_tdx", tdxResult != nil)
	}

	var gatewayCD attestation.ComposeDigests
	if gatewayCompose != nil && gatewayCompose.Err == nil && raw.GatewayAppCompose != "" {
		gatewayCD = attestation.ExtractComposeDigests(raw.GatewayAppCompose)
	}

	sc.Inventory = attestation.ComposeComponents(&modelCD, &gatewayCD, scPolicy)
	if !offline {
		sc.Sigstore, sc.Rekor = sc.Inventory.LookUp(func(batch attestation.ImageBatch) ([]attestation.SigstoreResult, []attestation.RekorProvenance) {
			return CheckSigstore(ctx, batch.Digests, batch.Repositories, batch.Gateways, scPolicy, rc, reg, offline, memo)
		})
	}
	return sc
}

// CheckSigstore checks sigstore digests and fetches Rekor provenance for
// matches using the caller-supplied Rekor and Registry clients.
func CheckSigstore(
	ctx context.Context,
	digests []string,
	digestToRepo map[string]string,
	gateways map[string]bool,
	scPolicy *attestation.SupplyChainPolicy,
	rc *attestation.RekorClient,
	reg *attestation.RegistryClient,
	offline bool,
	memo *attestation.SupplyChainMemo,
) ([]attestation.SigstoreResult, []attestation.RekorProvenance) {
	if len(digests) == 0 || offline {
		return nil, nil
	}
	sigstoreResults := memo.CheckSigstoreDigests(ctx, rc, digests)
	sigstoreResults = memo.ResolveSignedIndexes(ctx, rc, reg, sigstoreResults, digestToRepo, gateways, scPolicy)
	for _, r := range sigstoreResults {
		digest := "sha256:" + r.Digest[:min(16, len(r.Digest))] + "..."
		switch {
		case !r.OK:
			slog.WarnContext(ctx, "Sigstore check failed", "digest", digest, "reason", r.FailureDetail())
		case r.Index != "":
			slog.InfoContext(ctx, "Sigstore check passed through an image index", "digest", digest, "index", "sha256:"+r.Index[:16]+"...")
		default:
			slog.InfoContext(ctx, "Rekor returned entries for the component digest", "digest", digest)
		}
	}
	rekorResults := memo.FetchRekorForResults(ctx, rc, sigstoreResults, digestToRepo, gateways, scPolicy)
	if len(rekorResults) == 0 {
		return sigstoreResults, nil
	}
	for i := range rekorResults {
		prov := &rekorResults[i]
		d := prov.Digest
		switch {
		case prov.Err != nil:
			slog.WarnContext(ctx, "Rekor provenance fetch failed", "digest", "sha256:"+d[:min(16, len(d))]+"...", "err", prov.Err)
		case prov.HasCert:
			slog.InfoContext(ctx, "Rekor certificate claims found",
				"digest", "sha256:"+d[:min(16, len(d))]+"...",
				"issuer", prov.OIDCIssuer,
				"repo", prov.SourceRepo,
				"commit", prov.SourceCommit[:min(7, len(prov.SourceCommit))],
				"runner", prov.RunnerEnv,
			)
		default:
			slog.InfoContext(ctx, "Rekor entry has raw public key (no Fulcio provenance)", "digest", "sha256:"+d[:min(16, len(d))]+"...")
		}
	}
	return sigstoreResults, rekorResults
}

func fmtDur(d time.Duration) string {
	return fmt.Sprintf("%.3fs", d.Seconds())
}
