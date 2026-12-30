package attestation

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
)

// ---------------------------------------------------------------------------
// Tier 4: Gateway Attestation evaluators — TDX gateways (nearcloud), and the
// platform dispatch that routes a SEV-SNP gateway to the evaluators below
// ---------------------------------------------------------------------------

func evalGatewayNonceMatch(in *ReportInput) []FactorResult {
	switch {
	case in.GatewayNonceHex == "" && (in.Raw.ACIGatewayVariant || in.Raw.ACICanonicalReport):
		return factor(TierGateway, FactorGWNonceMatch, Fail, aciNoEchoDetail)
	case in.GatewayNonceHex == "":
		return factor(TierGateway, FactorGWNonceMatch, Fail, "gateway request_nonce absent")
	case subtle.ConstantTimeCompare([]byte(in.GatewayNonceHex), []byte(in.GatewayNonce.Hex())) == 1:
		return factor(TierGateway, FactorGWNonceMatch, Pass, fmt.Sprintf("gateway nonce matches (%d hex chars)", len(in.GatewayNonceHex)))
	default:
		return factor(TierGateway, FactorGWNonceMatch, Fail, fmt.Sprintf("gateway nonce mismatch: got %q, want %q", truncHex(in.GatewayNonceHex), truncHex(in.GatewayNonce.Hex())))
	}
}
func evalGatewayQuotePresent(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return factor(TierGateway, FactorGWQuotePresent, Pass,
			fmt.Sprintf("gateway SEV-SNP report present (%d bytes)", len(in.Raw.GatewaySEVReportBytes)))
	}
	if in.GatewayTDX == nil {
		return factor(TierGateway, FactorGWQuotePresent, Fail, "gateway TDX quote not available")
	}
	return factor(TierGateway, FactorGWQuotePresent, Pass,
		fmt.Sprintf("gateway TDX quote present (%d hex chars)", len(in.Raw.GatewayIntelQuote)))
}

// Precondition: in.GatewayTDX != nil (guaranteed by buildEvaluators).
func evalGatewayParseDependent(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVParseDependent(in)
	}
	if in.GatewayTDX.ParseErr != nil {
		return []FactorResult{
			{Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Fail, Detail: fmt.Sprintf("gateway TDX quote parse failed: %v", in.GatewayTDX.ParseErr)},
			{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip, Detail: "gateway quote parse failed; cert chain not extracted"},
			{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip, Detail: "gateway quote parse failed; signature not verified"},
			{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Skip, Detail: "gateway quote parse failed; debug flag not checked"},
		}
	}

	results := make([]FactorResult, 0, 4)
	results = append(results, gatewayTDXQuoteStructure(in))

	// gateway_tee_cert_chain
	if in.GatewayTDX.CertChainErr != nil {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Fail, Detail: fmt.Sprintf("gateway cert chain verification failed: %v", in.GatewayTDX.CertChainErr)})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Pass, Detail: "gateway certificate chain valid (Intel root CA)"})
	}

	// gateway_tee_quote_signature
	if in.GatewayTDX.SignatureErr != nil {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Fail, Detail: fmt.Sprintf("gateway quote signature invalid: %v", in.GatewayTDX.SignatureErr)})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Pass, Detail: "gateway quote signature verified"})
	}

	// gateway_tee_debug_disabled
	if in.GatewayTDX.DebugEnabled {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Fail, Detail: "gateway TD_ATTRIBUTES debug bit is set — debug enclave"})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Pass, Detail: "gateway debug bit is 0 (production enclave)"})
	}

	return results
}

// gatewayTDXQuoteStructure evaluates the gateway_tee_quote_structure factor —
// structural validity only. Measurement policy checks are handled by the
// dedicated gateway_tee_measurement, gateway_tee_hardware_config, and
// gateway_tee_boot_config factors.
// Precondition: in.GatewayTDX.ParseErr == nil.
func gatewayTDXQuoteStructure(in *ReportInput) FactorResult {
	mrtdHex := hex.EncodeToString(in.GatewayTDX.MRTD)

	detail := fmt.Sprintf("valid %s structure", tdxQuoteVersion(in.GatewayTDX))
	if len(mrtdHex) >= 16 {
		detail = fmt.Sprintf("valid %s, MRTD: %s...", tdxQuoteVersion(in.GatewayTDX), mrtdHex[:16])
	}
	return FactorResult{Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Pass, Detail: detail}
}

// evalGatewayMeasurement checks gateway MRSEAM and MRTD against the
// gateway measurement policy allowlists. Skips when no policy is configured.
func evalGatewayMeasurement(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVMeasurement(in)
	}
	if in.GatewayTDX == nil || in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Skip, "no parseable gateway TDX quote; cannot check MRSEAM/MRTD")
	}
	gp := in.GatewayPolicy
	if !gp.HasMRTDPolicy() && !gp.HasMRSeamPolicy() {
		return factor(TierGateway, FactorGWMeasurement, Skip, "no gateway MRSEAM/MRTD measurement policy configured")
	}

	mrtdHex := hex.EncodeToString(in.GatewayTDX.MRTD)
	mrSeamHex := hex.EncodeToString(in.GatewayTDX.MRSeam)

	if gp.HasMRTDPolicy() && !containsAllowlist(gp.MRTDAllow, mrtdHex) {
		return factor(TierGateway, FactorGWMeasurement, Fail,
			fmt.Sprintf("gateway MRTD not in policy allowlist: %s...", prefixHex(mrtdHex)))
	}
	if gp.HasMRSeamPolicy() && !containsAllowlist(gp.MRSeamAllow, mrSeamHex) {
		return factor(TierGateway, FactorGWMeasurement, Fail,
			fmt.Sprintf("gateway MRSEAM not in policy allowlist: %s...", prefixHex(mrSeamHex)))
	}

	var matched string
	switch {
	case gp.HasMRTDPolicy() && gp.HasMRSeamPolicy():
		matched = "gateway MRTD/MRSEAM"
	case gp.HasMRTDPolicy():
		matched = "gateway MRTD"
	default:
		matched = "gateway MRSEAM"
	}
	return factor(TierGateway, FactorGWMeasurement, Pass, matched+" policy matched")
}

// evalGatewayHardwareConfig checks gateway RTMR0 against the gateway
// measurement policy allowlists. Skips when no RTMR0 policy is configured.
func evalGatewayHardwareConfig(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVHardwareConfig(in)
	}
	if in.GatewayTDX == nil || in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Skip, "no parseable gateway TDX quote; cannot check RTMR0")
	}
	gp := in.GatewayPolicy
	if !gp.HasRTMRPolicy(0) {
		return factor(TierGateway, FactorGWHardwareConfig, Skip, "no gateway RTMR0 measurement policy configured")
	}
	rtmrHex := hex.EncodeToString(in.GatewayTDX.RTMRs[0][:])
	if _, ok := gp.RTMRAllow[0][rtmrHex]; !ok {
		return factor(TierGateway, FactorGWHardwareConfig, Fail,
			fmt.Sprintf("gateway RTMR[0] not in policy allowlist: %s...", prefixHex(rtmrHex)))
	}
	return factor(TierGateway, FactorGWHardwareConfig, Pass, "gateway RTMR0 policy matched")
}

// evalGatewayBootConfig checks gateway RTMR1 and RTMR2 against the
// gateway measurement policy allowlists. Skips when neither is configured.
func evalGatewayBootConfig(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		// The launch measurement covers boot config only once the report
		// parses. Passing ahead of that check asserts coverage by a field that
		// was never read.
		if in.GatewaySEV.ParseErr != nil {
			return factor(TierGateway, FactorGWBootConfig, Fail,
				"no parseable gateway report; boot config not checked")
		}
		// Nothing is compared here: gateway_tee_measurement carries the
		// result for the launch measurement.
		return factor(TierGateway, FactorGWBootConfig, NotApplicable,
			"SEV-SNP has no separate boot measurement; the launch measurement (gateway_tee_measurement) covers it")
	}
	if in.GatewayTDX == nil || in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWBootConfig, Skip, "no parseable gateway TDX quote; cannot check RTMR1/RTMR2")
	}
	gp := in.GatewayPolicy
	if !gp.HasRTMRPolicy(1) && !gp.HasRTMRPolicy(2) {
		return factor(TierGateway, FactorGWBootConfig, Skip, "no gateway RTMR1/RTMR2 measurement policy configured")
	}
	for _, i := range []int{1, 2} {
		if !gp.HasRTMRPolicy(i) {
			continue
		}
		rtmrHex := hex.EncodeToString(in.GatewayTDX.RTMRs[i][:])
		if _, ok := gp.RTMRAllow[i][rtmrHex]; !ok {
			return factor(TierGateway, FactorGWBootConfig, Fail,
				fmt.Sprintf("gateway RTMR[%d] not in gateway policy allowlist: %s...", i, prefixHex(rtmrHex)))
		}
	}
	return factor(TierGateway, FactorGWBootConfig, Pass, "gateway RTMR1/RTMR2 policy matched")
}
func evalGatewayReportDataBinding(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVReportDataBinding(in)
	}
	switch {
	case in.GatewayTDX.ParseErr != nil:
		return factor(TierGateway, FactorGWReportData, Fail,
			"gateway TDX quote parse failed; REPORTDATA binding cannot be verified")
	case in.GatewayTDX.ReportDataBindingErr != nil:
		return factor(TierGateway, FactorGWReportData, Fail,
			fmt.Sprintf("gateway REPORTDATA binding failed: %v", in.GatewayTDX.ReportDataBindingErr))
	case in.GatewayTDX.ReportDataBindingDetail != "":
		return factor(TierGateway, FactorGWReportData, Pass,
			in.GatewayTDX.ReportDataBindingDetail)
	default:
		return factor(TierGateway, FactorGWReportData, Fail,
			"no gateway REPORTDATA verifier ran")
	}
}
func evalGatewayComposeBinding(in *ReportInput) []FactorResult {
	gp := in.GatewayPolicy
	pinned := gp.HasComposeHashPolicy() || gp.HasComposeTemplatePolicy()
	switch {
	case in.GatewaySEV != nil && pinned:
		return factor(TierGateway, FactorGWComposeBinding, Fail, "a gateway compose policy is set; the SEV-SNP gateway has no app_compose")
	case in.GatewaySEV != nil:
		return factor(TierGateway, FactorGWComposeBinding, NotApplicable,
			"compose binding is a dstack TDX concept; the gateway is SEV-SNP")
	}
	missing := "no gateway app_compose in attestation response"
	if in.GatewayTDX != nil && in.GatewayTDX.ParseErr != nil {
		missing = "gateway TDX quote not parseable"
	}
	switch {
	case (in.GatewayCompose == nil || !in.GatewayCompose.Checked) && pinned:
		return factor(TierGateway, FactorGWComposeBinding, Fail, missing+"; a gateway compose policy is set")
	case in.GatewayCompose == nil || !in.GatewayCompose.Checked:
		return factor(TierGateway, FactorGWComposeBinding, Skip, missing)
	case in.GatewayCompose.Err != nil:
		return factor(TierGateway, FactorGWComposeBinding, Fail, fmt.Sprintf("gateway compose binding failed: %v", in.GatewayCompose.Err))
	case !pinned:
		return factor(TierGateway, FactorGWComposeBinding, Pass, gatewayComposeBindingDetail(in.GatewayTDX))
	}
	detail := gatewayComposeBindingDetail(in.GatewayTDX)
	if gp.HasComposeHashPolicy() {
		sum := sha256.Sum256([]byte(in.Raw.GatewayAppCompose))
		composeHash := hex.EncodeToString(sum[:])
		if !containsAllowlist(gp.Compose.HashAllow, composeHash) {
			return factor(TierGateway, FactorGWComposeBinding, Fail,
				fmt.Sprintf("gateway compose hash %s not in gateway_compose_hash_allow", composeHash))
		}
		detail += fmt.Sprintf("; compose hash %s in gateway_compose_hash_allow", composeHash)
	}
	if gp.HasComposeTemplatePolicy() {
		d, err := gatewayComposeRuleDetail(in.GatewaySource)
		if err != nil {
			return factor(TierGateway, FactorGWComposeBinding, Fail, err.Error())
		}
		detail += "; " + d
	}
	return factor(TierGateway, FactorGWComposeBinding, Pass, detail)
}

// gatewayComposeBindingDetail names what the passed gateway compose binding
// checked: sha256(app_compose) in an MRConfigID of version 1, or in the
// dstack launch document that an MRConfigID of version 3 hashes.
func gatewayComposeBindingDetail(tdx *TDXVerifyResult) string {
	if tdx != nil && len(tdx.MRConfigID) > 0 && tdx.MRConfigID[0] == 3 {
		return "gateway MRConfigID (version 3) binds the dstack launch document with sha256(app_compose)"
	}
	return "gateway sha256(app_compose) matches MRConfigID"
}

// gatewayComposeRuleDetail renders the result of GatewaySources.Check, which
// makes every check of the template rule.
func gatewayComposeRuleDetail(r *GatewaySourceResult) (string, error) {
	switch {
	case r == nil:
		return "", errors.New("gateway compose rule not checked")
	case r.Err != nil:
		return "", r.Err
	}
	t := r.Template
	return fmt.Sprintf("template %s in gateway_compose_template_allow; launcher sha256:%s in gateway_launcher_digest_allow; gateway OS listed; commit %s on %s of github.com/%s at or after gateway_min_commit",
		t.Hash, t.LauncherDigest, t.Commit, gatewayPublicationBranch, t.Repo), nil
}

func evalGatewayCPUIDRegistry(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return factor(TierGateway, FactorGWCPUIDRegistry, NotApplicable,
			"Proof of Cloud queries an Intel TDX quote; the gateway is SEV-SNP")
	}
	if in.GatewayPoC != nil {
		switch {
		case in.GatewayPoC.Registered:
			return factor(TierGateway, FactorGWCPUIDRegistry, Pass,
				fmt.Sprintf("gateway Proof of Cloud: registered (%q)", truncatePoCDiag(in.GatewayPoC.Label)))
		case in.GatewayPoC.Err != nil:
			return factor(TierGateway, FactorGWCPUIDRegistry, Skip, pocErrorDetail("gateway ", in.GatewayPoC))
		default:
			return factor(TierGateway, FactorGWCPUIDRegistry, Fail,
				"gateway hardware not found in Proof of Cloud registry; paste gateway intel_quote from --capture at proofofcloud.org to verify")
		}
	}
	if in.GatewayTDX != nil && in.GatewayTDX.PPID != "" {
		return factor(TierGateway, FactorGWCPUIDRegistry, Skip,
			fmt.Sprintf("gateway PPID extracted (%s...) but offline; use default mode to check Proof of Cloud",
				in.GatewayTDX.PPID[:min(8, len(in.GatewayTDX.PPID))]))
	}
	return factor(TierGateway, FactorGWCPUIDRegistry, Skip,
		"gateway CPU ID registry check not available")
}
func evalGatewayEventLogIntegrity(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return factor(TierGateway, FactorGWEventLogIntegrity, NotApplicable,
			"SEV-SNP exposes no TDX event log")
	}
	if len(in.GatewayEventLog) == 0 {
		return factor(TierGateway, FactorGWEventLogIntegrity, Skip, "no gateway event log entries in attestation response")
	}
	if in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWEventLogIntegrity, Skip, "gateway TDX quote not parseable; cannot compare RTMRs")
	}

	replayed, err := ReplayEventLog(in.GatewayEventLog)
	if err != nil {
		return factor(TierGateway, FactorGWEventLogIntegrity, Fail, fmt.Sprintf("gateway event log replay failed: %v", err))
	}

	for i := range 4 {
		if replayed[i] != in.GatewayTDX.RTMRs[i] {
			return factor(TierGateway, FactorGWEventLogIntegrity, Fail,
				fmt.Sprintf("gateway RTMR[%d] mismatch: replayed %s, quote %s",
					i, hex.EncodeToString(replayed[i][:])[:16]+"...",
					hex.EncodeToString(in.GatewayTDX.RTMRs[i][:])[:16]+"..."))
		}
	}

	return factor(TierGateway, FactorGWEventLogIntegrity, Pass,
		fmt.Sprintf("gateway event log replayed (%d entries), all 4 RTMRs match quote", len(in.GatewayEventLog)))
}

func gatewayTDXStatus(in *ReportInput, name string) []FactorResult {
	q := in.GatewayTDX
	if in.GatewaySEV != nil || q.ParseErr != nil {
		return factor(TierGateway, name, Fail, "invalid or ambiguous gateway quote")
	}
	return evalTDXTCB(q, TierGateway, name, name == FactorGWTCBCurrent, "gateway")
}

func evalGatewayTCBCurrent(in *ReportInput) []FactorResult {
	if in.GatewayTDX != nil {
		return gatewayTDXStatus(in, FactorGWTCBCurrent)
	}
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWTCBCurrent, Fail, "no parseable gateway report; TCB not extracted")
	}
	if in.GatewaySEV.TCBErr != nil {
		return factor(TierGateway, FactorGWTCBCurrent, Fail,
			fmt.Sprintf("gateway SEV-SNP TCB below minimum: %v", in.GatewaySEV.TCBErr))
	}
	tcb := in.GatewaySEV.CurrentTCB
	return factor(TierGateway, FactorGWTCBCurrent, Pass,
		fmt.Sprintf("gateway SEV-SNP TCB meets minimums (bl=0x%02x tee=0x%02x snp=0x%02x ucode=0x%02x)",
			tcb.BlSpl, tcb.TeeSpl, tcb.SnpSpl, tcb.UcodeSpl))
}

func evalGatewayTCBNotRevoked(in *ReportInput) []FactorResult {
	if in.GatewayTDX != nil {
		return gatewayTDXStatus(in, FactorGWTCBNotRevoked)
	}
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWTCBNotRevoked, Fail, "no parseable gateway report")
	}
	if in.GatewaySEV.TCBErr != nil {
		return factor(TierGateway, FactorGWTCBNotRevoked, Fail,
			fmt.Sprintf("gateway SEV-SNP TCB validation failed: %v", in.GatewaySEV.TCBErr))
	}
	return factor(TierGateway, FactorGWTCBNotRevoked, Pass,
		"gateway SEV-SNP TCB at or above minimum thresholds; AMD CRL not checked")
}

// ---------------------------------------------------------------------------
// Tier 4: Gateway Attestation evaluators for a SEV-SNP gateway
//
// A SEV-SNP gateway proves what the intermediary is. It says nothing about the
// endpoint that ran the model, so the core tier stays empty and fails closed
// unless the provider also supplies backend evidence.
// ---------------------------------------------------------------------------

func evalGatewaySEVParseDependent(in *ReportInput) []FactorResult {
	if in.GatewaySEV.ParseErr != nil {
		return []FactorResult{
			{Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Fail, Detail: fmt.Sprintf("gateway SEV-SNP report parse failed: %v", in.GatewaySEV.ParseErr)},
			{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip, Detail: "gateway report parse failed; cert chain not verified"},
			{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip, Detail: "gateway report parse failed; signature not verified"},
			{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Skip, Detail: "gateway report parse failed; debug flag not checked"},
		}
	}

	results := []FactorResult{{
		Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Pass,
		Detail: fmt.Sprintf("valid gateway SEV-SNP report, measurement: %s...",
			prefixHex(hex.EncodeToString(in.GatewaySEV.Measurement))),
	}}

	// Check FetchErr first: CertChainErr and SignatureErr are nil when retrieval failed.
	switch {
	case in.GatewaySEV.FetchErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Fail,
			Detail: fmt.Sprintf("SEV-SNP certificate retrieval failed; gateway VCEK cert chain not verified: %v", in.GatewaySEV.FetchErr)})
	case in.GatewaySEV.CertChainErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Fail,
			Detail: fmt.Sprintf("gateway VCEK cert chain verification failed: %v", in.GatewaySEV.CertChainErr)})
	case in.GatewaySEV.OnlineVerified:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Pass,
			Detail: "gateway certificate chain valid (AMD root CA)"})
	default:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip,
			Detail: "offline mode; gateway VCEK cert chain not verified (requires AMD KDS)"})
	}

	// Check FetchErr first: CertChainErr and SignatureErr are nil when retrieval failed.
	switch {
	case in.GatewaySEV.FetchErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Fail,
			Detail: fmt.Sprintf("SEV-SNP certificate retrieval failed; gateway report signature not verified: %v", in.GatewaySEV.FetchErr)})
	case in.GatewaySEV.SignatureErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Fail,
			Detail: fmt.Sprintf("gateway report signature invalid: %v", in.GatewaySEV.SignatureErr)})
	case in.GatewaySEV.OnlineVerified:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Pass,
			Detail: "gateway SEV-SNP report signature verified"})
	default:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip,
			Detail: "offline mode; gateway report signature not verified (requires AMD KDS)"})
	}

	if in.GatewaySEV.DebugEnabled {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Fail,
			Detail: "gateway guest policy debug bit is set — debug guest"})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Pass,
			Detail: "gateway debug bit is 0 (production guest)"})
	}
	return results
}

// allowOfflineSEVGatewayMeasurement reports whether gateway_tee_measurement
// should be allowed offline for an unpinned, parseable SEV-SNP gateway whose
// Sigstore reference lookup was skipped by --offline. Local allowlist pins,
// unparseable reports, and Sigstore mismatches are never waived.
func allowOfflineSEVGatewayMeasurement(in *ReportInput) bool {
	return in.GatewaySEV != nil &&
		in.GatewaySEV.ParseErr == nil &&
		in.TinfoilSC != nil &&
		in.TinfoilSC.OfflineSkipped &&
		!in.GatewayPolicy.HasMRTDPolicy()
}

// evalGatewaySEVMeasurement reports the gateway launch measurement against the
// signed reference values. For Tinfoil the comparison is the Sigstore code
// predicate, which describes the router image and no backend image.
func evalGatewaySEVMeasurement(in *ReportInput) []FactorResult {
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Fail, "no parseable gateway report; measurement not checked")
	}
	// An operator allowlist is a stricter pin than the signed reference, so a
	// matching Sigstore predicate does not excuse it.
	// SYNC: evalSEVMeasurement — MRTDAllow holds the SEV launch measurement on
	// both tiers.
	if in.GatewayPolicy.HasMRTDPolicy() {
		measHex := hex.EncodeToString(in.GatewaySEV.Measurement)
		if !containsAllowlist(in.GatewayPolicy.MRTDAllow, measHex) {
			return factor(TierGateway, FactorGWMeasurement, Fail,
				fmt.Sprintf("gateway SEV-SNP launch measurement not in policy allowlist: %s...", prefixHex(measHex)))
		}
	}
	if in.TinfoilSC == nil || in.TinfoilSC.OfflineSkipped {
		if in.GatewayPolicy.HasMRTDPolicy() {
			return factor(TierGateway, FactorGWMeasurement, Pass, "gateway SEV-SNP launch measurement policy matched")
		}
		return factor(TierGateway, FactorGWMeasurement, Fail, "no signed reference values for the gateway measurement")
	}
	if in.TinfoilSC.CodeMatch {
		return factor(TierGateway, FactorGWMeasurement, Pass, in.TinfoilSC.CodeMatchDetail)
	}
	if in.TinfoilSC.CodeMatchErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Fail,
			fmt.Sprintf("gateway measurement mismatch: %v", in.TinfoilSC.CodeMatchErr))
	}
	return factor(TierGateway, FactorGWMeasurement, Fail, "gateway measurement not compared")
}

func evalGatewaySEVHardwareConfig(in *ReportInput) []FactorResult {
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Fail, "no parseable gateway report; guest policy not checked")
	}
	if in.GatewaySEV.PolicyErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Fail,
			fmt.Sprintf("gateway SEV-SNP guest policy validation failed: %v", in.GatewaySEV.PolicyErr))
	}
	return factor(TierGateway, FactorGWHardwareConfig, Pass,
		fmt.Sprintf("gateway SEV-SNP guest policy valid (policy=0x%016x)", in.GatewaySEV.GuestPolicy))
}

func evalGatewaySEVReportDataBinding(in *ReportInput) []FactorResult {
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWReportData, Fail, "no parseable gateway report; REPORTDATA binding not verified")
	}
	if in.GatewaySEV.ReportDataBindingErr != nil {
		return factor(TierGateway, FactorGWReportData, Fail,
			fmt.Sprintf("gateway REPORTDATA binding failed: %v", in.GatewaySEV.ReportDataBindingErr))
	}
	if in.GatewaySEV.ReportDataBindingDetail != "" {
		return factor(TierGateway, FactorGWReportData, Pass, in.GatewaySEV.ReportDataBindingDetail)
	}
	return factor(TierGateway, FactorGWReportData, Fail, "no REPORTDATA verifier configured for the gateway")
}

// composeManagerPending returns the failure of the compose-manager evidence
