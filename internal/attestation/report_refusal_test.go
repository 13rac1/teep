package attestation

import (
	"errors"
	"strings"
	"testing"
)

// requireFactor checks the status of a single factor result and that its
// detail contains want.
func requireFactor(t *testing.T, got []FactorResult, status Status, want string) {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("got %d factor results, want 1: %+v", len(got), got)
	}
	requireFactorResult(t, got[0], status, want)
}

func requireFactorResult(t *testing.T, got FactorResult, status Status, want string) {
	t.Helper()
	if got.Status != status {
		t.Fatalf("%s status = %v, want %v (detail %q)", got.Name, got.Status, status, got.Detail)
	}
	if !strings.Contains(got.Detail, want) {
		t.Fatalf("%s detail = %q, want it to contain %q", got.Name, got.Detail, want)
	}
}

func TestEvalE2EECapableRefusesBadX25519Key(t *testing.T) {
	tests := []struct {
		name string
		key  string
		want string
	}{
		{"not hex", "zz", "invalid hex"},
		{"wrong size", "aabbccdd", "wrong size: 8 hex chars, want 64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := &ReportInput{Raw: &RawAttestation{SigningAlgo: "x25519-hpke", SigningKey: tt.key}}
			requireFactor(t, evalE2EECapable(in), Fail, tt.want)
		})
	}
}

func TestEvalACISessionVerifiedRefusesUnauditedSessions(t *testing.T) {
	raw := &RawAttestation{ACICanonicalReport: true}
	tests := []struct {
		name string
		s    *ACISessionResult
		want string
	}{
		{"audit error", &ACISessionResult{Err: errors.New("fetch failed")}, "attested sessions: fetch failed"},
		{"no pinned session", &ACISessionResult{Refused: []ACISessionRefusal{{Reason: "bad nonce"}}},
			"no attested session passed the audit (1 refused; first: bad nonce)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireFactor(t, evalACISessionVerified(&ReportInput{Raw: raw, ACISessions: tt.s}), Fail, tt.want)
		})
	}
}

func TestTinfoilBuildTransparencyResultRefusesUnverifiedSupplyChain(t *testing.T) {
	verified := TinfoilComponentResult{Repo: "org/a", SigstoreVerified: true}
	tests := []struct {
		name string
		sc   *TinfoilSupplyChainResult
		want string
	}{
		{"sigstore error", &TinfoilSupplyChainResult{SigstoreErr: errors.New("bundle bad")},
			"supply chain verification failed: bundle bad"},
		{"bundle not verified", &TinfoilSupplyChainResult{}, "DSSE bundle not verified"},
		{"component error", &TinfoilSupplyChainResult{SigstoreVerified: true,
			Components: []TinfoilComponentResult{verified, {Repo: "org/b", SigstoreErr: errors.New("no cert")}}},
			`component "org/b" failed Sigstore verification: no cert`},
		{"no components", &TinfoilSupplyChainResult{SigstoreVerified: true},
			"no supply chain components verified"},
		{"component not verified", &TinfoilSupplyChainResult{SigstoreVerified: true,
			Components: []TinfoilComponentResult{verified, {Repo: "org/b"}}},
			"components not verified"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireFactorResult(t, tinfoilBuildTransparencyResult(tt.sc), Fail, tt.want)
		})
	}
}

func TestTinfoilBuildTransparencyResultPassDetail(t *testing.T) {
	comps := []TinfoilComponentResult{{Repo: "org/a", SigstoreVerified: true}}
	got := tinfoilBuildTransparencyResult(&TinfoilSupplyChainResult{SigstoreVerified: true, Components: comps})
	requireFactorResult(t, got, Pass, "Tinfoil Sigstore DSSE bundle verified")

	got = tinfoilBuildTransparencyResult(&TinfoilSupplyChainResult{
		SigstoreVerified: true, SigstoreDetail: "custom detail", Components: comps})
	requireFactorResult(t, got, Pass, "custom detail")
}

func tinfoilTestPolicy(img *ImageProvenance) *SupplyChainPolicy {
	return &SupplyChainPolicy{Images: []ImageProvenance{*img}}
}

func TestEvalTinfoilSignerFactorsRefuseUnverifiedComponents(t *testing.T) {
	policy := tinfoilTestPolicy(&ImageProvenance{
		Repo: "org/a", Provenance: FulcioSigned, ProviderSignerTrusted: true,
		OIDCIssuer: "https://issuer", WorkflowPattern: GitHubReleaseWorkflowPattern("org/a"),
	})
	unverified := &TinfoilSupplyChainResult{Components: []TinfoilComponentResult{{Repo: "org/a"}}}

	requireFactorResult(t, evalTinfoilProviderSignerRecognition(unverified, policy), Fail, "Tinfoil signer not verified")
	requireFactorResult(t, evalTinfoilComponentSignatureRecognition(unverified, policy), Fail,
		"Tinfoil component signature not verified")

	// A component with no policy entry has no signature policy.
	other := &TinfoilSupplyChainResult{Components: []TinfoilComponentResult{{Repo: "org/other"}}}
	requireFactorResult(t, evalTinfoilComponentSignatureRecognition(other, policy), Fail,
		`component "org/other" has no recognized signature policy`)
}

func TestEvalTinfoilProviderSignerRefusesUntrustedPolicyEntry(t *testing.T) {
	policy := tinfoilTestPolicy(&ImageProvenance{Repo: "org/a", Provenance: FulcioSigned})
	sc := &TinfoilSupplyChainResult{Components: []TinfoilComponentResult{{Repo: "org/a", SigstoreVerified: true}}}
	requireFactorResult(t, evalTinfoilProviderSignerRecognition(sc, policy), Fail,
		`"org/a" is not marked provider-wide trusted`)
}

func TestTinfoilVerifySignerIdentityRefusesBadIdentity(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	good := TinfoilComponentResult{
		Repo: "org/a", OIDCIssuer: issuer,
		SAN: "https://github.com/org/a/.github/workflows/release.yml@refs/tags/v1",
	}
	policy := func(mut func(*ImageProvenance)) *ImageProvenance {
		img := &ImageProvenance{Repo: "org/a", OIDCIssuer: issuer, WorkflowPattern: GitHubReleaseWorkflowPattern("org/a")}
		mut(img)
		return img
	}
	if err := tinfoilVerifySignerIdentity(good, policy(func(*ImageProvenance) {})); err != nil {
		t.Fatalf("matching identity refused: %v", err)
	}

	tests := []struct {
		name string
		c    TinfoilComponentResult
		img  *ImageProvenance
		want string
	}{
		{"policy has no issuer", good, policy(func(i *ImageProvenance) { i.OIDCIssuer = "" }),
			"missing an OIDC issuer or workflow pattern"},
		{"policy has no pattern", good, policy(func(i *ImageProvenance) { i.WorkflowPattern = "" }),
			"missing an OIDC issuer or workflow pattern"},
		{"component has no issuer", TinfoilComponentResult{Repo: "org/a", SAN: good.SAN}, policy(func(*ImageProvenance) {}),
			"no verified Fulcio signer identity"},
		{"component has no SAN", TinfoilComponentResult{Repo: "org/a", OIDCIssuer: issuer}, policy(func(*ImageProvenance) {}),
			"no verified Fulcio signer identity"},
		{"other issuer", TinfoilComponentResult{Repo: "org/a", OIDCIssuer: "https://other", SAN: good.SAN},
			policy(func(*ImageProvenance) {}), "unexpected OIDC issuer"},
		{"invalid pattern", good, policy(func(i *ImageProvenance) { i.WorkflowPattern = "(" }),
			"invalid workflow pattern"},
		{"SAN outside pattern", TinfoilComponentResult{Repo: "org/a", OIDCIssuer: issuer,
			SAN: "https://github.com/org/evil/.github/workflows/release.yml@refs/tags/v1"},
			policy(func(*ImageProvenance) {}), "does not match expected workflow pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tinfoilVerifySignerIdentity(tt.c, tt.img)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestTinfoilSignerIdentityErrRefusesUnknownComponent(t *testing.T) {
	sc := &TinfoilSupplyChainResult{Components: []TinfoilComponentResult{{Repo: "org/none"}}}
	repo, err := tinfoilSignerIdentityErr(sc, &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "org/a"}}})
	if err == nil || repo != "org/none" || !strings.Contains(err.Error(), "no supply chain policy entry") {
		t.Fatalf("repo = %q, err = %v, want org/none refused for no policy entry", repo, err)
	}
}

func TestTinfoilComponentsVerifiedRefusesAnyUnverifiedComponent(t *testing.T) {
	sc := &TinfoilSupplyChainResult{Components: []TinfoilComponentResult{
		{Repo: "a", SigstoreVerified: true}, {Repo: "b"},
	}}
	if tinfoilComponentsVerified(sc) {
		t.Error("tinfoilComponentsVerified = true with one unverified component")
	}
	if tinfoilComponentsVerified(&TinfoilSupplyChainResult{}) {
		t.Error("tinfoilComponentsVerified = true with no components")
	}
}

func TestVerifyComponentSignatureRefusals(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	sigstore := &ImageProvenance{Repo: "org/a", Provenance: SigstorePresent, KeyFingerprint: fp}

	t.Run("rekor error", func(t *testing.T) {
		detail, failed := verifyComponentSignature(&RekorProvenance{Err: errors.New("down")}, sigstore, "org/a", false)
		if !failed || !strings.Contains(detail, "Rekor provenance fetch failed: down") {
			t.Fatalf("failed = %v, detail = %q", failed, detail)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		detail, failed := verifyComponentSignature(&RekorProvenance{KeyFingerprint: strings.Repeat("cd", 32)}, sigstore, "org/a", false)
		if !failed || !strings.Contains(detail, "unexpected signing key fingerprint") {
			t.Fatalf("failed = %v, detail = %q", failed, detail)
		}
	})
	t.Run("matching key", func(t *testing.T) {
		if detail, failed := verifyComponentSignature(&RekorProvenance{KeyFingerprint: fp}, sigstore, "org/a", true); failed {
			t.Fatalf("matching key refused: %q", detail)
		}
	})
	t.Run("sigstore policy without key needs provider signer", func(t *testing.T) {
		img := &ImageProvenance{Repo: "org/a", Provenance: SigstorePresent}
		detail, failed := verifyComponentSignature(&RekorProvenance{}, img, "org/a", true)
		if !failed || !strings.Contains(detail, "no provider-wide key or signer identity") {
			t.Fatalf("failed = %v, detail = %q", failed, detail)
		}
		if detail, failed := verifyComponentSignature(&RekorProvenance{}, img, "org/a", false); failed {
			t.Fatalf("component signature check refused a policy with no key: %q", detail)
		}
	})
	t.Run("compose-only policy needs no signature", func(t *testing.T) {
		img := &ImageProvenance{Repo: "org/a", Provenance: ComposeBindingOnly}
		if detail, failed := verifyComponentSignature(&RekorProvenance{}, img, "org/a", true); failed {
			t.Fatalf("compose-only policy refused: %q", detail)
		}
	})
}

func TestVerifyFulcioIdentityRefusesInvalidPattern(t *testing.T) {
	img := &ImageProvenance{Repo: "org/a", WorkflowPattern: "("}
	detail, failed := verifyFulcioIdentity(&RekorProvenance{SubjectURI: "https://x"}, img, "org/a")
	if !failed || !strings.Contains(detail, "invalid workflow pattern") {
		t.Fatalf("failed = %v, detail = %q", failed, detail)
	}
}

func TestClassifyRekorEntryRefusals(t *testing.T) {
	const gh = "https://token.actions.githubusercontent.com"
	fp := strings.Repeat("ab", 32)

	t.Run("no policy entry, other issuer", func(t *testing.T) {
		for _, scPolicy := range []*SupplyChainPolicy{nil, {}} {
			kind, detail := classifyRekorEntry(&RekorProvenance{HasCert: true, OIDCIssuer: "https://other"}, nil, "org/a", scPolicy)
			if kind != rekorFailed || detail != "unexpected OIDC issuer: https://other" {
				t.Errorf("policy %v: kind = %v, detail = %q", scPolicy, kind, detail)
			}
		}
	})
	t.Run("no policy entry, GitHub issuer", func(t *testing.T) {
		kind, detail := classifyRekorEntry(&RekorProvenance{HasCert: true, OIDCIssuer: gh}, nil, "org/a", nil)
		if kind != rekorFulcio || detail != "" {
			t.Errorf("kind = %v, detail = %q", kind, detail)
		}
	})
	t.Run("pinned key mismatch", func(t *testing.T) {
		img := &ImageProvenance{Repo: "org/a", Provenance: SigstorePresent, KeyFingerprint: fp}
		kind, detail := classifyRekorEntry(&RekorProvenance{KeyFingerprint: strings.Repeat("cd", 32)}, img, "org/a", nil)
		if kind != rekorFailed || !strings.Contains(detail, "unexpected signing key fingerprint") {
			t.Errorf("kind = %v, detail = %q", kind, detail)
		}
	})
}

func TestSupplyChainPolicyValidateRefusals(t *testing.T) {
	tests := []struct {
		name string
		p    *SupplyChainPolicy
		want string
	}{
		{"nil", nil, "supply chain policy is nil"},
		{"no images", &SupplyChainPolicy{}, "no images configured"},
		{"bad image pattern", &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "org/a", WorkflowPattern: "("}}},
			`image[0] "org/a": invalid workflow pattern`},
		{"org signer without issuer", &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "a"}},
			OrgSigner: &OrgSignerPolicy{RepoPattern: "^a$"}}, "no OIDC issuer"},
		{"org signer without pattern", &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "a"}},
			OrgSigner: &OrgSignerPolicy{OIDCIssuer: "https://i"}}, "no repo pattern"},
		{"org signer with bad pattern", &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "a"}},
			OrgSigner: &OrgSignerPolicy{OIDCIssuer: "https://i", RepoPattern: "("}}, "invalid repo pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.p.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestTrustedProviderSignerRefusesWeakPolicy(t *testing.T) {
	p := &SupplyChainPolicy{}
	tests := []struct {
		name string
		img  *ImageProvenance
		want bool
	}{
		{"nil", nil, false},
		{"explicitly trusted", &ImageProvenance{ProviderSignerTrusted: true}, true},
		{"fulcio without source repos", &ImageProvenance{Provenance: FulcioSigned, OIDCIssuer: "i", WorkflowPattern: "^x$"}, false},
		{"fulcio without identity policy", &ImageProvenance{Provenance: FulcioSigned, OIDCIssuer: "i", SourceRepos: []string{"r"}}, false},
		{"fulcio with all fields", &ImageProvenance{Provenance: FulcioSigned, OIDCIssuer: "i", WorkflowPattern: "^x$", SourceRepos: []string{"r"}}, true},
		{"sigstore without key", &ImageProvenance{Provenance: SigstorePresent}, false},
		{"sigstore with key", &ImageProvenance{Provenance: SigstorePresent, KeyFingerprint: "ab"}, true},
		{"compose only", &ImageProvenance{Provenance: ComposeBindingOnly}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.TrustedProviderSigner(tt.img); got != tt.want {
				t.Errorf("TrustedProviderSigner = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSupplyChainPolicyLookupsRefuseNilAndEmptyRules(t *testing.T) {
	var nilPolicy *SupplyChainPolicy
	if nilPolicy.Lookup("org/a") != nil {
		t.Error("nil policy returned an entry")
	}
	if nilPolicy.orgImageFor("org/a") != nil {
		t.Error("nil policy built an org entry")
	}
	if (&SupplyChainPolicy{}).orgImageFor("org/a") != nil {
		t.Error("policy without an org rule built an org entry")
	}
	empty := &SupplyChainPolicy{OrgSigner: &OrgSignerPolicy{OIDCIssuer: "i"}}
	if empty.orgImageFor("org/a") != nil {
		t.Error("empty repo pattern trusted a repo")
	}
	if containsFoldCT("  ", []string{"", "x"}) {
		t.Error("blank value matched the allowlist")
	}
}

func TestLookupBySignatureSkipsSigstorePolicyWithoutKey(t *testing.T) {
	p := &SupplyChainPolicy{Images: []ImageProvenance{
		{Repo: "org/compose", Provenance: ComposeBindingOnly},
		{Repo: "org/nokey", Provenance: SigstorePresent},
	}}
	if got := p.LookupBySignature(&RekorProvenance{}); got != nil {
		t.Errorf("LookupBySignature = %+v, want nil", got)
	}
}

func composeSignerInput(img *ImageProvenance, r *RekorProvenance, repo string) *ReportInput {
	r.Digest = "sha256:d1"
	return &ReportInput{
		SupplyChainPolicy: &SupplyChainPolicy{Images: []ImageProvenance{*img}},
		Rekor:             []RekorProvenance{*r},
		DigestToRepo:      map[string]string{r.Digest: repo},
	}
}

func TestEvalComposeSignerFactorsRefuseUnrecognizedSigner(t *testing.T) {
	signed := ImageProvenance{Repo: "org/a", Provenance: SigstorePresent, KeyFingerprint: strings.Repeat("ab", 32)}

	t.Run("component repo has no policy entry", func(t *testing.T) {
		in := composeSignerInput(&signed, &RekorProvenance{KeyFingerprint: strings.Repeat("cd", 32)}, "org/unknown")
		requireFactorResult(t, evalComposeProviderSignerRecognition(in), Fail, `"org/unknown" has no provider-wide signer policy`)
		requireFactorResult(t, evalComposeComponentSignatureRecognition(in), Fail,
			`"org/unknown" has no component-specific signature policy`)
	})
	t.Run("signer is not trusted provider-wide", func(t *testing.T) {
		weak := ImageProvenance{Repo: "org/a", Provenance: FulcioSigned, OIDCIssuer: "i", WorkflowPattern: "^x$"}
		in := composeSignerInput(&weak, &RekorProvenance{HasCert: true, OIDCIssuer: "i", SubjectURI: "x"}, "org/a")
		requireFactorResult(t, evalComposeProviderSignerRecognition(in), Fail, "is not trusted provider-wide")
	})
}

func gatewaySEVInput(r *SEVVerifyResult) *ReportInput {
	return &ReportInput{GatewaySEV: r}
}

func TestEvalGatewaySEVFactorsRefuseFailedChecks(t *testing.T) {
	boom := errors.New("boom")

	requireFactor(t, evalGatewayTCBCurrent(gatewaySEVInput(&SEVVerifyResult{TCBErr: boom})), Fail,
		"gateway SEV-SNP TCB below minimum: boom")
	requireFactor(t, evalGatewayTCBNotRevoked(gatewaySEVInput(&SEVVerifyResult{TCBErr: boom})), Fail,
		"gateway SEV-SNP TCB validation failed: boom")
	requireFactor(t, evalGatewaySEVHardwareConfig(gatewaySEVInput(&SEVVerifyResult{PolicyErr: boom})), Fail,
		"gateway SEV-SNP guest policy validation failed: boom")
	requireFactor(t, evalGatewaySEVReportDataBinding(gatewaySEVInput(&SEVVerifyResult{ReportDataBindingErr: boom})), Fail,
		"gateway REPORTDATA binding failed: boom")
}

func TestEvalGatewaySEVParseDependentRefusesDebugGuest(t *testing.T) {
	got := evalGatewaySEVParseDependent(gatewaySEVInput(&SEVVerifyResult{DebugEnabled: true}))
	var debug *FactorResult
	for i := range got {
		if got[i].Name == FactorGWDebugDisabled {
			debug = &got[i]
		}
	}
	if debug == nil {
		t.Fatalf("no %s result in %+v", FactorGWDebugDisabled, got)
	}
	requireFactorResult(t, *debug, Fail, "debug bit is set")
}

func TestEvalGatewaySEVMeasurementPassesOnlyOnAllowlistMatch(t *testing.T) {
	measurement := []byte{0x01, 0x02, 0x03}
	in := gatewaySEVInput(&SEVVerifyResult{Measurement: measurement})
	in.GatewayPolicy = MeasurementPolicy{MRTDAllow: map[string]struct{}{"010203": {}}}
	requireFactor(t, evalGatewaySEVMeasurement(in), Pass, "launch measurement policy matched")

	in.GatewayPolicy = MeasurementPolicy{MRTDAllow: map[string]struct{}{"ffffff": {}}}
	requireFactor(t, evalGatewaySEVMeasurement(in), Fail, "not in policy allowlist")
}

func TestEvalNVSwitchBindingRefusesExpectedButUnboundEvidence(t *testing.T) {
	in := &ReportInput{TinfoilSC: &TinfoilSupplyChainResult{GPUHashBound: true, NVSwitchExpected: true}}
	requireFactor(t, evalNVSwitchBinding(in), Fail, "NVSwitch evidence hash mismatch")
}

func TestEvalComposeManagerTCBRefusals(t *testing.T) {
	near := &RawAttestation{BackendFormat: FormatNear}
	manager := func(q *TDXVerifyResult) *ReportInput {
		return &ReportInput{Raw: near, ComposeManager: &ComposeManagerResult{Quote: q}}
	}
	requireFactor(t, evalComposeManagerTCB(manager(&TDXVerifyResult{CollateralErr: errors.New("pcs down")})), Fail,
		"Intel PCS collateral: pcs down")
	requireFactor(t, evalComposeManagerTCB(manager(&TDXVerifyResult{})), Skip, "offline")
	requireFactor(t, evalComposeManagerTCB(manager(&TDXVerifyResult{TcbStatus: "OutOfDate"})), Fail,
		"compose-manager quote TCB status: OutOfDate")
	requireFactor(t, evalComposeManagerTCB(manager(&TDXVerifyResult{ParseErr: errors.New("bad quote")})), Fail,
		"compose-manager quote did not parse: bad quote")
}

func TestUnverifiedEvidenceWithoutRawReportsNothing(t *testing.T) {
	if got := unverifiedEvidence(&ReportInput{}); got != nil {
		t.Errorf("unverifiedEvidence = %v, want nil", got)
	}
}
