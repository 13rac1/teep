package attestation

import (
	"strings"
	"testing"
)

func TestGatewayRepositoryRecognition(t *testing.T) {
	policy := &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "org/model", ModelTier: true, Provenance: ComposeBindingOnly}, {Repo: "org/proxy", GatewayTier: true, Provenance: ComposeBindingOnly}}}
	for _, tc := range []struct {
		name           string
		model, gateway []string
		want           Status
		details        []string
	}{
		{"absent model", nil, []string{"org/proxy"}, Fail, []string{"no attested model", "1 gateway component"}},
		{"missing both", nil, nil, Fail, []string{"no attested model", "no attested gateway"}},
		{"unknown gateway", nil, []string{"org/unknown"}, Fail, []string{"no attested model", "org/unknown"}},
		{"mixed", []string{"org/model"}, []string{"org/one", "org/proxy", "org/two"}, Fail, []string{"1 model component", "org/one", "org/two"}},
		{"unknown both", []string{"org/other"}, []string{"org/one", "org/two"}, Fail, []string{"org/other", "org/one", "org/two"}},
		{"recognized", []string{"org/model"}, []string{"org/proxy"}, Pass, []string{"1 model component", "1 gateway component"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, allow := range []bool{true, false} {
				in := &ReportInput{Raw: &RawAttestation{}, Inventory: testTierInventory(tc.model, tc.gateway), SupplyChainPolicy: policy, GatewayTDX: &TDXVerifyResult{}}
				if allow {
					in.AllowFail = []string{FactorComponentRecognition}
					in.GatewayTDX = nil
					in.GatewaySEV = &SEVVerifyResult{}
				}
				f := findFactor(t, BuildReport(in), FactorComponentRecognition)
				if f.Status != tc.want || f.Enforced == allow {
					t.Errorf("status=%v enforced=%t", f.Status, f.Enforced)
				}
				for _, part := range tc.details {
					if !strings.Contains(f.Detail, part) {
						t.Errorf("missing %s in %s", part, f.Detail)
					}
				}
			}
		})
	}
}

func TestWrongTierRepositoryCannotSatisfyUnrelatedSignerPolicy(t *testing.T) {
	datadogFP := strings.Repeat("cd", 32)
	policy := &SupplyChainPolicy{
		Mode: ComposeSupplyChain,
		Images: []ImageProvenance{
			{
				Repo:                  "nearaidev/cloud-api",
				GatewayTier:           true,
				ModelTier:             false,
				Provenance:            FulcioSigned,
				OIDCIssuer:            "https://token.actions.githubusercontent.com",
				SourceRepos:           []string{"nearai/cloud-api"},
				WorkflowPattern:       `^https://github\.com/nearai/cloud-api/`,
				ProviderSignerTrusted: true,
			},
			{
				Repo:                  "datadog/agent",
				GatewayTier:           true,
				ModelTier:             true,
				Provenance:            SigstorePresent,
				KeyFingerprint:        datadogFP,
				ProviderSignerTrusted: true,
			},
		},
	}

	digest := strings.Repeat("ab", 32)
	datadogProv := RekorProvenance{
		Digest:            digest,
		SETVerified:       true,
		InclusionVerified: true,
		KeyFingerprint:    datadogFP,
		batch:             0,
	}

	// Rekor selection for a prohibited-tier known repo must not fall back to
	// unrelated approved signers.
	if matcher := rekorPolicyMatcherForRepo(policy, "nearaidev/cloud-api", false); matcher != nil {
		t.Fatal("rekorPolicyMatcherForRepo returned non-nil matcher for prohibited-tier known repo")
	}

	// Model compose declaring gateway-only nearaidev/cloud-api with valid
	// Datadog signature provenance must fail both signer factors.
	inv := ComposeInventory{
		Images: []ComposeImage{{
			Repository: "nearaidev/cloud-api",
			Digest:     digest,
			Gateway:    false,
		}},
		Batches: []ImageBatch{{
			Digests:      []string{digest},
			Repositories: map[string]string{digest: "nearaidev/cloud-api"},
			Gateways:     map[string]bool{digest: false},
			Rules:        map[string]*ImageProvenance{},
		}},
	}
	in := &ReportInput{
		Raw:               &RawAttestation{},
		Inventory:         inv,
		Rekor:             []RekorProvenance{datadogProv},
		SupplyChainPolicy: policy,
		AllowFail:         []string{FactorComponentRecognition},
	}
	report := BuildReport(in)
	for _, name := range []string{FactorProviderSigner, FactorComponentSignature} {
		f := findFactor(t, report, name)
		if f.Status != Fail {
			t.Errorf("%s = %v (%s), want Fail for prohibited-tier repo", name, f.Status, f.Detail)
		}
		if !strings.Contains(f.Detail, "not permitted in this tier") {
			t.Errorf("%s detail = %q, want tier prohibition", name, f.Detail)
		}
	}

	// An unrecognized repo on the model tier also cannot borrow a gateway-only
	// signer policy.
	gwOnlyProv := RekorProvenance{
		Digest:            digest,
		SETVerified:       true,
		InclusionVerified: true,
		HasCert:           true,
		OIDCIssuer:        "https://token.actions.githubusercontent.com",
		SourceRepo:        "nearai/cloud-api",
		SubjectURI:        "https://github.com/nearai/cloud-api/.github/workflows/build.yml@refs/heads/main",
		batch:             0,
	}
	if matcher := rekorPolicyMatcherForRepo(policy, "nearaidev/renamed-model", false); matcher != nil && matcher(&gwOnlyProv) != rekorNoMatch {
		t.Fatal("model-tier Rekor matcher matched a gateway-only signer policy")
	}
	invUnlisted := ComposeInventory{
		Images: []ComposeImage{{
			Repository: "nearaidev/renamed-model",
			Digest:     digest,
			Gateway:    false,
		}},
		Batches: []ImageBatch{{
			Digests:      []string{digest},
			Repositories: map[string]string{digest: "nearaidev/renamed-model"},
			Gateways:     map[string]bool{digest: false},
			Rules:        map[string]*ImageProvenance{},
		}},
	}
	unlistedReport := BuildReport(&ReportInput{
		Raw:               &RawAttestation{},
		Inventory:         invUnlisted,
		Rekor:             []RekorProvenance{gwOnlyProv},
		SupplyChainPolicy: policy,
	})
	for _, name := range []string{FactorProviderSigner, FactorComponentSignature} {
		f := findFactor(t, unlistedReport, name)
		if f.Status != Fail {
			t.Errorf("unlisted model repo %s = %v (%s), want Fail against gateway-only signer", name, f.Status, f.Detail)
		}
	}

	// An unlisted digest+repo present in both model and gateway compose must
	// keep separate tier-scoped lookups so a model-only signer cannot satisfy
	// the gateway copy via deduplication.
	bothTiers := ComposeComponents(
		&ComposeDigests{Images: []ComposeImage{{Repository: "nearaidev/shared-unlisted", Digest: digest}}},
		&ComposeDigests{Images: []ComposeImage{{Repository: "nearaidev/shared-unlisted", Digest: digest}}},
		policy,
	)
	var sawModel, sawGateway bool
	for _, b := range bothTiers.Batches {
		if gw, ok := b.Gateways[digest]; ok {
			if gw {
				sawGateway = true
			} else {
				sawModel = true
			}
		}
	}
	if !sawModel || !sawGateway {
		t.Fatalf("ComposeComponents collapsed unlisted image across tiers: sawModel=%t sawGateway=%t batches=%d", sawModel, sawGateway, len(bothTiers.Batches))
	}
}
