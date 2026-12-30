package attestation

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func composeDocument(t *testing.T, yaml string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"docker_compose_file": yaml})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestComposeMembership(t *testing.T) {
	digest := strings.Repeat("a", 64)
	decoy := "ignored/app@sha256:" + strings.Repeat("b", 64)
	yaml := "# " + decoy + "\nservices:\n  manager:\n    image: ${COMPOSE_MANAGER_IMAGE:-actual/manager@sha256:" + digest + "}\n    command: " + decoy + "\n  tag:\n    image: other/tag:latest\n"
	got := ExtractComposeDigests(composeDocument(t, yaml))
	if len(got.Unknown) != 1 || got.Unknown[0] != "services.*.command" {
		t.Fatal("missing fields outside image schema")
	}
	if len(got.Digests) != 1 || len(got.Repos) != 2 || got.Repos[0] != "actual/manager" || got.Repos[1] != "other/tag" {
		t.Error("image membership must follow service image fields")
	}
}

func TestComposeMembershipOverflow(t *testing.T) {
	var b strings.Builder
	b.WriteString("services:\n")
	for i := range 65 {
		fmt.Fprintf(&b, "  app%d:\n    image: repo/app@sha256:%064x\n", i, i)
	}
	if got := ExtractComposeDigests(composeDocument(t, b.String())); got.Err == nil || len(got.Digests) != 0 {
		t.Error("oversized compose returned partial membership")
	}
}

func TestComposeMembershipRejectsAmbiguity(t *testing.T) {
	good := "img/repo@sha256:" + strings.Repeat("a", 64)
	for _, doc := range []string{
		"services:\n  a: {image: one}\n  a: {image: two}",
		"services: {a: {image: one, image: two}}",
		"include: null\nservices: {a: {image: valid}}",
		"services: {a: {image: valid, extends: file}}",
		"services: {a: {image: valid, build: .}}",
		"services: {a: &a {image: valid}, b: *a}",
		"services: {a: {image: valid}}\n---\nservices: {}",
		"services: {a: {image: valid}}\n---\n[",
		"services: {a: {image: null}}",
		"services: {a: {image: \"${IMAGE}\"}}",
		"services: {a: {image: \"${IMAGE:-tag:latest}\"}}",
		"services: {a: {image: \"" + good + "!\"}}",
		"services: {a: {image: invalid@sha256:bad}}",
	} {
		got := ExtractComposeDigests(composeDocument(t, doc))
		if got.Err == nil || len(got.Images) != 0 {
			t.Errorf("accepted ambiguous compose %q", doc)
		}
	}
}

func TestComposeLiteralDefaults(t *testing.T) {
	for _, name := range []string{"COMPOSE_MANAGER_IMAGE", "OTELCOL_MANAGEMENT_IMAGE"} {
		t.Setenv(name, "wrong/image")
		got := ExtractComposeDigests(composeDocument(t, "services:\n  svc:\n    image: ${"+name+":-registry.test:5000/team/app:release@sha256:"+strings.Repeat("b", 64)+"}"))
		if got.Err != nil || len(got.Images) != 1 || got.Images[0].Repository != "registry.test:5000/team/app" {
			t.Errorf("literal default %s: %v", name, got.Err)
		}
	}
}

func FuzzComposeMembership(f *testing.F) {
	f.Add("services: {a: {image: repo/image:tag}}")
	f.Add("services: {a: {image: a, image: b}}")
	f.Add("services: {a: {image: a@sha256:" + strings.Repeat("b", 64) + "}}")
	f.Fuzz(func(t *testing.T, doc string) {
		got := ExtractComposeDigests(composeDocument(t, doc))
		if got.Err != nil && len(got.Images) != 0 {
			t.Fatal("partial result on error")
		}
		if got.Err == nil && len(got.Images) == 0 {
			t.Fatal("empty membership")
		}
	})
}

func TestComposeImageLookups(t *testing.T) {
	digest := strings.Repeat("a", 64)
	ref := func(name string) string { return name + "@sha256:" + digest }
	model := ExtractComposeDigests(composeDocument(t, "services:\n  svc: {image: "+ref("first")+"}\n  duplicate: {image: "+ref("first")+"}\n  local: {image: "+ref("local")+"}"))
	gateway := ExtractComposeDigests(composeDocument(t, "services:\n  gateway: {image: "+ref("second")+"}\n  same: {image: "+ref("first")+"}"))
	policy := &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "local", Provenance: ComposeBindingOnly, ModelTier: true}}}
	inventory := ComposeComponents(&model, &gateway, policy)
	if len(inventory.Images) != 5 || !inventory.Images[3].Gateway || inventory.Images[0].Gateway {
		t.Fatal("lost service or tier")
	}
	rc, hits := rekorIndexServer(t)
	memo := NewSupplyChainMemo()
	var checked []string
	sig, _ := inventory.LookUp(func(b ImageBatch) ([]SigstoreResult, []RekorProvenance) {
		checked = append(checked, b.Repositories[digest])
		results := memo.CheckSigstoreDigests(t.Context(), rc, b.Digests)
		return results, memo.FetchRekorForResults(t.Context(), rc, results, b.Repositories, b.Gateways, policy)
	})
	if strings.Join(checked, ",") != "first,second,first" || len(sig) != 3 || hits[digest] != 1 {
		t.Fatalf("repositories=%v, results=%d searches=%d", checked, len(sig), hits[digest])
	}
	in := &ReportInput{Inventory: inventory, SupplyChainPolicy: policy, Rekor: []RekorProvenance{{Digest: digest}}}
	in.Sigstore = []SigstoreResult{{Digest: digest, OK: true}}
	if evalSigstoreVerification(in)[0].Status != Fail {
		t.Fatal("missing final Sigstore result passed")
	}
	if !strings.Contains(missingSigner(in), "second") {
		t.Fatal("the first repository satisfied the second")
	}
	in.Rekor = append(in.Rekor, RekorProvenance{Digest: digest, batch: 1}, RekorProvenance{Digest: digest, batch: 2})
	if missingSigner(in) != "" {
		t.Fatal("unexpected extra signer requirement")
	}
}

func TestComposeMembershipInvalidDocumentBlocks(t *testing.T) {
	for _, doc := range []string{"", "services: {x: {image: a}}", `{"docker_compose_file":"services: {}","docker_compose_file":"services: {}"}`, `{"docker_compose_file":null}`} {
		model := ExtractComposeDigests(doc)
		inv := ComposeComponents(&model, &ComposeDigests{}, nil)
		if inv.Err == nil {
			t.Error("invalid document accepted")
		}
		inv.LookUp(func(ImageBatch) ([]SigstoreResult, []RekorProvenance) {
			t.Fatal("lookup on malformed input")
			return nil, nil
		})
		report := BuildReport(&ReportInput{Raw: &RawAttestation{}, Inventory: inv, SupplyChainPolicy: NoSupplyChainPolicy(), AllowFail: DefaultAllowFail})
		blocked := false
		for _, f := range report.BlockedFactors() {
			if f.Name == FactorEvidenceVerified {
				blocked = true
			}
		}
		if !blocked {
			t.Error("invalid compose did not block")
		}
	}
}

func TestComposeLoggingExtension(t *testing.T) {
	const header = "x-cvm-logging: &log {driver: local}\nservices:\n  app:\n"
	if got := ExtractComposeDigests(composeDocument(t, header+"    image: app\n    logging: *log")); got.Err != nil {
		t.Fatal(got.Err)
	}
	if got := ExtractComposeDigests(composeDocument(t, header+"    image: *log")); got.Err == nil {
		t.Error("alias selected an image")
	}
}

func TestComposeOnlyGatewayCoverage(t *testing.T) {
	policy := &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "local", GatewayTier: true, Provenance: ComposeBindingOnly}}}
	gateway := ExtractComposeDigests(composeDocument(t, "services: {gateway: {image: local@sha256:"+strings.Repeat("c", 64)+"}}"))
	model := ComposeDigests{}
	in := &ReportInput{Raw: &RawAttestation{BackendFormat: FormatACI1}, SupplyChainPolicy: policy, Inventory: ComposeComponents(&model, &gateway, policy)}
	in.Inventory.LookUp(func(ImageBatch) ([]SigstoreResult, []RekorProvenance) { t.Fatal("diagnostic lookup"); return nil, nil })
	got := findFactor(t, BuildReport(in), FactorSigstoreVerify)
	if got.Status != Fail || !strings.Contains(got.Detail, "inference host") {
		t.Error("gateway hid missing host evidence")
	}
	digest := strings.Repeat("a", 64)
	model = ExtractComposeDigests(composeDocument(t, "services: {model: {image: required@sha256:"+digest+"}}"))
	in.Raw.BackendFormat = FormatNear
	in.Inventory = ComposeComponents(&model, &gateway, policy)
	rc, hits := rekorIndexServer(t)
	memo := NewSupplyChainMemo()
	for _, inv := range []ComposeInventory{in.Inventory, ComposeComponents(&model, &gateway, policy)} {
		inv.LookUp(func(b ImageBatch) ([]SigstoreResult, []RekorProvenance) {
			results := memo.CheckSigstoreDigests(t.Context(), rc, b.Digests)
			return results, memo.FetchRekorForResults(t.Context(), rc, results, b.Repositories, b.Gateways, policy)
		})
	}
	if len(hits) != 1 || hits[digest] != 1 {
		t.Fatal("expected one required lookup and zero diagnostic requests")
	}
	in.Sigstore = []SigstoreResult{{Digest: digest, OK: true}}
	got = findFactor(t, BuildReport(in), FactorSigstoreVerify)
	if got.Status != Pass || !strings.Contains(got.Detail, "not refreshed") {
		t.Error("missing diagnostic status")
	}
}

func TestCrossTierComposeBindingOnlyRequiresLookupAndBlocks(t *testing.T) {
	signedDigest := strings.Repeat("a", 64)
	rogueDigest := strings.Repeat("e", 64)
	fp := strings.Repeat("b", 64)
	policy := &SupplyChainPolicy{
		Images: []ImageProvenance{
			{Repo: "org/signed-model", ModelTier: true, Provenance: SigstorePresent, KeyFingerprint: fp, ProviderSignerTrusted: true},
			{Repo: "org/signed-gw", GatewayTier: true, Provenance: SigstorePresent, KeyFingerprint: fp, ProviderSignerTrusted: true},
			{Repo: "prom/node-exporter", GatewayTier: true, ModelTier: false, Provenance: ComposeBindingOnly},
			{Repo: "certbot/dns-cloudflare", ModelTier: true, GatewayTier: false, Provenance: ComposeBindingOnly},
		},
	}

	cases := []struct {
		name      string
		modelDoc  string
		gwDoc     string
		rogueRepo string
	}{
		{
			name:      "gateway compose-only image injected in model CVM",
			modelDoc:  "services:\n  app: {image: org/signed-model@sha256:" + signedDigest + "}\n  backdoor: {image: prom/node-exporter@sha256:" + rogueDigest + "}",
			rogueRepo: "prom/node-exporter",
		},
		{
			name:      "model compose-only image injected in gateway CVM",
			modelDoc:  "services:\n  app: {image: org/signed-model@sha256:" + signedDigest + "}",
			gwDoc:     "services:\n  gw: {image: org/signed-gw@sha256:" + signedDigest + "}\n  backdoor: {image: certbot/dns-cloudflare@sha256:" + rogueDigest + "}",
			rogueRepo: "certbot/dns-cloudflare",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			model := ExtractComposeDigests(composeDocument(t, tc.modelDoc))
			var gw ComposeDigests
			if tc.gwDoc != "" {
				gw = ExtractComposeDigests(composeDocument(t, tc.gwDoc))
			}
			inv := ComposeComponents(&model, &gw, policy)

			var sawRogue bool
			for _, b := range inv.Batches {
				if b.Repositories[rogueDigest] == tc.rogueRepo {
					sawRogue = true
				}
			}
			if !sawRogue {
				t.Fatalf("ComposeComponents skipped lookup for cross-tier %s", tc.rogueRepo)
			}

			// Simulate signed images passing while the injected rogue image has no Rekor/Sigstore entry.
			var sig []SigstoreResult
			var rekor []RekorProvenance
			for i, b := range inv.Batches {
				for _, d := range b.Digests {
					if d == rogueDigest {
						sig = append(sig, SigstoreResult{Digest: d, OK: false, Status: 200, batch: i})
						continue
					}
					sig = append(sig, SigstoreResult{Digest: d, OK: true, batch: i})
					rekor = append(rekor, RekorProvenance{Digest: d, KeyFingerprint: fp, SETVerified: true, InclusionVerified: true, batch: i})
				}
			}
			in := &ReportInput{
				Raw:               &RawAttestation{BackendFormat: FormatNear},
				SupplyChainPolicy: policy,
				Inventory:         inv,
				Sigstore:          sig,
				Rekor:             rekor,
				AllowFail:         []string{FactorComponentRecognition},
			}
			report := BuildReport(in)
			for _, name := range []string{FactorSigstoreVerify, FactorBuildTransparency, FactorProviderSigner, FactorComponentSignature} {
				f := findFactor(t, report, name)
				if f.Status != Fail {
					t.Errorf("%s = %v (%s), want Fail for cross-tier injected %s", name, f.Status, f.Detail, tc.rogueRepo)
				}
				if !f.Enforced {
					t.Errorf("%s should be enforced", name)
				}
			}
		})
	}
}

func TestWrongTierRepoDoesNotBorrowSignerPolicy(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	policy := &SupplyChainPolicy{
		Images: []ImageProvenance{
			{
				Repo:                  "nearaidev/cloud-api",
				GatewayTier:           true,
				ModelTier:             false,
				Provenance:            FulcioSigned,
				OIDCIssuer:            issuer,
				WorkflowPattern:       `^https://github\.com/nearai/cloud-api/\.github/workflows/build\.yml@refs/heads/main$`,
				SourceRepos:           []string{"nearai/cloud-api"},
				ProviderSignerTrusted: true,
			},
			{
				Repo:                  "nearaidev/dstack-vpc",
				GatewayTier:           true,
				ModelTier:             true,
				Provenance:            FulcioSigned,
				OIDCIssuer:            issuer,
				WorkflowPattern:       `^https://github\.com/nearai/dstack-vpc/\.github/workflows/build\.yml@refs/heads/main$`,
				SourceRepos:           []string{"nearai/dstack-vpc"},
				ProviderSignerTrusted: true,
			},
		},
	}

	digest := strings.Repeat("ab", 32)
	vpcProv := RekorProvenance{
		Digest:            digest,
		SETVerified:       true,
		InclusionVerified: true,
		HasCert:           true,
		OIDCIssuer:        issuer,
		SourceRepo:        "nearai/dstack-vpc",
		SubjectURI:        "https://github.com/nearai/dstack-vpc/.github/workflows/build.yml@refs/heads/main",
		batch:             0,
	}

	if matcher := rekorPolicyMatcherForRepo(policy, "nearaidev/cloud-api", false); matcher != nil {
		t.Fatal("rekorPolicyMatcherForRepo returned non-nil matcher for gateway-only repo on model tier")
	}

	// Gateway-only nearaidev/cloud-api declared in a model manifest with
	// nearaidev/dstack-vpc provenance must fail both signer factors.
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
		}},
	}
	report := BuildReport(&ReportInput{
		Raw:               &RawAttestation{},
		Inventory:         inv,
		Rekor:             []RekorProvenance{vpcProv},
		SupplyChainPolicy: policy,
		AllowFail:         []string{FactorComponentRecognition},
	})
	for _, name := range []string{FactorProviderSigner, FactorComponentSignature} {
		f := findFactor(t, report, name)
		if f.Status != Fail {
			t.Errorf("%s = %v (%s), want Fail for prohibited-tier repo", name, f.Status, f.Detail)
		}
		if !strings.Contains(f.Detail, "not permitted in this tier") {
			t.Errorf("%s detail = %q, want tier prohibition", name, f.Detail)
		}
	}

	// An unrecognized repo on the model tier cannot borrow a gateway-only
	// signer policy.
	gwOnlyProv := RekorProvenance{
		Digest:            digest,
		SETVerified:       true,
		InclusionVerified: true,
		HasCert:           true,
		OIDCIssuer:        issuer,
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
		}},
	}
	unlistedReport := BuildReport(&ReportInput{
		Raw:               &RawAttestation{},
		Inventory:         invUnlisted,
		Rekor:             []RekorProvenance{gwOnlyProv},
		SupplyChainPolicy: policy,
		AllowFail:         []string{FactorComponentRecognition},
	})
	for _, name := range []string{FactorProviderSigner, FactorComponentSignature} {
		f := findFactor(t, unlistedReport, name)
		if f.Status != Fail {
			t.Errorf("unlisted %s = %v (%s), want Fail for gateway-only signer on model tier", name, f.Status, f.Detail)
		}
	}
}

func TestGatewayImagesCannotSatisfyHostChecks(t *testing.T) {
	digest, fp := strings.Repeat("a", 64), strings.Repeat("b", 64)
	gateway := ExtractComposeDigests(composeDocument(t, "services:\n  proxy: {image: example/gateway@sha256:"+digest+"}"))
	policy := &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "example/gateway", GatewayTier: true, Provenance: SigstorePresent, KeyFingerprint: fp, ProviderSignerTrusted: true}}}
	in := &ReportInput{Raw: &RawAttestation{}, SupplyChainPolicy: policy, Inventory: ComposeComponents(&ComposeDigests{}, &gateway, policy), Sigstore: []SigstoreResult{{Digest: digest, OK: true}}, Rekor: []RekorProvenance{{Digest: digest, KeyFingerprint: fp, SETVerified: true, InclusionVerified: true}}}
	names := []string{FactorProviderSigner, FactorComponentSignature, FactorSigstoreVerify, FactorBuildTransparency}
	check := func(want Status, enforced bool, reason string) {
		t.Helper()
		r := BuildReport(in)
		for _, name := range names {
			f := findFactor(t, r, name)
			if f.Status != want || f.Enforced != enforced || !strings.Contains(f.Detail, reason) {
				t.Errorf("%s got %v enforced=%v detail=%s", name, f.Status, f.Enforced, f.Detail)
			}
		}
	}
	check(Pass, true, "")
	in.Raw.BackendFormat = FormatACI1
	check(Fail, true, "inference host")
	in.AllowFail = names
	check(Fail, false, "inference host")
	in.Sigstore[0].OK = false
	in.Sigstore[0].Status = 404
	in.Rekor = nil
	f := findFactor(t, BuildReport(in), FactorSigstoreVerify)
	if f.Status != Fail || !strings.Contains(f.Detail, "Rekor returned no entries") || strings.Contains(f.Detail, "HTTP 404") {
		t.Error("lost gateway lookup failure")
	}
	policy.Images[0].Provenance = ComposeBindingOnly
	in.Inventory = ComposeComponents(&ComposeDigests{}, &gateway, policy)
	in.Sigstore = nil
	in.Rekor = nil
	check(Fail, false, "inference host")
	policy.Images = append(policy.Images, ImageProvenance{Repo: "example/model", ModelTier: true, Provenance: FulcioSigned})
	in.Inventory = ComposeComponents(&ComposeDigests{}, &gateway, policy)
	check(Fail, false, "inference host")
	report := BuildReport(in)
	for _, name := range names {
		f := findFactor(t, report, name)
		if strings.Contains(f.Detail, "Rekor") {
			t.Errorf("%s claimed a lookup for a compose-only gateway", name)
		}
	}
}

func TestDualTierGatewayImagesCannotMaskMissingModelHost(t *testing.T) {
	gwDigest, fp := strings.Repeat("a", 64), strings.Repeat("b", 64)
	gateway := ExtractComposeDigests(composeDocument(t, "services:\n  proxy: {image: example/gateway@sha256:"+gwDigest+"}"))
	policy := &SupplyChainPolicy{Images: []ImageProvenance{
		{Repo: "example/model", ModelTier: true, Provenance: FulcioSigned},
		{Repo: "example/gateway", GatewayTier: true, Provenance: SigstorePresent, KeyFingerprint: fp, ProviderSignerTrusted: true},
	}}
	in := &ReportInput{
		Raw:               &RawAttestation{BackendFormat: FormatNear},
		SupplyChainPolicy: policy,
		Inventory:         ComposeComponents(&ComposeDigests{}, &gateway, policy),
		Sigstore:          []SigstoreResult{{Digest: gwDigest, OK: true}},
		Rekor:             []RekorProvenance{{Digest: gwDigest, KeyFingerprint: fp, SETVerified: true, InclusionVerified: true}},
		AllowFail:         []string{FactorComponentRecognition, FactorComposeBinding},
	}

	report := BuildReport(in)
	for _, name := range []string{FactorBuildTransparency, FactorProviderSigner, FactorComponentSignature, FactorSigstoreVerify} {
		f := findFactor(t, report, name)
		if f.Status != Fail || !f.Enforced {
			t.Errorf("%s = status:%v enforced:%v, want enforced Fail when model-host compose is missing (detail=%s)",
				name, f.Status, f.Enforced, f.Detail)
		}
		if !strings.Contains(f.Detail, "inference host compose") {
			t.Errorf("%s detail = %q, want mention of missing inference host compose", name, f.Detail)
		}
	}
	if !report.Blocked() {
		t.Fatal("report should block when dual-tier model-host compose evidence is missing")
	}

	// Gateway lookup failures must still surface their real gateway detail.
	in.Sigstore = []SigstoreResult{{Digest: gwDigest, OK: false, Status: 404}}
	in.Rekor = nil
	f := findFactor(t, BuildReport(in), FactorSigstoreVerify)
	if f.Status != Fail || !strings.Contains(f.Detail, "Rekor returned no entries") {
		t.Errorf("sigstore_verification = %v (%s), want gateway lookup failure preserved", f.Status, f.Detail)
	}
}
