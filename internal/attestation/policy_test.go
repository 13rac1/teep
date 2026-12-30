package attestation_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/nanogpt"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

// ---------------------------------------------------------------------------
// Sigstore: allowlisted non-Rekor components (uses real supply chain policies)
// ---------------------------------------------------------------------------

func TestEvalSigstoreVerification_AllowlistedNonRekor(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	neardirectDigest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
	certbotDigest := "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff"
	sig := []attestation.SigstoreResult{
		{Digest: neardirectDigest, OK: true, Status: 200},
		{Digest: certbotDigest, OK: false, Status: 404},
	}
	f := attestation.AssertSingleFactorForTest(t, attestation.EvalSigstoreVerificationForTest(&attestation.ReportInput{
		Provider:          "neardirect",
		Raw:               raw,
		SupplyChainPolicy: neardirect.SupplyChainPolicy(),
		Sigstore:          sig,
		Inventory:         testInventory(map[string]string{neardirectDigest: "nearaidev/compose-manager", certbotDigest: "certbot/dns-cloudflare"}),
	}), attestation.Pass)
	if !strings.Contains(f.Detail, "1 covered by compose policy only") || strings.Contains(f.Detail, "not Sigstore-signed") {
		t.Errorf("expected a compose policy exception without a claim about signing: %s", f.Detail)
	}
}

// ---------------------------------------------------------------------------
// Build transparency log (supply chain policy) tests
// ---------------------------------------------------------------------------

func TestEvalBuildTransparencyLog(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)

	t.Run("pass_neardirect", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		sig := []attestation.SigstoreResult{{
			Digest: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
			OK:     true, Status: 200,
		}}
		rekor := []attestation.RekorProvenance{{
			Digest:            sig[0].Digest,
			HasCert:           true,
			SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
			OIDCIssuer:        "https://token.actions.githubusercontent.com",
			SourceRepo:        "nearai/compose-manager",
			SourceRepoURL:     "https://github.com/nearai/compose-manager",
			SourceCommit:      "0123456789abcdef",
			RunnerEnv:         "github-hosted",
			SETVerified:       true,
			InclusionVerified: true,
		}}
		attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: neardirect.SupplyChainPolicy(),
			Inventory:         testInventory(map[string]string{sig[0].Digest: "nearaidev/compose-manager"}),
			Sigstore:          sig,
			Rekor:             rekor,
		}), attestation.Pass)
	})

	t.Run("rejects_image_repo", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		f := attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: neardirect.SupplyChainPolicy(),
			Inventory:         testModelInventory([]string{"ghcr.io/attacker/router"}),
		}), attestation.Fail)
		if !strings.Contains(f.Detail, "not recognized") {
			t.Errorf("detail should mention component recognition: %s", f.Detail)
		}
	})

	t.Run("nearcloud_separate_allowlists", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		sig := []attestation.SigstoreResult{{
			Digest: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
			OK:     true, Status: 200,
		}}
		rekor := []attestation.RekorProvenance{{
			Digest:            sig[0].Digest,
			HasCert:           true,
			SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
			OIDCIssuer:        "https://token.actions.githubusercontent.com",
			SourceRepo:        "nearai/compose-manager",
			SourceRepoURL:     "https://github.com/nearai/compose-manager",
			SourceCommit:      "0123456789abcdef",
			RunnerEnv:         "github-hosted",
			SETVerified:       true,
			InclusionVerified: true,
		}}
		inv := testInventory(map[string]string{sig[0].Digest: "nearaidev/compose-manager"})
		inv.Images = append(inv.Images, attestation.ComposeImage{Repository: "nearaidev/dstack-vpc-client", Digest: sig[0].Digest, Gateway: true})
		attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(&attestation.ReportInput{
			Provider:          "nearcloud",
			Raw:               raw,
			SupplyChainPolicy: nearcloud.SupplyChainPolicy(),
			Inventory:         inv,
			Sigstore:          sig,
			Rekor:             rekor,
		}), attestation.Pass)
	})

	t.Run("rejects_gateway_only_image", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		f := attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: nearcloud.SupplyChainPolicy(), // has dstack-vpc-client as gateway-only
			Inventory:         testModelInventory([]string{"nearaidev/dstack-vpc-client"}),
		}), attestation.Fail)
		if !strings.Contains(strings.ToLower(f.Detail), "model component") {
			t.Errorf("detail should mention model policy rejection: %s", f.Detail)
		}
	})

	t.Run("rejects_signer", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		sig := []attestation.SigstoreResult{{
			Digest: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
			OK:     true, Status: 200,
		}}
		rekor := []attestation.RekorProvenance{{
			Digest:            sig[0].Digest,
			HasCert:           true,
			SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
			OIDCIssuer:        "https://token.actions.githubusercontent.com",
			SourceRepo:        "attacker/router",
			SourceRepoURL:     "https://github.com/attacker/router",
			SETVerified:       true,
			InclusionVerified: true,
		}}
		f := attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: neardirect.SupplyChainPolicy(),
			Inventory:         testInventory(map[string]string{sig[0].Digest: "nearaidev/compose-manager"}),
			Sigstore:          sig,
			Rekor:             rekor,
		}), attestation.Fail)
		if !strings.Contains(f.Detail, "unexpected source repo") {
			t.Errorf("detail should mention source repo rejection: %s", f.Detail)
		}
	})

	t.Run("fulcio_oidc_identity_mismatch", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		sig := []attestation.SigstoreResult{{
			Digest: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
			OK:     true, Status: 200,
		}}
		rekor := []attestation.RekorProvenance{{
			Digest:            sig[0].Digest,
			HasCert:           true,
			SubjectURI:        "https://github.com/attacker/evil-repo/.github/workflows/evil.yml@refs/heads/main",
			OIDCIssuer:        "https://token.actions.githubusercontent.com",
			SourceRepo:        "nearai/compose-manager",
			SourceRepoURL:     "https://github.com/nearai/compose-manager",
			SourceCommit:      "0123456789abcdef",
			RunnerEnv:         "github-hosted",
			SETVerified:       true,
			InclusionVerified: true,
		}}
		f := attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: neardirect.SupplyChainPolicy(),
			Inventory:         testInventory(map[string]string{sig[0].Digest: "nearaidev/compose-manager"}),
			Sigstore:          sig,
			Rekor:             rekor,
		}), attestation.Fail)
		if !strings.Contains(f.Detail, "unexpected OIDC identity") {
			t.Errorf("detail should mention OIDC identity mismatch: %s", f.Detail)
		}
	})

	t.Run("key_fingerprint_mismatch", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		composeManagerDigest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
		datadogDigest := "dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234"
		sig := []attestation.SigstoreResult{
			{Digest: composeManagerDigest, OK: true, Status: 200},
			{Digest: datadogDigest, OK: true, Status: 200},
		}
		rekor := []attestation.RekorProvenance{
			{
				Digest:            composeManagerDigest,
				HasCert:           true,
				SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
				OIDCIssuer:        "https://token.actions.githubusercontent.com",
				SourceRepo:        "nearai/compose-manager",
				SourceRepoURL:     "https://github.com/nearai/compose-manager",
				SourceCommit:      "0123456789abcdef",
				RunnerEnv:         "github-hosted",
				SETVerified:       true,
				InclusionVerified: true,
			},
			{
				Digest:            datadogDigest,
				HasCert:           false,
				KeyFingerprint:    "0000000000000000000000000000000000000000000000000000000000000000",
				SETVerified:       true,
				InclusionVerified: true,
			},
		}
		f := attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: neardirect.SupplyChainPolicy(),
			Inventory: testInventory(map[string]string{
				composeManagerDigest: "nearaidev/compose-manager",
				datadogDigest:        "datadog/agent",
			}),
			Sigstore: sig,
			Rekor:    rekor,
		}), attestation.Fail)
		if !strings.Contains(f.Detail, "unexpected signing key fingerprint") {
			t.Errorf("detail should mention key fingerprint mismatch: %s", f.Detail)
		}
	})

	t.Run("key_fingerprint_pass", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		composeManagerDigest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
		datadogDigest := "dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234"
		sig := []attestation.SigstoreResult{
			{Digest: composeManagerDigest, OK: true, Status: 200},
			{Digest: datadogDigest, OK: true, Status: 200},
		}
		rekor := []attestation.RekorProvenance{
			{
				Digest:            composeManagerDigest,
				HasCert:           true,
				SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
				OIDCIssuer:        "https://token.actions.githubusercontent.com",
				SourceRepo:        "nearai/compose-manager",
				SourceRepoURL:     "https://github.com/nearai/compose-manager",
				SourceCommit:      "0123456789abcdef",
				RunnerEnv:         "github-hosted",
				SETVerified:       true,
				InclusionVerified: true,
			},
			{
				Digest:            datadogDigest,
				HasCert:           false,
				KeyFingerprint:    "25bcab4ec8eede1e3091a14692126798c23986832ae6e5948d6f7eb0a928ab0b",
				SETVerified:       true,
				InclusionVerified: true,
			},
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: neardirect.SupplyChainPolicy(),
			Inventory: testInventory(map[string]string{
				composeManagerDigest: "nearaidev/compose-manager",
				datadogDigest:        "datadog/agent",
			}),
			Sigstore: sig,
			Rekor:    rekor,
		}), attestation.Pass)
	})

	t.Run("sigstore_entry_unverified_set_fails", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		composeManagerDigest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
		datadogDigest := "dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234dddd1234"
		sig := []attestation.SigstoreResult{
			{Digest: composeManagerDigest, OK: true, Status: 200},
			{Digest: datadogDigest, OK: true, Status: 200},
		}
		rekor := []attestation.RekorProvenance{
			{
				Digest:            composeManagerDigest,
				HasCert:           true,
				SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
				OIDCIssuer:        "https://token.actions.githubusercontent.com",
				SourceRepo:        "nearai/compose-manager",
				SourceRepoURL:     "https://github.com/nearai/compose-manager",
				SourceCommit:      "0123456789abcdef",
				RunnerEnv:         "github-hosted",
				SETVerified:       true,
				InclusionVerified: true,
			},
			{
				// Sigstore entry without SET/inclusion verification must fail.
				Digest:         datadogDigest,
				HasCert:        false,
				KeyFingerprint: "25bcab4ec8eede1e3091a14692126798c23986832ae6e5948d6f7eb0a928ab0b",
			},
		}
		f := attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(&attestation.ReportInput{
			Provider:          "neardirect",
			Raw:               raw,
			SupplyChainPolicy: neardirect.SupplyChainPolicy(),
			Inventory: testInventory(map[string]string{
				composeManagerDigest: "nearaidev/compose-manager",
				datadogDigest:        "datadog/agent",
			}),
			Sigstore: sig,
			Rekor:    rekor,
		}), attestation.Fail)
		if !strings.Contains(f.Detail, "SET verification did not succeed") {
			t.Errorf("detail should mention SET verification failure: %s", f.Detail)
		}
	})

	t.Run("no_rekor_no_policy", func(t *testing.T) {
		raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
		// Unknown provider → no supply chain policy → no Rekor → Fail
		attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(&attestation.ReportInput{
			Provider: "unknown",
			Raw:      raw,
		}), attestation.Fail)
	})
}

func TestSupplyChainComponentRecognitionFactors(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	digest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
	renamedRepo := "nearaidev/renamed-compose-manager"
	rekor := []attestation.RekorProvenance{{
		Digest:            digest,
		HasCert:           true,
		SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
		OIDCIssuer:        "https://token.actions.githubusercontent.com",
		SourceRepo:        "nearai/compose-manager",
		SourceRepoURL:     "https://github.com/nearai/compose-manager",
		SourceCommit:      "0123456789abcdef",
		RunnerEnv:         "github-hosted",
		SETVerified:       true,
		InclusionVerified: true,
	}}
	in := &attestation.ReportInput{
		Provider:          "neardirect",
		Raw:               raw,
		SupplyChainPolicy: neardirect.SupplyChainPolicy(),
		Inventory:         testInventory(map[string]string{digest: renamedRepo}),
		Rekor:             rekor,
	}

	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)
}

func TestSupplyChainSignatureRecognitionFailsWithoutComponentRepoMapping(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	digest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
	in := &attestation.ReportInput{
		Provider:          "neardirect",
		Raw:               raw,
		SupplyChainPolicy: neardirect.SupplyChainPolicy(),
		Inventory:         testInventory(map[string]string{}),
		Rekor: []attestation.RekorProvenance{{
			Digest:        digest,
			HasCert:       true,
			SubjectURI:    "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
			OIDCIssuer:    "https://token.actions.githubusercontent.com",
			SourceRepo:    "nearai/compose-manager",
			SourceRepoURL: "https://github.com/nearai/compose-manager",
			SourceCommit:  "0123456789abcdef",
			RunnerEnv:     "github-hosted",
		}},
	}

	for name, factors := range map[string][]attestation.FactorResult{
		"provider_signer":     attestation.EvalProviderSignerRecognitionForTest(in),
		"component_signature": attestation.EvalComponentSignatureRecognitionForTest(in),
	} {
		f := attestation.AssertSingleFactorForTest(t, factors, attestation.Fail)
		if !strings.Contains(f.Detail, "no associated component repo name") {
			t.Fatalf("%s detail should mention missing component repo mapping: %s", name, f.Detail)
		}
	}
}

func TestSupplyChainOpenTelemetrySignerRecognition(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	digest := "eeee1234eeee1234eeee1234eeee1234eeee1234eeee1234eeee1234eeee1234"
	const otelKeyFingerprint = "a8bd282038915eaf2ca9ac7d4cc2605ce6e7ae8aed5b19b06370e285f8a9d72e"
	in := &attestation.ReportInput{
		Provider:          "neardirect",
		Raw:               raw,
		SupplyChainPolicy: neardirect.SupplyChainPolicy(),
		Inventory:         testInventory(map[string]string{digest: "otel/opentelemetry-collector-contrib"}),
		Rekor: []attestation.RekorProvenance{{
			Digest:            digest,
			HasCert:           false,
			KeyFingerprint:    otelKeyFingerprint,
			SETVerified:       true,
			InclusionVerified: true,
		}},
	}

	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)

	modelDigest := "1111123411111234111112341111123411111234111112341111123411111234"
	modelRekor := attestation.RekorProvenance{
		Digest:            modelDigest,
		HasCert:           true,
		SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
		OIDCIssuer:        neardirect.GithubOIDC,
		SourceRepo:        "nearai/compose-manager",
		SourceRepoURL:     "https://github.com/nearai/compose-manager",
		SourceCommit:      "0123456789abcdef",
		RunnerEnv:         "github-hosted",
		SETVerified:       true,
		InclusionVerified: true,
	}
	nearcloudInv := testDualTierInventory(
		map[string]string{modelDigest: "nearaidev/compose-manager"},
		map[string]string{digest: "otel/opentelemetry-collector-contrib"},
	)
	in.Provider = "nearcloud"
	in.SupplyChainPolicy = nearcloud.SupplyChainPolicy()
	in.Inventory = nearcloudInv
	in.Rekor = []attestation.RekorProvenance{
		modelRekor,
		{
			Digest:            digest,
			HasCert:           false,
			KeyFingerprint:    otelKeyFingerprint,
			SETVerified:       true,
			InclusionVerified: true,
		},
	}
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)

	// Keyless Fulcio OIDC signing via GitHub Actions release tag workflow.
	in.Rekor = []attestation.RekorProvenance{
		modelRekor,
		{
			Digest:            digest,
			HasCert:           true,
			OIDCIssuer:        neardirect.GithubOIDC,
			SubjectURI:        "https://github.com/open-telemetry/opentelemetry-collector-releases/.github/workflows/base-release.yaml@refs/tags/v0.165.0",
			SourceRepo:        "open-telemetry/opentelemetry-collector-releases",
			KeyFingerprint:    "f379ce1dd4188541000000000000000000000000000000000000000000000000",
			SETVerified:       true,
			InclusionVerified: true,
		},
	}
	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)

	// Negative: Fulcio cert from a branch (not a release tag) must fail closed.
	in.Rekor[1].SubjectURI = "https://github.com/open-telemetry/opentelemetry-collector-releases/.github/workflows/base-release.yaml@refs/heads/main"
	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)

	// Negative: raw key with unrecognized fingerprint must fail closed.
	in.Rekor = []attestation.RekorProvenance{
		modelRekor,
		{
			Digest:            digest,
			HasCert:           false,
			KeyFingerprint:    "0000000000000000000000000000000000000000000000000000000000000000",
			SETVerified:       true,
			InclusionVerified: true,
		},
	}
	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)

	// Negative: non-Fulcio X.509 cert must fail closed even if KeyFingerprint matches.
	in.Rekor = []attestation.RekorProvenance{
		modelRekor,
		{
			Digest:            digest,
			HasCert:           false,
			HasNonFulcioCert:  true,
			KeyFingerprint:    otelKeyFingerprint,
			SETVerified:       true,
			InclusionVerified: true,
		},
	}
	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
}

func TestSupplyChainNearcloudAlpineSignerRecognition(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	digest := "aaaa1234aaaa1234aaaa1234aaaa1234aaaa1234aaaa1234aaaa1234aaaa1234"
	modelDigest := "bbbb1234bbbb1234bbbb1234bbbb1234bbbb1234bbbb1234bbbb1234bbbb1234"
	inv := testDualTierInventory(
		map[string]string{modelDigest: "nearaidev/compose-manager"},
		map[string]string{digest: "alpine"},
	)
	in := &attestation.ReportInput{
		Provider:          "nearcloud",
		Raw:               raw,
		SupplyChainPolicy: nearcloud.SupplyChainPolicy(),
		Inventory:         inv,
		Rekor: []attestation.RekorProvenance{
			{
				Digest:            modelDigest,
				HasCert:           true,
				SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
				OIDCIssuer:        neardirect.GithubOIDC,
				SourceRepo:        "nearai/compose-manager",
				SourceRepoURL:     "https://github.com/nearai/compose-manager",
				SourceCommit:      "0123456789abcdef",
				RunnerEnv:         "github-hosted",
				SETVerified:       true,
				InclusionVerified: true,
			},
			{
				Digest:            digest,
				HasCert:           true,
				SignatureVerified: true,
				OIDCIssuer:        neardirect.GithubOIDC,
				SubjectURI:        "https://github.com/docker/github-builder-experimental/.github/workflows/bake.yml@refs/heads/build-distributed",
				SourceRepo:        "docker/github-builder-experimental",
				SETVerified:       true,
				InclusionVerified: true,
			},
		},
	}

	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)
}

func TestSupplyChainRejectsUnverifiedRekorProofWhenTransparencyAllowed(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	digest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
	const otelKeyFingerprint = "a8bd282038915eaf2ca9ac7d4cc2605ce6e7ae8aed5b19b06370e285f8a9d72e"

	cases := []struct {
		name  string
		repo  string
		rekor attestation.RekorProvenance
	}{
		{
			name: "fulcio_unverified_set",
			repo: "nearaidev/compose-manager",
			rekor: attestation.RekorProvenance{
				Digest:            digest,
				HasCert:           true,
				SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
				OIDCIssuer:        "https://token.actions.githubusercontent.com",
				SourceRepo:        "nearai/compose-manager",
				SourceRepoURL:     "https://github.com/nearai/compose-manager",
				SourceCommit:      "0123456789abcdef",
				RunnerEnv:         "github-hosted",
				SETVerified:       false,
				InclusionVerified: true,
			},
		},
		{
			name: "fulcio_failed_inclusion",
			repo: "nearaidev/compose-manager",
			rekor: attestation.RekorProvenance{
				Digest:            digest,
				HasCert:           true,
				SubjectURI:        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master",
				OIDCIssuer:        "https://token.actions.githubusercontent.com",
				SourceRepo:        "nearai/compose-manager",
				SourceRepoURL:     "https://github.com/nearai/compose-manager",
				SourceCommit:      "0123456789abcdef",
				RunnerEnv:         "github-hosted",
				SETVerified:       true,
				InclusionVerified: false,
				InclusionErr:      errors.New("bad merkle proof"),
			},
		},
		{
			name: "raw_key_failed_set",
			repo: "otel/opentelemetry-collector-contrib",
			rekor: attestation.RekorProvenance{
				Digest:            digest,
				HasCert:           false,
				KeyFingerprint:    otelKeyFingerprint,
				SETVerified:       false,
				SETErr:            errors.New("bad SET signature"),
				InclusionVerified: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := &attestation.ReportInput{
				Provider:          "neardirect",
				Raw:               raw,
				SupplyChainPolicy: neardirect.SupplyChainPolicy(),
				Inventory:         testInventory(map[string]string{digest: tc.repo}),
				Sigstore:          []attestation.SigstoreResult{{Digest: digest, OK: true, Status: 200}},
				Rekor:             []attestation.RekorProvenance{tc.rekor},
				AllowFail:         []string{attestation.FactorBuildTransparency},
			}
			attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Fail)
			attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
			attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)

			report := attestation.BuildReport(in)
			for _, factorName := range []string{attestation.FactorProviderSigner, attestation.FactorComponentSignature} {
				found := false
				for _, f := range report.Factors {
					if f.Name == factorName {
						found = true
						if f.Status != attestation.Fail || !f.Enforced {
							t.Errorf("%s = status:%v enforced:%v, want enforced Fail", factorName, f.Status, f.Enforced)
						}
					}
				}
				if !found {
					t.Errorf("factor %s missing from report", factorName)
				}
			}
		})
	}
}

func TestSupplyChainComponentRecognitionNanoGPTComposeOnly(t *testing.T) {
	nonce := attestation.NewNonce()
	raw := attestation.BuildMinimalRawForTest(nonce, attestation.ValidSigningKeyForTest(t))
	in := &attestation.ReportInput{
		Provider:          "nanogpt",
		Raw:               raw,
		SupplyChainPolicy: nanogpt.SupplyChainPolicy(),
		Inventory:         testModelInventory([]string{"alpine"}),
	}

	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.NotApplicable)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.NotApplicable)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.NotApplicable)
}

// tinfoilComponent builds a TinfoilComponentResult for repo with a verified
// Fulcio signer identity matching the given workflow file and tag, i.e. what
// tinfoil.SigstoreVerifier.FetchAndVerify records on a successful
// verification (see tinfoil.SignerIdentity).
func tinfoilComponent(repo, workflow, tag string) attestation.TinfoilComponentResult {
	return attestation.TinfoilComponentResult{
		Repo:             repo,
		SigstoreVerified: true,
		OIDCIssuer:       tinfoil.GithubActionsOIDCIssuer,
		SAN:              fmt.Sprintf("https://github.com/%s/.github/workflows/%s@refs/tags/%s", repo, workflow, tag),
	}
}

func TestSupplyChainComponentRecognitionTinfoil(t *testing.T) {
	sc := &attestation.TinfoilSupplyChainResult{
		SigstoreVerified: true,
		SigstoreDetail:   "Sigstore DSSE verified for tinfoilsh/confidential-model-router",
		Components: []attestation.TinfoilComponentResult{
			tinfoilComponent(tinfoil.RouterRepo, "tinfoil-release-publish.yml", "v0.0.18"),
			tinfoilComponent(tinfoil.HardwareMeasurementsRepo, "build.yml", "v0.0.35"),
		},
	}
	in := &attestation.ReportInput{TinfoilSC: sc, SupplyChainPolicy: tinfoil.CloudSupplyChainPolicy()}

	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)
}

// TestSupplyChainComponentRecognitionTinfoil_NewTagStillAllowed checks that
// a known component re-signed by the same trusted signer under a new
// release tag is still recognized (the workflow pattern is independent of
// the release tag; SEE: tinfoil.WorkflowPattern).
func TestSupplyChainComponentRecognitionTinfoil_NewTagStillAllowed(t *testing.T) {
	sc := &attestation.TinfoilSupplyChainResult{
		SigstoreVerified: true,
		Components: []attestation.TinfoilComponentResult{
			tinfoilComponent(tinfoil.RouterRepo, "tinfoil-release-publish.yml", "v9.9.99-brand-new"),
			tinfoilComponent(tinfoil.HardwareMeasurementsRepo, "build.yml", "v9.9.99-brand-new"),
		},
	}
	in := &attestation.ReportInput{TinfoilSC: sc, SupplyChainPolicy: tinfoil.CloudSupplyChainPolicy()}

	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)
}

func TestSupplyChainComponentRecognitionTinfoilFailures(t *testing.T) {
	t.Run("unknown_repo", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent("attacker/confidential-model-router", "release.yml", "v0.0.1"),
				},
			},
			SupplyChainPolicy: tinfoil.CloudSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	t.Run("support_component_signature_error", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent(tinfoil.RouterRepo, "tinfoil-release-publish.yml", "v0.0.18"),
					{Repo: tinfoil.HardwareMeasurementsRepo, SigstoreErr: errors.New("fetch failed")},
				},
			},
			SupplyChainPolicy: tinfoil.CloudSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	t.Run("wrong_oidc_issuer", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					{
						Repo:             tinfoil.RouterRepo,
						SigstoreVerified: true,
						OIDCIssuer:       "https://attacker.example/oidc",
						SAN:              "https://github.com/tinfoilsh/confidential-model-router/.github/workflows/tinfoil-release-publish.yml@refs/tags/v0.0.18",
					},
					tinfoilComponent(tinfoil.HardwareMeasurementsRepo, "build.yml", "v0.0.35"),
				},
			},
			SupplyChainPolicy: tinfoil.CloudSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	t.Run("wrong_repo_in_san", func(t *testing.T) {
		// Attested signer identity is a legitimate tinfoilsh GH Actions
		// identity, but for a *different* repo than the one being checked —
		// e.g. a component-swap where the router's Sigstore-verified digest
		// somehow points at the hardware-measurements repo's signature.
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent(tinfoil.HardwareMeasurementsRepo, "tinfoil-release-publish.yml", "v0.0.18"),
					tinfoilComponent(tinfoil.HardwareMeasurementsRepo, "build.yml", "v0.0.35"),
				},
			},
			SupplyChainPolicy: tinfoil.CloudSupplyChainPolicy(),
		}
		in.TinfoilSC.Components[0].Repo = tinfoil.RouterRepo // recognized repo, mismatched SAN
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	// A repo missing from directModelRepos but carrying a verified tinfoilsh
	// org signer identity: the enforced signer factors pass via the OrgSigner
	// rule; only allow-fail component_recognition fails (WARN, not block).
	// Guards the GH #118 requirement that a new Tinfoil model works without
	// a teep release.
	t.Run("unlisted_org_signed_direct_model_repo", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent("tinfoilsh/confidential-brand-new-model", "tinfoil-release-publish.yml", "v0.0.1"),
				},
			},
			SupplyChainPolicy: tinfoil.DirectSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)
	})

	t.Run("unlisted_org_repo_wrong_san_repo", func(t *testing.T) {
		// An unlisted org repo whose verified SAN belongs to a different
		// tinfoilsh repo must fail: the SAN-to-repo binding holds for
		// org-trusted repos too (SEE: orgImageFor).
		component := tinfoilComponent(tinfoil.HardwareMeasurementsRepo, "tinfoil-release-publish.yml", "v0.0.1")
		component.Repo = "tinfoilsh/confidential-brand-new-model"
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components:       []attestation.TinfoilComponentResult{component},
			},
			SupplyChainPolicy: tinfoil.DirectSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	t.Run("unlisted_org_repo_wrong_issuer", func(t *testing.T) {
		component := tinfoilComponent("tinfoilsh/confidential-brand-new-model", "tinfoil-release-publish.yml", "v0.0.1")
		component.OIDCIssuer = "https://attacker.example/oidc"
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components:       []attestation.TinfoilComponentResult{component},
			},
			SupplyChainPolicy: tinfoil.DirectSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	t.Run("known_direct_model_repo", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent("tinfoilsh/confidential-gemma4-31b", "tinfoil-release-publish.yml", "v0.0.42"),
					tinfoilComponent(tinfoil.HardwareMeasurementsRepo, "build.yml", "v0.0.35"),
				},
			},
			SupplyChainPolicy: tinfoil.DirectSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Pass)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)
	})

	t.Run("nil_policy_fails_closed", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent(tinfoil.RouterRepo, "tinfoil-release-publish.yml", "v0.0.18"),
				},
			},
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	// A tinfoilsh repo outside the enclave namespace must not reach the org
	// signer rule. The rule builds the expected SAN from the attested repo
	// name, so a wider orgRepoPattern would make the enforced
	// component_signature_recognition factor pass for any org repo with a
	// Fulcio-signed release. Before GH #118 this factor rejected such a repo.
	t.Run("non_confidential_org_repo_fails_enforced_factors", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent("tinfoilsh/verifier", "tinfoil-release-publish.yml", "v0.0.7"),
				},
			},
			SupplyChainPolicy: tinfoil.DirectSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	// An empty RepoPattern compiles and matches every string, so a
	// zero-value OrgSignerPolicy must be rejected by orgImageFor rather than
	// granting org trust to every repo. Validate rejects it at startup; this
	// pins the evaluator behavior independently of Validate.
	t.Run("empty_org_repo_pattern_trusts_nothing", func(t *testing.T) {
		policy := tinfoil.DirectSupplyChainPolicy()
		policy.OrgSigner.RepoPattern = ""
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent("tinfoilsh/confidential-brand-new-model", "tinfoil-release-publish.yml", "v0.0.1"),
				},
			},
			SupplyChainPolicy: policy,
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
		attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	})

	// The SigstoreVerified and SigstoreErr scalars describe the first repo
	// only. A later component that failed verification must not report Pass
	// on build_transparency_log, the same vacuous-truth removal applied to
	// tinfoilComponentsVerified.
	t.Run("build_transparency_fails_on_later_component_error", func(t *testing.T) {
		in := &attestation.ReportInput{
			TinfoilSC: &attestation.TinfoilSupplyChainResult{
				SigstoreVerified: true,
				SigstoreDetail:   "Sigstore DSSE verified for " + tinfoil.RouterRepo,
				Components: []attestation.TinfoilComponentResult{
					tinfoilComponent(tinfoil.RouterRepo, "tinfoil-release-publish.yml", "v0.0.18"),
					{Repo: tinfoil.HardwareMeasurementsRepo, SigstoreErr: errors.New("fetch attestation: HTTP 500")},
				},
			},
			SupplyChainPolicy: tinfoil.CloudSupplyChainPolicy(),
		}
		attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Fail)
	})
}

// ---------------------------------------------------------------------------
// GH #118 part 2: mandatory supply chain policy — nil-policy hole closure
// ---------------------------------------------------------------------------

// TestSupplyChainPolicy_NilPolicyWithDataFailsClosed is a regression test for
// the commit 766cb3f failure mode (GH #118): raw attestation produced real
// compose/component supply chain data (ImageRepos, Rekor provenance) but no
// SupplyChainPolicy was configured to validate it. The compose/component
// dispatchers must render Fail ("supply chain data is present but no policy
// is configured"), not pass as NotApplicable without an error.
func TestSupplyChainPolicy_NilPolicyWithDataFailsClosed(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	digest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
	in := &attestation.ReportInput{
		Provider:          "testprovider",
		Raw:               raw,
		SupplyChainPolicy: nil, // accidentally omitted, as in commit 766cb3f
		Inventory:         testInventory(map[string]string{digest: "myrepo/model"}),
		Rekor: []attestation.RekorProvenance{{
			Digest:  digest,
			HasCert: true,
		}},
	}

	for name, factors := range map[string][]attestation.FactorResult{
		"component_recognition":  attestation.EvalComponentRecognitionForTest(in),
		"provider_signer":        attestation.EvalProviderSignerRecognitionForTest(in),
		"component_signature":    attestation.EvalComponentSignatureRecognitionForTest(in),
		"build_transparency_log": attestation.EvalBuildTransparencyLogForTest(in),
	} {
		f := attestation.AssertSingleFactorForTest(t, factors, attestation.Fail)
		if !strings.Contains(f.Detail, "no policy is configured") {
			t.Errorf("%s detail = %q, want mention of missing policy", name, f.Detail)
		}
	}
}

// TestSupplyChainPolicy_NilPolicyNoDataStaysNotApplicable confirms that a nil
// SupplyChainPolicy with no compose/component data extracted (a provider that
// genuinely produced no supply chain evidence in this attestation) still
// reports NotApplicable rather than Fail — only data-present-but-unvalidated
// must fail closed.
func TestSupplyChainPolicy_NilPolicyNoDataStaysNotApplicable(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	in := &attestation.ReportInput{
		Provider:          "testprovider",
		Raw:               raw,
		SupplyChainPolicy: nil,
	}

	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentRecognitionForTest(in), attestation.NotApplicable)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.NotApplicable)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.NotApplicable)
	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Fail) // no build transparency log at all
}

// TestSupplyChainPolicy_SentinelIsNotApplicable confirms that the explicit
// attestation.NoSupplyChainPolicy() sentinel reports NotApplicable — even
// when compose data happens to be present — because "no supply chain
// policy" is a reviewed decision for this provider, distinct from an
// accidental nil.
func TestSupplyChainPolicy_SentinelIsNotApplicable(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	in := &attestation.ReportInput{
		Provider:          "chutes",
		Raw:               raw,
		SupplyChainPolicy: attestation.NoSupplyChainPolicy(),
		Inventory:         testModelInventory([]string{"myrepo/model"}), // even with data present
	}

	for name, factors := range map[string][]attestation.FactorResult{
		"component_recognition": attestation.EvalComponentRecognitionForTest(in),
		"provider_signer":       attestation.EvalProviderSignerRecognitionForTest(in),
		"component_signature":   attestation.EvalComponentSignatureRecognitionForTest(in),
	} {
		f := attestation.AssertSingleFactorForTest(t, factors, attestation.NotApplicable)
		if !strings.Contains(f.Detail, "reviewed decision") {
			t.Errorf("%s detail = %q, want mention of reviewed decision", name, f.Detail)
		}
	}
	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.NotApplicable)
}

// TestNoSupplyChainPolicy_IsNoSupplyChainSurface checks the sentinel
// constructor and its nil-safe predicate.
func TestNoSupplyChainPolicy_IsNoSupplyChainSurface(t *testing.T) {
	sentinel := attestation.NoSupplyChainPolicy()
	if !sentinel.IsNoSupplyChainSurface() {
		t.Error("NoSupplyChainPolicy().IsNoSupplyChainSurface() = false, want true")
	}

	var nilPolicy *attestation.SupplyChainPolicy
	if nilPolicy.IsNoSupplyChainSurface() {
		t.Error("nil.IsNoSupplyChainSurface() = true, want false")
	}

	realPolicy := neardirect.SupplyChainPolicy()
	if realPolicy.IsNoSupplyChainSurface() {
		t.Error("real policy IsNoSupplyChainSurface() = true, want false")
	}
}

// TestSupplyChainPolicy_Validate exercises the startup-validation entry
// point: nil is always rejected, the sentinel is always accepted, and a
// non-sentinel policy with zero images is rejected.
func TestSupplyChainPolicy_Validate(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		var p *attestation.SupplyChainPolicy
		if err := p.Validate(); err == nil {
			t.Error("Validate() on nil = nil, want error")
		}
	})
	t.Run("sentinel", func(t *testing.T) {
		if err := attestation.NoSupplyChainPolicy().Validate(); err != nil {
			t.Errorf("Validate() on sentinel = %v, want nil", err)
		}
	})
	t.Run("empty_non_sentinel", func(t *testing.T) {
		p := &attestation.SupplyChainPolicy{}
		if err := p.Validate(); err == nil {
			t.Error("Validate() on empty non-sentinel policy = nil, want error")
		}
	})
	t.Run("real_policy", func(t *testing.T) {
		if err := neardirect.SupplyChainPolicy().Validate(); err != nil {
			t.Errorf("Validate() on real policy = %v, want nil", err)
		}
	})
	t.Run("tinfoil_cloud", func(t *testing.T) {
		if err := tinfoil.CloudSupplyChainPolicy().Validate(); err != nil {
			t.Errorf("Validate() on tinfoil cloud policy = %v, want nil", err)
		}
	})
	t.Run("tinfoil_direct", func(t *testing.T) {
		if err := tinfoil.DirectSupplyChainPolicy().Validate(); err != nil {
			t.Errorf("Validate() on tinfoil direct policy = %v, want nil", err)
		}
	})
	t.Run("org_signer_invalid_repo_pattern", func(t *testing.T) {
		p := tinfoil.DirectSupplyChainPolicy()
		p.OrgSigner.RepoPattern = "([unclosed"
		if err := p.Validate(); err == nil {
			t.Error("Validate() with invalid org signer repo pattern = nil, want error")
		}
	})
	t.Run("org_signer_missing_issuer", func(t *testing.T) {
		p := tinfoil.DirectSupplyChainPolicy()
		p.OrgSigner.OIDCIssuer = ""
		if err := p.Validate(); err == nil {
			t.Error("Validate() with empty org signer OIDC issuer = nil, want error")
		}
	})
}

// TestTinfoilOrgSignerWarnNotBlock pins the allow-fail invariants behind
// the GH #118 new-model semantics: component_recognition (the only factor
// an unlisted org-signed repo fails) must be allow-fail by default for both
// Tinfoil providers, while the signer factors stay enforced.
func TestTinfoilOrgSignerWarnNotBlock(t *testing.T) {
	for name, allowFail := range map[string][]string{
		"tinfoil_v3_cloud":  attestation.TinfoilCloudDefaultAllowFail,
		"tinfoil_v3_direct": attestation.TinfoilDirectDefaultAllowFail,
	} {
		allowed := make(map[string]bool, len(allowFail))
		for _, f := range allowFail {
			allowed[f] = true
		}
		if !allowed[attestation.FactorComponentRecognition] {
			t.Errorf("%s: component_recognition not in default allow_fail; an unlisted org-signed repo would block", name)
		}
		for _, enforced := range []string{attestation.FactorProviderSigner, attestation.FactorComponentSignature} {
			if allowed[enforced] {
				t.Errorf("%s: %s is in default allow_fail; signer policy would be advisory only", name, enforced)
			}
		}
	}
}

// TestBuildReport_MissingPolicyBlocksRequest is an end-to-end regression test
// for the commit 766cb3f failure mode at the BuildReport level: a compose
// report with real component data (ImageRepos, Rekor) but no SupplyChainPolicy
// configured must render the affected factors Fail and, because
// provider_signer_recognition / component_signature_recognition are enforced
// by default (not in DefaultAllowFail), the overall report must be Blocked.
func TestBuildReport_MissingPolicyBlocksRequest(t *testing.T) {
	nonce := attestation.NewNonce()
	sigKey := attestation.ValidSigningKeyForTest(t)
	raw := attestation.BuildMinimalRawForTest(nonce, sigKey)
	digest := "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"

	report := attestation.BuildReport(&attestation.ReportInput{
		Provider:          "testprovider",
		Model:             "m",
		Raw:               raw,
		Nonce:             nonce,
		AllowFail:         attestation.DefaultAllowFail,
		SupplyChainPolicy: nil, // accidentally omitted, as in commit 766cb3f
		Inventory:         testInventory(map[string]string{digest: "myrepo/model"}),
		Rekor: []attestation.RekorProvenance{{
			Digest:  digest,
			HasCert: true,
		}},
	})

	if !report.Blocked() {
		t.Fatal("expected report.Blocked() = true when compose data is present but no supply chain policy is configured")
	}
	for _, name := range []string{"provider_signer_recognition", "component_signature_recognition"} {
		f := findFactorForTest(t, report, name)
		if f.Status != attestation.Fail {
			t.Errorf("factor %q: got %s, want Fail", name, f.Status)
		}
		if !f.Enforced {
			t.Errorf("factor %q: got Enforced=false, want true (not in DefaultAllowFail)", name)
		}
	}
}

func findFactorForTest(t *testing.T, report *attestation.VerificationReport, name string) attestation.FactorResult {
	t.Helper()
	for _, f := range report.Factors {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("factor %q not found in report", name)
	return attestation.FactorResult{}
}

// ---------------------------------------------------------------------------
// Supply chain policy tests (use real provider policies)
// ---------------------------------------------------------------------------

func TestSupplyChainPolicyNanoGPT(t *testing.T) {
	p := nanogpt.SupplyChainPolicy()

	for _, repo := range []string{
		"alpine", "dstacktee/dstack-ingress", "dstacktee/vllm-proxy",
		"haproxy", "lmsysorg/sglang", "mondaylord/vllm-openai",
		"phalanetwork/vllm-proxy", "python", "redis", "vllm/vllm-openai",
	} {
		if !p.AllowedInModel(repo) {
			t.Errorf("repo %q should be allowed in model tier", repo)
		}
	}
	if p.AllowedInModel("attacker/evil-image") {
		t.Error("unexpected repo should not be allowed")
	}
	// The ACI/1 models answer with the private-ai-gateway's attestation.
	if !p.AllowedInGateway("ghcr.io/dstack-tee/dstack-ingress") {
		t.Error("NanoGPT policy should list the private-ai-gateway images")
	}
}

func TestGatewayRepoNames(t *testing.T) {
	p := nearcloud.SupplyChainPolicy()
	names := p.GatewayRepoNames()
	want := []string{"datadog/agent", "otel/opentelemetry-collector-contrib", "nearaidev/dstack-vpc-client", "nearaidev/dstack-vpc", "alpine", "nearaidev/cloud-api", "nearaidev/cvm-ingress"}
	if len(names) != len(want) {
		t.Fatalf("GatewayRepoNames() = %v (len %d), want len %d", names, len(names), len(want))
	}
	for i, name := range names {
		if name != want[i] {
			t.Errorf("GatewayRepoNames()[%d] = %q, want %q", i, name, want[i])
		}
	}
}

func TestGatewayRepoNames_NoGateway(t *testing.T) {
	p := neardirect.SupplyChainPolicy()
	names := p.GatewayRepoNames()
	if len(names) != 0 {
		t.Errorf("GatewayRepoNames() = %v, want empty", names)
	}
}

func TestHasRTMRPolicy_OutOfRange(t *testing.T) {
	p := attestation.MeasurementPolicy{}
	if p.HasRTMRPolicy(-1) {
		t.Error("HasRTMRPolicy(-1) = true, want false")
	}
	if p.HasRTMRPolicy(4) {
		t.Error("HasRTMRPolicy(4) = true, want false (out of range)")
	}
}

func TestHasRTMRPolicy_WithPolicy(t *testing.T) {
	p := attestation.MeasurementPolicy{
		RTMRAllow: [4]map[string]struct{}{
			0: {"allowed_mrtd": {}},
		},
	}
	if !p.HasRTMRPolicy(0) {
		t.Error("HasRTMRPolicy(0) = false, want true")
	}
	if p.HasRTMRPolicy(1) {
		t.Error("HasRTMRPolicy(1) = true, want false (no policy for RTMR1)")
	}
}

// A successful lookup of the first image cannot authenticate a second image
// whose lookup failed, even if the policy permits the lookup failure.
func TestSignerChecksRequireEveryDigest(t *testing.T) {
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const repo = "otel/opentelemetry-collector-contrib"
	in := &attestation.ReportInput{
		Provider: "neardirect", Raw: attestation.BuildMinimalRawForTest(attestation.NewNonce(), attestation.ValidSigningKeyForTest(t)),
		SupplyChainPolicy: neardirect.SupplyChainPolicy(),
		Inventory:         testInventory(map[string]string{first: repo, second: repo}),
		Rekor:             []attestation.RekorProvenance{{Digest: first, KeyFingerprint: "a8bd282038915eaf2ca9ac7d4cc2605ce6e7ae8aed5b19b06370e285f8a9d72e", SETVerified: true, InclusionVerified: true}},
	}
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Fail)
	attestation.AssertSingleFactorForTest(t, attestation.EvalBuildTransparencyLogForTest(in), attestation.Fail)
	other := in.Rekor[0]
	other.Digest = second
	in.Rekor = append(in.Rekor, other)
	attestation.AssertSingleFactorForTest(t, attestation.EvalProviderSignerRecognitionForTest(in), attestation.Pass)
	attestation.AssertSingleFactorForTest(t, attestation.EvalComponentSignatureRecognitionForTest(in), attestation.Pass)
}

func testInventory(repos map[string]string) attestation.ComposeInventory {
	inv := attestation.ComposeInventory{Batches: []attestation.ImageBatch{{Repositories: repos}}}
	for digest, repo := range repos {
		inv.Images = append(inv.Images, attestation.ComposeImage{Repository: repo, Digest: digest})
	}
	return inv
}

func testDualTierInventory(modelRepos, gwRepos map[string]string) attestation.ComposeInventory {
	repos := make(map[string]string, len(modelRepos)+len(gwRepos))
	gateways := make(map[string]bool, len(gwRepos))
	inv := attestation.ComposeInventory{Batches: []attestation.ImageBatch{{Repositories: repos, Gateways: gateways}}}
	for digest, repo := range modelRepos {
		repos[digest] = repo
		inv.Images = append(inv.Images, attestation.ComposeImage{Repository: repo, Digest: digest})
	}
	for digest, repo := range gwRepos {
		repos[digest] = repo
		gateways[digest] = true
		inv.Images = append(inv.Images, attestation.ComposeImage{Repository: repo, Digest: digest, Gateway: true})
	}
	return inv
}

func testModelInventory(model []string) attestation.ComposeInventory {
	var inv attestation.ComposeInventory
	for _, repo := range model {
		inv.Images = append(inv.Images, attestation.ComposeImage{Repository: repo})
	}
	return inv
}

func TestSupplyChainRepositoryUniqueness(t *testing.T) {
	model := attestation.ImageProvenance{Repo: "ghcr.io/example/service", ModelTier: true}
	gateway := attestation.ImageProvenance{Repo: " GHCR.IO/Example/Service ", GatewayTier: true, Provenance: attestation.ComposeBindingOnly}
	for _, images := range [][]attestation.ImageProvenance{{model, gateway}, {gateway, model}, {{Repo: "  "}}} {
		p := &attestation.SupplyChainPolicy{Images: images}
		if err := p.Validate(); err == nil {
			t.Error("accepted ambiguous or empty repository")
		}
	}
	model.GatewayTier = true
	p := &attestation.SupplyChainPolicy{Images: []attestation.ImageProvenance{model}}
	if err := p.Validate(); err != nil || p.Lookup(gateway.Repo) != &p.Images[0] {
		t.Fatal("single policy for both tiers must resolve consistently")
	}
}

func TestNoSupplyChainPolicyRejectsDeclarations(t *testing.T) {
	for _, p := range []*attestation.SupplyChainPolicy{
		{Mode: attestation.NoSupplyChainSurface, Images: []attestation.ImageProvenance{{Repo: "example/service"}}},
		{Mode: attestation.NoSupplyChainSurface, OrgSigner: &attestation.OrgSignerPolicy{}},
		{Mode: 255, Images: []attestation.ImageProvenance{{Repo: "example/service"}}},
	} {
		if err := p.Validate(); err == nil {
			t.Error("invalid supply chain mode or conflicting declaration accepted")
		}
	}
}
