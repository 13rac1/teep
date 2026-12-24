package integration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/verify"
)

// The November captures contain the empty platform lookup. The separate
// December search supplies the registry exchanges and signed parent.
func addLauncherIndex(t *testing.T, env *fixtureEnv) {
	t.Helper()
	_, entries, err := capture.Load("testdata/launcher_index")
	if err != nil {
		t.Fatal(err)
	}
	env.entries = append(env.entries, entries[1:]...)
	env.client = &http.Client{Transport: capture.NewReplayTransport(env.entries)}
}

func TestLauncherIndexCoverage(t *testing.T) {
	for _, name := range []string{"venice_dstack", "neardirect_near", "nearcloud_gateway"} {
		t.Run(name, func(t *testing.T) {
			env := loadFixture(t, name)
			for _, include := range []bool{false, true} {
				if include {
					addLauncherIndex(t, &env)
				}
				dir, err := capture.Save(t.TempDir(), &env.manifest, "", env.entries)
				if err != nil {
					t.Fatal(err)
				}
				result, err := verify.Replay(t.Context(), dir, func(provider string) (*config.Config, *config.Provider, error) {
					if env.manifest.NearConfig == nil {
						cfg, cp := veniceReplayConfig(t, extractBaseURL(t, env.entries), false)
						return cfg, cp, nil
					}
					cfg, cp := buildVerifyRunConfig(provider, env.manifest.NearConfig.Origin)
					cp.E2EE = env.manifest.NearConfig.E2EE
					return cfg, cp, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if include {
					assertNoEnforcedFailures(t, result.Report)
					assertMustPass(t, result.Report, []string{attestation.FactorBuildTransparency, attestation.FactorProviderSigner, attestation.FactorComponentSignature, attestation.FactorSigstoreVerify})
				} else {
					assertMissingLauncher(t, result.Report)
				}
			}
		})
	}
}

func assertMissingLauncher(t *testing.T, report *attestation.VerificationReport) {
	t.Helper()
	if len(report.BlockedFactors()) != 3 {
		t.Errorf("expected exactly three blocking provenance failures, got %d", len(report.BlockedFactors()))
	}
	for _, name := range []string{attestation.FactorBuildTransparency, attestation.FactorProviderSigner, attestation.FactorComponentSignature} {
		f := findFactor(t, report, name)
		if !f.Enforced || f.Status != attestation.Fail || !strings.Contains(f.Detail, "nearaidev/compose-manager-launcher") {
			t.Errorf("%s did not block missing launcher provenance", name)
		}
	}
	assertAllowedFail(t, report, []string{attestation.FactorSigstoreVerify}, "the original capture lacks the registry exchange")
}
