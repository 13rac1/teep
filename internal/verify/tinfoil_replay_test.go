package verify

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

const tinfoilFixture = "../integration/testdata/current/tinfoil_v3_cloud_tinfoil"

// sigstoreFactors are the factors of a Tinfoil report that need the Sigstore
// trusted root.
var sigstoreFactors = []string{
	attestation.FactorBuildTransparency, attestation.FactorProviderSigner, attestation.FactorComponentSignature,
	attestation.FactorSigstoreCode, attestation.FactorGWMeasurement,
}

func tinfoilReplayLoader(string) (*config.Config, *config.Provider, error) {
	cp := &config.Provider{Name: "tinfoil_v3_cloud", BaseURL: "https://inference.tinfoil.sh", E2EE: true}
	cfg := &config.Config{
		Providers:         map[string]*config.Provider{cp.Name: cp},
		ProviderAllowFail: map[string][]string{cp.Name: config.ProviderDefaultAllowFail()[cp.Name]},
	}
	return cfg, cp, nil
}

// copyTinfoilCapture copies the fixture after edit changed the bundle answer.
func copyTinfoilCapture(t *testing.T, edit func([]byte) []byte) string {
	t.Helper()
	m, entries, err := capture.Load(tinfoilFixture)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	for i := range entries {
		if strings.Contains(entries[i].URL, "/attestations/sha256:") {
			body := edit(bytes.Clone(entries[i].Body))
			changed = changed || !bytes.Equal(body, entries[i].Body)
			entries[i].Body = body
		}
	}
	if !changed {
		t.Fatal("the fixture's bundle did not change")
	}
	dir, err := capture.Save(t.TempDir(), &m, "", entries)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func tinfoilReplayFactors(t *testing.T, dir string) map[string]attestation.Status {
	t.Helper()
	ctx, dials := noDialContext(t)
	result, err := Replay(ctx, dir, tinfoilReplayLoader)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	report := result.Report
	if n := dials.Load(); n != 0 {
		t.Fatalf("replay opened %d network connections", n)
	}
	out := map[string]attestation.Status{}
	for _, f := range report.Factors {
		out[f.Name] = f.Status
	}
	return out
}

// A Tinfoil capture replays without a network connection: the embedded
// trusted root verifies the recorded Sigstore bundle.
func TestTinfoilReplayWithoutNetwork(t *testing.T) {
	got := tinfoilReplayFactors(t, tinfoilFixture)
	for _, name := range sigstoreFactors {
		if got[name] != attestation.Pass {
			t.Errorf("%s = %v, want Pass", name, got[name])
		}
	}
}

// changeBundleValue changes one character inside the first string value of
// key in b. The value starts after the key and its opening quote.
func changeBundleValue(t *testing.T, b []byte, key string) []byte {
	t.Helper()
	i := bytes.Index(b, []byte(key))
	if i < 0 {
		t.Fatalf("bundle has no %s", key)
	}
	i = i + len(key) + bytes.IndexByte(b[i+len(key):], '"') + 20
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return b
}

// A replay refuses a recorded bundle whose payload or signature was changed.
// The checks that use the keys of the root: TestEmbeddedRootChecksRequired in
// package tinfoil.
func TestTinfoilReplayRefusesChangedBundle(t *testing.T) {
	for _, key := range []string{`"sig":`, `"payload":`} {
		t.Run(key, func(t *testing.T) {
			dir := copyTinfoilCapture(t, func(b []byte) []byte { return changeBundleValue(t, b, key) })
			got := tinfoilReplayFactors(t, dir)
			if got[attestation.FactorSigstoreCode] != attestation.Fail {
				t.Errorf("%s = %v, want Fail", attestation.FactorSigstoreCode, got[attestation.FactorSigstoreCode])
			}
		})
	}
}

// Only a replay uses the embedded trusted root.
func TestSigstoreVerifierFor(t *testing.T) {
	for _, tc := range []struct {
		opts *Options
		want any
	}{
		{&Options{}, tinfoil.NewSigstoreVerifier},
		{&Options{Offline: true}, tinfoil.NewSigstoreVerifier},
		{&Options{CapturedE2EE: &attestation.E2EETestResult{}}, tinfoil.NewSigstoreVerifier},
		{&Options{replay: true}, tinfoil.NewReplaySigstoreVerifier},
	} {
		got := reflect.ValueOf(sigstoreVerifierFor(tc.opts)).Pointer()
		if got != reflect.ValueOf(tc.want).Pointer() {
			t.Errorf("replay=%v: wrong verifier", tc.opts.replay)
		}
	}
}
