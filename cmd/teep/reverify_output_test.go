package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/capture"
)

// reverifyCopy saves a copy of the neardirect fixture with the given report
// text and after edit, and configures the provider for a replay.
func reverifyCopy(t *testing.T, report string, edit func(*capture.Manifest, []capture.RecordedEntry) []capture.RecordedEntry) string {
	t.Helper()
	manifest, entries, err := capture.Load(filepath.Join("..", "..", "internal", "integration", "testdata", "current", "neardirect_near"))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		entries = edit(&manifest, entries)
	}
	dir, err := capture.Save(t.TempDir(), &manifest, report, entries)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "teep.toml")
	content := "[providers.neardirect]\nbase_url = \"https://completions.near.ai\"\napi_key = \"test-key\"\ne2ee = true\n"
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEEP_CONFIG", cfg)
	return dir
}

func runReverifyOutput(t *testing.T, dir string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = runReverify(context.Background(), dir) })
	return out, err
}

func setBuild(t *testing.T, version, commit string) {
	t.Helper()
	oldVersion, oldCommit := Version, Commit
	Version, Commit = version, commit
	t.Cleanup(func() { Version, Commit = oldVersion, oldCommit })
}

// The new report is printed, under its header, when it differs from the
// captured one. The body after the header is the text that the comparison
// uses: stored as the captured report, it compares equal.
func TestReverifyPrintsReportOnDifference(t *testing.T) {
	commit := strings.Repeat("ab", 20)
	setBuild(t, "v1.2.3", commit)
	out, err := runReverifyOutput(t, reverifyCopy(t, "another report\n", nil))
	if err == nil || !strings.Contains(err.Error(), "report comparison failed") {
		t.Fatalf("err = %v, want a comparison failure", err)
	}
	header, body, ok := strings.Cut(out, "\n\n")
	if !ok || !strings.HasPrefix(body, "Attestation Report: neardirect / ") {
		t.Fatalf("output does not hold a header and the report:\n%s", out)
	}
	for _, want := range []string{"Re-verified by:    teep v1.2.3 (commit " + commit + ")", "Capture time:      20", "Verification time: 20"} {
		if !strings.Contains(header, want) {
			t.Errorf("header %q does not contain %q", header, want)
		}
	}

	again, err := runReverifyOutput(t, reverifyCopy(t, body, nil))
	if err != nil && !errors.Is(err, errSilentExit) {
		t.Fatalf("the printed report does not compare equal: %v", err)
	}
	if again != out {
		t.Error("the output of an equal comparison differs")
	}
}

// A capture without report.txt still prints the new report, and fails.
func TestReverifyPrintsReportWithoutCapturedReport(t *testing.T) {
	dir := reverifyCopy(t, "", nil)
	if err := os.Remove(filepath.Join(dir, "report.txt")); err != nil {
		t.Fatal(err)
	}
	out, err := runReverifyOutput(t, dir)
	if err == nil || !strings.Contains(err.Error(), "read captured report") {
		t.Fatalf("err = %v, want a read failure", err)
	}
	if !strings.Contains(out, "Attestation Report: neardirect / ") {
		t.Errorf("no report printed:\n%s", out)
	}
}

// A replay that ends with an error prints the header and the error text, and
// compares the error text. A capture of the same error compares equal, and
// the command still fails.
func TestReverifyPrintsReplayError(t *testing.T) {
	emptyAttestation := func(_ *capture.Manifest, entries []capture.RecordedEntry) []capture.RecordedEntry {
		for i := range entries {
			if strings.Contains(entries[i].URL, "/v1/attestation/report") {
				entries[i].Body = []byte("{}")
			}
		}
		return entries
	}
	out, err := runReverifyOutput(t, reverifyCopy(t, "another report\n", emptyAttestation))
	for _, want := range []string{"replay verification failed", "report comparison failed"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("err = %v, want %q", err, want)
		}
	}
	_, body, ok := strings.Cut(out, "\n\n")
	if !ok || !strings.HasPrefix(body, "Error: ") {
		t.Fatalf("output %q does not hold a header and an error text", out)
	}
	if text := strings.TrimSpace(strings.TrimPrefix(body, "Error: ")); !strings.Contains(err.Error(), text) {
		t.Errorf("error text %q is not in %v", text, err)
	}

	_, err = runReverifyOutput(t, reverifyCopy(t, body, emptyAttestation))
	if err == nil || strings.Contains(err.Error(), "report comparison failed") {
		t.Errorf("err = %v, want only the replay failure", err)
	}
}

// A replay that does not start prints no result.
func TestReverifyPrintsNothingWhenTheReplayDoesNotStart(t *testing.T) {
	dir := reverifyCopy(t, "", func(m *capture.Manifest, entries []capture.RecordedEntry) []capture.RecordedEntry {
		m.NonceHex = "not a nonce"
		return entries
	})
	out, err := runReverifyOutput(t, dir)
	if err == nil || out != "" {
		t.Fatalf("output %q, err %v; want an error and no output", out, err)
	}
}

func TestBuildIdentity(t *testing.T) {
	for _, tc := range []struct{ version, commit, want string }{
		{"v1.2.3", "0123456789abcdef", "teep v1.2.3 (commit 0123456789abcdef)"},
		{"dev", "0123456789abcdef", "teep built without version information (build it with make)"},
		{"v1.2.3", "unknown", "teep built without version information (build it with make)"},
		{"", "", "teep built without version information (build it with make)"},
	} {
		setBuild(t, tc.version, tc.commit)
		if got := buildIdentity(); got != tc.want {
			t.Errorf("version %q commit %q: %q, want %q", tc.version, tc.commit, got, tc.want)
		}
	}
}
