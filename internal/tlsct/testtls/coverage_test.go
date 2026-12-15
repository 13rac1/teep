package testtls

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestChildCoverArgsWithoutDirectory checks that a run without
// childCoverDirEnv gives the subprocess no coverage flag.
func TestChildCoverArgsWithoutDirectory(t *testing.T) {
	t.Setenv(childCoverDirEnv, "")
	if args := childCoverArgs(t); args != nil {
		t.Fatalf("childCoverArgs = %q, want nil without %s", args, childCoverDirEnv)
	}
}

// TestChildCoverArgsWithDirectory checks both modes of a run that names a
// directory: with coverage, one new profile file in that directory; without
// coverage, no flag and no file.
func TestChildCoverArgsWithDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(childCoverDirEnv, dir)
	args := childCoverArgs(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if testing.CoverMode() == "" {
		if args != nil || len(entries) != 0 {
			t.Fatalf("run without coverage: args %q, %d files; want nil and none", args, len(entries))
		}
		return
	}
	if len(args) != 1 || len(entries) != 1 {
		t.Fatalf("run with coverage: args %q, %d files; want one flag and one file", args, len(entries))
	}
	path, ok := strings.CutPrefix(args[0], "-test.coverprofile=")
	if !ok || filepath.Dir(path) != dir || filepath.Base(path) != entries[0].Name() {
		t.Fatalf("flag %q does not name the file %s in %s", args[0], entries[0].Name(), dir)
	}
}

// TestRunWithFallbackRootWritesChildProfile runs a subprocess test with
// childCoverDirEnv set and checks the profile that the subprocess writes:
// one file in the directory, and in a run with coverage a profile that
// starts with its mode line. Without coverage the directory stays empty.
func TestRunWithFallbackRootWritesChildProfile(t *testing.T) {
	if os.Getenv(childEnv) == "1" {
		ran := false
		RunWithFallbackRoot(t, func(*testing.T, *Authority) { ran = true })
		if !ran {
			t.Fatal("the subprocess did not run the test function")
		}
		return
	}
	dir := t.TempDir()
	t.Setenv(childCoverDirEnv, dir)
	RunWithFallbackRoot(t, func(*testing.T, *Authority) {})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if testing.CoverMode() == "" {
		if len(entries) != 0 {
			t.Fatalf("run without coverage: %d files in the profile directory, want none", len(entries))
		}
		return
	}
	if len(entries) != 1 {
		t.Fatalf("run with coverage: %d files in the profile directory, want one", len(entries))
	}
	profile, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(profile, []byte("mode: ")) {
		t.Fatalf("the subprocess profile starts with %q, want a mode line", profile[:min(len(profile), 20)])
	}
	// Only the subprocess runs newAuthority and installFallbackRoot, and the
	// parent writes its own profile elsewhere, so a counted block
	// of testtls.go shows that the profile holds the counts of the subprocess.
	if !profileCountsFile(profile, "/internal/tlsct/testtls/testtls.go:") {
		t.Fatal("the subprocess profile has no counted block of testtls.go")
	}
}

// profileCountsFile reports whether a coverage profile has a block of the
// named file with a count above zero.
func profileCountsFile(profile []byte, file string) bool {
	for line := range strings.SplitSeq(string(profile), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && strings.Contains(fields[0], file) && fields[2] != "0" {
			return true
		}
	}
	return false
}
