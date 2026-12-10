package testtls

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestChildCoverArgsWithoutDirectory checks that a run without
// ChildCoverDirEnv gives the subprocess no coverage flag, whatever the
// coverage mode of the run.
func TestChildCoverArgsWithoutDirectory(t *testing.T) {
	t.Setenv(ChildCoverDirEnv, "")
	if args := childCoverArgs(t); args != nil {
		t.Fatalf("childCoverArgs = %q, want nil without %s", args, ChildCoverDirEnv)
	}
}

// TestChildCoverArgsWithDirectory checks both modes of a run that names a
// directory: with coverage, one new profile file in that directory; without
// coverage, no flag and no file.
func TestChildCoverArgsWithDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(ChildCoverDirEnv, dir)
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
