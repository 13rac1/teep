package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testRegistry is a registry.New that names two providers.
const testRegistry = `package registry

func New(name, scheme string) {
	switch name {
	case "alpha":
		switch scheme {
		case "https":
		}
	case "beta":
	}
}
`

// writeNameTree writes a tree with testRegistry and the given files, and
// changes to it.
func writeNameTree(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	files[registryPath] = testRegistry
	for path, src := range files {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
}

// The check fails on internal/verify/factory.go as it was before teep verify
// read the fields of registry.New: each of its switches on the provider
// name is a failure.
func TestCheckProviderNameComparisons_FactoryBeforeRegistry(t *testing.T) {
	before, err := os.ReadFile(filepath.Join("testdata", "factory_before_registry.go.txt"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	registry, err := os.ReadFile(filepath.Join("..", "..", registryPath))
	if err != nil {
		t.Fatal(err)
	}
	for path, src := range map[string][]byte{registryPath: registry, "internal/verify/factory.go": before} {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, src, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	r := newResult()
	checkProviderNameComparisons(r, []string{"internal"})
	// 63 case labels and comparisons name a provider in the old file.
	if r.failed != 63 {
		t.Fatalf("failures = %d, want 63: one for each provider name in the switches of the old factory.go", r.failed)
	}
}

func TestCheckProviderNameComparisons(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		fail      bool
	}{
		{"equal", `package p
func f(name string) bool { return name == "alpha" }
`, true},
		{"not equal", `package p
func f(name string) bool { return "beta" != name }
`, true},
		{"switch case", `package p
func f(name string) {
	switch name {
	case "other", "alpha":
	}
}
`, true},
		{"raw string", "package p\nfunc f(name string) bool { return name == `alpha` }\n", true},
		{"parenthesized", `package p
func f(name string) bool { return name == (("alpha")) }
`, true},
		{"parenthesized case", `package p
func f(name string) {
	switch name {
	case ("beta"):
	}
}
`, true},
		{"label of a nested switch in registry.New", `package p
func f(scheme string) bool { return scheme == "https" }
`, false},
		{"other string", `package p
func f(name string) bool { return name == "gamma" }
`, false},
		{"map key", `package p
var m = map[string]int{"alpha": 1}
`, false},
		{"tagless switch on another value", `package p
func f(n int) string {
	switch {
	case n > 1:
		return "alpha"
	}
	return ""
}
`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeNameTree(t, map[string]string{"internal/p/p.go": tc.src})
			r := newResult()
			checkProviderNameComparisons(r, []string{"internal"})
			if (r.failed != 0) != tc.fail {
				t.Errorf("failed = %d, want failure: %v", r.failed, tc.fail)
			}
		})
	}
}

// The registry package, test files and testdata directories may name
// providers.
func TestCheckProviderNameComparisons_Allowed(t *testing.T) {
	cmp := "package p\nfunc f(name string) bool { return name == \"alpha\" }\n"
	writeNameTree(t, map[string]string{
		"internal/provider/registry/other.go": strings.Replace(cmp, "package p", "package registry", 1),
		"internal/p/p_test.go":                cmp,
		"internal/p/testdata/p.go":            cmp,
	})
	r := newResult()
	checkProviderNameComparisons(r, []string{"internal"})
	if r.failed != 0 {
		t.Errorf("failed = %d, want 0", r.failed)
	}
}

// The registry package is skipped also when the root names it with "./".
func TestCheckProviderNameComparisons_RegistryRootNotClean(t *testing.T) {
	writeNameTree(t, map[string]string{
		"internal/provider/registry/other.go": "package registry\nfunc f(name string) bool { return name == \"alpha\" }\n",
	})
	r := newResult()
	checkProviderNameComparisons(r, []string{"./internal/provider/registry"})
	if r.failed != 0 {
		t.Errorf("failed = %d, want 0", r.failed)
	}
}

// A file that does not parse fails the check instead of being skipped.
func TestCheckProviderNameComparisons_ParseError(t *testing.T) {
	writeNameTree(t, map[string]string{"internal/p/p.go": "package p\nfunc f( {\n"})
	r := newResult()
	checkProviderNameComparisons(r, []string{"internal"})
	if r.failed != 1 {
		t.Errorf("failed = %d, want 1 for the file that does not parse", r.failed)
	}
}

func TestCheckProviderNameComparisons_NoRegistry(t *testing.T) {
	t.Chdir(t.TempDir())
	r := newResult()
	checkProviderNameComparisons(r, []string{"internal"})
	if r.failed == 0 {
		t.Error("expected failure without registry.go")
	}
}
