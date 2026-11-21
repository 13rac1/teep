package tinfoil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/13rac1/teep/internal/capture"
)

// The embedded root is the trusted_root.json of the public Sigstore instance
// whose digest its comment names. A change of the file needs a new digest
// here, in the comment and in tinfoil_support.md.
func TestEmbeddedTrustedRoot(t *testing.T) {
	const want = "6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66"
	sum := sha256.Sum256(sigstoreTrustedRoot)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("sha256 of the embedded trusted root = %s, want %s", got, want)
	}
}

// A live verifier loads the root through TUF, so a canceled context stops it;
// a replay verifier reads the embedded root.
func TestTrustedRootSource(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // The TUF client writes its cache there.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewSigstoreVerifier(http.DefaultClient).trustedRoot(ctx); err == nil {
		t.Error("the live verifier loaded a root without a request")
	}
	if _, err := NewReplaySigstoreVerifier(http.DefaultClient).trustedRoot(ctx); err != nil {
		t.Errorf("the replay verifier did not read the embedded root: %v", err)
	}
}

// verifyFixtureBundle verifies the recorded bundle of the Tinfoil fixture with
// the replay verifier, after the edits of the bundle and of the trusted root.
func verifyFixtureBundle(t *testing.T, editBundle, editRoot func(map[string]any)) error {
	t.Helper()
	_, entries, err := capture.Load(filepath.Join("..", "..", "integration", "testdata", "current", "tinfoil_v3_cloud_tinfoil"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range entries {
		if editBundle != nil && strings.Contains(entries[i].URL, "/attestations/sha256:") {
			entries[i].Body = editJSON(t, entries[i].Body, func(doc map[string]any) {
				editBundle(doc["attestations"].([]any)[0].(map[string]any)["bundle"].(map[string]any))
			})
		}
	}
	sv := NewReplaySigstoreVerifier(&http.Client{Transport: capture.NewReplayTransport(entries)})
	if editRoot != nil {
		changed := editJSON(t, sigstoreTrustedRoot, editRoot)
		sv.trustedRoot = func(context.Context) (*root.TrustedRoot, error) { return root.NewTrustedRootFromJSON(changed) }
	}
	_, _, _, err = sv.fetchAndVerifyAttestation(t.Context(), "tinfoilsh/confidential-model-router", "63ccf36e517f064725749c9feaf5c0521f4a4e8603398db9d7877f357757dfbc")
	return err
}

func editJSON(t *testing.T, data []byte, edit func(map[string]any)) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out, data) {
		t.Fatal("the edit changed nothing")
	}
	return out
}

func member(doc map[string]any, path ...string) map[string]any {
	for _, p := range path {
		doc = doc[p].(map[string]any)
	}
	return doc
}

// changeChar replaces the character of m[key] that is n from its end.
func changeChar(m map[string]any, key string, n int) {
	b := []byte(m[key].(string))
	i := len(b) - n
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	m[key] = string(b)
}

// The checks that use the Fulcio, Rekor v1 and CT log keys of the embedded
// root are required: the recorded bundle verifies, and fails when a Rekor
// signature is changed or the log entry is absent, or when the root has no
// key of the kind. The bundle uses no Rekor v2 and no timestamp authority key.
func TestEmbeddedRootChecksRequired(t *testing.T) {
	entry := func(b map[string]any) map[string]any {
		return b["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
	}
	drop := func(name string) func(map[string]any) {
		return func(r map[string]any) { r[name] = []any{} }
	}
	if err := verifyFixtureBundle(t, nil, nil); err != nil {
		t.Fatalf("the recorded bundle does not verify: %v", err)
	}
	for _, tc := range []struct {
		name         string
		bundle, root func(map[string]any)
		want         string
	}{
		{"signed entry timestamp changed", func(b map[string]any) {
			changeChar(member(entry(b), "inclusionPromise"), "signedEntryTimestamp", 20)
		}, nil, "verified log entries"},
		{"integrated time changed", func(b map[string]any) { entry(b)["integratedTime"] = "1794524187" }, nil, "verified log entries"},
		{"checkpoint signature changed", func(b map[string]any) {
			changeChar(member(entry(b), "inclusionProof", "checkpoint"), "envelope", 20)
		}, nil, "checkpoint"},
		{"no log entry", func(b map[string]any) { member(b, "verificationMaterial")["tlogEntries"] = []any{} }, nil, "log"},
		{"root without Fulcio", nil, drop("certificateAuthorities"), "certificate"},
		{"root without Rekor", nil, drop("tlogs"), "log"},
		{"root without CT log", nil, drop("ctlogs"), "SCT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyFixtureBundle(t, tc.bundle, tc.root)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
