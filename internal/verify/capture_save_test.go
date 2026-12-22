package verify

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
)

func TestSaveCaptureReportsSaveFailure(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &Options{CaptureDir: filepath.Join(blocker, "captures"), ProviderName: "venice", ModelName: "model"}
	var nonce attestation.Nonce

	err := saveCapture(t.Context(), opts, nil, nonce, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "save capture: create capture dir") {
		t.Fatalf("error = %v, want the save failure", err)
	}

	// The error of the verification itself stays the primary failure.
	runErr := errors.New("verification failed")
	if err := saveCapture(t.Context(), opts, nil, nonce, nil, nil, runErr); !errors.Is(err, runErr) || strings.Contains(err.Error(), "save capture") {
		t.Fatalf("error = %v, want only the verification error", err)
	}
}

func TestSaveCaptureStoresVerificationError(t *testing.T) {
	dir := t.TempDir()
	opts := &Options{CaptureDir: dir, ProviderName: "venice", ModelName: "model", VerificationTime: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	runErr := errors.New("attestation rejected")
	entries := []capture.RecordedEntry{{Method: http.MethodGet, URL: "https://venice.test/attestation", Status: http.StatusOK, Duration: 1500 * time.Millisecond}}

	if err := saveCapture(t.Context(), opts, entries, attestation.NewNonce(), nil, nil, runErr); !errors.Is(err, runErr) {
		t.Fatalf("error = %v, want the verification error", err)
	}
	dirs, err := os.ReadDir(dir)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("capture directories = %v, %v; want one", dirs, err)
	}
	subdir := filepath.Join(dir, dirs[0].Name())
	manifest, saved, err := capture.Load(subdir)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Error != runErr.Error() || manifest.Provider != "venice" || manifest.DurationMS != 1500 || len(saved) != 1 {
		t.Fatalf("manifest = %+v with %d responses", manifest, len(saved))
	}
	// The capture starts when the recorded exchanges began.
	if want := opts.VerificationTime.Add(-1500 * time.Millisecond); !manifest.CapturedAt.Equal(want) {
		t.Fatalf("captured at %v, want %v", manifest.CapturedAt, want)
	}
	if text, err := capture.LoadReport(subdir); err != nil || text != errorText(runErr) {
		t.Fatalf("report text = %q, %v; want the error text", text, err)
	}
}

func TestSaveCaptureSelfCheckFailure(t *testing.T) {
	// An empty capture of a provider that does not exist cannot replay.
	opts := &Options{CaptureDir: t.TempDir(), ProviderName: "no-such-provider", ModelName: "model", Config: &config.Config{}, Provider: &config.Provider{}}
	err := saveCapture(t.Context(), opts, nil, attestation.NewNonce(), nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "capture self-check: verify capture") {
		t.Fatalf("error = %v, want the self-check failure", err)
	}
}

func TestVerifyCaptureRefusesDifferentReport(t *testing.T) {
	ctx := context.Background()
	if err := verifyCapture(ctx, filepath.Join(t.TempDir(), "missing"), "", tinfoilReplayLoader); err == nil || !strings.Contains(err.Error(), "verify capture: load capture") {
		t.Fatalf("missing capture error = %v", err)
	}
	err := verifyCapture(ctx, tinfoilFixture, "not the recorded report", tinfoilReplayLoader)
	if err == nil || err.Error() != "reverify report differs from capture" {
		t.Fatalf("different report error = %v", err)
	}
}

func TestVerificationTimeForCapture(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		manifest *capture.Manifest
		want     time.Time
	}{
		"no manifest":      {nil, time.Time{}},
		"no capture time":  {&capture.Manifest{DurationMS: 5}, time.Time{}},
		"no duration":      {&capture.Manifest{CapturedAt: at}, at},
		"negative":         {&capture.Manifest{CapturedAt: at, DurationMS: -1}, at},
		"with the runtime": {&capture.Manifest{CapturedAt: at, DurationMS: 2500}, at.Add(2500 * time.Millisecond)},
	} {
		if got := verificationTimeForCapture(tc.manifest); !got.Equal(tc.want) {
			t.Errorf("%s: time = %v, want %v", name, got, tc.want)
		}
	}
}
