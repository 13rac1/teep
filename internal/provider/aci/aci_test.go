package aci

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
)

// fixtureBody reads the attestation body of a checked-in Venice ACI/1
// capture fixture.
func fixtureBody(t *testing.T) []byte {
	t.Helper()
	matches, err := filepath.Glob("../../integration/testdata/current/venice_aci*/responses/0001_api.venice.ai_api_v1_tee_attestation.body")
	if err != nil || len(matches) == 0 {
		t.Fatalf("no Venice ACI/1 fixture body (err %v)", err)
	}
	body, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestParseFixture(t *testing.T) {
	raw, err := Parse(context.Background(), fixtureBody(t), "venice")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if raw.BackendFormat != attestation.FormatACI1 || raw.GatewayIntelQuote == "" || len(raw.GatewayEventLog) == 0 {
		t.Fatalf("parsed format=%q gateway quote=%d event log=%d", raw.BackendFormat, len(raw.GatewayIntelQuote), len(raw.GatewayEventLog))
	}
	if raw.IntelQuote != "" || raw.TEEHardware != "" {
		t.Fatal("gateway evidence filled the core fields of the inference host")
	}
	result := VerifyKeyset(raw, fixtureNow, GatewayPins())
	if result == nil || result.Err != nil || !result.CustodyChainValid || !result.GatewayIdentityValid {
		t.Fatalf("VerifyKeyset with the gateway pins: %+v", result)
	}
}

// Parse names the provider in its errors, so that a caller's diagnostics
// identify the provider whose response failed.
func TestParseErrorsNameProvider(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"not JSON", `{`, "phalacloud aci/1: attestation response"},
		{"empty quote", `{"api_version":"aci/1","attestation":{"evidence":{"quote":""}}}`, "phalacloud aci/1: attestation.evidence.quote is empty"},
		{"bad event log", `{"api_version":"aci/1","attestation":{"evidence":{"quote":"00","event_log":"{"}}}`, "phalacloud aci/1: decode evidence.event_log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(context.Background(), []byte(tc.body), "phalacloud")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLogEventLog(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	LogEventLog(context.Background(), []attestation.EventLogEntry{
		{IMR: 3, Event: "app-id", Digest: strings.Repeat("ab", 24)},
		{IMR: 0, Event: "short", Digest: "abcd"},
	}, "nanogpt")
	out := buf.String()
	if !strings.Contains(out, `msg="nanogpt event log" entries=2`) || !strings.Contains(out, "digest=abababababababab...") || !strings.Contains(out, "digest=abcd") {
		t.Fatalf("event log records:\n%s", out)
	}
}

// GatewayPins returns copies: a caller that changes them does not change the
// accepted identities of other callers.
func TestGatewayPinsAreCopies(t *testing.T) {
	pins := GatewayPins()
	if len(pins.Identities) != 4 {
		t.Fatalf("pins = %+v, want four identities", pins)
	}
	pins.Identities[0].KMSRoot = "changed"
	pins.Identities = append(pins.Identities, GatewayIdentity{KMSRoot: "added", AppID: "added"})
	again := GatewayPins()
	if again.Identities[0].KMSRoot == "changed" || len(again.Identities) != 4 {
		t.Fatalf("a caller changed the shared pins: %+v", again)
	}
}

// The KMS roots and app ids of the private-ai-gateway deployments.
const (
	rootAug25   = "0334c76e0c3f52ec64cbf9bbf5c910c272330166fd656c0a86bb330963e46910e1"
	appAug25    = "fdb7a14e5a6675f752e2cb69c9067a98ca402918"
	rootBase    = "02a335aea3df11d46ae0a373d3f26fbd1d208572ecc87e630e618dac693b7af721"
	appBaseNov  = "89c51ab856bee41efe78c40309a4deb277a02a0f"
	rootEth     = "026f8ca0d039b0b110583a126420fbc738c5bea4870175a2247f8ea22044635bee"
	appRapid    = "62cd912177da86a54a98a01cab6a5425c96eb127"
	appStable   = "6d86f66284694c6aa0db98edcf538248aeb3f10f"
	lastDigitOf = "e"
)

// Each deployment of the private-ai-gateway is accepted with its own KMS
// root. A root with the app id of another deployment, and a value that
// differs in its last digit, are not.
func TestGatewayPinsAccepted(t *testing.T) {
	pins := GatewayPins()
	for _, tc := range []struct {
		name      string
		root, app string
		want      bool
	}{
		{"2026-08-25 pair", rootAug25, appAug25, true},
		{"Base pair", rootBase, appBaseNov, true},
		{"Fast Ethereum rapid pair", rootEth, appRapid, true},
		{"Fast Ethereum stable pair", rootEth, appStable, true},
		{"Fast Ethereum root with the Base app", rootEth, appBaseNov, false},
		{"Base root with the rapid app", rootBase, appRapid, false},
		{"Base root with the stable app", rootBase, appStable, false},
		{"2026-08-25 root with the rapid app", rootAug25, appRapid, false},
		{"2026-08-25 root with the Base app", rootAug25, appBaseNov, false},
		{"Base root with the 2026-08-25 app", rootBase, appAug25, false},
		{"app id that differs in its last digit", rootBase, appBaseNov[:len(appBaseNov)-1] + lastDigitOf, false},
		{"KMS root that differs in its last digit", rootBase[:len(rootBase)-1] + "0", appBaseNov, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := identityAccepted(GatewayIdentity{KMSRoot: tc.root, AppID: tc.app}, pins.Identities); got != tc.want {
				t.Errorf("identityAccepted = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestACIQuoteEcho(t *testing.T) {
	body := fixtureBody(t)
	for _, tc := range []struct {
		name string
		echo string
		ok   bool
	}{
		{"matching", "", true}, {"canonical", "", true}, {"conflicting", `"00"`, false}, {"empty", `""`, false}, {"null", "null", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := body
			if tc.name != "matching" {
				replacement := ""
				if tc.name != "canonical" {
					replacement = `"intel_quote":` + tc.echo + ","
				}
				changed = regexp.MustCompile(`"intel_quote"\s*:\s*"[^"]*"\s*,`).ReplaceAll(body, []byte(replacement))
				if len(changed) >= len(body) {
					t.Fatal("fixture has no quote echo")
				}
			}
			raw, err := Parse(t.Context(), changed, "venice")
			if (err == nil) != tc.ok || (raw != nil) != tc.ok {
				t.Fatalf("accepted=%t, want %t", err == nil, tc.ok)
			}
		})
	}
}

func TestGatewayMismatchedQuoteEcho(t *testing.T) {
	body := readImageProvenanceVector(t, variantImageProvenanceFile)
	echoes := regexp.MustCompile(`"intel_quote"\s*:\s*"[^"]*"`)
	if len(echoes.FindAll(body, -1)) != 2 {
		t.Fatal("expected both copies of the top-level quote")
	}
	altered := echoes.ReplaceAll(body, []byte(`"intel_quote":"00"`))
	if _, err := Parse(t.Context(), altered, "nanogpt"); err == nil || !strings.Contains(err.Error(), "intel_quote must match") {
		t.Fatalf("gateway quote mismatch: %v", err)
	}
	if _, err := ParseCanonical(t.Context(), readImageProvenanceVector(t, canonicalImageProvenanceFile), "phalacloud"); err != nil {
		t.Fatal(err)
	}
}
