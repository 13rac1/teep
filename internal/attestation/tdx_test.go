package attestation

import (
	"context"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// realTDXQuoteRaw is the raw bytes of a real TDX production quote from Intel
// hardware. Used for structural parsing and cert chain tests.
//
//go:embed testdata/tdx_prod_quote_SPR_E4.dat
var realTDXQuoteRaw []byte

// realTDXQuoteHex is the real quote encoded as lowercase hex, matching
// how Venice returns it in the intel_quote field.
func realTDXQuoteHex() string {
	return hex.EncodeToString(realTDXQuoteRaw)
}

// TestVerifyTDXQuoteParseRealQuote verifies that the real TDX fixture quote
// parses successfully as a QuoteV4.
func TestVerifyTDXQuoteParseRealQuote(t *testing.T) {
	result := VerifyTDXQuoteOffline(context.Background(), realTDXQuoteHex(), time.Time{})

	if result.ParseErr != nil {
		t.Fatalf("VerifyTDXQuoteOffline: unexpected parse error: %v", result.ParseErr)
	}

	// The quote should have a 16-byte TEE_TCB_SVN.
	if len(result.TeeTCBSVN) != 16 {
		t.Errorf("TeeTCBSVN length: got %d, want 16", len(result.TeeTCBSVN))
	}

	t.Logf("REPORTDATA (hex): %s", hex.EncodeToString(result.ReportData[:]))
	t.Logf("debug enabled: %v", result.DebugEnabled)
	t.Logf("TEE_TCB_SVN (hex): %s", hex.EncodeToString(result.TeeTCBSVN))
}

// TestVerifyTDXQuoteMeasurements verifies that MRTD, RTMRs, and other
// measurement registers are extracted from the real production quote.
func TestVerifyTDXQuoteMeasurements(t *testing.T) {
	result := VerifyTDXQuoteOffline(context.Background(), realTDXQuoteHex(), time.Time{})

	if result.ParseErr != nil {
		t.Fatalf("parse failed: %v", result.ParseErr)
	}

	// MRTD should be 48 bytes and non-zero.
	if len(result.MRTD) != 48 {
		t.Errorf("MRTD length: got %d, want 48", len(result.MRTD))
	}
	allZero := true
	for _, b := range result.MRTD {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("MRTD is all zeros; expected a non-zero VM image measurement")
	}

	// RTMR0 should be 48 bytes and non-zero (firmware measurement).
	rtmr0 := result.RTMRs[0]
	rtmr0Zero := true
	for _, b := range rtmr0 {
		if b != 0 {
			rtmr0Zero = false
			break
		}
	}
	if rtmr0Zero {
		t.Error("RTMR0 is all zeros; expected a non-zero firmware measurement")
	}

	// MRSeam should be 48 bytes.
	if len(result.MRSeam) != 48 {
		t.Errorf("MRSeam length: got %d, want 48", len(result.MRSeam))
	}

	// TD_ATTRIBUTES and XFAM should each be the 8-byte fields defined by the
	// TDX Module ABI, and are now also surfaced in the "TDX measurements
	// extracted" debug log for greppability.
	if len(result.TDAttributes) != 8 {
		t.Errorf("TDAttributes length: got %d, want 8", len(result.TDAttributes))
	}
	if len(result.XFAM) != 8 {
		t.Errorf("XFAM length: got %d, want 8", len(result.XFAM))
	}

	t.Logf("MRTD:           %s", hex.EncodeToString(result.MRTD))
	for i, r := range result.RTMRs {
		t.Logf("RTMR%d:          %s", i, hex.EncodeToString(r[:]))
	}
	t.Logf("MRSeam:         %s", hex.EncodeToString(result.MRSeam))
	t.Logf("MRSignerSeam:   %s", hex.EncodeToString(result.MRSignerSeam))
	t.Logf("MRConfigID:     %s", hex.EncodeToString(result.MRConfigID))
	t.Logf("MROwner:        %s", hex.EncodeToString(result.MROwner))
	t.Logf("MROwnerConfig:  %s", hex.EncodeToString(result.MROwnerConfig))
	t.Logf("TDAttributes:   %s", hex.EncodeToString(result.TDAttributes))
	t.Logf("XFAM:           %s", hex.EncodeToString(result.XFAM))
}

// TestVerifyTDXQuoteDebugFlagRealQuote verifies the real production quote has
// debug disabled (it's a production quote, not a debug quote).
func TestVerifyTDXQuoteDebugFlagRealQuote(t *testing.T) {
	result := VerifyTDXQuoteOffline(context.Background(), realTDXQuoteHex(), time.Time{})

	if result.ParseErr != nil {
		t.Fatalf("parse failed: %v", result.ParseErr)
	}

	if result.DebugEnabled {
		t.Error("production TDX quote has debug bit set — this should never happen for real hardware")
	}
}

// TestVerifyTDXQuoteInvalidHex verifies parse error on garbage input.
func TestVerifyTDXQuoteInvalidHex(t *testing.T) {
	result := VerifyTDXQuoteOffline(context.Background(), "not-hex!@#$%", time.Time{})

	if result.ParseErr == nil {
		t.Error("expected ParseErr for invalid hex input, got nil")
	}
}

// TestVerifyTDXQuoteTooShort verifies parse error when bytes are too short to be a quote.
func TestVerifyTDXQuoteTooShort(t *testing.T) {
	short := hex.EncodeToString([]byte("too short"))
	result := VerifyTDXQuoteOffline(context.Background(), short, time.Time{})

	if result.ParseErr == nil {
		t.Error("expected ParseErr for too-short quote bytes, got nil")
	}
}

// TestVerifyTDXQuoteEmptyString verifies parse error on empty input.
func TestVerifyTDXQuoteEmptyString(t *testing.T) {
	result := VerifyTDXQuoteOffline(context.Background(), "", time.Time{})

	if result.ParseErr == nil {
		t.Error("expected ParseErr for empty quote string, got nil")
	}
}

// TestPPIDExtraction verifies PPID and FMSPC are extracted from the real
// production quote's PCK certificate chain.
func TestPPIDExtraction(t *testing.T) {
	result := VerifyTDXQuoteOffline(context.Background(), realTDXQuoteHex(), time.Time{})

	if result.ParseErr != nil {
		t.Fatalf("parse failed: %v", result.ParseErr)
	}

	// The real SPR_E4 quote should have a PCK cert with PPID.
	if result.PPID == "" {
		t.Error("PPID is empty; expected extraction from PCK cert")
	} else {
		// PPID should be 32 hex chars (16 bytes).
		if len(result.PPID) != 32 {
			t.Errorf("PPID length: got %d, want 32 hex chars", len(result.PPID))
		}
		t.Logf("PPID: %s", result.PPID)
	}

	if result.FMSPC == "" {
		t.Error("FMSPC is empty; expected extraction from PCK cert")
	} else {
		// FMSPC should be 12 hex chars (6 bytes).
		if len(result.FMSPC) != 12 {
			t.Errorf("FMSPC length: got %d, want 12 hex chars", len(result.FMSPC))
		}
		t.Logf("FMSPC: %s", result.FMSPC)
	}
}

// TestClientHTTPSGetter_Get verifies the Get method delegates to GetContext.
func TestClientHTTPSGetter_Get(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Custom", "test")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	g := &clientHTTPSGetter{client: srv.Client()}
	headers, body, err := g.Get(srv.URL)
	t.Logf("Get: headers=%v body=%q err=%v", headers, body, err)
	if err != nil {
		t.Fatalf("Get returned error: %v", err)
	}
	if string(body) != "hello" {
		t.Errorf("body = %q, want %q", body, "hello")
	}
}

// TestClientHTTPSGetter_GetContext_NonOKStatus verifies that a non-2xx status
// returns an error and discards the body.
func TestClientHTTPSGetter_GetContext_NonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()

	g := &clientHTTPSGetter{client: srv.Client()}
	_, _, err := g.GetContext(context.Background(), srv.URL)
	t.Logf("GetContext(404): err=%v", err)
	if err == nil {
		t.Error("expected error for non-2xx status, got nil")
	}
}

// TestClientHTTPSGetter_GetContext_BodyTooLarge verifies that an oversized
// response body returns an error.
func TestClientHTTPSGetter_GetContext_BodyTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Write maxCertResponseSize+2 bytes to trigger the size check.
		w.WriteHeader(http.StatusOK)
		buf := make([]byte, maxCertResponseSize+2)
		_, _ = w.Write(buf)
	}))
	defer srv.Close()

	g := &clientHTTPSGetter{client: srv.Client()}
	_, _, err := g.GetContext(context.Background(), srv.URL)
	t.Logf("GetContext(too large): err=%v", err)
	if err == nil {
		t.Error("expected error for oversized body, got nil")
	}
}

// noopGetter is a trust.HTTPSGetter that immediately returns an error.
// Used for race tests to avoid network calls.
type noopGetter struct{}

func (*noopGetter) Get(_ string) (headers map[string][]string, body []byte, err error) {
	return nil, nil, errors.New("noop getter")
}
func (*noopGetter) GetContext(_ context.Context, _ string) (headers map[string][]string, body []byte, err error) {
	return nil, nil, errors.New("noop getter")
}

// TestVerifyTDXQuoteOfflineNoRace verifies that concurrent offline calls to
// VerifyTDXQuoteOffline are race-free. Before this fix, verify.Run mutated the
// TDXCollateralGetter global per-call, causing a data race under concurrent
// load. The split into Offline/Online eliminates the global entirely.
func TestVerifyTDXQuoteOfflineNoRace(t *testing.T) {
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			result := VerifyTDXQuoteOffline(context.Background(), realTDXQuoteHex(), time.Time{})
			t.Logf("result.ParseErr: %v", result.ParseErr)
		})
	}
	wg.Wait()
}

// TestVerifyTDXQuoteOnlineNoRace verifies that concurrent Online calls are
// race-free. Uses a no-op getter to avoid network calls; CollateralErr is
// expected non-nil.
func TestVerifyTDXQuoteOnlineNoRace(t *testing.T) {
	getter := &noopGetter{}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			result := VerifyTDXQuoteOnline(context.Background(), realTDXQuoteHex(), getter, time.Time{})
			t.Logf("result.CollateralErr: %v", result.CollateralErr)
			if result.ParseErr != nil {
				t.Errorf("unexpected ParseErr: %v", result.ParseErr)
			}
			if result.CollateralErr == nil {
				t.Errorf("expected CollateralErr with noop getter, got nil")
			}
		})
	}
	wg.Wait()
}

// ---------------------------------------------------------------------------
// NewTDXVerifier
// ---------------------------------------------------------------------------

// requireTDXNilGetterPanic runs fn and fails the test unless fn panics with a
// message that names a nil getter as a teep configuration error.
func requireTDXNilGetterPanic(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		t.Helper()
		r := recover()
		if r == nil {
			t.Fatal("no panic; a nil TDX collateral getter must not reach the provider report")
		}
		msg := fmt.Sprint(r)
		if !strings.Contains(msg, "teep configuration error") || !strings.Contains(msg, "TDX collateral getter") {
			t.Fatalf("panic %q does not name a teep configuration error for the TDX collateral getter", msg)
		}
	}()
	fn()
}

// TestNewTDXVerifierOnlineNilGetterPanics verifies that an online verifier
// cannot be constructed without a collateral getter.
func TestNewTDXVerifierOnlineNilGetterPanics(t *testing.T) {
	requireTDXNilGetterPanic(t, func() { NewTDXVerifier(false, nil, time.Time{}) })
}

// TestVerifyTDXQuoteOnlineNilGetterPanics verifies that a nil getter is not
// recorded as a provider collateral failure.
func TestVerifyTDXQuoteOnlineNilGetterPanics(t *testing.T) {
	requireTDXNilGetterPanic(t, func() {
		result := VerifyTDXQuoteOnline(context.Background(), realTDXQuoteHex(), nil, time.Time{})
		t.Errorf("result returned: collateral=%v", result.CollateralErr)
	})
}

// TestNewTDXVerifier_Offline verifies that an offline verifier does not
// require a getter, and that a nil getter does not cause a panic offline.
func TestNewTDXVerifier_Offline(t *testing.T) {
	v := NewTDXVerifier(true, nil, time.Time{})
	if v == nil {
		t.Fatal("expected non-nil verifier")
	}
	// Offline verifier should parse without network.
	result := v(context.Background(), realTDXQuoteHex())
	if result.ParseErr != nil {
		t.Errorf("offline verifier ParseErr: %v", result.ParseErr)
	}
}

func TestNewTDXVerifier_Online(t *testing.T) {
	getter := &noopGetter{}
	v := NewTDXVerifier(false, getter, time.Time{})
	if v == nil {
		t.Fatal("expected non-nil verifier")
	}
	result := v(context.Background(), realTDXQuoteHex())
	if result.ParseErr != nil {
		t.Errorf("online verifier ParseErr: %v", result.ParseErr)
	}
	// noop getter causes collateral failure
	if result.CollateralErr == nil {
		t.Error("expected CollateralErr with noop getter")
	}
}

// ---------------------------------------------------------------------------
// extractPCKExtensions
// ---------------------------------------------------------------------------

func TestExtractPCKExtensions_RealQuote(t *testing.T) {
	result := VerifyTDXQuoteOffline(context.Background(), realTDXQuoteHex(), time.Time{})
	if result.ParseErr != nil {
		t.Fatalf("parse: %v", result.ParseErr)
	}
	ppid, fmspc, err := extractPCKExtensions(result.quote)
	if err != nil {
		t.Fatalf("extractPCKExtensions: %v", err)
	}
	if ppid == "" {
		t.Error("PPID is empty")
	}
	if fmspc == "" {
		t.Error("FMSPC is empty")
	}
	t.Logf("PPID=%s, FMSPC=%s", ppid, fmspc)
}

func TestExtractPCKExtensions_UnsupportedType(t *testing.T) {
	_, _, err := extractPCKExtensions("not a quote")
	if err == nil {
		t.Fatal("expected error for unsupported type")
	}
}
