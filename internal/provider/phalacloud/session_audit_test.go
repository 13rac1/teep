package phalacloud

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/nanogpt"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/google/go-tdx-guest/pcs"
)

// offlineAuditor verifies quotes offline at the session's establishment
// time: the fixtures hold no Intel PCS collateral.
func offlineAuditor(s *aci.Session) SessionAuditor {
	return SessionAuditor{TDX: attestation.NewTDXVerifier(true, nil, time.Unix(s.EstablishedAt, 0)), Offline: true}
}

// The session of the Phala model CVM passes every check: quote, MRTD and
// MRSEAM, REPORTDATA, binding, GPU evidence, compose binding and event-log
// replay.
func TestSessionAuditPhalaModelCVM(t *testing.T) {
	s := loadSession(t, "session_phala_direct.json", phalaDirectSessionID)
	if _, err := offlineAuditor(s).Audit(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// The session of a Phala model CVM on dstack-0.6.3 passes every check:
// MRTD of dstack-0.6.3, MRSEAM of TDX module 2.0.20, and an MRConfigID of
// version 3.
func TestSessionAuditPhalaModelCVMDstack063(t *testing.T) {
	s := loadSession(t, "session_phala_direct_0_6_3.json", phalaDirect063SessionID)
	if _, err := offlineAuditor(s).Audit(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// The session of a Phala model CVM on dstack-0.6.4 passes every check.
func TestSessionAuditPhalaModelCVMDstack064(t *testing.T) {
	s := loadSession(t, "session_phala_direct_0_6_4.json", phalaDirect064SessionID)
	if _, err := offlineAuditor(s).Audit(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// dstack06ReleaseRTMRs computes RTMR1 and RTMR2 as dstack-mr does
// (dstack/dstack-mr/src/tdx.rs and kernel.rs, dstack 247c3add) from the
// image values of measurement.tdx.cbor: RTMR1 from the kernel authenticode
// and four fixed boot events, RTMR2 from the UTF-16 kernel command line
// with OVMF's " initrd=initrd" and the initrd digest.
func dstack06ReleaseRTMRs(t *testing.T, cmdline, kernel, initrd string) (rtmr1, rtmr2 string) {
	t.Helper()
	extend := func(digests ...[]byte) string {
		var mr [48]byte
		for _, d := range digests {
			mr = sha512.Sum384(append(mr[:], d...))
		}
		return hex.EncodeToString(mr[:])
	}
	sum := func(b []byte) []byte {
		s := sha512.Sum384(b)
		return s[:]
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var utf16le []byte
	for _, u := range utf16.Encode([]rune(cmdline + " initrd=initrd")) {
		utf16le = binary.LittleEndian.AppendUint16(utf16le, u)
	}
	rtmr1 = extend(decode(kernel), sum([]byte("Calling EFI Application from Boot Option")), sum([]byte{0, 0, 0, 0}),
		sum([]byte("Exit Boot Services Invocation")), sum([]byte("Exit Boot Services Returned with Success")))
	rtmr2 = extend(sum(append(utf16le, 0, 0)), decode(initrd))
	return rtmr1, rtmr2
}

// dstack06Cmdline is the kernel command line of a dstack 0.6 release
// image, with its dm-verity root hash and size.
func dstack06Cmdline(rootfsHash, rootfsSize string) string {
	return "console=ttyS0 init=/init panic=1 net.ifnames=0 biosdevname=0 mce=off oops=panic pci=noearly random.trust_cpu=y random.trust_bootloader=n tsc=reliable no-kvmclock systemd.gpt_auto=0 systemd.import_credentials=no dstack.rootfs_hash=" + rootfsHash + " dstack.rootfs_size=" + rootfsSize
}

// The pinned RTMR1 and RTMR2 are those of the image values of each
// release's measurement.tdx.cbor; RTMR2 thus binds its dstack.rootfs_hash.
func TestDstack06ImagesFromRelease(t *testing.T) {
	releases := []struct{ name, cmdline, kernel, initrd string }{
		{"dstack-0.6.3", dstack06Cmdline("22a7b7dac173d9747791b1f6916702ec07eb360c59de8ab1a713e98efd0d60f4", "605532160"),
			"bccfda9914a525a7822cc89c9bc6f61a4f9fdfb9b6c3f4f996c387a15425a280521f9f37d43ef0fe3ba81c042cad965a",
			"1a30ac18a2b6c1321ea0498a34ed530f82eca5603ca4ef91a0beebf121e8f9140fe3fdd7ef3c13a537a2ed97877c2bf4"},
		{"dstack-0.6.4", dstack06Cmdline("4910dee53b84eed040c8179c91390ec41dc71ac8ff755ebe3a860e209e2c5573", "605687808"),
			"a31999a4ebc98c7c12313205f24efa813ac291fd2078b981af4b968f7bebb5680471bf737aa9fdcd1836dbca28bb1b0c",
			"92dcd9f2330b49ebf5a4ba40269e6dbe3b2812a8bc51cf777115687ad9e4489f3679ad7d0bb286ed1134ca4d74b58d3f"},
		{"dstack-0.6.7", dstack06Cmdline("0ab2ac413cf506ef42e65d2630c30cf10921c3399d962474e6e4eef3d2fcbe1a", "643293184"),
			"370e3aa11bbf9c949b8c63a35883d680c6525f0c5a97cfad38453d2cfae3e2001b587519cd505d3428c14db8711d0584",
			"04c790c34163f3501ebdeef556ba42cf1ce81b23db74603828a841b2251518f9316aa2deb018de627c85492064c46787"},
	}
	images := dstack06Images()
	if len(images) != len(releases) {
		t.Fatalf("%d images, want %d", len(images), len(releases))
	}
	for i, r := range releases {
		rtmr1, rtmr2 := dstack06ReleaseRTMRs(t, r.cmdline, r.kernel, r.initrd)
		if images[i].name != r.name || images[i].rtmr1 != rtmr1 || images[i].rtmr2 != rtmr2 {
			t.Errorf("%s: pinned %+v, computed rtmr1 %s rtmr2 %s", r.name, images[i], rtmr1, rtmr2)
		}
	}
}

// The quote of a Phala model CVM on dstack-0.6.7, captured on 2026-12-09
// from session da2e780c... of qwen/qwen-2.5-7b-instruct, has the dstack 0.6
// MRTD and the RTMR1 and RTMR2 of the dstack-0.6.7 release image. The
// quote is verified offline at the established_at of that session.
func TestDstack067Quote(t *testing.T) {
	quote, err := os.ReadFile("../aci/testdata/quote_phala_direct_0_6_7.hex")
	if err != nil {
		t.Fatal(err)
	}
	establishedAt := time.Date(2026, 12, 9, 17, 48, 0, 0, time.UTC)
	tdx := attestation.VerifyTDXQuoteOffline(context.Background(), strings.TrimSpace(string(quote)), establishedAt)
	if tdx.ParseErr != nil || tdx.SignatureErr != nil || tdx.CertChainErr != nil || tdx.DebugEnabled {
		t.Fatalf("quote: parse %v, signature %v, cert chain %v, debug %v", tdx.ParseErr, tdx.SignatureErr, tdx.CertChainErr, tdx.DebugEnabled)
	}
	if err := checkSessionMeasurements(tdx, modelCVMMeasurementPolicy()); err != nil {
		t.Fatal(err)
	}
	if imageChecked, err := checkDstack06Image(tdx); err != nil || !imageChecked {
		t.Fatalf("imageChecked = %v, err = %v, want a checked image", imageChecked, err)
	}
}

// With the dstack 0.6 MRTD, the audit refuses an image other than a
// release: another rootfs hash on the release command line, RTMR1 and
// RTMR2 of two different releases, and an event log without an RTMR2
// event.
func TestDstack06ImageRefuses(t *testing.T) {
	s := loadSession(t, "session_phala_direct_0_6_3.json", phalaDirect063SessionID)
	ev, err := sessionEvidenceOf(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	tdx := offlineAuditor(s).TDX(context.Background(), ev.raw.IntelQuote)
	if imageChecked, err := checkModelCVMIntegrity(ev.raw, tdx); err != nil || !imageChecked {
		t.Fatalf("imageChecked = %v, err = %v, want a checked image", imageChecked, err)
	}
	setRTMR := func(i int, value string) *attestation.TDXVerifyResult {
		b, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		r := *tdx
		copy(r.RTMRs[i][:], b)
		return &r
	}
	_, otherRootfs := dstack06ReleaseRTMRs(t, dstack06Cmdline(strings.Repeat("ab", 32), "605532160"), strings.Repeat("00", 48),
		"1a30ac18a2b6c1321ea0498a34ed530f82eca5603ca4ef91a0beebf121e8f9140fe3fdd7ef3c13a537a2ed97877c2bf4")
	for name, r := range map[string]*attestation.TDXVerifyResult{
		"other rootfs hash": setRTMR(2, otherRootfs),
		"RTMR2 of 0.6.4":    setRTMR(2, dstack06Images()[1].rtmr2),
		"RTMR1 of 0.6.4":    setRTMR(1, dstack06Images()[1].rtmr1),
		"RTMR2 of 0.6.7":    setRTMR(2, dstack06Images()[2].rtmr2),
		"RTMR1 of 0.6.7":    setRTMR(1, dstack06Images()[2].rtmr1),
		"RTMR2 of no image": setRTMR(2, strings.Repeat("00", 48)),
	} {
		_, err := checkModelCVMIntegrity(ev.raw, r)
		if err == nil || !strings.Contains(err.Error(), "not those of a dstack 0.6 release image") {
			t.Errorf("%s: err = %v, want image refusal", name, err)
		}
	}
	raw := *ev.raw
	raw.EventLog = slices.DeleteFunc(slices.Clone(ev.raw.EventLog), func(e attestation.EventLogEntry) bool {
		return e.IMR == 2 && strings.HasPrefix(e.Digest, "1a30ac18")
	})
	if len(raw.EventLog) != len(ev.raw.EventLog)-1 {
		t.Fatalf("removed %d events, want 1", len(ev.raw.EventLog)-len(raw.EventLog))
	}
	if _, err := checkModelCVMIntegrity(&raw, tdx); err == nil || !strings.Contains(err.Error(), "RTMR2") {
		t.Errorf("no initrd event: err = %v, want RTMR2 refusal", err)
	}
}

// Only the Phala session audit allows the dstack-0.6 MRTD and the TDX
// module 2.0.20 MRSEAM: the dstack providers that use the base list refuse
// the same quote, and their policies do not hold the MRSEAM.
func TestDstack06MRTDOnlyInModelCVMPolicy(t *testing.T) {
	s := loadSession(t, "session_phala_direct_0_6_3.json", phalaDirect063SessionID)
	ev, err := sessionEvidenceOf(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	tdx := offlineAuditor(s).TDX(context.Background(), ev.raw.IntelQuote)
	model := sessionMeasurementPolicy(s)
	if err := checkSessionMeasurements(tdx, model); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(tdx.MRSeam) != tdxModule2020MRSEAM {
		t.Fatalf("MRSEAM %x, want the 2.0.20 value", tdx.MRSeam)
	}
	for name, policy := range map[string]attestation.MeasurementPolicy{
		"dstack base":       attestation.DstackBaseMeasurementPolicy(),
		"dstack gateway":    attestation.DstackGatewayMeasurementPolicy(),
		"venice":            venice.DefaultMeasurementPolicy(),
		"nanogpt":           nanogpt.DefaultMeasurementPolicy(),
		"neardirect":        neardirect.DefaultMeasurementPolicy(),
		"nearcloud model":   nearcloud.DefaultMeasurementPolicy(),
		"nearcloud gateway": nearcloud.DefaultGatewayMeasurementPolicy(),
		"chutes":            chutes.DefaultMeasurementPolicy(),
	} {
		err := checkSessionMeasurements(tdx, policy)
		if err == nil || !strings.Contains(err.Error(), "MRTD 83baf004") {
			t.Errorf("%s policy: err = %v, want MRTD refusal", name, err)
		}
		if _, ok := policy.MRSeamAllow[tdxModule2020MRSEAM]; ok {
			t.Errorf("%s policy allows the 2.0.20 MRSEAM", name)
		}
		policy.MRTDAllow[dstack06MRTD] = struct{}{}
		err = checkSessionMeasurements(tdx, policy)
		if err == nil || !strings.Contains(err.Error(), "MRSEAM eddfa0c1") {
			t.Errorf("%s policy with the 0.6 MRTD: err = %v, want MRSEAM refusal", name, err)
		}
	}
	if _, ok := tinfoil.DefaultMeasurementPolicy().MRSeamAllow[tdxModule2020MRSEAM]; ok {
		t.Error("tinfoil policy allows the 2.0.20 MRSEAM")
	}
}

// An MRConfigID of version 3 binds the document that the dstack VMM builds;
// each change to its inputs, or a second event of one name, fails.
func TestComposeBindingV3Refuses(t *testing.T) {
	s := loadSession(t, "session_phala_direct_0_6_3.json", phalaDirect063SessionID)
	ev, err := sessionEvidenceOf(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	tdx := offlineAuditor(s).TDX(context.Background(), ev.raw.IntelQuote)
	if err := attestation.VerifyComposeBindingV3(ev.raw.AppCompose, ev.raw.EventLog, tdx.MRConfigID); err != nil {
		t.Fatal(err)
	}
	event := func(name string) int {
		for i, e := range ev.raw.EventLog {
			if e.IMR == 3 && e.Event == name {
				return i
			}
		}
		t.Fatalf("no %s event", name)
		return 0
	}
	withEvent := func(name, payload string) []attestation.EventLogEntry {
		events := slices.Clone(ev.raw.EventLog)
		events[event(name)].EventPayload = payload
		return events
	}
	for _, tc := range []struct {
		name       string
		appCompose string
		events     []attestation.EventLogEntry
		want       string
	}{
		{"app compose", ev.raw.AppCompose + " ", ev.raw.EventLog, "does not bind"},
		{"GPU policy hash", ev.raw.AppCompose, withEvent("gpu-policy-hash", strings.Repeat("00", 32)), "does not bind"},
		{"no GPU policy hash", ev.raw.AppCompose, slices.Delete(slices.Clone(ev.raw.EventLog), event("gpu-policy-hash"), event("gpu-policy-hash")+1), "0 gpu-policy-hash events"},
		{"instance id", ev.raw.AppCompose, withEvent("instance-id", strings.Repeat("00", 20)), "does not bind"},
		{"app id", ev.raw.AppCompose, withEvent("app-id", strings.Repeat("00", 20)), "does not bind"},
		{"second app id", ev.raw.AppCompose, append(slices.Clone(ev.raw.EventLog), ev.raw.EventLog[event("app-id")]), "2 app-id events"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := attestation.VerifyComposeBindingV3(tc.appCompose, tc.events, tdx.MRConfigID)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// Two captured sessions on different images give two real version 3
// MRConfigIDs, and the document that teep builds binds each of them.
func TestComposeBindingV3Sessions(t *testing.T) {
	for _, tc := range []struct{ file, id, mrConfigID string }{
		{"session_phala_direct_0_6_3.json", phalaDirect063SessionID, "03cbc87e7e00c90482583a96f1c52bc5feee3bd9c48bd5c65c2c7f5920d2649bba000000000000000000000000000000"},
		{"session_phala_direct_0_6_4.json", phalaDirect064SessionID, "033bed77e2385be5001870d916e0985f7d1f6247c096e035d5b1d3721213f9ea48000000000000000000000000000000"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			s := loadSession(t, tc.file, tc.id)
			ev, err := sessionEvidenceOf(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			tdx := offlineAuditor(s).TDX(context.Background(), ev.raw.IntelQuote)
			if got := hex.EncodeToString(tdx.MRConfigID); got != tc.mrConfigID {
				t.Fatalf("MRConfigID %s, want %s", got, tc.mrConfigID)
			}
			if err := attestation.VerifyComposeBindingV3(ev.raw.AppCompose, ev.raw.EventLog, tdx.MRConfigID); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A refused version 3 binding names the expected and the actual
// MRConfigID and copies no app_compose or document text into the error.
func TestComposeBindingV3RefusalIsBounded(t *testing.T) {
	s := loadSession(t, "session_phala_direct_0_6_3.json", phalaDirect063SessionID)
	ev, err := sessionEvidenceOf(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	tdx := offlineAuditor(s).TDX(context.Background(), ev.raw.IntelQuote)
	err = attestation.VerifyComposeBindingV3(ev.raw.AppCompose+" ", ev.raw.EventLog, tdx.MRConfigID)
	if err == nil {
		t.Fatal("binding of a changed app_compose passed")
	}
	msg := err.Error()
	if !strings.Contains(msg, "actual="+hex.EncodeToString(tdx.MRConfigID)) || !strings.Contains(msg, "expected=03") {
		t.Errorf("err = %q, want the expected and actual MRConfigID", msg)
	}
	if strings.ContainsAny(msg, "{}\"") {
		t.Errorf("err copies document text: %q", msg)
	}
}

// The model CVM audit verifies an MRConfigID of version 1 or 3 and refuses
// every other first byte by name, including version 2 and a value of zero
// bytes, which the dstack guest accepts.
func TestModelCVMComposeBindingRefusesVersion(t *testing.T) {
	s := loadSession(t, "session_phala_direct_0_6_3.json", phalaDirect063SessionID)
	ev, err := sessionEvidenceOf(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	tdx := offlineAuditor(s).TDX(context.Background(), ev.raw.IntelQuote)
	if err := checkModelCVMComposeBinding(ev.raw, tdx.MRConfigID); err != nil {
		t.Fatal(err)
	}
	if err := checkModelCVMComposeBinding(ev.raw, nil); err == nil || err.Error() != "MRConfigID is empty" {
		t.Errorf("empty MRConfigID: err = %v", err)
	}
	for _, version := range []byte{0, 2, 4, 0xff} {
		id := slices.Clone(tdx.MRConfigID)
		id[0] = version
		err := checkModelCVMComposeBinding(ev.raw, id)
		want := fmt.Sprintf("MRConfigID version %d is not supported", version)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("version %d: err = %v, want %q", version, err, want)
		}
	}
}

// The Chutes session passes every check: quote, MRTD and MRSEAM (sek8s
// 1.4.x on TDX module 1.5.34), REPORTDATA, binding and GPU evidence.
func TestSessionAuditChutes(t *testing.T) {
	s := loadSession(t, "session_chutes.json", chutesSessionID)
	if _, err := offlineAuditor(s).Audit(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// Each check refuses a session that fails it.
func TestSessionAuditRefuses(t *testing.T) {
	s := loadSession(t, "session_phala_direct.json", phalaDirectSessionID)
	auditor := offlineAuditor(s)
	quote := func(change func(*attestation.TDXVerifyResult)) attestation.TDXVerifier {
		return func(ctx context.Context, hexQuote string) *attestation.TDXVerifyResult {
			r := auditor.TDX(ctx, hexQuote)
			change(r)
			return r
		}
	}
	for _, tc := range []struct {
		name    string
		auditor SessionAuditor
		change  func(*sessionEvidence)
		want    string
	}{
		{"signature", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.SignatureErr = errors.New("bad") }), Offline: true}, nil, "signature"},
		{"certificate chain", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.CertChainErr = errors.New("bad") }), Offline: true}, nil, "certificate chain"},
		{"debug", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.DebugEnabled = true }), Offline: true}, nil, "debug"},
		{"TCB out of date online", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.TcbStatus = pcs.TcbComponentStatusOutOfDate })}, nil, "TCB"},
		{"no collateral online", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.CollateralErr = errors.New("PCS down") })}, nil, "collateral"},
		{"MRSEAM", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.MRSeam = make([]byte, 48) }), Offline: true}, nil, "MRSEAM"},
		{"REPORTDATA", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.ReportData[0] ^= 1 }), Offline: true}, nil, "REPORTDATA"},
		{"RTMR", SessionAuditor{TDX: quote(func(r *attestation.TDXVerifyResult) { r.RTMRs[2][0] ^= 1 }), Offline: true}, nil, "RTMR2"},
		{"compose", auditor, func(ev *sessionEvidence) { ev.raw.AppCompose += " " }, "compose binding"},
		{"session nonce", auditor, func(ev *sessionEvidence) { ev.nonce[0] ^= 1 }, "REPORTDATA"},
		{"no GPU evidence", SessionAuditor{TDX: auditor.TDX, Offline: true}, func(ev *sessionEvidence) { ev.raw.NvidiaPayload = "" }, "no GPU evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := sessionEvidenceOf(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(ev)
			}
			_, err = tc.auditor.auditEvidence(context.Background(), s, ev)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The GPU check refuses evidence that answers another nonce.
func TestSessionGPUChecksNonce(t *testing.T) {
	for _, tc := range []struct{ file, id string }{
		{"session_phala_direct.json", phalaDirectSessionID},
		{"session_chutes.json", chutesSessionID},
	} {
		s := loadSession(t, tc.file, tc.id)
		ev, err := sessionEvidenceOf(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		ev.nonce = attestation.NewNonce()
		ev.raw.Nonce = ev.nonce.Hex()
		if err := checkSessionGPU(context.Background(), ev); err == nil {
			t.Errorf("%s: GPU evidence accepted with another nonce", tc.file)
		}
	}
}

// A GPU result that states the session nonce fails unless its signatures
// verified, whatever produced it: nvidia_signature requires the same.
func TestCheckSessionGPUResultRequiresVerifiedSignatures(t *testing.T) {
	nonce := attestation.NewNonce()
	verified := attestation.NvidiaVerifyResult{SignaturesVerified: true, GPUCount: 1, Nonce: nonce.Hex()}
	if err := checkSessionGPUResult(&verified, nonce); err != nil {
		t.Fatalf("verified result: %v", err)
	}
	unverified := verified
	unverified.SignaturesVerified = false
	err := checkSessionGPUResult(&unverified, nonce)
	if err == nil || !strings.Contains(err.Error(), "signatures were not verified") {
		t.Fatalf("err = %v, want the unverified signatures refused", err)
	}
}
