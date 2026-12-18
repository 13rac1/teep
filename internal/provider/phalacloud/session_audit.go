package phalacloud

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/google/go-tdx-guest/pcs"
)

// SessionAuditor verifies the evidence of an attested session (ACI/1 §9.2
// step 4, the deep audit) before teep pins the session. Every check is
// enforced; a session that fails one is not pinned:
//
//  1. the TDX quote: structure, Intel certificate chain, signature, debug
//     off, and online a TCB that is UpToDate (not revoked);
//  2. MRTD and MRSEAM: the Phala model CVM against modelCVMMeasurementPolicy,
//     a Chutes instance against the Chutes list, the NEAR AI gateway
//     against the nearcloud gateway list;
//  3. REPORTDATA with the format's scheme and the session's own nonce;
//  4. the channel binding and, for the Phala model CVM and the NEAR AI
//     gateway, the identity name the key and the address of the evidence
//     (sessionEvidenceOf);
//  5. the GPU evidence, verified locally with the session's nonce. The
//     evidence of the NEAR AI gateway has none: it covers the gateway, not
//     the model host behind it, and the audit does not check a GPU for it;
//  6. for the Phala model CVM, RTMR1 and RTMR2 of a release image with the
//     dstack 0.6 MRTD, the event-log replay of the quote's RTMRs and the
//     compose binding (MRConfigID version 1 or 3); for the NEAR AI gateway,
//     first MRTD, RTMR1 and RTMR2 of its release image
//     (checkNearGatewayImage), then the event-log replay and the compose
//     binding.
//
// teep has no policy for RTMR0 and RTMR3, the RTMRs of the other dstack
// images, the compose content or the container images of the Phala model
// CVM, and sends no Sigstore, Proof of Cloud or NRAS request for a session.
type SessionAuditor struct {
	// TDX verifies a quote; online it fetches Intel PCS collateral.
	TDX attestation.TDXVerifier
	// Offline skips the TCB check, which needs Intel PCS collateral.
	Offline bool
}

// The checks that Audit names when they pass. They describe the session's
// evidence, not the report factors of the same subject: the measurement
// list is built in, and the nonce is the session's, not the client's.
const (
	auditCheckBinding      = "channel binding of the session key"
	auditCheckQuote        = "TDX quote structure, certificate chain, signature and debug bit"
	auditCheckTCB          = "Intel PCS collateral and TCB UpToDate"
	auditCheckMeasurements = "MRTD and MRSEAM in the built-in list of the upstream (not mrtd_allow or mrseam_allow)"
	auditCheckReportData   = "REPORTDATA with the session nonce (not the client nonce)"
	auditCheckGPU          = "GPU evidence signatures and claims with the session nonce (no NRAS)"
	auditCheckEventLog     = "event-log replay of RTMR0-3"
	auditCheckCompose      = "compose binding (MRConfigID version 1 or 3)"
	auditCheckImage        = "RTMR1 and RTMR2 of a dstack 0.6.3, 0.6.4 or 0.6.7 release image"
	auditCheckGatewayImage = "MRTD, RTMR1 and RTMR2 of the dstack-0.5.15 release image of the NEAR AI gateway"
)

// Audit returns the checks it made when every check passes for s, a full
// session record.
func (a SessionAuditor) Audit(ctx context.Context, s *aci.Session) ([]string, error) {
	ev, err := sessionEvidenceOf(ctx, s)
	if err != nil {
		return nil, err
	}
	for _, path := range ev.unknown {
		s.Unknown = append(s.Unknown, "evidence."+path)
	}
	checks, err := a.auditEvidence(ctx, s, ev)
	if err != nil {
		return nil, err
	}
	return append([]string{auditCheckBinding}, checks...), nil
}

func (a SessionAuditor) auditEvidence(ctx context.Context, s *aci.Session, ev *sessionEvidence) ([]string, error) {
	tdx := a.TDX(ctx, ev.raw.IntelQuote)
	if err := a.checkQuote(tdx); err != nil {
		return nil, err
	}
	checks := []string{auditCheckQuote}
	if !a.Offline {
		checks = append(checks, auditCheckTCB)
	}
	if err := checkSessionMeasurements(tdx, sessionMeasurementPolicy(s)); err != nil {
		return nil, err
	}
	if _, err := ev.reportData.VerifyReportData(tdx.ReportData, ev.raw, ev.nonce); err != nil {
		return nil, fmt.Errorf("REPORTDATA: %w", err)
	}
	checks = append(checks, auditCheckMeasurements, auditCheckReportData)
	if gatewayScope(s) {
		if err := checkNearGatewayImage(tdx); err != nil {
			return nil, err
		}
		if err := checkEventLogAndCompose(ev.raw, tdx); err != nil {
			return nil, err
		}
		return append(checks, auditCheckGatewayImage, auditCheckEventLog, auditCheckCompose), nil
	}
	if err := checkSessionGPU(ctx, ev); err != nil {
		return nil, err
	}
	checks = append(checks, auditCheckGPU)
	if s.VerifierID != verifierPhalaDirect {
		return checks, nil
	}
	imageChecked, err := checkModelCVMIntegrity(ev.raw, tdx)
	if err != nil {
		return nil, err
	}
	checks = append(checks, auditCheckEventLog, auditCheckCompose)
	if imageChecked {
		checks = append(checks, auditCheckImage)
	}
	return checks, nil
}

func (a SessionAuditor) checkQuote(tdx *attestation.TDXVerifyResult) error {
	switch {
	case tdx == nil:
		return errors.New("TDX quote not verified")
	case tdx.ParseErr != nil:
		return fmt.Errorf("TDX quote: %w", tdx.ParseErr)
	case tdx.CertChainErr != nil:
		return fmt.Errorf("TDX quote certificate chain: %w", tdx.CertChainErr)
	case tdx.SignatureErr != nil:
		return fmt.Errorf("TDX quote signature: %w", tdx.SignatureErr)
	case tdx.DebugEnabled:
		return errors.New("TDX quote has debug enabled")
	}
	if a.Offline {
		return nil
	}
	if tdx.CollateralErr != nil {
		return fmt.Errorf("TDX collateral: %w", tdx.CollateralErr)
	}
	if tdx.TcbStatus != pcs.TcbComponentStatusUpToDate {
		return fmt.Errorf("TDX TCB status is %q, not UpToDate", tdx.TcbStatus)
	}
	return nil
}

// sessionMeasurementPolicy is the MRTD and MRSEAM policy of the session's
// upstream: the Phala model CVM runs dstack, a Chutes instance sek8s.
func sessionMeasurementPolicy(s *aci.Session) attestation.MeasurementPolicy {
	switch s.VerifierID {
	case verifierChutes:
		return chutes.DefaultMeasurementPolicy()
	case verifierNearGateway:
		return nearcloud.DefaultGatewayMeasurementPolicy()
	}
	return modelCVMMeasurementPolicy()
}

// dstack06MRTD is the MRTD of the non-GPU dstack-0.6.3, 0.6.4 and 0.6.7
// images (os_image_hash 38a6f9..., feff36... and e6cd2f...), which the
// Phala model CVMs run. A dev image built from the same source has the
// same MRTD, so the audit accepts it only with the RTMR1 and RTMR2 of a
// release image (checkDstack06Image).
const dstack06MRTD = "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97"

// tdxModule2020MRSEAM is the MRSEAM of TDX module 2.0.20 (Granite Rapids /
// Clearwater Forest): the SHA-384 of Intel's signed binary and the hash in
// its sigstruct, whose signature verifies under the key that signs 1.5.24
// and 2.0.18 (tdx-module.binaries 73b2a66e). Intel's hash table lists
// 57a1a66f... for 2.0.20.
const tdxModule2020MRSEAM = "eddfa0c1750b39ba6c9b039c579a5039baea307f8290fc5e3636d70e6001749dc95a368b9d8a9c50c84d1c22b5642d3c"

// modelCVMMeasurementPolicy adds dstack06MRTD and tdxModule2020MRSEAM to the
// dstack base list. Only this session audit accepts them.
func modelCVMMeasurementPolicy() attestation.MeasurementPolicy {
	p := attestation.DstackBaseMeasurementPolicy()
	p.MRTDAllow[dstack06MRTD] = struct{}{}
	p.MRSeamAllow[tdxModule2020MRSEAM] = struct{}{}
	return p
}

// dstack06Image holds the RTMR1 (kernel) and RTMR2 (kernel command line
// with dstack.rootfs_hash, and initrd) of a dstack 0.6 release image.
type dstack06Image struct {
	name, rtmr1, rtmr2 string
}

// dstack06Images returns the release images that dstack06MRTD accepts. The
// values are computed from measurement.tdx.cbor of each release, which the
// published os_image_hash covers (docs/measurement_allowlists.md).
func dstack06Images() []dstack06Image {
	return []dstack06Image{
		{
			name:  "dstack-0.6.3",
			rtmr1: "549dd5172adaa95cb397bbb9a1858fbb7ab59b909020ba3950ad623c50bb99309db901ab3c29c9a5fb5b4fb1a1a43372",
			rtmr2: "1fc033f6517d587df89b1c1a020a9f8baa13172d5d057ffdd11369efd448376bf354b8bcc4eccb4c3f6ed9261ccd41dc",
		},
		{
			name:  "dstack-0.6.4",
			rtmr1: "0d390cdff163d981adbe90bb1d3666463be9de93a83de9b09ad0fe233974fdddc475731ba40d0bdc523efe8887cf82b8",
			rtmr2: "df939336955fec7a8d316b4ee4fe7b7e0810194c6911aa61c559882ad17984bfb4a7fc7c3112d25a4968f23bd6b907be",
		},
		{
			name:  "dstack-0.6.7",
			rtmr1: "21d36d7a206505748362d8d6621add7d1ffd286f9f0621a9186f78f4cf83d7534453349f8ba88e4855e43c083628c33a",
			rtmr2: "d234c5ee806a40c0290470f72eba805ef56d002a03b671b663370d9567a4fde7e0e9b16860a12bf4c5bbafa75f5a85a6",
		},
	}
}

// checkDstack06Image requires a quote with dstack06MRTD to have the RTMR1
// and RTMR2 of one release image, and reports whether it checked them. A
// quote with another MRTD has no RTMR policy here.
func checkDstack06Image(tdx *attestation.TDXVerifyResult) (bool, error) {
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(tdx.MRTD)), []byte(dstack06MRTD)) != 1 {
		return false, nil
	}
	rtmr1, rtmr2 := hex.EncodeToString(tdx.RTMRs[1][:]), hex.EncodeToString(tdx.RTMRs[2][:])
	for _, img := range dstack06Images() {
		if subtle.ConstantTimeCompare([]byte(rtmr1), []byte(img.rtmr1)) == 1 && subtle.ConstantTimeCompare([]byte(rtmr2), []byte(img.rtmr2)) == 1 {
			return true, nil
		}
	}
	return false, fmt.Errorf("RTMR1 %s and RTMR2 %s are not those of a dstack 0.6 release image", rtmr1, rtmr2)
}

func checkSessionMeasurements(tdx *attestation.TDXVerifyResult, policy attestation.MeasurementPolicy) error {
	if !policy.HasMRTDPolicy() || !policy.HasMRSeamPolicy() {
		return errors.New("no MRTD and MRSEAM policy")
	}
	if _, ok := policy.MRTDAllow[hex.EncodeToString(tdx.MRTD)]; !ok {
		return fmt.Errorf("MRTD %s is not allowed", hex.EncodeToString(tdx.MRTD))
	}
	if _, ok := policy.MRSeamAllow[hex.EncodeToString(tdx.MRSeam)]; !ok {
		return fmt.Errorf("MRSEAM %s is not allowed", hex.EncodeToString(tdx.MRSeam))
	}
	return nil
}

// checkSessionGPU verifies the GPU evidence locally, without NRAS. The
// Phala model CVM carries an NVIDIA payload that answers the session nonce;
// a Chutes instance carries SPDM evidence that answers the requester nonce
// derived from the session nonce and its key (chutes.GPURequesterNonce).
func checkSessionGPU(ctx context.Context, ev *sessionEvidence) error {
	var result *attestation.NvidiaVerifyResult
	switch {
	case ev.raw.NvidiaPayload != "":
		result = attestation.VerifyNVIDIAPayload(ctx, ev.raw.NvidiaPayload, ev.nonce)
	case len(ev.raw.GPUEvidence) > 0:
		requester, err := chutes.GPURequesterNonce(ev.nonce, ev.raw.SigningKey)
		if err != nil {
			return fmt.Errorf("GPU evidence: %w", err)
		}
		result = attestation.VerifyNVIDIAGPUDirect(ctx, ev.raw.GPUEvidence, ev.nonce, requester)
	default:
		return errors.New("session has no GPU evidence")
	}
	return checkSessionGPUResult(result, ev.nonce)
}

// checkSessionGPUResult requires a GPU result whose signatures verified, as
// nvidia_signature does, whose claims verified, that lists a GPU, and that
// answers the session nonce.
func checkSessionGPUResult(result *attestation.NvidiaVerifyResult, nonce attestation.Nonce) error {
	switch {
	case result.SignatureErr != nil:
		return fmt.Errorf("GPU evidence: %w", result.SignatureErr)
	case !result.SignaturesVerified:
		return errors.New("GPU evidence signatures were not verified")
	case result.ClaimsErr != nil:
		return fmt.Errorf("GPU evidence claims: %w", result.ClaimsErr)
	case result.GPUCount == 0:
		return errors.New("GPU evidence lists no GPU")
	case subtle.ConstantTimeCompare([]byte(result.Nonce), []byte(nonce.Hex())) != 1:
		return errors.New("GPU evidence does not answer the session nonce")
	}
	return nil
}

// checkModelCVMIntegrity requires a dstack 0.6 release image
// (checkDstack06Image), the event log to reproduce RTMR0-3 of the quote,
// and the quote's MRConfigID to bind the app compose: version 1 binds its
// hash, version 3 (dstack 0.6 with a key_provider_id) a launch document
// that holds its hash and values of the event log. The model CVM has GPUs:
// checkSessionGPU has required its GPU evidence. It reports whether
// checkDstack06Image checked the image.
func checkModelCVMIntegrity(raw *attestation.RawAttestation, tdx *attestation.TDXVerifyResult) (bool, error) {
	imageChecked, err := checkDstack06Image(tdx)
	if err != nil {
		return false, err
	}
	if err := checkEventLogAndCompose(raw, tdx); err != nil {
		return false, err
	}
	return imageChecked, nil
}

// checkEventLogAndCompose requires the event log to reproduce RTMR0-3 of
// the quote and the MRConfigID of the quote to bind the compose.
func checkEventLogAndCompose(raw *attestation.RawAttestation, tdx *attestation.TDXVerifyResult) error {
	rtmrs, err := attestation.ReplayEventLog(raw.EventLog)
	if err != nil {
		return fmt.Errorf("event log: %w", err)
	}
	for i := range rtmrs {
		if subtle.ConstantTimeCompare(rtmrs[i][:], tdx.RTMRs[i][:]) != 1 {
			return fmt.Errorf("event log does not reproduce RTMR%d of the quote", i)
		}
	}
	if err := checkComposeBinding(raw, tdx.MRConfigID); err != nil {
		return fmt.Errorf("compose binding: %w", err)
	}
	return nil
}

// checkComposeBinding verifies an MRConfigID of version 1 or 3 and
// refuses every other version. The dstack guest also accepts version 2 and
// an MRConfigID of zero bytes, which bind no compose that teep can check.
func checkComposeBinding(raw *attestation.RawAttestation, mrConfigID []byte) error {
	if len(mrConfigID) == 0 {
		return errors.New("MRConfigID is empty")
	}
	switch mrConfigID[0] {
	case 1:
		return attestation.VerifyComposeBinding(raw.AppCompose, mrConfigID)
	case 3:
		return attestation.VerifyComposeBindingV3(raw.AppCompose, raw.EventLog, mrConfigID)
	}
	return fmt.Errorf("MRConfigID version %d is not supported, only 1 and 3", mrConfigID[0])
}
