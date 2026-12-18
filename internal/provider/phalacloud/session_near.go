package phalacloud

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/nearcloud"
)

// verifierNearGateway is the verifier of the sessions that the gateway opens
// to the NEAR AI cloud gateway. Its evidence is the attestation of the NEAR
// AI gateway CVM, which terminates TLS and forwards each request to a model
// host. The evidence does not cover the model host or its GPUs.
const verifierNearGateway = "private-ai-verifier/near-ai-gateway/v1"

// gatewayScope reports whether the evidence of s covers a gateway that
// forwards the request to a model host that the evidence does not cover.
// The audit checks no GPU for such a session, the fetch takes its bundle
// after every bundle of a model host, and teep pins it only when the session
// list holds no session of a model host.
func gatewayScope(s *aci.Session) bool { return s.VerifierID == verifierNearGateway }

// Values that the evidence of a near-ai-gateway session states for its
// upstream.
const (
	nearGatewayProvider      = "nearai"
	nearGatewayTrustBoundary = "near-ai-gateway"
	nearGatewaySigningAlgo   = "ecdsa"
)

// nearGatewayBundle is the evidence of a near-ai-gateway session: the
// gateway section of the NEAR AI attestation report
// (https://cloud-api.near.ai/v1/attestation/report) for the verifier's
// request nonce.
type nearGatewayBundle struct {
	Provider           string            `json:"provider"`
	TrustBoundary      string            `json:"trust_boundary"`
	RequestNonce       string            `json:"request_nonce"`
	TLSCertFingerprint string            `json:"tls_cert_fingerprint"`
	GatewayAttestation nearGatewayReport `json:"gateway_attestation"`
}

// nearGatewayReport is the dstack attestation of the NEAR AI gateway CVM.
type nearGatewayReport struct {
	SigningAddress     string          `json:"signing_address"`
	SigningAlgo        string          `json:"signing_algo"`
	IntelQuote         string          `json:"intel_quote"`
	EventLog           string          `json:"event_log"`
	ReportData         string          `json:"report_data"`
	RequestNonce       string          `json:"request_nonce"`
	TLSCertFingerprint string          `json:"tls_cert_fingerprint"`
	Info               nearGatewayInfo `json:"info"`
}

type nearGatewayInfo struct {
	AppCert         string             `json:"app_cert"`
	AppID           string             `json:"app_id"`
	AppName         string             `json:"app_name"`
	ComposeHash     string             `json:"compose_hash"`
	DeviceID        string             `json:"device_id"`
	InstanceID      string             `json:"instance_id"`
	KeyProviderInfo string             `json:"key_provider_info"`
	MRAggregated    string             `json:"mr_aggregated"`
	OSImageHash     string             `json:"os_image_hash"`
	TCBInfo         nearGatewayTCBInfo `json:"tcb_info"`
	VMConfig        string             `json:"vm_config"`
}

type nearGatewayTCBInfo struct {
	AppCompose  string                      `json:"app_compose"`
	ComposeHash string                      `json:"compose_hash"`
	DeviceID    string                      `json:"device_id"`
	EventLog    []attestation.EventLogEntry `json:"event_log"`
	MRTD        string                      `json:"mrtd"`
	OSImageHash string                      `json:"os_image_hash"`
	RTMR0       string                      `json:"rtmr0"`
	RTMR1       string                      `json:"rtmr1"`
	RTMR2       string                      `json:"rtmr2"`
	RTMR3       string                      `json:"rtmr3"`
}

// nearGatewayEvidence parses the JSON evidence of a near-ai-gateway
// session. The session endpoint must be the NEAR AI gateway, and the
// session's binding and identity must name the TLS key and the signing
// address of the evidence. REPORTDATA binds them with the verifier's
// request nonce (nearGatewayReportData).
func nearGatewayEvidence(s *aci.Session) (*sessionEvidence, error) {
	if s.Evidence.MediaType != "application/json" {
		return nil, fmt.Errorf("near-ai-gateway evidence is %s, not application/json", s.Evidence.MediaType)
	}
	if want := "https://" + nearcloud.GatewayHost(); s.Endpoint != want {
		return nil, fmt.Errorf("near-ai-gateway session endpoint %q is not %q", s.Endpoint, want)
	}
	data := s.Evidence.Data
	var bundle nearGatewayBundle
	unknown, err := strictDecode(data, &bundle)
	if err != nil {
		return nil, fmt.Errorf("near-ai-gateway evidence: %w", err)
	}
	report := &bundle.GatewayAttestation
	eventLogUnknown, err := checkNearGatewayConsistency(&bundle)
	if err != nil {
		return nil, fmt.Errorf("near-ai-gateway evidence: %w", err)
	}
	for _, path := range eventLogUnknown {
		unknown = append(unknown, "gateway_attestation.event_log"+path)
	}
	nonce, err := attestation.ParseNonce(report.RequestNonce)
	if err != nil {
		return nil, fmt.Errorf("near-ai-gateway evidence request_nonce: %w", err)
	}
	if err := checkTLSSessionBinding(s, "near-ai-gateway", report.TLSCertFingerprint, report.SigningAddress); err != nil {
		return nil, err
	}
	info, tcb := &report.Info, &report.Info.TCBInfo
	raw := &attestation.RawAttestation{
		BackendFormat:  attestation.FormatDstack,
		Nonce:          report.RequestNonce,
		NonceSource:    "aci_session",
		SigningAddress: report.SigningAddress,
		SigningAlgo:    report.SigningAlgo,
		TLSFingerprint: report.TLSCertFingerprint,
		IntelQuote:     report.IntelQuote,
		AppName:        info.AppName,
		ComposeHash:    info.ComposeHash,
		OSImageHash:    info.OSImageHash,
		DeviceID:       info.DeviceID,
		AppCompose:     tcb.AppCompose,
		EventLog:       tcb.EventLog,
		EventLogCount:  len(tcb.EventLog),
		RawBody:        data,
	}
	return &sessionEvidence{raw: raw, nonce: nonce, reportData: nearGatewayReportData{}, unknown: unknown}, nil
}

// checkNearGatewayConsistency requires the values that the evidence states
// for its upstream, and requires the fields that it states twice to agree.
func checkNearGatewayConsistency(b *nearGatewayBundle) ([]string, error) {
	r := &b.GatewayAttestation
	switch {
	case b.Provider != nearGatewayProvider:
		return nil, fmt.Errorf("provider is %q, want %q", b.Provider, nearGatewayProvider)
	case b.TrustBoundary != nearGatewayTrustBoundary:
		return nil, fmt.Errorf("trust_boundary is %q, want %q", b.TrustBoundary, nearGatewayTrustBoundary)
	case r.SigningAlgo != nearGatewaySigningAlgo:
		return nil, fmt.Errorf("signing_algo is %q, want %q", r.SigningAlgo, nearGatewaySigningAlgo)
	case r.IntelQuote == "":
		return nil, errors.New("intel_quote is empty")
	case !equalCT(b.RequestNonce, r.RequestNonce):
		return nil, errors.New("request_nonce and gateway_attestation.request_nonce differ")
	case !equalCT(b.TLSCertFingerprint, r.TLSCertFingerprint):
		return nil, errors.New("tls_cert_fingerprint and gateway_attestation.tls_cert_fingerprint differ")
	}
	info, tcb := &r.Info, &r.Info.TCBInfo
	if !equalCT(info.ComposeHash, tcb.ComposeHash) || !equalCT(info.DeviceID, tcb.DeviceID) || !equalCT(info.OSImageHash, tcb.OSImageHash) {
		return nil, errors.New("info and tcb_info differ")
	}
	return checkEventLogCopy(r.EventLog, tcb.EventLog)
}

// nearGatewayReportData checks the REPORTDATA of the NEAR AI gateway:
// sha256(signing_address || tls_cert_fingerprint) || nonce, the scheme that
// teep checks for the nearcloud gateway. It calls Verify with the signing
// address and fingerprint of the session evidence: the VerifyReportData
// method of nearcloud.GatewayReportDataVerifier reads the
// GatewaySigningAddress and GatewayTLSFingerprint fields, which a session
// does not set.
type nearGatewayReportData struct{}

func (nearGatewayReportData) VerifyReportData(reportData [64]byte, raw *attestation.RawAttestation, nonce attestation.Nonce) (string, error) {
	return nearcloud.GatewayReportDataVerifier{}.Verify(reportData, raw.SigningAddress, raw.TLSFingerprint, nonce)
}

// nearGatewayImage holds the MRTD, RTMR1 (kernel) and RTMR2 (kernel command
// line with dstack.rootfs_hash, and initrd) of a dstack release image of the
// NEAR AI gateway. These registers depend on the image only, not on the
// CPU and memory of the VM. MRTD alone does not identify a release image: a
// dev image built from the same source has the same MRTD.
type nearGatewayImage struct {
	name, mrtd, rtmr1, rtmr2 string
}

// nearGatewayImages returns the release images that the session audit
// accepts for the NEAR AI gateway. The dstack-0.5.15 values were reproduced
// with dstack-mr measure from Dstack-TEE/dstack v0.5.15 on the published
// dstack-0.5.15.tar.gz (os_image_hash 4597735f...,
// docs/measurement_allowlists.md), and are the os values of measurements.json
// of the Dstack-TEE/private-ai-gateway release gateway-stable-2026-12-07.
func nearGatewayImages() []nearGatewayImage {
	return []nearGatewayImage{{
		name:  "dstack-0.5.15",
		mrtd:  "20038376b145055508e1a8538a864857e8180f989ea8aac4954d432c494872aa48e6946b381fe6bb28d8b9e703ed65d3",
		rtmr1: "786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec",
		rtmr2: "255b32bf5ea23ac7f1d2b94926a500abb532d6f640d26dd5c07eff7011bac2f271420a433a4c0041cad889009296ffae",
	}}
}

// checkNearGatewayImage requires the MRTD, RTMR1 and RTMR2 of the quote to be
// those of one release image in nearGatewayImages.
func checkNearGatewayImage(tdx *attestation.TDXVerifyResult) error {
	mrtd := hex.EncodeToString(tdx.MRTD)
	rtmr1, rtmr2 := hex.EncodeToString(tdx.RTMRs[1][:]), hex.EncodeToString(tdx.RTMRs[2][:])
	for _, img := range nearGatewayImages() {
		if subtle.ConstantTimeCompare([]byte(mrtd), []byte(img.mrtd)) == 1 &&
			subtle.ConstantTimeCompare([]byte(rtmr1), []byte(img.rtmr1)) == 1 &&
			subtle.ConstantTimeCompare([]byte(rtmr2), []byte(img.rtmr2)) == 1 {
			return nil
		}
	}
	return fmt.Errorf("MRTD %s, RTMR1 %s and RTMR2 %s are not those of a NEAR AI gateway release image", mrtd, rtmr1, rtmr2)
}
