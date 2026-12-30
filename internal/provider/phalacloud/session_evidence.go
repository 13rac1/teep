package phalacloud

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/chutes"
)

// Verifier ids of the sessions whose evidence teep verifies. A session of
// another verifier is not pinned.
const (
	verifierPhalaDirect = "private-ai-verifier/phala-direct/v1"
	verifierChutes      = "private-ai-verifier/chutes/v1"
)

// sessionEvidence is the evidence of one attested session in the form of
// teep's verifiers: the upstream attestation, the nonce of the gateway's
// evidence request, and the REPORTDATA scheme of the upstream.
type sessionEvidence struct {
	raw        *attestation.RawAttestation
	nonce      attestation.Nonce
	reportData provider.ReportDataVerifier
	// unknown holds the paths of the evidence members that teep does not
	// define; the audit reports them with the session.
	unknown []string
}

// sessionEvidenceOf parses the evidence of s and checks that the session's
// channel binding and identity name the key in that evidence. The checks of
// the evidence itself (quote, REPORTDATA, GPU evidence) follow in the audit.
func sessionEvidenceOf(ctx context.Context, s *aci.Session) (*sessionEvidence, error) {
	if s.Evidence == nil {
		return nil, errors.New("session has no evidence")
	}
	switch s.VerifierID {
	case verifierPhalaDirect:
		return phalaDirectEvidence(s)
	case verifierChutes:
		return chutesSessionEvidence(ctx, s)
	case verifierNearGateway:
		return nearGatewayEvidence(s)
	default:
		return nil, fmt.Errorf("teep does not verify the evidence of %s", s.VerifierID)
	}
}

// phalaDirectReport is the dstack attestation report of the Phala model CVM
// as the gateway's verifier consumed it. all_attestations repeats the
// report as its single entry.
type phalaDirectReport struct {
	AllAttestations []phalaDirectAttestation `json:"all_attestations"`
	phalaDirectAttestation
}

// phalaDirectAttestation holds the members of the report other than
// all_attestations.
type phalaDirectAttestation struct {
	EventLog           string          `json:"event_log"`
	Info               phalaDirectInfo `json:"info"`
	IntelQuote         string          `json:"intel_quote"`
	NvidiaPayload      string          `json:"nvidia_payload"`
	Quote              string          `json:"quote"`
	RequestNonce       string          `json:"request_nonce"`
	SigningAddress     string          `json:"signing_address"`
	SigningAlgo        string          `json:"signing_algo"`
	SigningPublicKey   string          `json:"signing_public_key"`
	TLSCertFingerprint string          `json:"tls_cert_fingerprint"`
	Version            int             `json:"version"`
	VMConfig           string          `json:"vm_config"`
}

type phalaDirectInfo struct {
	AppCert         string             `json:"app_cert"`
	AppID           string             `json:"app_id"`
	AppName         string             `json:"app_name"`
	ComposeHash     string             `json:"compose_hash"`
	DeviceID        string             `json:"device_id"`
	InstanceID      string             `json:"instance_id"`
	KeyProviderInfo string             `json:"key_provider_info"`
	MRAggregated    string             `json:"mr_aggregated"`
	OSImageHash     string             `json:"os_image_hash"`
	TCBInfo         phalaDirectTCBInfo `json:"tcb_info"`
	VMConfig        string             `json:"vm_config"`
}

type phalaDirectTCBInfo struct {
	AppCompose   string                      `json:"app_compose"`
	ComposeHash  string                      `json:"compose_hash"`
	DeviceID     string                      `json:"device_id"`
	EventLog     []attestation.EventLogEntry `json:"event_log"`
	MRAggregated string                      `json:"mr_aggregated"`
	MRTD         string                      `json:"mrtd"`
	OSImageHash  string                      `json:"os_image_hash"`
	RTMR0        string                      `json:"rtmr0"`
	RTMR1        string                      `json:"rtmr1"`
	RTMR2        string                      `json:"rtmr2"`
	RTMR3        string                      `json:"rtmr3"`
}

// phalaDirectEvidence parses the JSON evidence of a phala-direct session:
// one dstack report, which all_attestations repeats as its single entry.
// REPORTDATA binds the signing address and the TLS key with the gateway's
// request nonce (phalaDirectReportData).
func phalaDirectEvidence(s *aci.Session) (*sessionEvidence, error) {
	if s.Evidence.MediaType != "application/json" {
		return nil, fmt.Errorf("phala-direct evidence is %s, not application/json", s.Evidence.MediaType)
	}
	data := s.Evidence.Data
	var report phalaDirectReport
	unknown, err := strictDecode(data, &report)
	if err != nil {
		return nil, fmt.Errorf("phala-direct evidence: %w", err)
	}
	if err := checkSingleAttestation(&report); err != nil {
		return nil, fmt.Errorf("phala-direct evidence: %w", err)
	}
	info, tcb := &report.Info, &report.Info.TCBInfo
	eventLogUnknown, err := checkPhalaDirectConsistency(&report, info, tcb)
	if err != nil {
		return nil, fmt.Errorf("phala-direct evidence: %w", err)
	}
	for _, path := range eventLogUnknown {
		unknown = append(unknown, "event_log"+path)
	}
	nonce, err := attestation.ParseNonce(report.RequestNonce)
	if err != nil {
		return nil, fmt.Errorf("phala-direct evidence request_nonce: %w", err)
	}
	if err := checkPhalaDirectBinding(s, &report); err != nil {
		return nil, err
	}
	raw := &attestation.RawAttestation{
		BackendFormat:  attestation.FormatDstack,
		Nonce:          report.RequestNonce,
		NonceSource:    "aci_session",
		SigningKey:     provider.NormalizeUncompressedKey(report.SigningPublicKey),
		SigningAddress: report.SigningAddress,
		SigningAlgo:    report.SigningAlgo,
		TLSFingerprint: report.TLSCertFingerprint,
		IntelQuote:     report.IntelQuote,
		NvidiaPayload:  report.NvidiaPayload,
		AppName:        info.AppName,
		ComposeHash:    info.ComposeHash,
		OSImageHash:    info.OSImageHash,
		DeviceID:       info.DeviceID,
		AppCompose:     tcb.AppCompose,
		EventLog:       tcb.EventLog,
		EventLogCount:  len(tcb.EventLog),
		RawBody:        data,
	}
	return &sessionEvidence{raw: raw, nonce: nonce, reportData: phalaDirectReportData{}, unknown: unknown}, nil
}

// checkSingleAttestation requires all_attestations to hold exactly the
// top-level report without all_attestations.
func checkSingleAttestation(r *phalaDirectReport) error {
	if len(r.AllAttestations) != 1 {
		return fmt.Errorf("all_attestations has %d entries, want 1", len(r.AllAttestations))
	}
	if !reflect.DeepEqual(r.AllAttestations[0], r.phalaDirectAttestation) {
		return errors.New("all_attestations[0] is not the top-level report")
	}
	return nil
}

// checkPhalaDirectConsistency requires the fields that the report states
// twice to agree (checkEventLogCopy).
func checkPhalaDirectConsistency(r *phalaDirectReport, info *phalaDirectInfo, tcb *phalaDirectTCBInfo) ([]string, error) {
	if !equalCT(r.Quote, r.IntelQuote) || r.IntelQuote == "" {
		return nil, errors.New("quote and intel_quote differ or are empty")
	}
	if r.VMConfig != info.VMConfig || !equalCT(info.ComposeHash, tcb.ComposeHash) || !equalCT(info.DeviceID, tcb.DeviceID) ||
		!equalCT(info.OSImageHash, tcb.OSImageHash) || !equalCT(info.MRAggregated, tcb.MRAggregated) {
		return nil, errors.New("info and tcb_info differ")
	}
	return checkEventLogCopy(r.EventLog, tcb.EventLog)
}

// checkEventLogCopy requires the top-level event_log of a dstack report to
// agree with tcb_info.event_log. The top-level event_log is a reduced copy:
// it leaves the payload of firmware events and the digest of RTMR3 events,
// which dstack derives from the event and its payload, empty.
// tcb_info.event_log carries every value, and a value that the top-level
// copy states must be the same.
func checkEventLogCopy(eventLog string, full []attestation.EventLogEntry) ([]string, error) {
	var top []attestation.EventLogEntry
	unknown, err := strictDecodeList([]byte(eventLog), &top)
	if err != nil {
		return nil, fmt.Errorf("event_log: %w", err)
	}
	if len(top) != len(full) {
		return nil, fmt.Errorf("event_log has %d events, tcb_info.event_log %d", len(top), len(full))
	}
	for i := range top {
		a, b := top[i], full[i]
		if a.IMR != b.IMR || a.EventType != b.EventType || a.Event != b.Event ||
			(a.Digest != "" && !equalCT(a.Digest, b.Digest)) || (a.EventPayload != "" && a.EventPayload != b.EventPayload) {
			return nil, fmt.Errorf("event_log[%d] differs from tcb_info.event_log[%d]", i, i)
		}
	}
	return unknown, nil
}

// checkPhalaDirectBinding requires the session's TLS binding to name the
// certificate key of the report and the session's identity to name its
// signing address.
func checkPhalaDirectBinding(s *aci.Session, r *phalaDirectReport) error {
	return checkTLSSessionBinding(s, "phala-direct", r.TLSCertFingerprint, r.SigningAddress)
}

// checkTLSSessionBinding requires exactly one tls_spki_sha256 binding of s,
// for the session endpoint, that names fingerprint, and the session's
// identity.signing_address to be address. kind names the verifier in the
// errors.
func checkTLSSessionBinding(s *aci.Session, kind, fingerprint, address string) error {
	if len(s.ChannelBindings) != 1 || s.ChannelBindings[0].Type != aci.BindingTLSSPKI {
		return fmt.Errorf("a %s session needs exactly one tls_spki_sha256 binding", kind)
	}
	b := s.ChannelBindings[0]
	if s.Endpoint == "" || b.Origin != s.Endpoint {
		return fmt.Errorf("channel binding origin %q is not the session endpoint %q", b.Origin, s.Endpoint)
	}
	if subtle.ConstantTimeCompare([]byte(b.SPKISHA256), []byte(strings.ToLower(fingerprint))) != 1 {
		return errors.New("channel binding spki_sha256 is not the tls_cert_fingerprint of the evidence")
	}
	var identity string
	if raw, ok := s.Identity["signing_address"]; !ok || json.Unmarshal(raw, &identity) != nil {
		return fmt.Errorf("a %s session needs identity.signing_address", kind)
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(identity)), []byte(strings.ToLower(address))) != 1 {
		return errors.New("identity.signing_address is not the signing_address of the evidence")
	}
	return nil
}

// Content-IDs of a Chutes evidence bundle.
const (
	chutesEvidencePart  = "<chutes.attestation_evidence>"
	chutesInstancesPart = "<chutes.e2ee_instances."
	chutesMeasurePart   = "<chutes.measurements>"
)

// chutesBindingProvider is the provider field of the e2ee_public_key_sha256
// binding of a Chutes session: a value of the ACI/1 session protocol, not a
// teep provider name.
const chutesBindingProvider = "chutes"

// chutesSessionEvidence parses the evidence bundle of a Chutes session and
// selects the instance that the session's E2EE binding names. REPORTDATA is
// sha256(nonce_hex + e2e_pubkey) over the nonce of the evidence request.
func chutesSessionEvidence(ctx context.Context, s *aci.Session) (*sessionEvidence, error) {
	if len(s.ChannelBindings) != 1 || s.ChannelBindings[0].Type != aci.BindingE2EEPublicKey {
		return nil, errors.New("a Chutes session needs exactly one e2ee_public_key_sha256 binding")
	}
	b := s.ChannelBindings[0]
	if b.Provider != chutesBindingProvider || b.Algorithm != "chutes-ml-kem-768" || b.KeyID == "" {
		return nil, fmt.Errorf("chutes binding is %s/%s with key id %q, want chutes/chutes-ml-kem-768 with a key id", b.Provider, b.Algorithm, b.KeyID)
	}
	parts, err := s.Evidence.Parts()
	if err != nil {
		return nil, err
	}
	var evidence *aci.EvidencePart
	var instances [][]byte
	for i := range parts {
		p := &parts[i]
		mediaType := strings.TrimSpace(strings.Split(p.ContentType, ";")[0])
		if mediaType != "application/json" {
			return nil, fmt.Errorf("chutes evidence part %s is %s, not application/json", p.ContentID, p.ContentType)
		}
		switch {
		case p.ContentID == chutesEvidencePart:
			evidence = p
		case strings.HasPrefix(p.ContentID, chutesInstancesPart):
			instances = append(instances, p.Body)
		case p.ContentID == chutesMeasurePart:
			// The provider's own measurement list; teep applies its policy.
		default:
			return nil, fmt.Errorf("chutes evidence part %s is not a part teep reads", p.ContentID)
		}
	}
	if evidence == nil || len(instances) == 0 {
		return nil, errors.New("chutes evidence bundle lacks the attestation evidence or the instance list")
	}
	nonce, err := chutesEvidenceNonce(evidence.ContentLocation)
	if err != nil {
		return nil, err
	}
	raw, err := parseChutesInstance(ctx, instances, evidence.Body, b.KeyID, nonce)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(raw.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("chutes instance %s e2e_pubkey: %w", b.KeyID, err)
	}
	sum := sha256.Sum256(key)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(b.PublicKeySHA256)) != 1 {
		return nil, errors.New("channel binding public_key_sha256 is not the e2e_pubkey of the bound instance")
	}
	// The Chutes evidence response echoes no nonce, and the parser marks it
	// so (NonceSource not_echoed): the REPORTDATA preimage and the GPU
	// requester nonce bind the session nonce.
	return &sessionEvidence{raw: raw, nonce: nonce, reportData: chutes.ReportDataVerifier{}, unknown: raw.UnknownFields}, nil
}

// parseChutesInstance parses the attestation of the bound instance from the
// parts of a Chutes evidence bundle. Like the Phala model CVM evidence, the
// parts must have every member that teep reads, including the newer members
// of the evidence response (chutes.ParseInstanceAttestation); members that
// teep does not define stay in UnknownFields for the audit to report.
func parseChutesInstance(ctx context.Context, instances [][]byte, evidence []byte, keyID string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	raw, err := chutes.ParseInstanceAttestation(ctx, instances, evidence, keyID, nonce)
	if err != nil {
		return nil, err
	}
	if len(raw.MissingFields) > 0 {
		return nil, fmt.Errorf("chutes session evidence: missing members %q", raw.MissingFields)
	}
	return raw, nil
}

// chutesEvidenceNonce returns the nonce of the evidence request that the
// part's Content-Location records (/chutes/{chute}/evidence?nonce=<hex>).
func chutesEvidenceNonce(location string) (attestation.Nonce, error) {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "https" || !strings.HasPrefix(u.Path, "/chutes/") || !strings.HasSuffix(u.Path, "/evidence") {
		return attestation.Nonce{}, fmt.Errorf("chutes evidence location %q is not a chute evidence request", location)
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return attestation.Nonce{}, fmt.Errorf("chutes evidence query: %w", err)
	}
	if len(values) != 1 || len(values["nonce"]) != 1 {
		return attestation.Nonce{}, errors.New("chutes evidence location needs exactly one nonce parameter")
	}
	return attestation.ParseNonce(values.Get("nonce"))
}

// equalCT reports whether a and b are equal, in constant time; for digests,
// measurements and quotes.
func equalCT(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// strictDecode decodes data into v and fails on a duplicate or a missing
// member at any depth, and on a member whose name differs from a defined
// one only in letter case. It returns the paths of the members that teep does
// not define, for the caller to report; no check reads them.
func strictDecode(data []byte, v any) ([]string, error) {
	unknown, missing, err := jsonstrict.Unmarshal(data, v)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing members %q", missing)
	}
	return unknown, nil
}

// strictDecodeList decodes a JSON list of objects, each strictly, and
// returns the paths of the members that teep does not define.
func strictDecodeList(data []byte, out *[]attestation.EventLogEntry) ([]string, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(data, &items); err != nil || items == nil {
		return nil, errors.New("expected a list")
	}
	*out = make([]attestation.EventLogEntry, len(items))
	var reported []string
	for i, item := range items {
		unknown, err := strictDecode(item, &(*out)[i])
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		for _, path := range unknown {
			reported = append(reported, fmt.Sprintf("[%d].%s", i, path))
		}
	}
	return reported, nil
}
