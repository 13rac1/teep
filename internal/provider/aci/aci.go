package aci

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
)

// Optional claims carry no verification credit. Distinguish absence from
// null and false, since an explicit omission claim must match the payload.
type optionalFlag uint8

const (
	flagAbsent optionalFlag = iota
	flagTrue
	flagFalse
)

func (f *optionalFlag) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true":
		*f = flagTrue
	case "false":
		*f = flagFalse
	default:
		return errors.New("expected a boolean claim")
	}
	return nil
}

// The quote does not bind this claim. Validate the syntax and discard it.
type optionalBuildDigest bool

func (present *optionalBuildDigest) UnmarshalJSON(data []byte) error {
	var wrapper struct {
		Digest string `json:"digest"`
	}
	if _, _, err := jsonstrict.Unmarshal(append(append([]byte(`{"digest":`), data...), '}'), &wrapper); err != nil {
		return err
	}
	if len(wrapper.Digest) != 64 {
		return errors.New("expected a SHA-256 build digest")
	}
	if _, err := hex.DecodeString(wrapper.Digest); err != nil {
		return errors.New("invalid SHA-256 build digest")
	}
	*present = true
	return nil
}

// aciResponse is the JSON structure of an ACI/1 attestation response
// (api_version == "aci/1") of the private-ai-gateway. It has a nested
// "attestation" block (workload keyset, source provenance, evidence) and
// top-level fields: the Venice variant adds dstack-compatible echo fields
// (nonce, model, verified, ...), and the gateway variant adds
// all_attestations instead.
//
// SEE: spec/aci.md in https://github.com/Dstack-TEE/private-ai-gateway —
// the attested workload named by attestation.source_provenance.repo_url.
type aciResponse struct {
	GPUOmitted optionalFlag `json:"gpu_evidence_omitted,omitempty"`
	// ACI/1-specific fields.
	APIVersion           string         `json:"api_version"`
	WorkloadKeysetDigest string         `json:"workload_keyset_digest"`
	Attestation          aciAttestation `json:"attestation"`
	ServiceCapabilities  aciServiceCaps `json:"service_capabilities"`

	// dstack-compatible top-level fields.
	Verified           bool                `json:"verified"`
	Nonce              string              `json:"nonce"`
	Model              string              `json:"model"`
	TEEProvider        string              `json:"tee_provider"`
	SigningKey         string              `json:"signing_public_key"`
	SigningAddress     string              `json:"signing_address"`
	IntelQuote         string              `json:"intel_quote"`
	NvidiaPayload      string              `json:"nvidia_payload"`
	ServerVerification *ServerVerification `json:"server_verification"`
	UpstreamModel      string              `json:"upstream_model"`
	SigningAlgo        string              `json:"signing_algo"`
	TEEHardware        string              `json:"tee_hardware"`
	NonceSource        string              `json:"nonce_source"`
	CandidatesAvail    int                 `json:"candidates_available"`
	CandidatesEval     int                 `json:"candidates_evaluated"`

	// AllAttestations is the gateway variant's list of attestation objects.
	// teep accepts exactly one entry, equal to the top-level fields
	// (SEE: checkAllAttestations). It is decoded raw so that presence is
	// exact: nil means the member is absent (the Venice variant); any present
	// value, also a literal null or an empty list, selects the gateway variant
	// and must pass the check.
	AllAttestations json.RawMessage `json:"all_attestations,omitempty"`
}

// veniceEchoFields are the dstack-compatible top-level fields that the Venice
// variant of the response carries and the gateway variant omits. In a gateway
// variant response they are not reported as missing.
var veniceEchoFields = map[string]bool{
	"verified": true, "nonce": true, "model": true, "tee_provider": true,
	"server_verification": true, "upstream_model": true, "tee_hardware": true,
	"nonce_source": true, "candidates_available": true, "candidates_evaluated": true,
}

// ServerVerification holds the server_verification field that Venice adds
// to its responses in the dstack and the ACI/1 format. The field reports
// Venice's own check of the TDX quote. It is a claim of the provider, not
// attested by hardware, and teep does not trust it.
type ServerVerification struct {
	TDX struct {
		Valid                 bool   `json:"valid"`
		SignatureValid        bool   `json:"signatureValid"`
		CertificateChainValid bool   `json:"certificateChainValid"`
		RootCAPinned          bool   `json:"rootCaPinned"`
		AttestationKeyMatch   bool   `json:"attestationKeyMatch"`
		ReportData            string `json:"reportData"`
		Measurements          struct {
			MRTD          string `json:"mrtd"`
			MRConfigID    string `json:"mrconfigid"`
			MROwner       string `json:"mrowner"`
			MROwnerConfig string `json:"mrownerconfig"`
			RTMR0         string `json:"rtmr0"`
			RTMR1         string `json:"rtmr1"`
			RTMR2         string `json:"rtmr2"`
			RTMR3         string `json:"rtmr3"`
			TDAttributes  string `json:"tdAttributes"`
			XFAM          string `json:"xfam"`
		} `json:"measurements"`
		CRLCheck struct {
			Checked bool `json:"checked"`
			Revoked bool `json:"revoked"`
		} `json:"crlCheck"`
	} `json:"tdx"`
	Nvidia struct {
		Valid             bool `json:"valid"`
		SignatureVerified bool `json:"signatureVerified"`
		CertificateChain  struct {
			Valid              bool   `json:"valid"`
			IntermediatePinned bool   `json:"intermediatePinned"`
			LeafCertExpiry     string `json:"leafCertExpiry"`
		} `json:"certificateChainStatus"`
	} `json:"nvidia"`
	SigningAddressBinding struct {
		Bound             bool   `json:"bound"`
		ReportDataAddress string `json:"reportDataAddress"`
	} `json:"signingAddressBinding"`
	NonceBinding struct {
		Bound  bool   `json:"bound"`
		Method string `json:"method"`
	} `json:"nonceBinding"`
	NvidiaNonceBinding struct {
		Bound  bool   `json:"bound"`
		Method string `json:"method"`
	} `json:"nvidiaNonceBinding"`
	VerifiedAt             string `json:"verifiedAt"`
	VerificationDurationMs int    `json:"verificationDurationMs"`
}

// aciServiceCaps holds service capability declarations.
//
// TEEOnly: when explicitly false, teep fails closed because the gateway
// declares non-TEE serving; true is schema-checked only and carries no
// verification credit.
//
// SupportedE2EEVersions and Serving ("aggregator" or "direct") are advisory
// gateway capability metadata; teep schema-checks them only and determines
// E2EE suite support from the quote-bound workload keyset.
//
// SupportedMultipartConstraintEndpoints lists the paths that accept the
// ACI/1 §5.3 serving constraints of a multipart request in the
// X-ACI-Provider header (ACI/1 §4.1). Absent or empty means no path does.
// teep sends no multipart request through the gateway and pins sessions only
// in a JSON request body (PinSessions), so it does not use the list; it
// checks only its shape.
type aciServiceCaps struct {
	TEEOnly                               optionalFlag `json:"tee_only,omitempty"`
	SupportedE2EEVersions                 []string     `json:"supported_e2ee_versions"`
	SupportedMultipartConstraintEndpoints []string     `json:"supported_multipart_constraint_endpoints,omitempty"`
	Serving                               string       `json:"serving"`
}

// servedKeyset returns attestation.workload_keyset of body as a generic
// object: duplicate members fail, and numbers must be integers, which the
// JCS form writes exactly. Members are looked up by their exact names, as
// the typed decoding does, so both views read the same object. The maps
// here keep one copy of a duplicate member; Parse has already refused
// duplicates in the whole body (ValidateUniqueFields) before it calls this.
func servedKeyset(body []byte) (map[string]any, error) {
	var top, attestationObject map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, fmt.Errorf("attestation response: %w", err)
	}
	if err := json.Unmarshal(top["attestation"], &attestationObject); err != nil || attestationObject == nil {
		return nil, errors.New("attestation is not an object")
	}
	keyset, ok := attestationObject["workload_keyset"]
	if !ok {
		return nil, errors.New("attestation.workload_keyset is absent")
	}
	value, err := sessionValue(keyset)
	if err != nil {
		return nil, fmt.Errorf("attestation.workload_keyset: %w", err)
	}
	return value, nil
}

// maxMultipartConstraintEndpoints bounds the multipart constraint endpoint
// list. ACI/1 defines one multipart endpoint.
const maxMultipartConstraintEndpoints = 16

// checkMultipartConstraintEndpoints checks the shape of the multipart
// constraint endpoint list: at most maxMultipartConstraintEndpoints distinct
// absolute URL paths, without a query or fragment.
func checkMultipartConstraintEndpoints(paths []string) error {
	if len(paths) > maxMultipartConstraintEndpoints {
		return fmt.Errorf("service_capabilities.supported_multipart_constraint_endpoints has %d entries, more than %d", len(paths), maxMultipartConstraintEndpoints)
	}
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") || len(p) > 256 || strings.ContainsAny(p, "?# \t\r\n") || path.Clean(p) != p {
			return fmt.Errorf("service_capabilities.supported_multipart_constraint_endpoints entry %q is not a clean URL path", p)
		}
		if seen[p] {
			return fmt.Errorf("service_capabilities.supported_multipart_constraint_endpoints lists %q twice", p)
		}
		seen[p] = true
	}
	return nil
}

// aciAttestation holds the nested "attestation" object in ACI/1 responses.
// TEEType is an advisory platform label that is schema-checked only;
// hardware verification reads the signed quote directly. ReportData is
// cross-checked against evidence.quote_report_data in aciToRaw.
type aciAttestation struct {
	TEEType          string              `json:"tee_type"`
	WorkloadKeyset   aciWorkloadKeyset   `json:"workload_keyset"`
	ReportData       string              `json:"report_data"`
	SourceProvenance aciSourceProvenance `json:"source_provenance"`
	Evidence         aciEvidence         `json:"evidence"`
}

// aciWorkloadKeyset holds the workload_keyset object in ACI/1 responses: the
// receipt-signing, E2EE, and TLS public keys the workload serves under. The
// declared workload_keyset_digest is sha256 over the JCS canonicalization of
// this object; see keyset.go.
type aciWorkloadKeyset struct {
	Subject            *string         `json:"subject"` // nullable
	NotAfter           json.Number     `json:"not_after"`
	ReceiptSigningKeys []aciKey        `json:"receipt_signing_keys"`
	E2EEPublicKeys     []aciKey        `json:"e2ee_public_keys"`
	TLSPublicKeys      []aciTLSBinding `json:"tls_public_keys"`

	// served is the keyset object as the service published it, members
	// that teep does not define included. The ACI/1 §3.1 digest is over
	// its JCS form (digestValue). A nil served has no digest; servedErr
	// only says why, when the parser could not read it.
	served    map[string]any
	servedErr error
}

// aciKey holds a named cryptographic key entry.
type aciKey struct {
	KeyID     string `json:"key_id"`
	Algo      string `json:"algo"`
	PublicKey string `json:"public_key"`
}

// aciSourceProvenance holds the source_provenance object in ACI/1 responses.
// ACI/1's supply-chain provenance is a git repo + commit. RepoCommit,
// ImageDigest, and ImageProvenance are unattested claims that teep
// schema-checks only. Quote-bound provenance comes from evidence.app_compose,
// whose hash the quote's MRConfigID and RTMR3 compose-hash event measure.
type aciSourceProvenance struct {
	BuildOutput     optionalBuildDigest `json:"build_output_sha256,omitempty"`
	RepoURL         string              `json:"repo_url"`
	RepoCommit      string              `json:"repo_commit"`
	ImageDigest     *string             `json:"image_digest"` // nullable
	ImageProvenance json.RawMessage     `json:"image_provenance"`
}

// aciKeyCustody holds the key_custody object in ACI/1 responses: the
// dstack-KMS derivation record for each workload key. See keyset.go for the
// signature-chain verification that connects these keys to an accepted KMS
// root.
type aciKeyCustody struct {
	Provider string          `json:"provider"`
	Keys     []aciCustodyKey `json:"keys"`
}

// aciCustodyKey holds one entry in the key_custody.keys array.
// SignatureChain carries two 65-byte recoverable secp256k1 signatures:
// [0] by the app key over "{purpose}:{compressed kms_public_key}", and
// [1] by the KMS root over "dstack-kms-issued:" || app_id || compressed app
// key. SEE: verifyKeyCustody in keyset.go.
type aciCustodyKey struct {
	Role           string   `json:"role"`
	Path           string   `json:"path"`
	Purpose        string   `json:"purpose"`
	Algo           string   `json:"algo"`
	PublicKey      string   `json:"public_key"`
	KMSPublicKey   string   `json:"kms_public_key"`
	SignatureChain []string `json:"signature_chain"`
}

// aciTLSBinding holds a domain + SPKI hash pair (used in both
// downstream_tls_binding and workload_keyset.tls_public_keys). teep never
// connects to the domains these entries name (the gateway does), so no live
// SPKI comparison is possible; their integrity is covered by the keyset
// digest check in keyset.go.
type aciTLSBinding struct {
	Domain     string `json:"domain"`
	SPKISHA256 string `json:"spki_sha256"`
}

// aciEvidence holds the evidence object in ACI/1 responses. EventLog,
// VMConfig, and AppCompose arrive as JSON-encoded strings; the event log is
// decoded here, and the compose manifest feeds dstack compose-binding
// verification. VMConfig is an unattested JSON echo that is schema-checked
// only; CVM measurements and configuration are verified from the signed quote
// and event log.
type aciEvidence struct {
	Quote                string        `json:"quote"`
	QuoteReportData      string        `json:"quote_report_data"`
	EventLog             string        `json:"event_log"`
	VMConfig             string        `json:"vm_config"`
	AppCompose           string        `json:"app_compose"`
	KeyCustody           aciKeyCustody `json:"key_custody"`
	DownstreamTLSBinding aciTLSBinding `json:"downstream_tls_binding"`
}

// Parse unmarshals an ACI/1-format attestation JSON response body into a
// RawAttestation. provider names the provider in diagnostics and errors.
//
// Two variants of the response exist. The Venice variant carries
// dstack-compatible top-level fields (nonce, model, verified, ...). The
// gateway variant omits them, fails the parse when it carries one, and adds
// all_attestations, which must hold
// exactly one entry equal to the top-level fields; any other content fails
// the parse. A field that neither variant defines is reported as unknown
// (RawAttestation.UnknownFields) and used for nothing.
func Parse(ctx context.Context, body []byte, provider string) (*attestation.RawAttestation, error) {
	// Duplicate member names, also differently escaped ones, make the
	// decoded value depend on which copy a reader takes.
	if err := jsonstrict.ValidateUniqueFields(body); err != nil {
		return nil, fmt.Errorf("%s aci/1: attestation response: %w", provider, err)
	}
	var ar aciResponse
	unknown, missing, err := jsonstrict.Unmarshal(body, &ar)
	if err != nil {
		return nil, fmt.Errorf("%s aci/1: unmarshal attestation response: %w", provider, err)
	}
	if ar.GPUOmitted != flagAbsent && (ar.GPUOmitted == flagTrue) != (ar.NvidiaPayload == "") {
		return nil, fmt.Errorf("%s aci/1: inconsistent GPU evidence", provider)
	}
	gatewayVariant := ar.AllAttestations != nil
	if gatewayVariant {
		// A member that teep does not define is reported in UnknownFields
		// (response_schema) and read by no check. A member whose name
		// differs from a defined one only in letter case failed
		// jsonstrict.Unmarshal above (CaseFoldError): encoding/json would let
		// it set the defined field.
		// The gateway variant defines no echo field: a response that carries
		// one is not the gateway variant.
		var echoed []string
		for name := range veniceEchoFields {
			if !slices.Contains(missing, name) {
				echoed = append(echoed, name)
			}
		}
		if len(echoed) > 0 {
			slices.Sort(echoed)
			return nil, fmt.Errorf("%s aci/1: gateway variant carries echo fields %q that it does not define", provider, echoed)
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(ar.AllAttestations, &entries); err != nil || entries == nil {
			return nil, fmt.Errorf("%s aci/1: all_attestations is not a list", provider)
		}
		if err := checkAllAttestations(body, entries); err != nil {
			return nil, fmt.Errorf("%s aci/1: %w", provider, err)
		}
		missing = slices.DeleteFunc(missing, func(name string) bool { return veniceEchoFields[name] })
	}
	if !slices.Contains(missing, "intel_quote") && (ar.IntelQuote == "" || subtle.ConstantTimeCompare([]byte(ar.IntelQuote), []byte(ar.Attestation.Evidence.Quote)) != 1) {
		return nil, fmt.Errorf("%s aci/1: intel_quote must match attestation.evidence.quote", provider)
	}
	raw, err := aciToRaw(ctx, &ar, unknown, missing, body, provider, false)
	if err != nil {
		return nil, err
	}
	raw.ACIGatewayVariant = gatewayVariant
	return raw, nil
}

// checkAllAttestations requires the gateway variant's all_attestations to
// hold exactly one entry whose fields are the top-level fields of the
// response, other than all_attestations, with equal values. The entry is a
// second copy of the attested data; a different copy would leave the
// verifier to choose which one is attested.
func checkAllAttestations(body []byte, entries []json.RawMessage) error {
	if len(entries) != 1 {
		return fmt.Errorf("all_attestations has %d entries, want exactly 1", len(entries))
	}
	top, err := canonicalFields(body)
	if err != nil {
		return fmt.Errorf("canonicalize response: %w", err)
	}
	delete(top, "all_attestations")
	entry, err := canonicalFields(entries[0])
	if err != nil {
		return fmt.Errorf("canonicalize all_attestations[0]: %w", err)
	}
	for name := range entry {
		if _, ok := top[name]; !ok {
			return fmt.Errorf("all_attestations[0].%s is not a top-level field", name)
		}
	}
	for name, value := range top {
		other, ok := entry[name]
		if !ok {
			return fmt.Errorf("all_attestations[0] has no %s field", name)
		}
		if subtle.ConstantTimeCompare(value, other) != 1 {
			return fmt.Errorf("all_attestations[0].%s differs from the top-level field", name)
		}
	}
	return nil
}

// canonicalFields decodes a JSON object and re-encodes each member value in
// one form (object keys sorted, numbers kept as written), so that two
// encodings of the same value compare equal.
func canonicalFields(object []byte) (map[string][]byte, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(object, &members); err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(members))
	for name, raw := range members {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("member %s: %w", name, err)
		}
		canonical, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("member %s: %w", name, err)
		}
		out[name] = canonical
	}
	return out, nil
}

// LogEventLog logs TDX RTMR event log entries at debug level. provider names
// the provider in the summary record.
func LogEventLog(ctx context.Context, entries []attestation.EventLogEntry, provider string) {
	slog.DebugContext(ctx, provider+" event log", "entries", len(entries))
	for i, e := range entries {
		digest := e.Digest
		if len(digest) > 16 {
			digest = digest[:16] + "..."
		}
		slog.DebugContext(ctx, "event log entry", "index", i, "imr", e.IMR,
			"event", e.Event, "type", e.EventType, "digest", digest)
	}
}

// aciToRaw converts a parsed ACI/1 attestation response to RawAttestation.
// The Venice variant adds dstack-compatible top-level fields (nonce, model,
// verified, ...) to the nested "attestation" block; the gateway variant
// omits them.
//
// The attested CVM is the private-ai-gateway, not the machine serving
// inference: its vm_config reports zero GPUs, it pins a downstream TLS hop,
// service_capabilities.serving is "aggregator", and its KMS key paths carry
// no model component. The TDX quote, event log, and app_compose therefore
// populate the Gateway* fields and are verified in the gateway tier
// (Tier 4); the core fields stay empty and the core tee_* factors fail,
// stating that teep has no CPU attestation of the inference host.
// TEEHardware is cleared for the same reason — the report must not present
// the gateway's platform as the model endpoint's.
//
// The quote's REPORTDATA binding is the same keccak256(signing key)+nonce
// scheme dstack uses, so venice.ReportDataVerifier is reused unchanged for
// the gateway quote — see the comment on ReportDataVerifier in
// internal/provider/venice/reportdata.go.
func aciToRaw(ctx context.Context, ar *aciResponse, unknown, missing []string, body []byte, provider string, canonical bool) (*attestation.RawAttestation, error) {
	// The gateway TDX quote is the whole of the CPU evidence for ACI/1 — the
	// core tee_* factors are waived on the premise that Tier 4 carries it. An
	// empty quote would build no gateway tier and produce a report with no
	// enforced factor that needs a quote, so reject it here (defense in
	// depth: unverifiedEvidence also fails a nil GatewayTDX for ACI/1).
	if ar.Attestation.Evidence.Quote == "" {
		return nil, fmt.Errorf("%s aci/1: attestation.evidence.quote is empty", provider)
	}
	if ar.ServiceCapabilities.TEEOnly == flagFalse {
		return nil, fmt.Errorf("%s aci/1: service_capabilities.tee_only is false", provider)
	}
	quoteReportData, err := checkACIReportDataMatch(ar.Attestation.ReportData, ar.Attestation.Evidence.QuoteReportData, canonical)
	if err != nil {
		return nil, fmt.Errorf("%s aci/1: %w", provider, err)
	}
	if err := checkMultipartConstraintEndpoints(ar.ServiceCapabilities.SupportedMultipartConstraintEndpoints); err != nil {
		return nil, fmt.Errorf("%s aci/1: %w", provider, err)
	}
	var eventLog []attestation.EventLogEntry
	if ar.Attestation.Evidence.EventLog != "" {
		var err error
		eventLog, err = decodeEventLog(ar.Attestation.Evidence.EventLog)
		if err != nil {
			return nil, fmt.Errorf("%s aci/1: decode evidence.event_log: %w", provider, err)
		}
	}
	// A keyset that cannot be read as served (a number that is not an
	// integer, for example) fails the keyset digest, and so the
	// key-custody factor, not the parse.
	ar.Attestation.WorkloadKeyset.served, ar.Attestation.WorkloadKeyset.servedErr = servedKeyset(body)
	// A not_after outside the int64 range stays 0, and the report counts
	// as expired (VerificationReport.ACIKeysetExpired).
	notAfter, _ := ar.Attestation.WorkloadKeyset.NotAfter.Int64()
	LogEventLog(ctx, eventLog, provider)
	return &attestation.RawAttestation{
		BackendFormat:   attestation.FormatACI1,
		Verified:        ar.Verified,
		Nonce:           ar.Nonce,
		Model:           ar.Model,
		TEEProvider:     ar.TEEProvider,
		SigningKey:      ar.SigningKey,
		SigningAddress:  ar.SigningAddress,
		NvidiaPayload:   ar.NvidiaPayload,
		SigningAlgo:     ar.SigningAlgo,
		UpstreamModel:   ar.UpstreamModel,
		NonceSource:     ar.NonceSource,
		CandidatesAvail: ar.CandidatesAvail,
		CandidatesEval:  ar.CandidatesEval,

		// Gateway evidence: the quote, event log, and compose manifest
		// describe the private-ai-gateway CVM. GatewayNonceHex carries the
		// echoed client nonce that the gateway quote's REPORTDATA binds.
		// GatewayAppCompose feeds the existing dstack compose binding:
		// sha256(app_compose) must match the quote's MRConfigID.
		GatewayIntelQuote: ar.Attestation.Evidence.Quote,
		GatewayEventLog:   eventLog,
		GatewayNonceHex:   ar.Nonce,
		GatewayAppCompose: ar.Attestation.Evidence.AppCompose,

		// The model-tier compose fields stay empty: ACI/1 publishes no
		// manifest for the machine serving inference, so the model-tier
		// supply-chain factors evaluate to Fail rather than being hidden as
		// NotApplicable.
		ACISourceRepoURL:        ar.Attestation.SourceProvenance.RepoURL,
		ACIWorkloadKeysetDigest: ar.WorkloadKeysetDigest,
		ACIWorkloadKeyset:       &ar.Attestation.WorkloadKeyset,
		ACIKeysetNotAfter:       notAfter,
		ACIKeyCustody:           &ar.Attestation.Evidence.KeyCustody,
		ACIDownstreamTLSDomain:  ar.Attestation.Evidence.DownstreamTLSBinding.Domain,
		ACIDownstreamTLSSPKI:    ar.Attestation.Evidence.DownstreamTLSBinding.SPKISHA256,
		ACIQuoteReportData:      quoteReportData,

		UnknownFields: unknown,
		MissingFields: missing,
		RawBody:       body,
	}, nil
}

// decodeEventLog decodes the JSON array of a gateway event log. Members that
// teep does not define are ignored, as before; a duplicate member, or one
// whose name differs from a defined member only in letter case, fails,
// because either would change the decoded entry.
func decodeEventLog(log string) ([]attestation.EventLogEntry, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal([]byte(log), &raw); err != nil {
		return nil, err
	}
	entries := make([]attestation.EventLogEntry, len(raw))
	for i, e := range raw {
		if _, _, err := jsonstrict.Unmarshal(e, &entries[i]); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
	}
	return entries, nil
}

// checkACIReportDataMatch cross-checks attestation.report_data against
// attestation.evidence.quote_report_data and returns the decoded 64-byte
// quote_report_data echo (or nil when both are omitted on compatibility
// routes). Compatibility responses carry the full 64-byte REPORTDATA in both
// fields; canonical responses carry the 32-byte statement digest in
// attestation.report_data and its 64-byte zero-padded form in
// evidence.quote_report_data. Wrong variant lengths, one-sided empty values,
// non-hex inputs, bare "0x", and mismatches fail closed.
func checkACIReportDataMatch(reportData, quoteReportData string, canonical bool) ([]byte, error) {
	if reportData == "" && quoteReportData == "" {
		if canonical {
			return nil, errors.New("attestation.report_data and attestation.evidence.quote_report_data must not be empty")
		}
		return nil, nil
	}
	if reportData == "" || quoteReportData == "" {
		return nil, errors.New("attestation.report_data and attestation.evidence.quote_report_data must both be set")
	}
	rd, err := decodeHexStripPrefix(reportData)
	if err != nil {
		return nil, errors.New("attestation.report_data is not valid hex")
	}
	qrd, err := decodeHexStripPrefix(quoteReportData)
	if err != nil {
		return nil, errors.New("attestation.evidence.quote_report_data is not valid hex")
	}
	if len(qrd) != 64 {
		return nil, errors.New("attestation.evidence.quote_report_data must decode to 64 bytes")
	}
	if canonical {
		if len(rd) != 32 {
			return nil, errors.New("canonical attestation.report_data must decode to 32 bytes")
		}
		var padded [64]byte
		copy(padded[:32], rd)
		if subtle.ConstantTimeCompare(padded[:], qrd) == 1 {
			return qrd, nil
		}
	} else {
		if len(rd) != 64 {
			return nil, errors.New("compatibility attestation.report_data must decode to 64 bytes")
		}
		if subtle.ConstantTimeCompare(rd, qrd) == 1 {
			return qrd, nil
		}
	}
	return nil, errors.New("attestation.report_data does not match attestation.evidence.quote_report_data")
}

func decodeHexStripPrefix(s string) ([]byte, error) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if s == "" {
		return nil, errors.New("empty hex value")
	}
	return hex.DecodeString(s)
}
