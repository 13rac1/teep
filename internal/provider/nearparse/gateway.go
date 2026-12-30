package nearparse

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
)

// GatewayEvidence holds the common fields of a NEAR gateway_attestation object
// shared by native NEAR Cloud gateways and gateway-only meta-providers.
type GatewayEvidence struct {
	RequestNonce   string          `json:"request_nonce"`
	SigningAddress string          `json:"signing_address"`
	SigningAlgo    string          `json:"signing_algo"`
	IntelQuote     string          `json:"intel_quote"`
	ReportData     string          `json:"report_data"`
	EventLog       EncodedEventLog `json:"event_log"`
	Info           DecodedInfo     `json:"info"`
}

// UnknownFields returns qualified unknown-field diagnostics for the nested
// info and event_log members of a gateway attestation.
func (g *GatewayEvidence) UnknownFields(path string) []string {
	out := g.Info.UnknownFields(path)
	return append(out, g.EventLog.Log.UnknownFields(path+".event_log")...)
}

// CheckSigningAlgo validates gateway_attestation.signing_algo. When
// requireEd25519 is true (for example, NEAR v4 relays), only "ed25519" is
// accepted; otherwise both "ed25519" and "ecdsa" are accepted.
func (g *GatewayEvidence) CheckSigningAlgo(requireEd25519 bool) error {
	if g.SigningAlgo == "ed25519" {
		return nil
	}
	if !requireEd25519 && g.SigningAlgo == "ecdsa" {
		return nil
	}
	return fmt.Errorf("gateway_attestation.signing_algo %q is not supported", g.SigningAlgo)
}

// CheckReportData cross-checks the echoed gateway_attestation.report_data
// against the gateway's signing address, nonce, and (when requireTLSBinding is
// true) TLS certificate fingerprint. Missing, malformed, wrong-length, or
// mismatched values fail closed. Cryptographic binding is still verified
// independently against the signed TDX quote's REPORTDATA by the provider's
// GatewayReportDataVerifier.
func (g *GatewayEvidence) CheckReportData(requireTLSBinding bool, tlsFingerprint string) error {
	rd, okRD := decodeHexLengths(stripHexPrefix(g.ReportData), 64)
	nonce, okNonce := decodeHexLengths(g.RequestNonce, 32)
	if !okRD || !okNonce {
		return errors.New("gateway_attestation.report_data or request_nonce is missing or malformed")
	}
	var want [64]byte
	copy(want[32:], nonce)
	if requireTLSBinding {
		addr, okAddr := decodeHexLengths(stripHexPrefix(g.SigningAddress), 20, 32)
		fp, okFP := decodeHexLengths(tlsFingerprint, 32)
		if !okAddr || !okFP {
			return errors.New("gateway_attestation.signing_address or tls_cert_fingerprint is missing or malformed")
		}
		sum := sha256.Sum256(append(addr, fp...))
		copy(want[:32], sum[:])
	} else {
		addr, okAddr := decodeHexLengths(g.SigningAddress, 32)
		if !okAddr {
			return errors.New("gateway_attestation.signing_address is missing or malformed")
		}
		copy(want[:32], addr)
	}
	if subtle.ConstantTimeCompare(rd, want[:]) != 1 {
		return errors.New("gateway_attestation.report_data does not match gateway identity and request_nonce")
	}
	return nil
}

func stripHexPrefix(s string) string {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return s[2:]
	}
	return s
}

func decodeHexLengths(s string, lengths ...int) ([]byte, bool) {
	raw, err := hex.DecodeString(s)
	if err != nil || !slices.Contains(lengths, len(raw)) {
		return nil, false
	}
	return raw, true
}

// GatewayPolicy controls model selection and gateway-to-replica attachment for
// combined gateway_attestation + model_attestations responses.
type GatewayPolicy struct {
	RequireTLSBinding  bool
	RequireExactModel  bool
	AttachGateway      bool
	PublicModel        string // When non-empty, replaces raw.Model on every selected instance.
	TransportAuthority string
	TLSFingerprint     string
	ModelPath          string // Diagnostic prefix for model_attestations entries.
}

// AssembleGatewayReplicas selects the requested model's instances, constructs
// the primary RawAttestation and its Replicas slice, and attaches gateway
// evidence when policy.AttachGateway is true.
func AssembleGatewayReplicas(
	body []byte,
	models Models,
	requestedModel string,
	gateway *GatewayEvidence,
	extraUnknown []string,
	policy GatewayPolicy,
) (*attestation.RawAttestation, ModelNameMatch, error) {
	selected, match, unknown, err := models.Select(requestedModel, policy.ModelPath)
	if err != nil {
		return nil, "", err
	}
	if policy.RequireExactModel && match != ModelNameExact {
		return nil, "", errors.New("model_attestations does not contain an exact match for the requested model")
	}
	unknown = append(unknown, extraUnknown...)

	raw := selected[0].Raw(body)
	raw.UnknownFields = unknown
	if !policy.RequireExactModel {
		raw.ModelNameMatch = string(match)
	}
	if policy.PublicModel != "" {
		raw.Model = policy.PublicModel
	}
	if len(selected) > 1 {
		raw.ModelInstanceID = selected[0].Fields.Info.Info.InstanceID
		for i := 1; i < len(selected); i++ {
			replica := selected[i].Raw(body)
			if !policy.RequireExactModel {
				replica.ModelNameMatch = raw.ModelNameMatch
			}
			if policy.PublicModel != "" {
				replica.Model = policy.PublicModel
			}
			replica.ModelInstanceID = selected[i].Fields.Info.Info.InstanceID
			raw.Replicas = append(raw.Replicas, replica)
		}
	}
	if policy.AttachGateway && gateway != nil {
		tlsFP, authority := "", ""
		if policy.RequireTLSBinding {
			tlsFP, authority = policy.TLSFingerprint, policy.TransportAuthority
		}
		AttachGatewayFields(raw, gateway, tlsFP, authority)
	}
	return raw, match, nil
}

// AttachGatewayFields copies gateway evidence (and optional TLS transport
// identity) onto raw and every replica in raw.Replicas.
func AttachGatewayFields(raw *attestation.RawAttestation, gateway *GatewayEvidence, tlsFingerprint, authority string) {
	if raw == nil || gateway == nil {
		return
	}
	events := gateway.EventLog.Log.Values()
	apply := func(target *attestation.RawAttestation) {
		target.GatewayIntelQuote = gateway.IntelQuote
		target.GatewayNonceHex = gateway.RequestNonce
		target.GatewayAppCompose = gateway.Info.Info.TCBInfo.AppCompose
		target.GatewayEventLog = events
		target.GatewaySigningAddress = gateway.SigningAddress
		if tlsFingerprint != "" {
			target.GatewayTLSFingerprint = tlsFingerprint
			target.TransportTLSFingerprint = tlsFingerprint
		}
		if authority != "" {
			target.TransportTLSAuthority = authority
		}
	}
	apply(raw)
	for _, replica := range raw.Replicas {
		apply(replica)
	}
}
