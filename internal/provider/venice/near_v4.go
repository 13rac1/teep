package venice

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider/nearparse"
)

// V4Upstream selects sealed chat only for a configured relay route.
func (a *Attester) V4Upstream(model string) string {
	r, err := a.routes.Resolve(model)
	if err != nil || r.Protocol != "near-v4" {
		return ""
	}
	return r.Upstream
}

type relayEnvelope struct {
	nearparse.RelayEvidence
	Model     string       `json:"model"`
	Upstream  string       `json:"upstream_model"`
	Protocol  string       `json:"protocol"`
	Provider  string       `json:"tee_provider"`
	Hardware  string       `json:"tee_hardware"`
	Nonce     string       `json:"nonce"`
	Source    string       `json:"nonce_source"`
	Available int          `json:"candidates_available"`
	Evaluated int          `json:"candidates_evaluated"`
	Verified  int          `json:"candidates_verified"`
	Reports   relayBatch   `json:"model_attestations"`
	Gateway   relayGateway `json:"gateway_attestation"`
	// Reasoning is advisory provider metadata naming the model's reasoning
	// toggle parameter (for example, "enable_thinking"); it is schema-checked
	// only and not used for attestation or request rewriting.
	Reasoning string `json:"reasoning_parameter,omitempty"`

	Server    *relayMetadata `json:"server_verification,omitempty"`
	Assertion bool           `json:"verified,omitempty"`
}

type relayGateway struct {
	nearparse.GatewayEvidence
}

func (g *relayGateway) UnmarshalJSON(data []byte) error {
	fields, err := nearparse.Object(data, &g.GatewayEvidence, "gateway_attestation")
	if err != nil {
		return err
	}
	if len(fields) != 0 {
		return errors.New("venice: unexpected sealed gateway fields")
	}
	return nil
}

type relayBatch struct {
	models []nearparse.RelayEvidence
	first  []byte
}

func (b *relayBatch) UnmarshalJSON(data []byte) error {
	reports, err := jsonstrict.RawArray(data)
	if err != nil {
		return err
	}
	if len(reports) == 0 || len(reports) > nearparse.MaxModelInstances {
		return errors.New("venice: invalid sealed batch size")
	}
	b.first = reports[0]
	b.models = make([]nearparse.RelayEvidence, len(reports))
	for i, report := range reports {
		fields, err := nearparse.Object(report, &b.models[i], fmt.Sprintf("model_attestations[%d]", i), "ohttp_key_config")
		if err != nil {
			return err
		}
		if len(fields) != 0 {
			return errors.New("venice: unexpected sealed model fields")
		}
	}
	return nil
}

func sameText(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func parseV4(body []byte, r config.VeniceRoute, n attestation.Nonce) (*attestation.RawAttestation, error) {
	if r.Model == "" || r.Upstream == "" {
		return nil, errors.New("venice: incomplete sealed route")
	}
	if len(body) > nearparse.MaxGatewayBytes {
		return nil, errors.New("venice: oversized relay evidence")
	}
	var v relayEnvelope
	fields, err := jsonstrict.UnmarshalObject(body, &v, "venice", "ohttp_key_config")
	if err != nil {
		return nil, err
	}
	if len(fields) != 0 || v.Protocol != "near-v4" || v.Model != r.Model || v.Upstream != r.Upstream || v.Provider != "near-ai" || v.Hardware != "intel-tdx" || v.Source != "client" || !sameText(v.Nonce, n.Hex()) {
		return nil, errors.New("venice: unexpected sealed route, fields or challenge")
	}
	models, err := v.models(r.Upstream, body)
	if err != nil {
		return nil, err
	}
	g := &v.Gateway.GatewayEvidence
	if g.IntelQuote == "" || !sameText(g.RequestNonce, n.Hex()) || g.CheckSigningAlgo(true) != nil || g.CheckReportData(false, "") != nil {
		return nil, errors.New("venice: inconsistent sealed gateway evidence")
	}
	if _, err = e2ee.ParseNearModelKey(g.SigningAddress); err != nil {
		return nil, err
	}
	raw, _, err := nearparse.AssembleGatewayReplicas(body, models, r.Upstream, g, g.UnknownFields("gateway_attestation"), nearparse.GatewayPolicy{
		RequireTLSBinding: false,
		RequireExactModel: true,
		AttachGateway:     true,
		PublicModel:       r.Model,
		ModelPath:         "model_attestations",
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (v *relayEnvelope) models(upstream string, body []byte) (nearparse.Models, error) {
	count := len(v.Reports.models)
	if v.Available != count || v.Evaluated != count || v.Verified != count {
		return nil, errors.New("venice: incomplete sealed batch")
	}
	if err := checkFlat(body, v.Reports.first); err != nil {
		return nil, err
	}
	models := make(nearparse.Models, count)
	for i := range v.Reports.models {
		m := &v.Reports.models[i]
		if m.IntelQuote == "" || m.ModelName != upstream || m.SigningAlgo != "ed25519" || !sameText(m.RequestNonce, v.Nonce) || !sameText(m.SigningAddress, m.SigningPublicKey) {
			return nil, errors.New("venice: inconsistent sealed model evidence")
		}
		if _, err := e2ee.ParseNearModelKey(m.SigningPublicKey); err != nil {
			return nil, err
		}
		models[i] = m.Model()
	}
	return models, nil
}

// Venice repeats the first report at the top level. Compare the complete
// evidence, including the optional manager and optional OHTTP fields.
func checkFlat(body, first []byte) error {
	flat, err := jsonstrict.RawFields(body)
	if err != nil {
		return err
	}
	nested, err := jsonstrict.RawFields(first)
	if err != nil {
		return err
	}
	for _, k := range []string{"model_name", "signing_address", "signing_algo", "signing_public_key", "request_nonce", "intel_quote", "nvidia_payload", "event_log", "info", "ohttp_attestation", "compose_manager_attestation", "ohttp_key_config"} {
		if subtle.ConstantTimeCompare(flat[k], nested[k]) != 1 {
			return errors.New("venice: conflicting flat and nested model evidence")
		}
	}
	return nil
}

// NearVerifier checks the relay layout without a TLS fingerprint. The
// gateway address never authorizes the model encryption key.
type NearVerifier struct{ Gateway bool }

// VerifyReportData checks the address and challenge from the signed quote.
func (v NearVerifier) VerifyReportData(data [64]byte, raw *attestation.RawAttestation, n attestation.Nonce) (string, error) {
	address := raw.SigningAddress
	if v.Gateway {
		address = raw.GatewaySigningAddress
	} else if raw.SigningAlgo != "ed25519" || !sameText(address, raw.SigningKey) {
		return "", errors.New("venice: inconsistent Ed25519 key")
	}
	key, err := hex.DecodeString(address)
	if err != nil || subtle.ConstantTimeCompare(key, data[:32]) != 1 || subtle.ConstantTimeCompare(n[:], data[32:]) != 1 {
		return "", errors.New("venice: REPORTDATA does not bind the Ed25519 address and client nonce")
	}
	return "REPORTDATA binds Ed25519 address and client nonce", nil
}
