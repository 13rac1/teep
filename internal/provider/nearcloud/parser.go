package nearcloud

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider/nearparse"
)

type gatewayResponse struct {
	GatewayAttestation gatewayAttestation `json:"gateway_attestation"`
	ModelAttestations  nearparse.Models   `json:"model_attestations"`
	TLSCertificate     string             `json:"tls_certificate,omitempty"`
	OHTTPAttestation   *nearparse.OHTTP   `json:"ohttp_attestation,omitempty"`
	OHTTPKeyConfig     string             `json:"ohttp_key_config,omitempty"`
	unknown            []string
}

func (g *gatewayResponse) UnmarshalJSON(data []byte) error {
	type fields gatewayResponse
	var out fields
	unknown, err := jsonstrict.UnmarshalObject(data, &out, "nearcloud")
	if err != nil {
		return err
	}
	out.unknown = unknown
	*g = gatewayResponse(out)
	return nil
}

type gatewayAttestation struct {
	nearparse.GatewayEvidence
	TLSCertFingerprint string      `json:"tls_cert_fingerprint"`
	VPC                *gatewayVPC `json:"vpc,omitempty"`
	unknown            []string
}

func (g *gatewayAttestation) UnmarshalJSON(data []byte) error {
	type fields gatewayAttestation
	var out fields
	unknown, err := nearparse.Object(data, &out, "nearcloud.gateway_attestation")
	if err != nil {
		return err
	}
	unknown = append(unknown, out.UnknownFields("nearcloud.gateway_attestation")...)
	if out.VPC != nil {
		unknown = append(unknown, out.VPC.unknown...)
	}
	out.unknown = unknown
	*g = gatewayAttestation(out)
	return nil
}

// gatewayVPC is optional: a gateway response can omit it. Teep decodes it
// when present and does not use its values in a factor or in the report.
type gatewayVPC struct {
	ServerAppID string `json:"vpc_server_app_id"`
	Hostname    string `json:"vpc_hostname"`
	unknown     []string
}

func (v *gatewayVPC) UnmarshalJSON(data []byte) error {
	type fields gatewayVPC
	var out fields
	unknown, err := nearparse.Object(data, &out, "nearcloud.gateway_attestation.vpc")
	if err != nil {
		return err
	}
	out.unknown = unknown
	*v = gatewayVPC(out)
	return nil
}

// ParseGatewayResponse validates the gateway envelope and every model report.
// Provider selection occurs at the caller, before decoding any evidence.
func ParseGatewayResponse(_ context.Context, body []byte, model string) (*GatewayRaw, *attestation.RawAttestation, error) {
	if len(body) > nearparse.MaxGatewayBytes {
		return nil, nil, fmt.Errorf("NEAR attestation exceeds size limit %d bytes", nearparse.MaxGatewayBytes)
	}
	var envelope gatewayResponse
	if _, _, err := jsonstrict.Unmarshal(body, &envelope); err != nil {
		return nil, nil, err
	}
	for _, field := range envelope.unknown {
		switch field {
		case "nearcloud.all_attestations", "nearcloud.model_name", "nearcloud.intel_quote", "nearcloud.nvidia_payload",
			"nearcloud.signing_public_key", "nearcloud.signing_address", "nearcloud.signing_algo", "nearcloud.tls_cert_fingerprint",
			"nearcloud.request_nonce", "nearcloud.event_log", "nearcloud.info":
			return nil, nil, errors.New("nearcloud: forbidden direct representation")
		}
	}
	gateway := envelope.GatewayAttestation
	if strings.TrimSpace(gateway.IntelQuote) == "" {
		return nil, nil, errors.New("nearcloud: missing gateway_attestation.intel_quote")
	}
	if err := gateway.CheckSigningAlgo(false); err != nil {
		return nil, nil, fmt.Errorf("nearcloud: %w", err)
	}
	if err := gateway.CheckReportData(true, gateway.TLSCertFingerprint); err != nil {
		return nil, nil, fmt.Errorf("nearcloud: %w", err)
	}
	extraUnknown := append([]string(nil), envelope.unknown...)
	extraUnknown = append(extraUnknown, gateway.unknown...)
	extraUnknown = append(extraUnknown, envelope.OHTTPAttestation.UnknownFields("nearcloud")...)
	raw, _, err := nearparse.AssembleGatewayReplicas(body, envelope.ModelAttestations, model, &gateway.GatewayEvidence, extraUnknown, nearparse.GatewayPolicy{
		RequireTLSBinding: true,
		ModelPath:         "nearcloud.model_attestations",
	})
	if err != nil {
		return nil, nil, err
	}
	gw := &GatewayRaw{
		NonceHex:           gateway.RequestNonce,
		SigningAddress:     gateway.SigningAddress,
		IntelQuote:         gateway.IntelQuote,
		AppCompose:         gateway.Info.Info.TCBInfo.AppCompose,
		TLSCertFingerprint: gateway.TLSCertFingerprint,
		EventLog:           gateway.EventLog.Log.Values(),
		evidence:           gateway.GatewayEvidence,
	}
	return gw, raw, nil
}
