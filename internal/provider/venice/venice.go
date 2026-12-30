// Package venice implements the Attester and RequestPreparer interfaces for
// Venice AI's TEE attestation and E2EE API.
//
// Venice attestation endpoint:
//
//	GET {base_url}/api/v1/tee/attestation?model={model}&nonce={nonce}
//	Authorization: Bearer {api_key}
//
// Venice E2EE request headers (PrepareRequest):
//
//	X-Venice-TEE-Client-Pub-Key: {session_public_key_hex}
//	X-Venice-TEE-Model-Pub-Key:  {model_signing_key_hex}
//	X-Venice-TEE-Signing-Algo:   ecdsa
//	Authorization:               Bearer {api_key}
package venice

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/formatdetect"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/nearparse"
)

// attestationPath is the Venice API path for TEE attestation.
const attestationPath = "/api/v1/tee/attestation"

// Venice sends a bounded event array or its JSON string encoding.
type eventLogFlexible struct{ nearparse.EventLog }

func (e *eventLogFlexible) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var encoded nearparse.EncodedEventLog
		if err := encoded.UnmarshalJSON(data); err != nil {
			return err
		}
		e.EventLog = encoded.Log
		return nil
	}
	return e.EventLog.UnmarshalJSON(data)
}

type attestationResponse struct {
	Manager        *nearparse.ComposeManagerAttestation `json:"compose_manager_attestation,omitempty"`
	Omitted        *bool                                `json:"gpu_evidence_omitted"`
	Auxiliary      *nearparse.OHTTP                     `json:"ohttp_attestation,omitempty"`
	Flat           *string                              `json:"ohttp_key_config,omitempty"`
	Verified       bool                                 `json:"verified"`
	Nonce          string                               `json:"nonce"`
	Model          string                               `json:"model"`
	TEEProvider    string                               `json:"tee_provider"`
	SigningKey     string                               `json:"signing_public_key"`
	SigningAddress string                               `json:"signing_address"`
	IntelQuote     string                               `json:"intel_quote"`
	NvidiaPayload  string                               `json:"nvidia_payload"`

	EventLog           eventLogFlexible        `json:"event_log"`
	Info               nearparse.DecodedInfo   `json:"info"`
	ServerVerification *aci.ServerVerification `json:"server_verification"`
	ModelName          string                  `json:"model_name"`
	UpstreamModel      string                  `json:"upstream_model"`
	SigningAlgo        string                  `json:"signing_algo"`
	TEEHardware        string                  `json:"tee_hardware"`
	NonceSource        string                  `json:"nonce_source"`
	CandidatesAvail    int                     `json:"candidates_available"`
	CandidatesEval     int                     `json:"candidates_evaluated"`

	// Optional copies must agree with the required fields.
	// quote == intel_quote; vm_config == info.vm_config. Venice flattens these.
	// signing_key is an alternate name for signing_public_key used by some backends.
	RequestNonce  string `json:"request_nonce"`
	Quote         string `json:"quote"`
	VMConfig      string `json:"vm_config"`
	DupSigningKey string `json:"signing_key"`
}

// Attester fetches attestation data from Venice's /api/v1/tee/attestation
// endpoint. It sends the client-supplied nonce as a query parameter so Venice
// echoes it back in the response for nonce_match verification.
type Attester struct {
	routes  config.VeniceRoutes
	baseURL string
	apiKey  string
	client  *http.Client
}

// NewAttester returns a Venice Attester configured with the given base URL and
// API key. It freezes the selected routes before sending any requests.
func NewAttester(baseURL, apiKey string, routes []config.VeniceRoute, offline bool) (*Attester, error) {
	compiled, err := config.CompileVeniceRoutes(baseURL, routes)
	if err != nil {
		return nil, err
	}
	return &Attester{
		routes:  compiled,
		baseURL: baseURL,
		apiKey:  apiKey,
		client:  config.NewAttestationClient(offline),
	}, nil
}

// ValidateModel refuses unknown aliases before the proxy reads its caches.
func (a *Attester) ValidateModel(model string) error {
	_, err := a.routes.Resolve(model)
	return err
}

// SetClient replaces the HTTP client used for attestation fetches.
func (a *Attester) SetClient(c *http.Client) { a.client = c }

// FetchAttestation fetches TEE attestation for the given model from Venice.
// The nonce is sent to Venice as a hex string query parameter; Venice echoes it
// back in the response so callers can verify nonce_match.
func (a *Attester) FetchAttestation(ctx context.Context, model string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	route, err := a.routes.Resolve(model)
	if err != nil {
		return nil, err
	}
	path := attestationPath
	limit := int64(1 << 20)
	if route.Protocol == "near-v4" {
		path += "/near/4"
		limit = nearparse.MaxGatewayBytes
	}
	endpoint, err := url.Parse(a.baseURL + path)
	if err != nil {
		return nil, fmt.Errorf("venice: parse base URL %q: %w", a.baseURL, err)
	}
	q := endpoint.Query()
	q.Set("model", model)
	q.Set("nonce", nonce.Hex())
	if route.Protocol == "near-v4" {
		q.Set("signing_algo", "ed25519")
	}
	endpoint.RawQuery = q.Encode()

	body, err := provider.FetchAttestationJSON(ctx, a.client, endpoint.String(), a.apiKey, limit)
	if err != nil {
		return nil, fmt.Errorf("venice: %w", err)
	}
	return ParseAttestationResponse(ctx, body, route, nonce)
}

// ParseAttestationResponse validates the attestation format against route,
// decodes the evidence with strict JSON parsing, and enforces route and nonce
// binding across all Venice formats (dstack, ACI/1, and near-v4).
// Detection uses formatdetect.Detect to cross-check the wire payload against
// route.Format before dispatching; unrecognized formats or format mismatches
// fail closed.
func ParseAttestationResponse(ctx context.Context, body []byte, route config.VeniceRoute, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	detected := formatdetect.Detect(body)
	slog.DebugContext(ctx, "venice format detected", "format", detected, "route_format", route.Format)

	if detected == "" {
		if !json.Valid(body) {
			return nil, errors.New("venice: attestation response is not valid JSON")
		}
		if version := formatdetect.APIVersion(body); version != "" {
			return nil, fmt.Errorf("venice: unsupported attestation api_version %q", version)
		}
		return nil, errors.New("venice: unrecognized attestation format (no known format keys found)")
	}

	if route.Protocol == "near-v4" {
		if route.Format != attestation.FormatNear || detected != attestation.FormatGateway {
			return nil, errors.New("venice: expected near-v4 gateway evidence")
		}
		return parseV4(body, route, nonce)
	}
	if route.Protocol != "v1" {
		return nil, fmt.Errorf("venice: unsupported route protocol %q", route.Protocol)
	}
	if detected != route.Format {
		return nil, fmt.Errorf("venice: response format %q does not match configured route format %q", detected, route.Format)
	}

	var (
		raw *attestation.RawAttestation
		err error
	)
	switch route.Format {
	case attestation.FormatDstack:
		raw, err = parseDstack(ctx, body)
		if err != nil {
			return nil, err
		}
		raw.RequireComposeManager = true
	case attestation.FormatACI1:
		raw, err = aci.Parse(ctx, body, "venice")
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("venice: unsupported evidence format %q", route.Format)
	}

	if err := checkV1Route(raw, route, nonce); err != nil {
		return nil, err
	}
	return raw, nil
}

func checkV1Route(raw *attestation.RawAttestation, route config.VeniceRoute, nonce attestation.Nonce) error {
	if route.Model == "" || route.Upstream == "" || raw.Model != route.Model || raw.UpstreamModel != route.Upstream {
		return errors.New("venice: response does not match the configured v1 route")
	}
	var key e2ee.VeniceSession
	if raw.SigningAlgo != "ecdsa" || key.SetModelKey(raw.SigningKey) != nil {
		return errors.New("venice: v1 requires an ECDSA secp256k1 key")
	}
	if subtle.ConstantTimeCompare([]byte(raw.Nonce), []byte(nonce.Hex())) != 1 {
		return errors.New("venice: response nonce does not match client nonce")
	}
	return rejectConflictingFormatFields(route.Format, raw.UnknownFields)
}

func rejectConflictingFormatFields(format attestation.BackendFormat, unknown []string) error {
	for _, field := range unknown {
		switch field {
		case "gateway_attestation", "model_attestations", "all_attestations", "format", "evidence":
			return errors.New("venice: conflicting attestation formats")
		case "api_version", "attestation":
			if format == attestation.FormatDstack {
				return errors.New("venice: expected dstack evidence")
			}
		case "info", "compose_manager_attestation", "ohttp_attestation", "ohttp_key_config":
			if format == attestation.FormatACI1 {
				return errors.New("venice: expected ACI/1 evidence")
			}
		}
	}
	return nil
}

// parseDstack unmarshals a Venice dstack-format attestation JSON response
// body into a RawAttestation.
func parseDstack(ctx context.Context, body []byte) (*attestation.RawAttestation, error) {
	var ar attestationResponse
	unknown, missing, err := jsonstrict.Unmarshal(body, &ar)
	if err != nil {
		return nil, fmt.Errorf("venice dstack: unmarshal attestation response: %w", err)
	}

	if err := ar.checkCopies(missing); err != nil {
		return nil, err
	}
	unknown = append(unknown, ar.Auxiliary.UnknownFields("venice")...)
	unknown = append(unknown, ar.Info.UnknownFields("venice")...)
	unknown = append(unknown, ar.EventLog.UnknownFields("venice.event_log")...)
	unknown = append(unknown, ar.Manager.UnknownFields("venice")...)
	missing = slices.DeleteFunc(missing, func(name string) bool {
		return name == "quote" || name == "vm_config" || name == "signing_key" || name == "request_nonce"
	})
	events := ar.EventLog.Values()
	aci.LogEventLog(ctx, events, "venice")

	return &attestation.RawAttestation{
		BackendFormat:  attestation.FormatDstack,
		Verified:       ar.Verified,
		Nonce:          ar.Nonce,
		Model:          ar.Model,
		TEEProvider:    ar.TEEProvider,
		SigningKey:     ar.SigningKey,
		SigningAddress: ar.SigningAddress,
		IntelQuote:     ar.IntelQuote,
		NvidiaPayload:  ar.NvidiaPayload,

		TEEHardware:               ar.TEEHardware,
		SigningAlgo:               ar.SigningAlgo,
		UpstreamModel:             ar.UpstreamModel,
		AppName:                   ar.Info.Info.AppName,
		ComposeHash:               ar.Info.Info.ComposeHash,
		OSImageHash:               ar.Info.Info.OSImageHash,
		DeviceID:                  ar.Info.Info.DeviceID,
		AppCompose:                ar.Info.Info.TCBInfo.AppCompose,
		EventLog:                  events,
		ComposeManagerAttestation: ar.Manager.Bytes(),
		EventLogCount:             len(events),
		NonceSource:               ar.NonceSource,
		CandidatesAvail:           ar.CandidatesAvail,
		CandidatesEval:            ar.CandidatesEval,

		UnknownFields: unknown,
		MissingFields: missing,
		RawBody:       body,
	}, nil
}

func (a *attestationResponse) checkCopies(missing []string) error {
	if a.IntelQuote == "" || a.Info.Info.VMConfig == "" || a.SigningKey == "" || a.Nonce == "" {
		return errors.New("venice: missing required dstack evidence")
	}
	if a.Omitted == nil || *a.Omitted != (a.NvidiaPayload == "") {
		return errors.New("venice: inconsistent GPU evidence")
	}
	for _, pair := range []struct{ name, value, required string }{
		{"quote", a.Quote, a.IntelQuote},
		{"vm_config", a.VMConfig, a.Info.Info.VMConfig},
		{"signing_key", a.DupSigningKey, a.SigningKey},
		{"request_nonce", a.RequestNonce, a.Nonce},
	} {
		if !slices.Contains(missing, pair.name) && subtle.ConstantTimeCompare([]byte(pair.value), []byte(pair.required)) != 1 {
			return fmt.Errorf("venice: conflicting %s", pair.name)
		}
	}
	return nil
}

// Preparer injects Venice E2EE headers into an outgoing chat completions
// request. The three required Venice E2EE headers identify the client's
// ephemeral public key, the model's attested signing key, and the algorithm.
type Preparer struct {
	apiKey string
}

// NewPreparer returns a Venice Preparer configured with the given API key.
func NewPreparer(apiKey string) *Preparer {
	return &Preparer{apiKey: apiKey}
}

// PrepareRequest merges pre-built E2EE headers into req, sets relayed NEAR v4
// headers when authenticated.NearV4 is active, and sets Authorization.
func (p *Preparer) PrepareRequest(req *http.Request, e2eeHeaders http.Header, _ *e2ee.ChutesE2EE, _ bool, _ string, authenticated provider.PreparationData) error {
	req.Header.Set("Authorization", "Bearer "+p.apiKey)
	if v := authenticated.NearV4; v != nil {
		if len(e2eeHeaders) != 0 || authenticated.Model == "" || authenticated.ModelKey.Hex() == "" {
			return errors.New("venice: incomplete NEAR v4 preparation data")
		}
		req.Header.Set("X-Venice-Model-Id", authenticated.Model)
		req.Header.Set("X-Venice-Tee-E2ee-Version", "near-v4")
		req.Header.Set("X-Venice-Tee-Signing-Algo", "ed25519")
		req.Header.Set("X-Venice-Tee-Client-Pub-Key", v.ReplyKey())
		req.Header.Set("X-Venice-Tee-Model-Pub-Key", authenticated.ModelKey.Hex())
		return nil
	}
	maps.Copy(req.Header, e2eeHeaders)
	return nil
}

// CloseIdleConnections releases idle connections owned by this component.
func (a *Attester) CloseIdleConnections() { a.client.CloseIdleConnections() }
