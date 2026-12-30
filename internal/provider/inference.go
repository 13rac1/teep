package provider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider/aci"
)

// ACISuiteRequirement records the minimum encryption suite for one request
// across all attempts. ACI E2EE §10.1 forbids a retry with v2 after v2.1.
type ACISuiteRequirement struct {
	requireV21 bool
}

// Check applies the requirement before each encrypted ACI attempt.
func (r *ACISuiteRequirement) Check(report *attestation.VerificationReport) error {
	hasV21 := report != nil && report.ACI != nil && report.ACI.V21Key != ""
	if r.requireV21 && !hasV21 {
		return errors.New("the ACI retry requires an authenticated v2.1 key")
	}
	r.requireV21 = hasV21
	return nil
}

// InferenceInput contains request data and the key from an acquired authorization.
// Callers must authenticate the key before preparing an attempt.
type InferenceInput struct {
	Model         string
	Body          []byte
	SigningKey    string                    // Non-NEAR protocol key.
	BackendFormat attestation.BackendFormat // Format of the attestation that authorized SigningKey.
	ModelKey      e2ee.NearModelKey         // NEAR key from the acquired authorization.
	// The canonical keyset authorizes either v2 with SigningKey or v2.1 with the X25519 key.
	ACIV2Permitted bool
	ACIV21Key      string
	ACIV21KeyID    string
	// ACISessionIDs are the attested sessions of the acquired authorization;
	// a Phala Cloud request pins them (aci.PinSessions).
	ACISessionIDs []string
	// ChutesMaterial carries the single-use instance and nonce fields for
	// Chutes E2EE encryption.
	ChutesMaterial    *E2EEMaterial
	Path, ContentType string
	Stream            bool
	Endpoint          e2ee.EndpointType
}

// PrepareInference uses the provider's production encryptor and preparer for
// both proxy and standalone attempts. The caller owns the returned sessions.
func PrepareInference(ctx context.Context, prov *Provider, route ResolvedRoute, input *InferenceInput) (*http.Request, e2ee.EncryptResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, e2ee.EncryptResult{}, err
	}
	if route.Authority() == "" {
		return nil, e2ee.EncryptResult{}, errors.New("inference requires a resolved route")
	}
	if (prov.NearV4Selected != nil || prov.UsesNearV4(input.Model)) && (input.Model == "" || !prov.E2EE || route.Authority() != prov.StaticRoute.Authority()) {
		return nil, e2ee.EncryptResult{}, errors.New("invalid NEAR v4 selection context")
	}
	encrypted := e2ee.EncryptResult{Body: input.Body}
	if prov.E2EE {
		if prov.Encryptor == nil {
			return nil, e2ee.EncryptResult{}, errors.New("inference requires an encryptor")
		}
		var err error
		encrypted, err = encryptInference(prov, input)
		if err != nil {
			return nil, e2ee.EncryptResult{}, err
		}
		if err := validateEncryptResult(prov, input, &encrypted); err != nil {
			encrypted.Zero()
			return nil, e2ee.EncryptResult{}, err
		}
	} else if prov.ACISessions {
		pinned, err := aci.PinSessions(input.Body, input.ACISessionIDs)
		if err != nil {
			return nil, e2ee.EncryptResult{}, err
		}
		digest, err := aci.ForwardedRequestHash(pinned)
		if err != nil {
			return nil, e2ee.EncryptResult{}, err
		}
		encrypted.Body = pinned
		encrypted.ACIForwardedHash = digest
	}
	if prov.E2EE && encrypted.Session == nil && encrypted.NearV4 == nil && encrypted.Chutes == nil && encrypted.EHBP == nil {
		return nil, e2ee.EncryptResult{}, errors.New("encrypted inference requires an encryption session")
	}
	req, err := prepareInferenceRequest(ctx, prov, route, input, &encrypted)
	if err != nil {
		encrypted.Zero()
		return nil, e2ee.EncryptResult{}, err
	}
	return req, encrypted, nil
}

func prepareInferenceRequest(ctx context.Context, prov *Provider, route ResolvedRoute, input *InferenceInput, encrypted *e2ee.EncryptResult) (*http.Request, error) {
	var body io.Reader = bytes.NewReader(encrypted.Body)
	if encrypted.BodyReader != nil {
		body = encrypted.BodyReader
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, route.BaseURL()+prov.BasePathPrefix+input.Path, body)
	if err != nil {
		return nil, err
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", input.ContentType)
	SetUserAgent(req)
	SetEHBPHeaders(req, encrypted.EHBP)
	authenticated := PreparationData{Model: input.Model, ModelKey: input.ModelKey, NearV4: encrypted.NearV4}
	if err := PrepareInferenceHeaders(req, prov, encrypted.Session, encrypted.Chutes, input.Stream, input.Path, authenticated); err != nil {
		return nil, err
	}
	return req, nil
}

// ReceiptRequestHash returns the sha256 that request.received of an ACI/1
// receipt must state for a prepared request: for E2EE v2 or v2.1, the restored
// request that the session recorded; for a request without encryption, the
// wire body, which the gateway hashes as received. It returns nil when teep
// cannot reproduce the gateway's form, or for another encryption protocol.
func ReceiptRequestHash(encrypted *e2ee.EncryptResult) *[32]byte {
	if s, ok := encrypted.Session.(*e2ee.ACIv2Session); ok {
		return s.RestoredRequestHash()
	}
	if encrypted.NearV4 != nil || encrypted.Session != nil || encrypted.Chutes != nil || encrypted.EHBP != nil || encrypted.BodyReader != nil {
		return nil
	}
	sum := sha256.Sum256(encrypted.Body)
	return &sum
}

// encryptInference delegates to InferenceEncryptor when implemented so
// providers own validated-key encryption, NEAR v4 selection, and relay
// rewriting. Missing typed material fails closed; it never reparses a
// different string key.
func encryptInference(prov *Provider, input *InferenceInput) (e2ee.EncryptResult, error) {
	if encryptor, ok := prov.Encryptor.(InferenceEncryptor); ok {
		return encryptor.EncryptInference(input)
	}
	if prov.AuthorizationKey == AuthorizationKeyNearModel || prov.UsesNearV4(input.Model) {
		return e2ee.EncryptResult{}, errors.New("NEAR inference requires a validated-key encryptor")
	}
	raw := &attestation.RawAttestation{
		SigningKey: input.SigningKey, BackendFormat: input.BackendFormat,
		ACICanonicalReport: prov.ACISessions, ACIV2Permitted: input.ACIV2Permitted,
		ACIV21Key: input.ACIV21Key, ACIV21KeyID: input.ACIV21KeyID,
	}
	if input.ChutesMaterial != nil {
		raw.ChuteID = input.ChutesMaterial.ChuteID
		raw.InstanceID = input.ChutesMaterial.InstanceID
		raw.E2ENonce = input.ChutesMaterial.E2ENonce
	}
	if prov.ACISessions {
		pinned, ok := prov.Encryptor.(interface {
			EncryptPinnedRequest([]byte, []string, *attestation.RawAttestation, e2ee.EndpointType) (e2ee.EncryptResult, error)
		})
		if !ok {
			return e2ee.EncryptResult{}, errors.New("ACI session inference requires a session-pinning encryptor")
		}
		return pinned.EncryptPinnedRequest(input.Body, input.ACISessionIDs, raw, input.Endpoint)
	}
	return prov.Encryptor.EncryptRequest(input.Body, raw, input.Endpoint)
}

func validateEncryptResult(prov *Provider, input *InferenceInput, encrypted *e2ee.EncryptResult) error {
	sessions := 0
	if encrypted.NearV4 != nil {
		sessions++
	}
	if encrypted.Session != nil {
		sessions++
	}
	if encrypted.Chutes != nil {
		sessions++
	}
	if encrypted.EHBP != nil {
		sessions++
	}
	if sessions > 1 {
		return errors.New("encryptor returned conflicting encryption sessions")
	}
	if prov.UsesNearV4(input.Model) != (encrypted.NearV4 != nil) {
		return errors.New("encryptor protocol does not match NEAR v4 route selection")
	}
	return nil
}

// SetEHBPHeaders sets EHBP headers on the upstream request.
// Connection lifetime is intentionally left to the SPKI-pinned transport,
// which may safely pool connections authenticated during their TLS handshake.
func SetEHBPHeaders(req *http.Request, ehbp *e2ee.EHBPSession) {
	if ehbp != nil {
		req.Header.Set("Ehbp-Encapsulated-Key", ehbp.EncapKeyHex())
		req.ContentLength = -1 // Let net/http select framing for the negotiated protocol.
	}
}

// PrepareInferenceHeaders injects auth and E2EE headers into the upstream request.
// It obtains protocol-specific headers from the session when available, then
// delegates to the provider's Preparer. When no Preparer is configured, it sets
// only the Authorization header.
func PrepareInferenceHeaders(req *http.Request, prov *Provider, session e2ee.Decryptor, meta *e2ee.ChutesE2EE, stream bool, endpointPath string, authenticated PreparationData) error {
	if prov.Preparer == nil {
		if _, ok := session.(*e2ee.ACIv2Session); ok {
			return errors.New("ACI encryption requires a request preparer")
		}
		if authenticated.NearV4 != nil {
			return errors.New("NEAR v4 encryption requires a request preparer")
		}
		if prov.RoutesByModelKey {
			return errors.New("a provider that routes by model key requires an authenticated request preparer")
		}
		if prov.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+prov.APIKey)
		}
		return nil
	}

	// nil session: plaintext, NEAR v4 (carried on authenticated.NearV4), or
	// Chutes (headers are in meta).
	var e2eeHeaders http.Header
	if source, ok := session.(interface{ Headers() map[string]string }); ok {
		e2eeHeaders = make(http.Header)
		for name, value := range source.Headers() {
			e2eeHeaders.Set(name, value)
		}
	}
	return prov.Preparer.PrepareRequest(req, e2eeHeaders, meta, stream, endpointPath, authenticated)
}
