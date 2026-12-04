package staple

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
)

const (
	maxEvidence = 1 << 20
	// MaxBody limits the size of each request, response, or compact receipt.
	MaxBody = 16 << 20
)

// Expect holds the caller's trusted inputs, independent of the receipt.
type Expect struct {
	// KeyID must be an independent pin for a gateway receipt-signing key,
	// not a KID learned from the response being verified.
	KeyID, Nonce, Provider, Model string
}

type jws struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type hashClaim struct {
	Alg    string `json:"alg"`
	Of     string `json:"of"`
	Hash   string `json:"hash"`
	Events *int   `json:"events,omitempty"`
}

type claims struct {
	Version int       `json:"rv"`
	Issuer  string    `json:"iss"`
	Time    int64     `json:"iat"`
	Nonce   string    `json:"nonce"`
	Route   string    `json:"route"`
	Req     hashClaim `json:"req"`
	Resp    hashClaim `json:"resp"`
	Model   struct {
		Requested string `json:"requested"`
		Selected  string `json:"selected"`
		Provider  string `json:"provider"`
	} `json:"model"`
	Upstream struct {
		Tier     string `json:"tier"`
		Policy   string `json:"policy"`
		Digest   string `json:"evidence_sha256"`
		Verified int64  `json:"verified_at"`
		Expires  int64  `json:"verification_expires_at"`
	} `json:"upstream"`
}

var rawURL = base64.RawURLEncoding.Strict()

func hash(b []byte) string { h := sha256.Sum256(b); return rawURL.EncodeToString(h[:]) }
func decode(s string, limit int) ([]byte, error) {
	if s == "" || len(s) > rawURL.EncodedLen(limit) {
		return nil, errors.New("empty or oversized base64url field")
	}
	b, err := rawURL.DecodeString(s)
	if err != nil || rawURL.EncodeToString(b) != s {
		return nil, errors.New("noncanonical base64url field")
	}
	return b, nil
}

func authenticated(j jws, pin string) (claims, error) {
	var c claims
	var h struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
		JWK struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
		} `json:"jwk"`
		Att  string `json:"att,omitempty"`
		Kind string `json:"att_kind,omitempty"`
	}
	header, err := decode(j.Protected, maxEvidence)
	if err != nil {
		return c, err
	}
	unknown, _, err := jsonstrict.Unmarshal(header, &h)
	if err != nil || len(unknown) > 0 || h.Alg != "EdDSA" || h.Typ != "inference-receipt+jws" || h.JWK.Kty != "OKP" || h.JWK.Crv != "Ed25519" {
		return c, errors.New("unsupported receipt protected header")
	}
	key, err := decode(h.JWK.X, ed25519.PublicKeySize)
	if err != nil || len(key) != ed25519.PublicKeySize || hash(key) != pin || h.Kid != pin {
		return c, errors.New("receipt key differs from independent gateway pin")
	}
	payload, err := decode(j.Payload, maxEvidence)
	if err != nil {
		return c, err
	}
	sig, err := decode(j.Signature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(key, []byte(j.Protected+"."+j.Payload), sig) {
		return c, errors.New("invalid gateway receipt signature")
	}
	_, _, err = jsonstrict.Unmarshal(payload, &c)
	return c, err
}

// Verify checks a recorded Chat Completions exchange. Supply the compact
// receipt header for JSON; for SSE leave it empty (use the terminal event).
func Verify(ctx context.Context, e Expect, request, response []byte, compact string, client *http.Client) (string, error) {
	b, err := bound(e, request, response, compact, time.Now())
	if err != nil {
		return "", err
	}
	switch e.Provider {
	case "tinfoil":
		return verifyTinfoil(ctx, b, client)
	case "chutes":
		return verifyChutes(ctx, b, client)
	default:
		return "", errors.New("unsupported stapled provider")
	}
}

func bound(e Expect, request, response []byte, compact string, now time.Time) ([]byte, error) {
	if len(request) > MaxBody || len(response) > MaxBody || len(compact) > MaxBody || e.Model == "" || e.Nonce == "" {
		return nil, errors.New("missing expectations or exchange exceeds size limit")
	}
	var req struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream,omitempty"`
	}
	if _, _, err := jsonstrict.Unmarshal(request, &req); err != nil || req.Model != e.Model {
		return nil, errors.New("request model mismatch")
	}
	var j jws
	var encoded, respHash string
	domain := "body"
	events := 0
	if req.Stream {
		if compact != "" {
			return nil, errors.New("unexpected header receipt on streaming response")
		}
		var err error
		j, encoded, respHash, events, err = streamReceipt(response)
		if err != nil {
			return nil, err
		}
		domain = "sse-data-v1"
	} else {
		parts := strings.SplitN(compact, ".", 4)
		if len(parts) != 3 {
			return nil, errors.New("missing or malformed compact receipt")
		}
		j = jws{parts[0], parts[1], parts[2]}
		var body struct {
			Staple string `json:"upstream_attestation"`
		}
		if _, _, err := jsonstrict.Unmarshal(response, &body); err != nil {
			return nil, err
		}
		encoded = body.Staple
		respHash = hash(response)
	}
	c, err := authenticated(j, e.KeyID)
	if err != nil {
		return nil, err
	}
	if err := c.check(e, request, respHash, domain, req.Stream, events, now); err != nil {
		return nil, err
	}
	b, err := decode(encoded, maxEvidence)
	if err != nil {
		return nil, err
	}
	if c.Upstream.Digest != hash(b) {
		return nil, errors.New("signed attachment digest mismatch")
	}
	return b, nil
}

func (c *claims) check(e Expect, request []byte, respHash, domain string, stream bool, events int, now time.Time) error {
	if c.Version != 1 || c.Issuer != "https://api.trustedrouter.com" || c.Route != "chat.completions" || c.Nonce != e.Nonce ||
		c.Time < now.Add(-5*time.Minute).Unix() || c.Time > now.Add(30*time.Second).Unix() {
		return errors.New("incorrect receipt issuer, version, route, challenge or time")
	}
	if c.Req.Alg != "sha256" || c.Req.Of != "body" || c.Req.Hash != hash(request) || c.Resp.Alg != "sha256" || c.Resp.Of != domain || c.Resp.Hash != respHash ||
		(stream && (c.Resp.Events == nil || *c.Resp.Events != events)) {
		return errors.New("request or response differs from signed exchange")
	}
	policies := map[string]string{"chutes": "chutes-tdx-nvidia-e2e-v1", "tinfoil": "tinfoil-snp-dual-source-v1"}
	policy, ok := policies[e.Provider]
	if !ok || c.Model.Provider != e.Provider || c.Model.Requested != e.Model || c.Model.Selected != e.Model || c.Upstream.Tier != "tee-verified" || c.Upstream.Policy != policy || c.Upstream.Verified <= 0 || c.Upstream.Verified > c.Time || c.Time >= c.Upstream.Expires {
		return errors.New("wrong signed model, provider, verification policy or validity interval")
	}
	return nil
}

// Parse the gateway's chat SSE profile, rejecting ambiguity instead of
// silently dropping named/multiline events or bytes following [DONE].
func streamReceipt(body []byte) (j jws, staple, digest string, count int, err error) {
	h := sha256.New()
	var data []byte
	seen, done := false, false
	for len(body) > 0 {
		line, rest, ok := bytes.Cut(body, []byte{'\n'})
		if !ok {
			return j, "", "", 0, errors.New("incomplete SSE line")
		}
		body = rest
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if bytes.ContainsRune(line, '\r') {
			return j, "", "", 0, errors.New("invalid SSE carriage return")
		}
		if len(line) > 0 {
			if line[0] == ':' {
				continue
			}
			value, ok := bytes.CutPrefix(line, []byte("data:"))
			if !ok || data != nil || done {
				return j, "", "", 0, errors.New("unsupported SSE frame")
			}
			data = bytes.TrimPrefix(value, []byte(" "))
			continue
		}
		if data == nil {
			continue
		}
		if string(data) == "[DONE]" {
			if !seen {
				return j, "", "", 0, errors.New("missing terminal receipt")
			}
			done = true
			data = nil
			continue
		}
		if seen {
			return j, "", "", 0, errors.New("data after terminal receipt")
		}
		var event struct {
			Receipt json.RawMessage `json:"inference_receipt,omitempty"`
			Staple  *string         `json:"upstream_attestation,omitempty"`
			Object  string          `json:"object,omitempty"`
		}
		if _, _, err = jsonstrict.Unmarshal(data, &event); err != nil {
			return j, "", "", 0, fmt.Errorf("invalid chat event: %w", err)
		}
		if event.Receipt != nil || event.Staple != nil || event.Object == "inference.receipt" {
			if event.Staple == nil || event.Receipt == nil {
				return j, "", "", 0, errors.New("incomplete receipt event")
			}
			// The terminal event is outside the signed event hash. It can carry
			// receipt metadata, never additional model output.
			var terminal struct {
				ID      string            `json:"id"`
				Model   string            `json:"model"`
				Created int64             `json:"created"`
				Object  string            `json:"object"`
				Choices []json.RawMessage `json:"choices"`
				Receipt json.RawMessage   `json:"inference_receipt"`
				Staple  string            `json:"upstream_attestation"`
			}
			unknown, missing, parseErr := jsonstrict.Unmarshal(data, &terminal)
			if parseErr != nil || len(unknown) != 0 || len(missing) != 0 || terminal.Choices == nil || len(terminal.Choices) != 0 || terminal.Object != "chat.completion.chunk" {
				return j, "", "", 0, errors.New("unexpected terminal receipt fields or unsigned stream content")
			}
			if _, _, err = jsonstrict.Unmarshal(event.Receipt, &j); err != nil {
				return j, "", "", 0, err
			}
			seen = true
			staple = *event.Staple
		} else {
			h.Write(data)
			h.Write([]byte{'\n'})
			count++
		}
		data = nil
	}
	if !done || data != nil {
		return j, "", "", 0, errors.New("stream ended before terminal receipt and [DONE]")
	}
	return j, staple, rawURL.EncodeToString(h.Sum(nil)), count, nil
}
