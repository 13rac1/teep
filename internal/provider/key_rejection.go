package provider

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// KeyRejection inspects only a documented pre-inference rejection envelope.
// It restores the bounded body for ordinary error handling and never logs it.
// For Phala Cloud the envelope is the ACI/1 refusal of pinned sessions
// (session_not_accepted, HTTP 412): none of the sessions that the
// authorization pinned can serve the request, and the gateway did not
// forward it (ACI/1 §5.3, §10). A changed keyset is reported by
// X-ACI-Keyset-Digest, which the caller checks.
func KeyRejection(resp *http.Response, prov *Provider, path string) (bool, error) {
	if prov.ACISessions {
		return sessionRejection(resp)
	}
	if prov.AuthorizationKey != AuthorizationKeyNearModel && prov.AuthorizationKey != AuthorizationKeyEHBP {
		return false, errors.New("unsupported key rejection provider")
	}
	if resp == nil {
		return false, nil
	}
	isTinfoil := prov.AuthorizationKey == AuthorizationKeyEHBP
	nearType, isNear := nearRejectionType(prov, path)
	staleKey := prov.RoutesByModelKey && path == "/v1/chat/completions" && resp.StatusCode == http.StatusMisdirectedRequest
	candidate := staleKey || isTinfoil && resp.StatusCode == http.StatusUnprocessableEntity || isNear && resp.StatusCode == http.StatusBadRequest
	if !candidate || isTinfoil && len(resp.Header.Values("Ehbp-Response-Nonce")) != 0 {
		return false, nil
	}
	expected := "application/json"
	if isTinfoil {
		expected = "application/problem+json"
	}
	body, match, err := rejectionBody(resp, expected, isNear)
	if err != nil || !match {
		return false, err
	}
	if isTinfoil {
		return ehbpKeyRejection(body)
	}
	if staleKey {
		return nearStaleKeyRejection(body)
	}
	return nearKeyRejection(body, nearType)
}

// A rejection can cause a second inference request. Require one
// unambiguous media type before consuming the bounded envelope.
func rejectionBody(resp *http.Response, expected string, excludeEncrypted bool) (body []byte, match bool, err error) {
	values := resp.Header.Values("Content-Type")
	if len(values) != 1 {
		return nil, false, errors.New("rejection requires one content type")
	}
	if excludeEncrypted && len(resp.Header.Values("Ehbp-Response-Nonce")) != 0 {
		return nil, false, nil
	}
	media, _, err := mime.ParseMediaType(values[0])
	if err != nil {
		return nil, false, errors.New("invalid rejection content type")
	}
	if media != expected {
		return nil, false, nil
	}
	const limit = 64 << 10
	body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return nil, false, errors.New("read key rejection response")
	}
	if len(body) > limit {
		return nil, false, errors.New("key rejection response exceeds limit")
	}
	return body, true, nil
}

// sessionRejection reports whether resp is the ACI/1 session_not_accepted
// refusal. The body must be the OpenAI-compatible error object of ACI/1 §10.
func sessionRejection(resp *http.Response) (bool, error) {
	if resp == nil || resp.StatusCode != http.StatusPreconditionFailed {
		return false, nil
	}
	body, match, err := rejectionBody(resp, "application/json", false)
	if err != nil || !match {
		return false, err
	}
	var envelope struct {
		Error struct {
			Message *string `json:"message"`
			Type    *string `json:"type"`
			Code    any     `json:"code"`
			Param   any     `json:"param"`
		} `json:"error"`
	}
	unknown, missing, err := jsonstrict.Unmarshal(body, &envelope)
	if err != nil || len(unknown) > 0 || len(missing) > 0 || envelope.Error.Type == nil || envelope.Error.Message == nil {
		return false, errors.New("malformed ACI/1 error response")
	}
	return *envelope.Error.Type == "session_not_accepted", nil
}

func ehbpKeyRejection(body []byte) (bool, error) {
	var problem struct {
		Type     string `json:"type"`
		Title    string `json:"title,omitempty"`
		Status   int    `json:"status,omitempty"`
		Detail   string `json:"detail,omitempty"`
		Instance string `json:"instance,omitempty"`
	}
	unknown, missing, err := jsonstrict.Unmarshal(body, &problem)
	if err != nil || len(unknown) > 0 || len(missing) > 0 {
		return false, errors.New("malformed EHBP problem response")
	}
	return problem.Type == "urn:ietf:params:ehbp:error:key-config", nil
}

func nearKeyRejection(body []byte, expected string) (bool, error) {
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	unknown, missing, err := jsonstrict.Unmarshal(body, &envelope)
	if err != nil || len(unknown) > 0 || len(missing) > 0 {
		return false, errors.New("malformed NEAR error response")
	}
	// Validate the raw error object before accepting a rejection.
	var detail struct {
		Type    *string `json:"type"`
		Message *string `json:"message"`
		Code    any     `json:"code,omitempty"`
		Param   any     `json:"param,omitempty"`
	}
	unknown, missing, err = jsonstrict.Unmarshal(envelope.Error, &detail)
	if err != nil || len(unknown) > 0 || len(missing) > 0 || detail.Type == nil || detail.Message == nil {
		return false, errors.New("malformed NEAR error detail")
	}
	return *detail.Type == expected && *detail.Message == "Decryption failed", nil
}

// nearRejectionType returns the error type of a NEAR key rejection on path.
// The NEAR gateway and the NEAR model hosts use different error types.
// RoutesByModelKey selects between them: only the gateway routes by the
// model key, so a provider that sets it gets the gateway's error types,
// and a provider without it gets the model hosts' error types.
func nearRejectionType(prov *Provider, path string) (string, bool) {
	if prov.AuthorizationKey != AuthorizationKeyNearModel {
		return "", false
	}
	if prov.RoutesByModelKey {
		switch path {
		case "/v1/chat/completions":
			return "invalid_request_error", true
		case "/v1/embeddings":
			return "provider_error", true
		}
		return "", false
	}
	switch path {
	case "/v1/chat/completions", "/v1/embeddings", "/v1/images/generations", "/v1/rerank", "/v1/score":
		return "bad_request", true
	}
	return "", false
}

const nearStaleKeyMessage = "The encryption key is no longer valid. Please refresh your attestation report and retry."

type nullOnly struct{}

func (*nullOnly) UnmarshalJSON(data []byte) error {
	if string(bytes.TrimSpace(data)) != "null" {
		return errors.New("optional stale-key error fields must be null")
	}
	return nil
}

func nearStaleKeyRejection(body []byte) (bool, error) {
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	unknown, missing, err := jsonstrict.Unmarshal(body, &envelope)
	if err != nil || len(unknown) != 0 || len(missing) != 0 {
		return false, errors.New("malformed NEAR stale-key response")
	}
	var detail struct {
		Type    *string   `json:"type"`
		Message *string   `json:"message"`
		Param   *nullOnly `json:"param,omitempty"`
		Code    *nullOnly `json:"code,omitempty"`
	}
	unknown, missing, err = jsonstrict.Unmarshal(envelope.Error, &detail)
	if err != nil || len(unknown) != 0 || len(missing) != 0 || detail.Type == nil || detail.Message == nil {
		return false, errors.New("malformed NEAR stale-key detail")
	}
	return *detail.Type == "provider_error" && *detail.Message == nearStaleKeyMessage, nil
}
