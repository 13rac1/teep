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

// InferenceRejection delegates to the provider's configured pre-inference
// rejection classifier, passing whether the model uses sealed NEAR v4 chat.
func InferenceRejection(resp *http.Response, prov *Provider, path, model string) (bool, error) {
	if prov == nil || prov.ClassifyRejection == nil {
		return false, errors.New("unsupported key rejection provider")
	}
	if resp == nil {
		return false, nil
	}
	return prov.ClassifyRejection(resp, path, prov.ChatPath, prov.UsesNearV4(model))
}

// KeyRejection inspects a documented pre-inference rejection envelope for a
// non-v4 request, restoring the bounded response body for normal error handling.
func KeyRejection(resp *http.Response, prov *Provider, path string) (bool, error) {
	if prov == nil || prov.ClassifyRejection == nil {
		return false, errors.New("unsupported key rejection provider")
	}
	if resp == nil {
		return false, nil
	}
	return prov.ClassifyRejection(resp, path, prov.ChatPath, false)
}

// NoKeyRejection reports that a provider has no documented pre-inference
// rejection envelope.
func NoKeyRejection(_ *http.Response, _, _ string, _ bool) (bool, error) {
	return false, nil
}

// ACISessionRejection reports whether resp is the ACI/1 session_not_accepted
// refusal (HTTP 412, ACI/1 §5.3 and §10).
func ACISessionRejection(resp *http.Response, _, _ string, _ bool) (bool, error) {
	return sessionRejection(resp)
}

// EHBPRejection reports whether resp is an EHBP key-config problem response
// (HTTP 422 application/problem+json without Ehbp-Response-Nonce).
func EHBPRejection(resp *http.Response, _, _ string, _ bool) (bool, error) {
	if resp == nil || resp.StatusCode != http.StatusUnprocessableEntity || len(resp.Header.Values("Ehbp-Response-Nonce")) != 0 {
		return false, nil
	}
	body, match, err := rejectionBody(resp, "application/problem+json")
	if err != nil || !match {
		return false, err
	}
	return ehbpKeyRejection(body)
}

// NearDirectRejection classifies NEAR direct model-host key rejections (HTTP 400).
func NearDirectRejection(resp *http.Response, path, _ string, _ bool) (bool, error) {
	if resp == nil || resp.StatusCode != http.StatusBadRequest {
		return false, nil
	}
	switch path {
	case "/v1/chat/completions", "/v1/embeddings", "/v1/images/generations", "/v1/rerank", "/v1/score":
	default:
		return false, nil
	}
	body, match, err := rejectionBody(resp, "application/json")
	if err != nil || !match {
		return false, err
	}
	return nearKeyRejection(body, "bad_request")
}

// NearCloudRejection classifies NEAR Cloud gateway rejections: HTTP 421 stale-key
// responses on /v1/chat/completions (including sealed v4) and HTTP 400 v3 key
// decryption failures on covered non-v4 paths.
func NearCloudRejection(resp *http.Response, path, _ string, nearV4 bool) (bool, error) {
	if resp == nil {
		return false, nil
	}
	if path == "/v1/chat/completions" && resp.StatusCode == http.StatusMisdirectedRequest {
		body, match, err := rejectionBody(resp, "application/json")
		if err != nil || !match {
			return false, err
		}
		return nearStaleKeyRejection(body)
	}
	if nearV4 || resp.StatusCode != http.StatusBadRequest {
		return false, nil
	}
	var expected string
	switch path {
	case "/v1/chat/completions":
		expected = "invalid_request_error"
	case "/v1/embeddings":
		expected = "provider_error"
	default:
		return false, nil
	}
	body, match, err := rejectionBody(resp, "application/json")
	if err != nil || !match {
		return false, err
	}
	return nearKeyRejection(body, expected)
}

// NearV4RelayRejection classifies HTTP 421 stale-key rejections on a gateway
// relay serving NEAR v4 on chatPath. Non-v4 routes have no documented
// pre-inference rejection envelope.
func NearV4RelayRejection(resp *http.Response, path, chatPath string, nearV4 bool) (bool, error) {
	if resp == nil || !nearV4 || resp.StatusCode != http.StatusMisdirectedRequest || path != chatPath {
		return false, nil
	}
	return relayStaleKey(resp)
}

// A rejection can cause a second inference request. Require one
// unambiguous media type before consuming the bounded envelope.
func rejectionBody(resp *http.Response, expected string) (body []byte, match bool, err error) {
	values := resp.Header.Values("Content-Type")
	if len(values) != 1 {
		return nil, false, errors.New("rejection requires one content type")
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
	body, match, err := rejectionBody(resp, "application/json")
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

// relayStaleKey recognizes the sealed relay's HTTP 421 error. The caller
// discards the used authorization without a second inference attempt.
func relayStaleKey(resp *http.Response) (bool, error) {
	body, match, err := rejectionBody(resp, "application/json")
	if err != nil || !match {
		return false, err
	}
	var envelope struct {
		Error struct {
			Message *string `json:"message"`
			Type    string  `json:"type"`
			Code    string  `json:"code"`
		} `json:"error"`
	}
	unknown, missing, err := jsonstrict.Unmarshal(body, &envelope)
	if err != nil || len(unknown) > 0 || len(missing) > 0 || envelope.Error.Message == nil {
		return false, errors.New("malformed sealed relay rejection")
	}
	return envelope.Error.Type == "invalid_request_error" && envelope.Error.Code == "e2ee_attestation_stale", nil
}
