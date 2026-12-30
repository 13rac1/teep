package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/reqid"
	"github.com/13rac1/teep/internal/tlsct"
)

// maxExploreReqBytes bounds JSON request bodies for POST /explore/attest and
// POST /explore/infer.
const maxExploreReqBytes = 4096

// exploreRequest is the JSON body for POST /explore/attest and POST /explore/infer.
type exploreRequest struct {
	Model string `json:"model"`
}

// exploreInferResponse is the JSON response for POST /explore/infer.
type exploreInferResponse struct {
	Model     string                          `json:"model"`
	Response  string                          `json:"response"`
	E2EE      bool                            `json:"e2ee"`
	Blocked   bool                            `json:"blocked"`
	LatencyMs int64                           `json:"latency_ms"`
	Report    *attestation.VerificationReport `json:"report,omitempty"`
	Error     string                          `json:"error,omitempty"`
}

// exploreProviderInfo is the per-provider metadata injected into the explore template.
type exploreProviderInfo struct {
	Name   string `json:"name"`
	Pinned bool   `json:"pinned"`
	E2EE   bool   `json:"e2ee"`
}

// exploreTemplateData is the template data for the explore page.
type exploreTemplateData struct {
	ProvidersJSON template.JS
}

// handleExplorePage serves the interactive explore page at GET /explore.
func (s *Server) handleExplorePage(w http.ResponseWriter, r *http.Request) {
	infos := make([]exploreProviderInfo, 0, len(s.providers))
	for _, p := range s.providers {
		infos = append(infos, exploreProviderInfo{
			Name:   p.Name,
			Pinned: p.UsesTLSBinding,
			E2EE:   p.E2EE,
		})
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].Name < infos[j].Name })

	raw, err := json.Marshal(infos)
	if err != nil {
		slog.ErrorContext(r.Context(), "marshal provider info", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	data := exploreTemplateData{
		ProvidersJSON: template.JS(raw), //nolint:gosec // G203: raw is server-generated JSON from json.Marshal, not user input
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := templates.ExecuteTemplate(w, "explore", data); err != nil {
		slog.ErrorContext(r.Context(), "write explore page", "err", err)
	}
}

// handleExploreAttest triggers attestation for a model and returns the report.
func (s *Server) handleExploreAttest(w http.ResponseWriter, r *http.Request) {
	ctx := reqid.WithID(r.Context(), reqid.New())

	body, err := io.ReadAll(io.LimitReader(r.Body, maxExploreReqBytes+1))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	if len(body) > maxExploreReqBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var req exploreRequest
	if _, _, err := jsonstrict.UnmarshalWarn(body, &req, "explore attest request"); err != nil {
		http.Error(w, fmt.Sprintf("invalid request: %v", err), http.StatusBadRequest)
		return
	}

	prov, upstreamModel, ok := s.resolveModel(req.Model)
	if prov != nil && prov.ValidateModel != nil {
		if err := prov.ValidateModel(upstreamModel); err != nil {
			s.logInferenceBlock(ctx, "validate_model", "explore_attest", prov.Name, "", http.StatusBadRequest, err)
			writeRouteError(w, err)
			return
		}
	}
	if !ok {
		http.Error(w, fmt.Sprintf("unknown model: %q", req.Model), http.StatusBadRequest)
		return
	}

	route, key, routeErr := resolveRequestRoute(ctx, prov, upstreamModel)
	if routeErr != nil {
		writeRouteError(w, routeErr)
		return
	}
	value, blocked, loadErr := s.loadAuthorization(ctx, prov, route, key)
	if loadErr != nil {
		code := http.StatusBadGateway
		msg := "authorization failed"
		if _, ok := errors.AsType[*verificationOverloadError](loadErr); ok || errors.Is(loadErr, tlsct.ErrConnectionCapacity) {
			code = http.StatusServiceUnavailable
			msg = "attestation verification temporarily unavailable"
			w.Header().Set("Retry-After", "1")
		} else if httpErr, ok := errors.AsType[*httpError](loadErr); ok {
			code = httpErr.code
			if code == http.StatusServiceUnavailable {
				msg = "attestation recently failed; retry later"
				w.Header().Set("Retry-After", "1")
			}
		}
		http.Error(w, msg, code)
		return
	}
	report := blocked
	if value != nil {
		report = value.report
	}
	if report == nil {
		http.Error(w, "authorization failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(report); err != nil {
		slog.ErrorContext(ctx, "encode attest response", "err", err)
	}
}

const (
	// exploreInferPrompt is the hardcoded prompt for inference tests.
	exploreInferPrompt = "Say hello in one word."
	// exploreInferMaxTokens is the max tokens for inference tests.
	exploreInferMaxTokens = 16
)

// handleExploreInfer sends a test inference through the proxy's own handler.
func (s *Server) handleExploreInfer(w http.ResponseWriter, r *http.Request) {
	ctx := reqid.WithID(r.Context(), reqid.New())

	body, err := io.ReadAll(io.LimitReader(r.Body, maxExploreReqBytes+1))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	if len(body) > maxExploreReqBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var req exploreRequest
	if _, _, err := jsonstrict.UnmarshalWarn(body, &req, "explore infer request"); err != nil {
		http.Error(w, fmt.Sprintf("invalid request: %v", err), http.StatusBadRequest)
		return
	}

	if _, _, ok := s.resolveModel(req.Model); !ok {
		http.Error(w, fmt.Sprintf("unknown model: %q", req.Model), http.StatusBadRequest)
		return
	}

	chatReq := map[string]any{
		"model":      req.Model,
		"max_tokens": exploreInferMaxTokens,
		"messages": []map[string]string{
			{"role": "user", "content": exploreInferPrompt},
		},
	}
	chatBody, err := json.Marshal(chatReq)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	start := time.Now()
	resp := s.loopbackInfer(ctx, req.Model, chatBody)
	resp.LatencyMs = time.Since(start).Milliseconds()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		slog.ErrorContext(ctx, "encode infer response", "err", err)
	}
}

// loopbackInfer sends a chat completion request through the proxy's own
// endpoint handler, returning the parsed response or error details.
func (s *Server) loopbackInfer(ctx context.Context, model string, body []byte) exploreInferResponse {
	inner, err := http.NewRequestWithContext(ctx, http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return exploreInferResponse{Model: model, Error: fmt.Sprintf("build request: %v", err)}
	}
	inner.Header.Set("Content-Type", "application/json")

	rec := newInferenceRecorder()
	var observed inferenceObservation
	var aborted bool
	func() {
		defer func() {
			if rv := recover(); rv != nil {
				if abortErr, ok := rv.(error); ok && errors.Is(abortErr, http.ErrAbortHandler) {
					aborted = true
					return
				}
				panic(rv)
			}
		}()
		s.endpointHandler(&chatEndpoint, func(o inferenceObservation) { observed = o })(rec, inner)
	}()
	if aborted {
		return exploreInferResponse{
			Model: model,
			Error: "upstream error response aborted",
		}
	}

	result := rec.Result()
	defer result.Body.Close()
	if observed.blocked {
		return exploreInferResponse{
			Model: model, Blocked: true, Report: observed.report,
			Error: fmt.Sprintf("attestation blocked (HTTP %d)", result.StatusCode),
		}
	}
	if result.StatusCode != http.StatusOK {
		return exploreInferResponse{Model: model, Error: fmt.Sprintf("HTTP %d", result.StatusCode)}
	}
	const maxExploreRespBytes = 1 << 20
	respBody, err := io.ReadAll(io.LimitReader(result.Body, maxExploreRespBytes+1))
	if err != nil {
		return exploreInferResponse{
			Model: model,
			Error: fmt.Sprintf("read response: %v", err),
		}
	}
	if len(respBody) > maxExploreRespBytes {
		return exploreInferResponse{
			Model: model,
			Error: fmt.Sprintf("response exceeds %d bytes", maxExploreRespBytes),
		}
	}

	responseText, ok := exploreChatText(respBody)
	if !ok {
		return exploreInferResponse{Model: model, Error: "invalid chat response"}
	}
	return exploreInferResponse{
		Report:   observed.report,
		Model:    model,
		Response: responseText,
		E2EE:     observed.e2eeConfirmed,
	}
}

// Explore displays the first message only after checking every choice.
// A message may have null content, for example when it contains tool calls.
func exploreChatText(body []byte) (string, bool) {
	var reply struct {
		Error   *json.RawMessage `json:"error,omitempty"`
		Choices []struct {
			Message *struct {
				Content string `json:"content,omitempty"`
			} `json:"message"`
		} `json:"choices"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &reply); err != nil || reply.Error != nil || reply.Choices == nil {
		return "", false
	}
	for _, choice := range reply.Choices {
		if choice.Message == nil {
			return "", false
		}
	}
	if len(reply.Choices) == 0 {
		return "", true
	}
	return reply.Choices[0].Message.Content, true
}

// inferenceRecorder collects the explore response in memory. Its writes never
// wait for network capacity, but must still respect the attempt deadline.
type inferenceRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func newInferenceRecorder() *inferenceRecorder {
	return &inferenceRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func (r *inferenceRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadline = deadline
	return nil
}

func (r *inferenceRecorder) Write(body []byte) (int, error) {
	if !r.deadline.IsZero() && !time.Now().Before(r.deadline) {
		return 0, context.DeadlineExceeded
	}
	return r.ResponseRecorder.Write(body)
}
