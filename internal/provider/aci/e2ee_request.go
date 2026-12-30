package aci

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
)

// ACI encrypts specific field paths. Check the readable fields against
// an explicit schema before preserving the original values for receipts.
// The suite decides which free text fields it can encrypt.
type chatRequest struct {
	Model    string `json:"model"`
	Messages []struct {
		Role             string          `json:"role"`
		Name             string          `json:"name,omitempty"`
		ToolCallID       string          `json:"tool_call_id,omitempty"`
		Content          json.RawMessage `json:"content,omitempty"`
		Reasoning        json.RawMessage `json:"reasoning,omitempty"`
		ReasoningContent json.RawMessage `json:"reasoning_content,omitempty"`
		ToolCalls        json.RawMessage `json:"tool_calls,omitempty"`
		FunctionCall     json.RawMessage `json:"function_call,omitempty"`
		Refusal          json.RawMessage `json:"refusal,omitempty"`
		Audio            json.RawMessage `json:"audio,omitempty"`
	} `json:"messages"`
	Provider *struct {
		IDs *[]string `json:"aci_session_ids,omitempty"`
	} `json:"provider,omitempty"`
	Stream        bool `json:"stream,omitempty"`
	StreamOptions *struct {
		IncludeUsage       bool `json:"include_usage,omitempty"`
		IncludeObfuscation bool `json:"include_obfuscation,omitempty"`
	} `json:"stream_options,omitempty"`
	N                   int                `json:"n,omitempty"`
	Temperature         float64            `json:"temperature,omitempty"`
	TopP                float64            `json:"top_p,omitempty"`
	TopK                int                `json:"top_k,omitempty"`
	MinP                float64            `json:"min_p,omitempty"`
	MaxTokens           int                `json:"max_tokens,omitempty"`
	MaxCompletionTokens int                `json:"max_completion_tokens,omitempty"`
	Seed                int64              `json:"seed,omitempty"`
	FrequencyPenalty    float64            `json:"frequency_penalty,omitempty"`
	PresencePenalty     float64            `json:"presence_penalty,omitempty"`
	RepetitionPenalty   float64            `json:"repetition_penalty,omitempty"`
	LogitBias           map[string]float64 `json:"logit_bias,omitempty"`
	Logprobs            bool               `json:"logprobs,omitempty"`
	TopLogprobs         int                `json:"top_logprobs,omitempty"`
	ReasoningEffort     string             `json:"reasoning_effort,omitempty"`
	ParallelToolCalls   bool               `json:"parallel_tool_calls,omitempty"`
	Stop                json.RawMessage    `json:"stop,omitempty"`
	ToolChoice          json.RawMessage    `json:"tool_choice,omitempty"`
	FunctionCall        json.RawMessage    `json:"function_call,omitempty"`
	Prediction          json.RawMessage    `json:"prediction,omitempty"`
	Tools               json.RawMessage    `json:"tools,omitempty"`
	Functions           json.RawMessage    `json:"functions,omitempty"`
	ResponseFormat      *struct {
		Type   string          `json:"type"`
		Schema json.RawMessage `json:"json_schema,omitempty"`
	} `json:"response_format,omitempty"`
}

func validateChatRequest(body []byte, v21, pinSessions bool) error {
	var r chatRequest
	unknown, missing, err := jsonstrict.Unmarshal(body, &r)
	if err != nil || len(unknown) != 0 || len(missing) != 0 {
		return errors.New("invalid or unsupported ACI chat request field")
	}
	if hasValue(r.Prediction) {
		return unencryptableFieldError("prediction")
	}
	if hasValue(r.Tools) {
		return unencryptableFieldError("tools")
	}
	if hasValue(r.Functions) {
		return unencryptableFieldError("functions")
	}
	if r.ResponseFormat != nil && hasValue(r.ResponseFormat.Schema) {
		return unencryptableFieldError("response_format.json_schema")
	}
	if !r.validParameters(pinSessions) {
		return errors.New("unsupported ACI generation or routing parameter")
	}
	for i := range r.Messages {
		msg := &r.Messages[i]
		switch msg.Role {
		case "system", "developer", "user", "assistant", "tool", "function":
		default:
			return errors.New("unsupported ACI message role")
		}
		var field string
		switch {
		case hasValue(msg.FunctionCall):
			field = "function_call"
		case hasValue(msg.Refusal):
			field = "refusal"
		case hasValue(msg.Audio):
			field = "audio"
		case !v21 && hasValue(msg.Reasoning):
			field = "reasoning"
		case !v21 && hasValue(msg.ReasoningContent):
			field = "reasoning_content"
		case !v21 && hasValue(msg.ToolCalls):
			field = "tool_calls"
		default:
			continue
		}
		return unencryptableFieldError(fmt.Sprintf("messages.%d.%s", i, field))
	}
	return nil
}

func (r *chatRequest) validParameters(pinSessions bool) bool {
	if r.Provider != nil {
		if pinSessions {
			if r.Provider.IDs != nil {
				return false
			}
		} else {
			if r.Provider.IDs == nil || len(*r.Provider.IDs) == 0 {
				return false
			}
			for _, id := range *r.Provider.IDs {
				if !isLowerHex64(id) {
					return false
				}
			}
		}
	}
	for key := range r.LogitBias {
		if _, err := strconv.ParseUint(key, 10, 64); err != nil {
			return false
		}
	}
	switch r.ReasoningEffort {
	case "", "none", "minimal", "low", "medium", "high", "xhigh":
	default:
		return false
	}
	if r.ResponseFormat != nil && r.ResponseFormat.Type != "text" && r.ResponseFormat.Type != "json_object" {
		return false
	}
	return validStop(r.Stop) && validChoice(r.ToolChoice, true) && validChoice(r.FunctionCall, false)
}

func validStop(raw json.RawMessage) bool {
	if raw == nil || e2ee.IsJSONNull(raw) || raw[0] == '"' {
		return true
	}
	var stop []*string
	return json.Unmarshal(raw, &stop) == nil && !slices.Contains(stop, nil)
}

type functionName struct {
	Name string `json:"name"`
}

func validChoice(raw json.RawMessage, tool bool) bool {
	if raw == nil || e2ee.IsJSONNull(raw) {
		return true
	}
	if raw[0] == '"' {
		var value string
		return json.Unmarshal(raw, &value) == nil && (value == "none" || value == "auto" || tool && value == "required")
	}
	if !tool {
		var fn functionName
		unknown, missing, err := jsonstrict.Unmarshal(raw, &fn)
		return err == nil && len(unknown) == 0 && len(missing) == 0 && fn.Name != ""
	}
	var choice struct {
		Type     string       `json:"type"`
		Function functionName `json:"function"`
	}
	unknown, missing, err := jsonstrict.Unmarshal(raw, &choice)
	return err == nil && len(unknown) == 0 && len(missing) == 0 && choice.Type == "function" && choice.Function.Name != ""
}
