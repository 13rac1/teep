package e2ee

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestACIResponseAliases(t *testing.T) {
	for _, suite := range []string{"2", "2.1"} {
		t.Run(suite, func(t *testing.T) {
			g := newACIv2Gateway(t)
			session := func() *ACIv2Session {
				if suite == "2.1" {
					return vectorSessionV21(t, true)
				}
				return g.session()
			}
			for _, event := range []string{
				`{"id":"chatcmpl-9","ID":"different","choices":[]}`,
				`{"id":"chatcmpl-9","Choices":[{"delta":{"content":"clear"}}]}`,
				`{"id":"chatcmpl-9","choices":[{"Delta":{"content":"clear"}}]}`,
				`{"id":"chatcmpl-9","choices":[{"Logprobs":{"content":[]}}]}`,
				`{"id":"chatcmpl-9","choices":[{"delta":{"CONTENT":null}}]}`,
				`{"id":"chatcmpl-9","Model":"different","choices":[]}`,
			} {
				s := session()
				if s.IsV21() {
					event = string(signedV21Object(t, s, event))
				}
				input := "data: " + event + "\n\ndata: [DONE]\n\n"
				rec := httptest.NewRecorder()
				stats, err := RelayStream(t.Context(), rec, strings.NewReader(input), s, EndpointChat)
				if !errors.Is(err, ErrDecryptionFailed) || stats.Forwarded != 0 || strings.Contains(rec.Body.String(), "clear") || strings.Contains(rec.Body.String(), "different") {
					t.Errorf("ambiguous event reached client: %s", event)
				}
				if b, _, err := ReassembleNonStream(strings.NewReader(input), session(), EndpointChat); !errors.Is(err, ErrDecryptionFailed) || b != nil {
					t.Error("ambiguous event reassembled")
				}
			}
		})
	}
}

func TestACIv2UsageID(t *testing.T) {
	g := newACIv2Gateway(t)
	for _, last := range []string{`{"id":"other","choices":[]}`, `{"id":"chatcmpl-9","id":"other","choices":[]}`, `{"id":"chatcmpl-9","choices":[],"choices":[]}`} {
		s := g.session()
		input := aciv2Stream(t, g, s, false) + "data: " + last + "\n\ndata: [DONE]\n\n"
		if b, _, err := ReassembleNonStream(strings.NewReader(input), s, EndpointChat); !errors.Is(err, ErrDecryptionFailed) || b != nil {
			t.Error("ambiguous usage event changed the response")
		}
	}
}

func TestACIEventSchema(t *testing.T) {
	for _, v21 := range []bool{false, true} {
		for _, event := range []string{"{", "null", "[]", `{"choices":{}}`, `{"id":"chat","choices":[null]}`, `{"id":"chat","choices":null}`, `{"id":"chat","error":{}}`, `{"choices":[{"delta":7}]}`, `{"usage":{"completion_tokens":-2}}`, `{"usage":{"completion_tokens":"4"}}`} {
			s := newACIv2Gateway(t).session()
			if v21 {
				s = vectorSessionV21(t, true)
				if strings.HasPrefix(event, "{\"") {
					event = string(signedV21Object(t, s, event))
				}
			}
			out, err := DecryptSSEChunk(event, s, EndpointChat)
			if err == nil || errors.Is(err, ErrDecryptionFailed) || out != "" || s.DecryptedFields() != 0 {
				t.Errorf("v2.1=%v schema error classified incorrectly for %s: %v", v21, event, err)
			}
		}
	}
}

func TestACIv21AudioPath(t *testing.T) {
	s := vectorSessionV21(t, false)
	seal := responseSealerV21(t, s)
	content := seal("choices.0.message.content", "ok")
	audio := seal("choices.0.message.audio.data", "abc")
	for _, key := range []string{"Data", "DATA", "data"} {
		raw := fmt.Sprintf(`{"id":"chat","choices":[{"message":{"content":%q,"audio":{%q:%q}}}]}`, content, key, audio)
		if key != "data" {
			raw = strings.Replace(raw, audio, "clear", 1)
		}
		got, err := s.DecryptResponseObject(signedV21Object(t, s, raw), false)
		if key == "data" {
			if err != nil || !strings.Contains(string(got["choices"]), `"data":"abc"`) {
				t.Fatalf("valid audio refused: %v", err)
			}
		} else if !errors.Is(err, ErrDecryptionFailed) || got != nil || s.DecryptedFields() != 0 {
			t.Error("ambiguous audio escaped validation")
		}
	}
	for _, badAudio := range []string{
		fmt.Sprintf(`{"id":"chat","choices":[{"message":{"content":%q,"audio":{"data":%q,"transcript":"secret"}}}]}`, content, audio),
		fmt.Sprintf(`{"id":"chat","choices":[{"message":{"content":%q,"audio":{"transcript":"secret"}}}]}`, content),
		fmt.Sprintf(`{"id":"chat","choices":[{"message":{"content":%q,"audio":{"id":"a1","data":%q}}}]}`, content, audio),
	} {
		s := vectorSessionV21(t, false)
		got, err := s.DecryptResponseObject(signedV21Object(t, s, badAudio), false)
		if !errors.Is(err, ErrDecryptionFailed) || got != nil || s.DecryptedFields() != 0 {
			t.Errorf("unknown or plaintext audio member escaped validation: %s (err=%v)", badAudio, err)
		}
	}
}

func TestACIMACAndEncryptionPriorityOverMetadataErrors(t *testing.T) {
	t.Run("v2.1 invalid MAC beats unsafe integer value error", func(t *testing.T) {
		s := vectorSessionV21(t, true)
		raw := `{"id":"chat","created":9007199254740992,"choices":[],"e2ee_mac":"` + strings.Repeat("0", 64) + `"}`
		_, err := DecryptSSEChunk(raw, s, EndpointChat)
		if !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("expected ErrDecryptionFailed when MAC is invalid alongside unsafe integer, got %v", err)
		}
	})

	t.Run("v2.1 invalid MAC beats unpaired surrogate error", func(t *testing.T) {
		s := vectorSessionV21(t, true)
		raw := `{"id":"chat","model":"\uD800","choices":[],"e2ee_mac":"` + strings.Repeat("0", 64) + `"}`
		_, err := DecryptSSEChunk(raw, s, EndpointChat)
		if !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("expected ErrDecryptionFailed when MAC is invalid alongside unpaired surrogate, got %v", err)
		}
	})

	t.Run("v2.1 valid MAC with unsafe integer does not mask plaintext content", func(t *testing.T) {
		for _, stream := range []bool{true, false} {
			s := vectorSessionV21(t, stream)
			var raw string
			if stream {
				raw = string(signedV21Object(t, s, `{"id":"chat","created":9007199254740992,"choices":[{"index":0,"delta":{"content":"PLAINTEXT"}}]}`))
				_, err := DecryptSSEChunk(raw, s, EndpointChat)
				if !errors.Is(err, ErrDecryptionFailed) {
					t.Fatalf("stream: unsafe integer masked plaintext content: err=%v", err)
				}
			} else {
				raw = string(signedV21Object(t, s, `{"id":"chat","created":9007199254740992,"choices":[{"index":0,"message":{"content":"PLAINTEXT"}}]}`))
				_, err := s.DecryptResponseObject([]byte(raw), false)
				if !errors.Is(err, ErrDecryptionFailed) {
					t.Fatalf("buffered: unsafe integer masked plaintext content: err=%v", err)
				}
			}
		}
	})

	for _, v21 := range []bool{false, true} {
		name := "v2"
		if v21 {
			name = "v2.1"
		}
		t.Run(name+" non-string id does not mask plaintext content", func(t *testing.T) {
			s := newACIv2Gateway(t).session()
			event := `{"id":123,"choices":[{"index":0,"delta":{"content":"PLAINTEXT"}}]}`
			if v21 {
				s = vectorSessionV21(t, true)
				event = string(signedV21Object(t, s, event))
			}
			_, err := DecryptSSEChunk(event, s, EndpointChat)
			if !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("non-string id masked plaintext content: err=%v", err)
			}
		})
		t.Run(name+" non-string id after valid chunk fails as changed response id", func(t *testing.T) {
			g := newACIv2Gateway(t)
			s := g.session()
			var first, second string
			if v21 {
				s = vectorSessionV21(t, true)
				seal := responseSealerV21(t, s)
				first = string(signedV21Object(t, s, fmt.Sprintf(`{"id":"chat","choices":[{"index":0,"delta":{"content":%q}}]}`, seal("choices.0.delta.content", "ok"))))
				second = string(signedV21Object(t, s, `{"id":123,"choices":[]}`))
			} else {
				ct := g.encryptResponse(s, "chat", "choices.0.delta.content", "ok")
				first = fmt.Sprintf(`{"id":"chat","choices":[{"index":0,"delta":{"content":%q}}]}`, ct)
				second = `{"id":123,"choices":[]}`
			}
			if _, err := DecryptSSEChunk(first, s, EndpointChat); err != nil {
				t.Fatalf("first chunk: %v", err)
			}
			if _, err := DecryptSSEChunk(second, s, EndpointChat); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("non-string id after established id got %v, want ErrDecryptionFailed", err)
			}
		})
	}
}

func TestACICheckedUsage(t *testing.T) {
	for _, tc := range []struct {
		name, usage  string
		badMAC, fail bool
		want         int
	}{
		{"good", `"completion_tokens":7`, false, false, 7},
		{"explicit zero", `"completion_tokens":0`, false, false, 0},
		{"absent", `"other":2`, false, false, 4},
		{"alias", `"completion_tokens":1,"Completion_Tokens":8`, false, true, 4},
		{"bad MAC", `"completion_tokens":9`, true, true, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := vectorSessionV21(t, true)
			first := signedV21Object(t, s, `{"id":"chat","choices":[],"usage":{"completion_tokens":4}}`)
			last := string(signedV21Object(t, s, `{"id":"chat","choices":[],"usage":{`+tc.usage+`}}`))
			if tc.badMAC {
				last = strings.Replace(last, "tokens\":9", "tokens\":8", 1)
			}
			input := "data: " + string(first) + "\n\ndata: " + last + "\n\ndata: [DONE]\n\n"
			for _, stream := range []bool{false, true} {
				var stats StreamStats
				var err error
				if stream {
					stats, err = RelayStream(t.Context(), httptest.NewRecorder(), strings.NewReader(input), vectorSessionV21(t, true), EndpointChat)
				} else {
					_, stats, err = ReassembleNonStream(strings.NewReader(input), vectorSessionV21(t, true), EndpointChat)
				}
				if (err != nil) != tc.fail || stats.EffectiveTokens() != tc.want || tc.fail && stats.Chunks != 1 {
					t.Errorf("stream=%v stats=%+v err=%v", stream, stats, err)
				}
			}
		})
	}
}

func TestACIv2RejectedChunkState(t *testing.T) {
	g := newACIv2Gateway(t)
	s := g.session()
	ct := g.encryptResponse(s, "a", "choices.0.delta.content", "ok")
	event := fmt.Sprintf(`{"id":"a","choices":[{"delta":{"content":%q,"reasoning":"plain"}}]}`, ct)
	if _, err := DecryptSSEChunk(event, s, EndpointChat); !errors.Is(err, ErrDecryptionFailed) || s.responseID != nil || s.DecryptedFields() != 0 {
		t.Error("rejected chunk committed response state")
	}
}

func TestACIv21ToolSchemaAndSize(t *testing.T) {
	for _, tc := range []struct {
		name, calls string
		used        int
	}{
		{"wrong container", "7", 0},
		{"wrong entry", "[7]", 0},
		{"null entry", "[null]", 0},
		{"size", `[{"id":"a"}]`, MaxNonStreamResponseBytes - 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := vectorSessionV21(t, true)
			content := responseSealerV21(t, s)("choices.0.delta.content", "ok")
			raw := fmt.Sprintf(`{"id":"chat","choices":[{"delta":{"content":%q,"tool_calls":%s}}]}`, content, tc.calls)
			event := signedV21Object(t, s, raw)
			input := "data: " + string(event) + "\n\ndata: [DONE]\n\n"
			for _, stream := range []bool{true, false} {
				session := vectorSessionV21(t, true)
				session.v21.toolBytes = tc.used
				var err error
				var stats StreamStats
				if stream {
					rec := httptest.NewRecorder()
					stats, err = RelayStream(t.Context(), rec, strings.NewReader(input), session, EndpointChat)
					if strings.Contains(rec.Body.String(), "choices") {
						t.Error("invalid event reached stream")
					}
				} else {
					var data []byte
					data, stats, err = ReassembleNonStream(strings.NewReader(input), session, EndpointChat)
					if data != nil {
						t.Error("invalid event reached buffered response")
					}
				}
				if err == nil || errors.Is(err, ErrDecryptionFailed) || stats.Chunks != 0 || session.DecryptedFields() != 0 || session.v21.toolBytes != tc.used || session.responseID != nil {
					t.Errorf("stream=%v: invalid rejection or state: %v", stream, err)
				}
			}
		})
	}
}

func TestACIv21MixedFailures(t *testing.T) {
	for _, tc := range []struct{ name, fields string }{
		{"siblings", `"content":"clear","tool_calls":7`},
		{"later arguments", `"tool_calls":[7,{"function":{"arguments":"clear"}}]`},
		{"earlier arguments", `"tool_calls":[{"function":{"arguments":"clear"}},null]`},
		{"duplicate after empty", `"tool_calls":[{"index":0},{"index":0,"id":"a"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, stream := range []bool{true, false} {
				part := "message"
				if stream {
					part = "delta"
				}
				s := vectorSessionV21(t, stream)
				raw := fmt.Sprintf(`{"id":"chat","choices":[{%q:{%s}}]}`, part, tc.fields)
				event := signedV21Object(t, s, raw)
				// Repeat the same authenticated object across map iteration orders.
				for range 64 {
					full, err := s.DecryptResponseObject(event, stream)
					if !errors.Is(err, ErrDecryptionFailed) || full != nil || s.DecryptedFields() != 0 || s.responseID != nil || s.v21.choiceIndex != nil || len(s.v21.tools) != 0 {
						t.Fatalf("stream=%v: mixed failure changed classification or state: %v", stream, err)
					}
				}
			}
		})
	}
}

func TestACIMetadataFailurePriority(t *testing.T) {
	for _, tc := range []struct {
		name, count   string
		badMAC, clear bool
	}{
		{"bad MAC and type", `"4"`, true, false},
		{"negative and clear", "-2", false, true},
		{"type and clear", `"4"`, false, true},
		{"negative only", "-2", false, false},
		{"type only", `"4"`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, v21 := range []bool{true, false} {
				if tc.badMAC && !v21 {
					continue
				}
				for _, stream := range []bool{true, false} {
					g := newACIv2Gateway(t)
					s := g.session()
					const path = "choices.0.delta.content"
					content := g.encryptResponse(s, "chat", path, "secret")
					tool := ""
					if v21 {
						s = vectorSessionV21(t, true)
						content = responseSealerV21(t, s)(path, "secret")
						tool = `,"tool_calls":[{"id":"a"}]`
					}
					if tc.clear {
						content = "clear"
					}
					raw := fmt.Sprintf(`{"id":"chat","choices":[{"delta":{"content":%q%s}}],"usage":{"completion_tokens":%s}}`, content, tool, tc.count)
					if v21 {
						raw = string(signedV21Object(t, s, raw))
						if tc.badMAC {
							raw = strings.Replace(raw, `"4"`, `"5"`, 1)
						}
					}
					in := strings.NewReader("data: " + raw + "\n\ndata: [DONE]\n\n")
					var err error
					if stream {
						rec := httptest.NewRecorder()
						_, err = RelayStream(t.Context(), rec, in, s, EndpointChat)
						if strings.Contains(rec.Body.String(), "choices") {
							t.Fatal("rejected event reached stream")
						}
					} else {
						var out []byte
						out, _, err = ReassembleNonStream(in, s, EndpointChat)
						if out != nil {
							t.Fatal("rejected event reached buffered response")
						}
					}
					if err == nil || errors.Is(err, ErrDecryptionFailed) != (tc.clear || tc.badMAC) || s.responseID != nil || s.DecryptedFields() != 0 || v21 && (s.v21.choiceIndex != nil || len(s.v21.tools) != 0 || s.v21.toolBytes != 0) {
						t.Errorf("v21=%v stream=%v: wrong failure or state: %v", v21, stream, err)
					}
				}
			}
		})
	}
}

func TestACIv21IndependentToolFields(t *testing.T) {
	for _, stream := range []bool{false, true} {
		part := "message"
		if stream {
			part = "delta"
		}
		s := vectorSessionV21(t, stream)
		seal := responseSealerV21(t, s)
		for _, tc := range []struct{ metadata, name string }{
			{`"id":7,"type":"function"`, `"run"`},
			{`"id":"call","type":"function"`, `7`},
			{`"id":"call","type":7`, `"run"`},
		} {
			for _, plaintext := range []bool{true, false} {
				args := seal("choices.0."+part+".tool_calls.0.function.arguments", "{}")
				if plaintext {
					args = "plaintext"
				}
				raw := fmt.Sprintf(`{"id":"chat","choices":[{%q:{"tool_calls":[{%s,"function":{"name":%s,"arguments":%q}}]}}]}`, part, tc.metadata, tc.name, args)
				out, err := s.DecryptResponseObject(signedV21Object(t, s, raw), stream)
				if out != nil || err == nil || errors.Is(err, ErrDecryptionFailed) != plaintext || s.responseID != nil || s.decrypted != 0 || len(s.v21.tools) > 0 {
					t.Errorf("stream=%v plaintext=%v: incorrect failure or published state: %v", stream, plaintext, err)
				}
			}
		}
	}
}

func TestACIv21ConflictingEnvelope(t *testing.T) {
	s := vectorSessionV21(t, true)
	for _, raw := range []string{
		`{"id":"chat","choices":[{},7]}`,
		`{"id":"chat","error":{},"choices":[{"delta":{"content":"plaintext"}}]}`,
	} {
		if out, err := s.DecryptResponseObject(signedV21Object(t, s, raw), true); out != nil || !errors.Is(err, ErrDecryptionFailed) || s.responseID != nil {
			t.Errorf("conflicting envelope: %v", err)
		}
	}
}

func TestACIv2SingleChoiceAcrossEvents(t *testing.T) {
	g := newACIv2Gateway(t)
	for _, tc := range []struct{ name, last string }{
		{"other index", `{"id":"r","choices":[{"index":1,"delta":{"content":"CIPHER"}}]}`},
		{"finish", `{"id":"r","choices":[{"index":1,"finish_reason":"stop"}]}`},
		{"bad last", `{"id":"r","choices":[{"delta":{"content":"clear"}},7]}`},
		{"bad first", `{"id":"r","choices":[7,{"delta":{"content":"clear"}}]}`},
		{"bad id", `{"id":7,"choices":[{},7]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []string{"stream", "buffer", "probe"} {
				s := g.session()
				first := fmt.Sprintf(`{"id":"r","choices":[{"delta":{"content":%q}}]}`, g.encryptResponse(s, "r", "choices.0.delta.content", "first"))
				last := strings.Replace(tc.last, "CIPHER", g.encryptResponse(s, "r", "choices.1.delta.content", "second"), 1)
				input := strings.NewReader("data: " + first + "\n\ndata: " + last + "\n\ndata: [DONE]\n\n")
				var err error
				switch mode {
				case "stream":
					rec := httptest.NewRecorder()
					_, err = RelayStream(t.Context(), rec, input, s, EndpointChat)
					if out := rec.Body.String(); !strings.Contains(out, "first") || strings.Contains(out, "second") || strings.Contains(out, "clear") {
						t.Error("incorrect event delivery")
					}
				case "buffer":
					var out []byte
					out, _, err = ReassembleNonStream(input, s, EndpointChat)
					if out != nil {
						t.Error("released failed response")
					}
				case "probe":
					if _, err = DecryptSSEChunk(first, s, EndpointChat); err != nil {
						t.Fatal(err)
					}
					_, err = DecryptSSEChunk(last, s, EndpointChat)
				}
				if !errors.Is(err, ErrDecryptionFailed) || s.DecryptedFields() != 1 {
					t.Errorf("%s accepted or misclassified second event: %v", mode, err)
				}
			}
		})
	}
}

func TestACIChoiceSchemaAndResponseID(t *testing.T) {
	for _, v21 := range []bool{false, true} {
		s := newACIv2Gateway(t).session()
		if v21 {
			s = vectorSessionV21(t, true)
		}
		check := func(raw string) error {
			if v21 {
				raw = string(signedV21Object(t, s, raw))
			}
			_, err := DecryptSSEChunk(raw, s, EndpointChat)
			return err
		}
		if err := check(`{"id":"r","choices":[{}]}`); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			raw    string
			crypto bool
		}{
			{`{"id":"r","choices":[7]}`, false},
			{`{"id":"other","choices":[7]}`, true},
			{`{"id":"r","choices":[7],"data":[{}]}`, v21},
			{`{"choices":[7]}`, v21},
			{`{"usage":{"completion_tokens":-2},"choices":[]}`, v21},
		} {
			if err := check(tc.raw); err == nil || errors.Is(err, ErrDecryptionFailed) != tc.crypto || s.responseID == nil || *s.responseID != "r" {
				t.Errorf("v2.1=%t misclassified %s: %v", v21, tc.raw, err)
			}
		}
	}
}
