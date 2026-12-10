package aci

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestParseSessionNamesTheRefusal checks that ParseSession refuses each
// malformed record and that the error names the cause.
func TestParseSessionNamesTheRefusal(t *testing.T) {
	valid, validID := withID(t, smallSession(t))
	if _, err := ParseSession(valid, validID); err != nil {
		t.Fatalf("valid session: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(v map[string]any)
		want   string
	}{
		{"endpoint is empty", func(v map[string]any) { v["endpoint"] = "" }, "endpoint is empty"},
		{"api_version is aci/2", func(v map[string]any) { v["api_version"] = "aci/2" }, `api_version is "aci/2"`},
		{"upstream_name is empty", func(v map[string]any) { v["upstream_name"] = "" }, "upstream_name and verifier_id must not be empty"},
		{"verifier_id is empty", func(v map[string]any) { v["verifier_id"] = "" }, "upstream_name and verifier_id must not be empty"},
		{"period is empty", func(v map[string]any) { v["expires_at"] = v["established_at"] }, "do not form a period"},
		{"established_at is zero", func(v map[string]any) { v["established_at"] = int64(0) }, "do not form a period"},
		{"identity is null", func(v map[string]any) { v["identity"] = nil }, "identity: expected an object"},
		{"identity is a list", func(v map[string]any) { v["identity"] = []any{} }, "identity"},
		{"channel_binding is empty", func(v map[string]any) { v["channel_binding"] = []any{} }, "channel_binding: expected 1 to 16 entries"},
		{"channel_binding has 17 entries", func(v map[string]any) {
			b := v["channel_binding"].([]any)[0]
			list := make([]any, 17)
			for i := range list {
				list[i] = b
			}
			v["channel_binding"] = list
		}, "channel_binding: expected 1 to 16 entries"},
		{"binding type is dns_name", func(v map[string]any) {
			v["channel_binding"] = []any{map[string]any{"type": "dns_name", "origin": "https://a.example"}}
		}, `type "dns_name" is not a channel binding`},
		{"TLS origin is http", func(v map[string]any) {
			v["channel_binding"].([]any)[0].(map[string]any)["origin"] = "http://a.example"
		}, "tls_spki_sha256 needs an https origin and a 64-hex spki_sha256"},
		{"E2EE provider is empty", func(v map[string]any) {
			v["channel_binding"] = []any{map[string]any{"type": BindingE2EEPublicKey, "provider": "", "algorithm": "a", "public_key_sha256": strings.Repeat("ab", 32)}}
		}, "e2ee_public_key_sha256 needs a provider, an algorithm and a 64-hex public_key_sha256"},
		{"E2EE key hash is short", func(v map[string]any) {
			v["channel_binding"] = []any{map[string]any{"type": BindingE2EEPublicKey, "provider": "p", "algorithm": "a", "public_key_sha256": "ab"}}
		}, "e2ee_public_key_sha256 needs a provider"},
		{"TLS binding has an E2EE member", func(v map[string]any) {
			v["channel_binding"].([]any)[0].(map[string]any)["provider"] = "chutes"
		}, "provider is not a member of tls_spki_sha256"},
		{"claim status is probably", func(v map[string]any) {
			claims(v)["tee_attested"] = map[string]any{"status": "probably", "source": "provider_asserted", "reason": "x"}
		}, `claims.tee_attested: status "probably"`},
		{"claim source is rumor", func(v map[string]any) {
			claims(v)["tee_attested"] = map[string]any{"status": "asserted", "source": "rumor", "reason": "x"}
		}, `claims.tee_attested: source "rumor"`},
		{"unknown claim has a source", func(v map[string]any) {
			claims(v)["model_weights_provenance"] = map[string]any{"status": "unknown", "source": "hardware_proven", "reason": "x"}
		}, "a claim with status unknown has no source and no reason"},
		{"claims.extra is null", func(v map[string]any) { claims(v)["extra"] = nil }, "claims.extra: expected an object"},
		{"evidence digest is not sha256", func(v map[string]any) {
			v["evidence"].(map[string]any)["digest"] = "md5:00"
		}, "evidence.digest is not sha256"},
		{"evidence data differs from the digest", func(v map[string]any) {
			v["evidence"].(map[string]any)["data"] = "data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte("{}"))
		}, "evidence.data does not hash to evidence.digest"},
		{"evidence data is not a data URI", func(v map[string]any) { v["evidence"].(map[string]any)["data"] = "http://x" }, "evidence.data: not a data URI"},
		{"session_id is present", func(v map[string]any) { v["session_id"] = strings.Repeat("a", 64) }, "a full record has no session_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := smallSession(t)
			tc.change(value)
			s, err := ParseSession(withID(t, value))
			if err == nil || !strings.Contains(err.Error(), tc.want) || s != nil {
				t.Fatalf("session = %v, err = %v; want error containing %q", s, err, tc.want)
			}
		})
	}
}

// TestParseSessionRefusesBadBodyOrID checks the refusals that do not depend
// on one member.
func TestParseSessionRefusesBadBodyOrID(t *testing.T) {
	body, id := withID(t, smallSession(t))
	for _, tc := range []struct {
		name string
		body []byte
		id   string
		want string
	}{
		{"record is too large", []byte(strings.Repeat(" ", MaxSessionBytes+1)), id, "session record exceeds"},
		{"id is not hex", body, strings.Repeat("g", 64), "session id is not 64 lowercase hex characters"},
		{"record is not JSON", []byte("{"), id, "session record:"},
		{"record is a list", []byte("[]"), id, "session record: expected an object"},
		{"record has a float", []byte(`{"a":1.5}`), id, "is not an integer"},
		{"record hashes to another id", body, strings.Repeat("0", 64), "not to the cited id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ParseSession(tc.body, tc.id)
			if err == nil || !strings.Contains(err.Error(), tc.want) || s != nil {
				t.Fatalf("session = %v, err = %v; want error containing %q", s, err, tc.want)
			}
		})
	}
}

// TestParseSessionListNamesTheRefusal checks that ParseSessionList refuses
// each malformed list and that the error names the cause.
func TestParseSessionListNamesTheRefusal(t *testing.T) {
	load := func(t *testing.T) map[string]any {
		t.Helper()
		var list map[string]any
		if err := json.Unmarshal(readTestdata(t, "session_list.json"), &list); err != nil {
			t.Fatal(err)
		}
		return list
	}
	first := func(list map[string]any) map[string]any { return list["sessions"].([]any)[0].(map[string]any) }
	for _, tc := range []struct {
		name   string
		change func(list map[string]any)
		want   string
	}{
		{"api_version is aci/2", func(l map[string]any) { l["api_version"] = "aci/2" }, `session list api_version is "aci/2"`},
		{"sessions is null", func(l map[string]any) { l["sessions"] = nil }, "expected a list of at most 256 sessions"},
		{"sessions has 257 entries", func(l map[string]any) {
			e := first(l)
			list := make([]any, 257)
			for i := range list {
				list[i] = e
			}
			l["sessions"] = list
		}, "expected a list of at most 256 sessions"},
		{"entry has no session_id", func(l map[string]any) { delete(first(l), "session_id") }, "session list entry 0"},
		{"session_id is uppercase", func(l map[string]any) {
			first(l)["session_id"] = strings.ToUpper(first(l)["session_id"].(string))
		}, "session_id is not 64 lowercase hex characters"},
		{"entry carries evidence data", func(l map[string]any) {
			first(l)["evidence"].(map[string]any)["data"] = "data:application/json;base64,e30="
		}, "a list entry has no evidence.data"},
		{"entry is listed twice", func(l map[string]any) { l["sessions"] = append(l["sessions"].([]any), first(l)) }, "lists session"},
		{"entry is a number", func(l map[string]any) { l["sessions"] = []any{5} }, "session list:"},
		{"entry has a bad period", func(l map[string]any) { first(l)["expires_at"] = first(l)["established_at"] }, "do not form a period"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := load(t)
			tc.change(list)
			body, err := json.Marshal(list)
			if err != nil {
				t.Fatal(err)
			}
			sessions, unknown, err := ParseSessionList(body)
			if err == nil || !strings.Contains(err.Error(), tc.want) || sessions != nil || unknown != nil {
				t.Fatalf("sessions = %d, err = %v; want error containing %q", len(sessions), err, tc.want)
			}
		})
	}
	t.Run("entry has a float", func(t *testing.T) {
		list := load(t)
		first(list)["established_at"] = 1.5
		body, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		sessions, unknown, err := ParseSessionList(body)
		var typeErr *json.UnmarshalTypeError
		if !errors.As(err, &typeErr) || !strings.Contains(err.Error(), "session list:") || sessions != nil || unknown != nil {
			t.Fatalf("sessions = %d, err = %v; want a *json.UnmarshalTypeError from the list", len(sessions), err)
		}
	})
	t.Run("list is too large", func(t *testing.T) {
		if _, _, err := ParseSessionList([]byte(strings.Repeat(" ", MaxSessionListBytes+1))); err == nil || !strings.Contains(err.Error(), "session list exceeds") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("list is not JSON", func(t *testing.T) {
		if _, _, err := ParseSessionList([]byte("{")); err == nil || !strings.Contains(err.Error(), "session list:") {
			t.Fatalf("err = %v", err)
		}
	})
}

// TestDecodeDataURIRefusesMalformedURIs checks each refusal of the data URI
// decoder, and that a valid URI returns its media type, parameters and data.
func TestDecodeDataURIRefusesMalformedURIs(t *testing.T) {
	for _, tc := range []struct{ name, uri, want string }{
		{"no data scheme", "http://x", "not a data URI"},
		{"no comma", "data:application/json;base64", "data URI has no data"},
		{"not base64", "data:application/json,{}", "data URI is not base64"},
		{"bad media type", "data:;base64,e30=", "data URI media type"},
		{"bad base64", "data:application/json;base64,e30", "data URI base64"},
		{"base64 with trailing bits", "data:application/json;base64,e31=", "data URI base64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := decodeDataURI(tc.uri)
			if err == nil || !strings.Contains(err.Error(), tc.want) || e != nil {
				t.Fatalf("evidence = %v, err = %v; want error containing %q", e, err, tc.want)
			}
		})
	}
	e, err := decodeDataURI("data:multipart/mixed; boundary=b;base64," + base64.StdEncoding.EncodeToString([]byte("xyz")))
	if err != nil || e.MediaType != "multipart/mixed" || e.Params["boundary"] != "b" || string(e.Data) != "xyz" {
		t.Fatalf("valid URI: %+v, %v", e, err)
	}
}

// TestEvidencePartsNamesTheRefusal checks the error of each malformed
// evidence bundle.
func TestEvidencePartsNamesTheRefusal(t *testing.T) {
	digestOf := func(body string) string {
		sum := sha256.Sum256([]byte(body))
		return "sha-256=" + base64.StdEncoding.EncodeToString(sum[:])
	}
	part := func(headers, body string) string {
		return "--b\r\n" + headers + "\r\n\r\n" + body + "\r\n"
	}
	std := func(id, digest string) string {
		return "Content-Type: application/json\r\nContent-ID: " + id + "\r\nDigest: " + digest
	}
	for _, tc := range []struct{ name, bundle, want string }{
		{"no Content-Type", part("Content-ID: <a>\r\nDigest: "+digestOf("{}"), "{}") + "--b--\r\n", "lacks Content-Type or Content-ID"},
		{"duplicate Content-ID", part(std("<a>", digestOf("{}")), "{}") + part(std("<a>", digestOf("{}")), "{}") + "--b--\r\n", "Content-ID <a> twice"},
		{"no Digest header", part("Content-Type: application/json\r\nContent-ID: <a>", "{}") + "--b--\r\n", "expected one Digest header"},
		{"two Digest headers", part(std("<a>", digestOf("{}"))+"\r\nDigest: "+digestOf("{}"), "{}") + "--b--\r\n", "expected one Digest header"},
		{"digest is not sha-256", part(std("<a>", "md5=mZFLkyvTelC5g8XnyQrpOw=="), "{}") + "--b--\r\n", "is not sha-256"},
		{"digest is not base64", part(std("<a>", "sha-256=***"), "{}") + "--b--\r\n", "digest header:"},
		{"body differs from the digest", part(std("<a>", digestOf("[]")), "{}") + "--b--\r\n", "body does not match its Digest"},
		{"no parts", "--b--\r\n", "evidence bundle has no parts"},
		{"part is cut off", "--b\r\nContent-Type: x", "evidence bundle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &SessionEvidence{MediaType: "multipart/mixed", Params: map[string]string{"boundary": "b"}, Data: []byte(tc.bundle)}
			parts, err := e.Parts()
			if err == nil || !strings.Contains(err.Error(), tc.want) || parts != nil {
				t.Fatalf("parts = %v, err = %v; want error containing %q", parts, err, tc.want)
			}
		})
	}
	for name, e := range map[string]*SessionEvidence{
		"JSON evidence":            {MediaType: "application/json"},
		"multipart without bounds": {MediaType: "multipart/mixed", Params: map[string]string{}},
	} {
		if parts, err := e.Parts(); err == nil || !strings.Contains(err.Error(), "not a multipart/mixed bundle") || parts != nil {
			t.Errorf("%s: parts = %v, err = %v", name, parts, err)
		}
	}
	// A bundle of more parts than the limit fails instead of growing.
	var many strings.Builder
	for i := range maxEvidenceParts + 1 {
		many.WriteString(part(std("<"+string(rune('a'+i%26))+strings.Repeat("x", i)+">", digestOf("{}")), "{}"))
	}
	many.WriteString("--b--\r\n")
	e := &SessionEvidence{MediaType: "multipart/mixed", Params: map[string]string{"boundary": "b"}, Data: []byte(many.String())}
	if parts, err := e.Parts(); err == nil || !strings.Contains(err.Error(), "more than 64 parts") || parts != nil {
		t.Errorf("many parts: parts = %d, err = %v", len(parts), err)
	}
}

// TestRebuildSessionRefusesWrongInputs checks that RebuildSession refuses
// two list entries, two full records, and entries of another evidence digest.
func TestRebuildSessionRefusesWrongInputs(t *testing.T) {
	entries, _, err := ParseSessionList(readTestdata(t, "session_list.json"))
	if err != nil {
		t.Fatal(err)
	}
	full, err := ParseSession(readTestdata(t, "session_phala_direct.json"), phalaDirectSessionID)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := RebuildSession(entries[0], entries[1]); err == nil || !strings.Contains(err.Error(), "rebuild needs a list entry and a full record") || s != nil {
		t.Errorf("two entries: session = %v, err = %v", s, err)
	}
	if s, err := RebuildSession(full, full); err == nil || !strings.Contains(err.Error(), "rebuild needs a list entry and a full record") || s != nil {
		t.Errorf("two full records: session = %v, err = %v", s, err)
	}
	for _, entry := range entries {
		if entry.EvidenceDigest == full.EvidenceDigest {
			continue
		}
		if s, err := RebuildSession(entry, full); err == nil || !strings.Contains(err.Error(), "another evidence digest") || s != nil {
			t.Errorf("entry %s: session = %v, err = %v", entry.ID, s, err)
		}
		return
	}
	t.Fatal("the list has no entry of another evidence digest")
}
