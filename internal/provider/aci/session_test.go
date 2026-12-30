package aci

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// Session ids of the live capture of 2026-12-10 from tee.redpill.ai for
// qwen/qwen3.8-27b. The Chutes session shares its evidence bundle with five
// other sessions of the list.
const (
	phalaDirectSessionID = "0c95acc681f05e81bbae70c7ba8665324fec983ca38135dbbcf26ee813f9a8a5"
	chutesSessionID      = "0c9987d33a95d5c4d5787984518c65e20dcc48605417b6227cc5f48c35ac3ff6"
	chutesBundleDigest   = "sha256:e246b88f91cbf42321fa4436718c1df29b5f75f6dd2dde938d880c7c5f5075f7"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestParseSessionFixtures(t *testing.T) {
	direct, err := ParseSession(readTestdata(t, "session_phala_direct.json"), phalaDirectSessionID)
	if err != nil {
		t.Fatalf("phala-direct session: %v", err)
	}
	if direct.VerifierID != "private-ai-verifier/phala-direct/v1" || direct.Endpoint != "https://qwen3-8-27b.use1-fast.phala.com" || direct.Identity == nil {
		t.Errorf("phala-direct session: verifier %q endpoint %q identity %v", direct.VerifierID, direct.Endpoint, direct.Identity != nil)
	}
	if b := direct.ChannelBindings; len(b) != 1 || b[0].Type != BindingTLSSPKI || b[0].SPKISHA256 != "ee8b99cc409f3599884974cb3a4d703388a09bfd93408b33bc8bffc658a8680d" {
		t.Errorf("phala-direct channel binding = %+v", b)
	}
	if direct.Evidence.MediaType != "application/json" || direct.Claims["tee_attested"].Source != "hardware_proven" {
		t.Errorf("phala-direct evidence %s, tee_attested %+v", direct.Evidence.MediaType, direct.Claims["tee_attested"])
	}

	chutes, err := ParseSession(readTestdata(t, "session_chutes.json"), chutesSessionID)
	if err != nil {
		t.Fatalf("Chutes session: %v", err)
	}
	if chutes.Identity != nil || chutes.EvidenceDigest != chutesBundleDigest {
		t.Errorf("Chutes session: identity %v digest %s", chutes.Identity, chutes.EvidenceDigest)
	}
	if b := chutes.ChannelBindings; len(b) != 1 || b[0].Type != BindingE2EEPublicKey || b[0].KeyID != "f827f025-a596-4807-b129-4e6c656f7c18" || b[0].Algorithm != "chutes-ml-kem-768" {
		t.Errorf("Chutes channel binding = %+v", b)
	}
	parts, err := chutes.Evidence.Parts()
	if err != nil {
		t.Fatalf("Chutes evidence parts: %v", err)
	}
	ids := make([]string, 0, len(parts))
	for _, p := range parts {
		ids = append(ids, p.ContentID)
	}
	want := "<chutes.measurements> <chutes.attestation_evidence> <chutes.e2ee_instances.0> <chutes.e2ee_instances.1> <chutes.e2ee_instances.2>"
	if strings.Join(ids, " ") != want {
		t.Errorf("parts %q, want %q", ids, want)
	}
}

// The cited id must be the hash of the record: another id, or the id in
// another form, fails.
func TestParseSessionChecksID(t *testing.T) {
	body := readTestdata(t, "session_phala_direct.json")
	for _, id := range []string{chutesSessionID, strings.ToUpper(phalaDirectSessionID), phalaDirectSessionID[:63], ""} {
		if _, err := ParseSession(body, id); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

func TestParseSessionList(t *testing.T) {
	sessions, _, err := ParseSessionList(readTestdata(t, "session_list.json"))
	if err != nil {
		t.Fatal(err)
	}
	direct, chutes, sameBundle := 0, 0, 0
	for _, s := range sessions {
		if s.Evidence != nil {
			t.Errorf("list entry %s has evidence data", s.ID)
		}
		switch s.VerifierID {
		case "private-ai-verifier/phala-direct/v1":
			direct++
		case "private-ai-verifier/chutes/v1":
			chutes++
		}
		if s.EvidenceDigest == chutesBundleDigest {
			sameBundle++
		}
	}
	if len(sessions) != 10 || direct != 1 || chutes != 9 || sameBundle != 6 {
		t.Errorf("sessions=%d phala-direct=%d chutes=%d bundle=%d, want 10, 1, 9, 6", len(sessions), direct, chutes, sameBundle)
	}
}

// One full record confirms every list entry of its evidence bundle: the
// rebuilt records hash to their ids. An entry of another bundle fails.
func TestRebuildSession(t *testing.T) {
	sessions, _, err := ParseSessionList(readTestdata(t, "session_list.json"))
	if err != nil {
		t.Fatal(err)
	}
	full, err := ParseSession(readTestdata(t, "session_chutes.json"), chutesSessionID)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt := 0
	for _, entry := range sessions {
		got, err := RebuildSession(entry, full)
		if entry.EvidenceDigest != chutesBundleDigest {
			if err == nil {
				t.Errorf("entry %s of another bundle was rebuilt", entry.ID)
			}
			continue
		}
		if err != nil {
			t.Errorf("rebuild %s: %v", entry.ID, err)
			continue
		}
		if got.ID != entry.ID || got.Evidence == nil || got.ChannelBindings[0].KeyID == "" {
			t.Errorf("rebuilt %s: id %s", entry.ID, got.ID)
		}
		rebuilt++
	}
	if rebuilt != 6 {
		t.Errorf("rebuilt %d sessions, want 6", rebuilt)
	}
	if _, err := RebuildSession(full, full); err == nil {
		t.Error("a full record was rebuilt as a list entry")
	}
}

// smallSession returns the phala-direct record with a small JSON evidence,
// as a canonical value that a test changes before it computes the id.
func smallSession(t *testing.T) map[string]any {
	t.Helper()
	value, err := sessionValue(readTestdata(t, "session_phala_direct.json"))
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"evidence":"small"}`)
	sum := sha256.Sum256(data)
	value["evidence"] = map[string]any{
		"digest": "sha256:" + hex.EncodeToString(sum[:]),
		"data":   "data:application/json;base64," + base64.StdEncoding.EncodeToString(data),
	}
	return value
}

// withID returns the record bytes and their session id.
func withID(t *testing.T, value map[string]any) (body []byte, id string) {
	t.Helper()
	body, err := canonicalize(value)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:])
}

func claims(v map[string]any) map[string]any { return v["claims"].(map[string]any) }

func TestParseSessionRejectsMalformedRecords(t *testing.T) {
	if _, err := ParseSession(withID(t, smallSession(t))); err != nil {
		t.Fatalf("small session: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"no endpoint", func(v map[string]any) { delete(v, "endpoint") }},
		{"empty endpoint", func(v map[string]any) { v["endpoint"] = "" }},
		{"other api_version", func(v map[string]any) { v["api_version"] = "aci/2" }},
		{"empty period", func(v map[string]any) { v["expires_at"] = v["established_at"] }},
		{"null identity", func(v map[string]any) { v["identity"] = nil }},
		{"no channel binding", func(v map[string]any) { v["channel_binding"] = []any{} }},
		{"other binding type", func(v map[string]any) {
			v["channel_binding"] = []any{map[string]any{"type": "dns_name", "origin": "https://a.example"}}
		}},
		{"TLS binding with an E2EE member", func(v map[string]any) {
			b := v["channel_binding"].([]any)[0].(map[string]any)
			b["provider"] = "chutes"
		}},
		{"E2EE binding with a TLS member", func(v map[string]any) {
			v["channel_binding"] = []any{map[string]any{"type": BindingE2EEPublicKey, "provider": "chutes", "algorithm": "chutes-ml-kem-768",
				"public_key_sha256": strings.Repeat("ab", 32), "origin": "https://a.example"}}
		}},
		{"E2EE binding without its algorithm", func(v map[string]any) {
			v["channel_binding"] = []any{map[string]any{"type": BindingE2EEPublicKey, "provider": "chutes", "public_key_sha256": strings.Repeat("ab", 32)}}
		}},
		{"uppercase spki", func(v map[string]any) {
			b := v["channel_binding"].([]any)[0].(map[string]any)
			b["spki_sha256"] = strings.ToUpper(b["spki_sha256"].(string))
		}},
		{"missing claim", func(v map[string]any) { delete(claims(v), "no_unattested_accelerators") }},
		{"no extra", func(v map[string]any) { delete(claims(v), "extra") }},
		{"unknown claim with source", func(v map[string]any) {
			claims(v)["model_weights_provenance"] = map[string]any{"status": "unknown", "source": "hardware_proven", "reason": "x"}
		}},
		{"asserted claim without source", func(v map[string]any) {
			claims(v)["tee_attested"] = map[string]any{"status": "asserted", "reason": "x"}
		}},
		{"other claim status", func(v map[string]any) { claims(v)["tee_attested"] = map[string]any{"status": "probably"} }},
		{"other claim source", func(v map[string]any) {
			claims(v)["tee_attested"] = map[string]any{"status": "asserted", "source": "rumor", "reason": "x"}
		}},
		{"evidence of another digest", func(v map[string]any) {
			v["evidence"].(map[string]any)["digest"] = chutesBundleDigest
		}},
		{"evidence not base64", func(v map[string]any) {
			v["evidence"].(map[string]any)["data"] = "data:application/json,{}"
		}},
		{"evidence without data", func(v map[string]any) { delete(v["evidence"].(map[string]any), "data") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := smallSession(t)
			tc.change(value)
			_, err := ParseSession(withID(t, value))
			t.Log(err)
			if err == nil {
				t.Fatal("malformed session accepted")
			}
		})
	}
}

// A record that names the accelerator claim gpu_attested, and not
// no_unattested_accelerators, fails.
func TestParseSessionRejectsGPUAttested(t *testing.T) {
	value := smallSession(t)
	claims(value)["gpu_attested"] = claims(value)["no_unattested_accelerators"]
	delete(claims(value), "no_unattested_accelerators")
	_, err := ParseSession(withID(t, value))
	if err == nil || !strings.Contains(err.Error(), "missing member claims.no_unattested_accelerators") {
		t.Fatalf("err = %v, want missing member claims.no_unattested_accelerators", err)
	}
}

// key_id is the optional member of an E2EE binding.
func TestParseSessionE2EEBindingWithoutKeyID(t *testing.T) {
	value := smallSession(t)
	value["channel_binding"] = []any{map[string]any{"type": BindingE2EEPublicKey, "provider": "chutes", "algorithm": "chutes-ml-kem-768",
		"public_key_sha256": strings.Repeat("ab", 32)}}
	s, err := ParseSession(withID(t, value))
	if err != nil {
		t.Fatal(err)
	}
	if b := s.ChannelBindings[0]; b.KeyID != "" || b.Provider != "chutes" {
		t.Errorf("binding = %+v", b)
	}
}

// A duplicate member and a fractional number fail before the id check: the
// canonical form of either is not defined.
func TestParseSessionRejectsUndefinedCanonicalForm(t *testing.T) {
	body, id := withID(t, smallSession(t))
	for name, changed := range map[string]string{
		"duplicate member": strings.Replace(string(body), `{"api_version":"aci/1",`, `{"api_version":"aci/1","api_version":"aci/1",`, 1),
		"fraction":         strings.Replace(string(body), `"established_at":1796922878`, `"established_at":1796922878.5`, 1),
	} {
		if changed == string(body) {
			t.Fatalf("%s: test did not change the record", name)
		}
		if _, err := ParseSession([]byte(changed), id); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEvidencePartsRejectsMalformedBundles(t *testing.T) {
	part := func(id, digest, body string) string {
		return "--b\r\nContent-Type: application/json\r\nContent-ID: " + id + "\r\nDigest: " + digest + "\r\n\r\n" + body + "\r\n"
	}
	digestOf := func(body string) string {
		sum := sha256.Sum256([]byte(body))
		return "sha-256=" + base64.StdEncoding.EncodeToString(sum[:])
	}
	good := part("<a>", digestOf("{}"), "{}")
	for name, bundle := range map[string]string{
		"digest mismatch":            part("<a>", digestOf("[]"), "{}") + "--b--\r\n",
		"other algorithm":            part("<a>", "md5=mZFLkyvTelC5g8XnyQrpOw==", "{}") + "--b--\r\n",
		"duplicate part id":          good + good + "--b--\r\n",
		"duplicate Content-Type":     "--b\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\nContent-ID: <a>\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
		"duplicate Content-ID":       "--b\r\nContent-Type: application/json\r\nContent-ID: <a>\r\nContent-ID: <b>\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
		"duplicate Content-Location": "--b\r\nContent-Type: application/json\r\nContent-ID: <a>\r\nContent-Location: https://a.example/x\r\nContent-Location: https://b.example/y\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
		"no parts":                   "--b--\r\n",
		"no Content-ID":              "--b\r\nContent-Type: application/json\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
		"truncated missing closing":  good + "--b\r\n",
		"truncated mid next headers": good + "--b\r\nContent-Type: application/json\r\n",
		"truncated without boundary": good,
		"space before Content-Type":  "--b\r\nContent-Type : application/json\r\nContent-ID: <a>\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
		"space before Content-ID":    "--b\r\nContent-Type: application/json\r\nContent-ID : <a>\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
		"space before Digest":        "--b\r\nContent-Type: application/json\r\nContent-ID: <a>\r\nDigest : " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
		"decoy LF close hides space": part("<a>", digestOf("x\n--b--\r\n"), "x\n--b--\r\n") + "--b\r\nContent-Type : application/json\r\nContent-ID: <b>\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
	} {
		e := &SessionEvidence{MediaType: "multipart/mixed", Params: map[string]string{"boundary": "b"}, Data: []byte(bundle)}
		if _, err := e.Parts(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	decoyBody := "x\n--b--\r\ny\n--b\r\nz"
	for name, tc := range map[string]struct {
		bundle   string
		wantBody string
	}{
		"with trailing CRLF":      {good + "--b--\r\n", "{}"},
		"without trailing CRLF":   {good + "--b--", "{}"},
		"LF without trailing LF":  {"--b\nContent-Type: application/json\nContent-ID: <a>\nDigest: " + digestOf("{}") + "\n\n{}\n--b--", "{}"},
		"CRLF body with LF decoy": {part("<a>", digestOf(decoyBody), decoyBody) + "--b--\r\n", decoyBody},
	} {
		ok := &SessionEvidence{MediaType: "multipart/mixed", Params: map[string]string{"boundary": "b"}, Data: []byte(tc.bundle)}
		if parts, err := ok.Parts(); err != nil || len(parts) != 1 || string(parts[0].Body) != tc.wantBody {
			t.Fatalf("good bundle (%s): %v %v", name, parts, err)
		}
	}
	if _, err := (&SessionEvidence{MediaType: "application/json"}).Parts(); err == nil {
		t.Error("JSON evidence returned parts")
	}
}

// A session id is bare lowercase hex in the list as in the record.
func TestParseSessionListRejectsMalformedEntries(t *testing.T) {
	var list map[string]any
	if err := json.Unmarshal(readTestdata(t, "session_list.json"), &list); err != nil {
		t.Fatal(err)
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sessions := list["sessions"].([]any)
	first := sessions[0].(map[string]any)
	for name, change := range map[string]func(){
		"uppercase id":       func() { first["session_id"] = strings.ToUpper(first["session_id"].(string)) },
		"evidence with data": func() { first["evidence"].(map[string]any)["data"] = "data:application/json;base64,e30=" },
		"listed twice":       func() { list["sessions"] = append(sessions, sessions[0]) },
		"other api_version":  func() { list["api_version"] = "aci/2" },
		"entry without id":   func() { delete(first, "session_id") },
		"entry with gpu_attested": func() {
			c := first["claims"].(map[string]any)
			c["gpu_attested"] = c["no_unattested_accelerators"]
			delete(c, "no_unattested_accelerators")
		},
	} {
		saved := encode(list)
		change()
		if _, _, err := ParseSessionList(encode(list)); err == nil {
			t.Errorf("%s accepted", name)
		}
		if err := json.Unmarshal(saved, &list); err != nil {
			t.Fatal(err)
		}
		sessions = list["sessions"].([]any)
		first = sessions[0].(map[string]any)
	}
}

// A list entry is its record without evidence.data, so a member of the
// evidence that teep does not define (the gateway adds evidence.near_model
// to a NEAR AI session) is in the entry too. The rebuilt record keeps it
// and hashes to the entry's id; the member is reported, and no check reads
// it.
func TestRebuildSessionKeepsUnknownEvidenceMembers(t *testing.T) {
	value, err := sessionValue(readTestdata(t, "session_chutes.json"))
	if err != nil {
		t.Fatal(err)
	}
	value["evidence"].(map[string]any)["near_model"] = map[string]any{
		"digest":              strings.Repeat("ab", 32),
		"source_url":          "https://cloud-api.near.ai/v1/attestation/report",
		"verified_candidates": []any{},
	}
	record, err := canonicalize(value)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(record)
	id := hex.EncodeToString(sum[:])
	full, err := ParseSession(record, id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(full.Unknown, func(p string) bool { return strings.HasPrefix(p, "evidence.near_model") }) {
		t.Fatalf("unknown = %q, want evidence.near_model", full.Unknown)
	}

	entry, err := sessionValue(record)
	if err != nil {
		t.Fatal(err)
	}
	delete(entry["evidence"].(map[string]any), "data")
	entry["session_id"] = id
	list, err := json.Marshal(map[string]any{"api_version": "aci/1", "sessions": []any{entry}})
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := ParseSessionList(list)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := RebuildSession(entries[0], full)
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt.ID != id {
		t.Fatalf("rebuilt id %s, want %s", rebuilt.ID, id)
	}
}

func TestParseSessionListExtensionChannelBinding(t *testing.T) {
	var list map[string]any
	if err := json.Unmarshal(readTestdata(t, "session_list.json"), &list); err != nil {
		t.Fatal(err)
	}
	sessions := list["sessions"].([]any)
	// Clone the first entry as a privatemode session using the draft
	// proxy_image_sha256 extension binding alongside the remaining valid siblings.
	rawFirst, err := json.Marshal(sessions[0])
	if err != nil {
		t.Fatal(err)
	}
	var privatemode map[string]any
	if err := json.Unmarshal(rawFirst, &privatemode); err != nil {
		t.Fatal(err)
	}
	privatemode["session_id"] = strings.Repeat("aa", 32)
	privatemode["upstream_name"] = "privatemode"
	privatemode["verifier_id"] = "privatemode-proxy/co-deployed-contrast/v1"
	privatemode["endpoint"] = "http://privatemode-proxy:8080"
	privatemode["channel_binding"] = []any{map[string]any{
		"type":               "proxy_image_sha256",
		"provider":           "privatemode",
		"proxy_image_digest": "sha256:" + strings.Repeat("bb", 32),
		"credential_sha256":  strings.Repeat("cc", 32),
	}}
	list["sessions"] = append([]any{privatemode}, sessions...)
	body, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := ParseSessionList(body)
	if err != nil {
		t.Fatalf("ParseSessionList refused list with extension binding: %v", err)
	}
	if len(entries) != len(sessions)+1 {
		t.Fatalf("entries = %d, want %d", len(entries), len(sessions)+1)
	}
	if bt, ok := entries[0].UnsupportedChannelBinding(); !ok || bt != "proxy_image_sha256" {
		t.Fatalf("entries[0].UnsupportedChannelBinding() = (%q, %v), want (proxy_image_sha256, true)", bt, ok)
	}
	if !slices.Contains(entries[0].Unknown, "channel_binding[0].proxy_image_digest") ||
		!slices.Contains(entries[0].Unknown, "channel_binding[0].credential_sha256") {
		t.Fatalf("entries[0].Unknown = %q, want extension fields recorded", entries[0].Unknown)
	}
	if bt, ok := entries[1].UnsupportedChannelBinding(); ok || bt != "" {
		t.Fatalf("entries[1].UnsupportedChannelBinding() = (%q, %v), want (\"\", false)", bt, ok)
	}

	// Empty, whitespace-padded, or null binding entries stay rejected in session lists.
	for _, badType := range []string{"", " ", " proxy_image_sha256", "proxy_image_sha256 "} {
		privatemode["channel_binding"].([]any)[0].(map[string]any)["type"] = badType
		badBody, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ParseSessionList(badBody); err == nil {
			t.Errorf("ParseSessionList accepted malformed binding type %q", badType)
		}
	}
	privatemode["channel_binding"] = []any{nil}
	if badBody, err := json.Marshal(list); err != nil {
		t.Fatal(err)
	} else if _, _, err := ParseSessionList(badBody); err == nil {
		t.Error("ParseSessionList accepted null channel_binding entry")
	}

	// Mixed core + extension bindings still validate the core binding strictly.
	privatemode["channel_binding"] = []any{
		map[string]any{"type": BindingTLSSPKI, "spki_sha256": strings.Repeat("dd", 32)}, // missing origin
		map[string]any{"type": "proxy_image_sha256", "provider": "privatemode"},
	}
	if badBody, err := json.Marshal(list); err != nil {
		t.Fatal(err)
	} else if _, _, err := ParseSessionList(badBody); err == nil {
		t.Error("ParseSessionList accepted malformed core binding alongside extension binding")
	}

	// Full records (ParseSession and RebuildSession) reject extension channel bindings fail-closed.
	fullVal, err := sessionValue(readTestdata(t, "session_phala_direct.json"))
	if err != nil {
		t.Fatal(err)
	}
	fullVal["channel_binding"] = []any{map[string]any{
		"type":               "proxy_image_sha256",
		"provider":           "privatemode",
		"proxy_image_digest": "sha256:" + strings.Repeat("bb", 32),
		"credential_sha256":  strings.Repeat("cc", 32),
	}}
	canonical, err := canonicalize(fullVal)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	if _, err := ParseSession(canonical, hex.EncodeToString(sum[:])); err == nil {
		t.Fatal("ParseSession accepted full record with unsupported extension channel_binding")
	}
	phalaRaw := readTestdata(t, "session_phala_direct.json")
	phalaSum := sha256.Sum256(phalaRaw)
	phalaFull, err := ParseSession(phalaRaw, hex.EncodeToString(phalaSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RebuildSession(entries[0], phalaFull); err == nil {
		t.Fatal("RebuildSession accepted entry with unsupported extension channel_binding")
	}
}
