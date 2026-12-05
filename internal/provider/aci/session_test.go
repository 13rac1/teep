package aci

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// Session ids of the live captures of 2026-10-31 from tee.redpill.ai for
// qwen/qwen3.8-27b. The Chutes session shares its evidence bundle with two
// other sessions of the list.
const (
	phalaDirectSessionID = "f82e2a6b603a3d0b1abe395f979440f0da44a425b238cfcb5354f20906f43cc7"
	chutesSessionID      = "18aa6d5d8b108534e293deb250cb7b2f99b5790b10a500d4d5066647bee1dcf4"
	chutesBundleDigest   = "sha256:59ab9617c38fb81ee8d214b26e9f0fb77394e95c8e19665e393a238adedd4df7"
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
	if direct.VerifierID != "private-ai-verifier/phala-direct/v1" || direct.Endpoint != "https://qwen3-8-27b.usc2-87.phala.com" || direct.Identity == nil {
		t.Errorf("phala-direct session: verifier %q endpoint %q identity %v", direct.VerifierID, direct.Endpoint, direct.Identity != nil)
	}
	if b := direct.ChannelBindings; len(b) != 1 || b[0].Type != BindingTLSSPKI || b[0].SPKISHA256 != "40b08c951ded6697cd92a41a09efa317afd47a889fa68f9846800c78f7211997" {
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
	if b := chutes.ChannelBindings; len(b) != 1 || b[0].Type != BindingE2EEPublicKey || b[0].KeyID != "5616c527-26bc-4bd4-9660-16ccae26994c" || b[0].Algorithm != "chutes-ml-kem-768" {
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
	if len(sessions) != 18 || direct != 4 || chutes != 14 || sameBundle != 3 {
		t.Errorf("sessions=%d phala-direct=%d chutes=%d bundle=%d, want 18, 4, 14, 3", len(sessions), direct, chutes, sameBundle)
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
	if rebuilt != 3 {
		t.Errorf("rebuilt %d sessions, want 3", rebuilt)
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
		{"missing claim", func(v map[string]any) { delete(claims(v), "tee_attested") }},
		{"no accelerator claim", func(v map[string]any) { delete(claims(v), "gpu_attested") }},
		{"null accelerator claim", func(v map[string]any) { claims(v)["no_unattested_accelerators"] = nil }},
		{"other status of the new accelerator claim", func(v map[string]any) {
			claims(v)["no_unattested_accelerators"] = map[string]any{"status": "probably", "source": "hardware_proven", "reason": "x"}
		}},
		{"unknown accelerator claim with source", func(v map[string]any) {
			claims(v)["no_unattested_accelerators"] = map[string]any{"status": "unknown", "source": "hardware_proven", "reason": "x"}
		}},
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

// Gateways served the claim no_unattested_accelerators first as
// gpu_attested. A record with either name or with both parses, and Claims
// holds each claim under the name that the record has.
func TestParseSessionAcceleratorClaimNames(t *testing.T) {
	newClaim := map[string]any{"status": "unknown"}
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
		want   []string
	}{
		{"earlier name", func(map[string]any) {}, []string{"gpu_attested"}},
		{"current name", func(v map[string]any) {
			claims(v)["no_unattested_accelerators"] = claims(v)["gpu_attested"]
			delete(claims(v), "gpu_attested")
		}, []string{"no_unattested_accelerators"}},
		{"both names", func(v map[string]any) {
			claims(v)["no_unattested_accelerators"] = newClaim
		}, []string{"gpu_attested", "no_unattested_accelerators"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := smallSession(t)
			old := claims(value)["gpu_attested"].(map[string]any)
			tc.change(value)
			s, err := ParseSession(withID(t, value))
			if err != nil {
				t.Fatal(err)
			}
			if len(s.Unknown) != 0 {
				t.Errorf("members not defined: %q", s.Unknown)
			}
			var got []string
			for name := range s.Claims {
				if name == "gpu_attested" || name == "no_unattested_accelerators" {
					got = append(got, name)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("accelerator claims %q, want %q", got, tc.want)
			}
			if c, ok := s.Claims["gpu_attested"]; ok && (c.Status != old["status"] || c.Source != old["source"]) {
				t.Errorf("gpu_attested = %+v, want %v", c, old)
			}
			if c, ok := s.Claims["no_unattested_accelerators"]; ok && tc.name == "both names" && c != (SessionClaim{Status: "unknown"}) {
				t.Errorf("no_unattested_accelerators = %+v, want status unknown", c)
			}
			if len(s.Claims) != 5+len(tc.want) {
				t.Errorf("%d claims, want %d", len(s.Claims), 5+len(tc.want))
			}
		})
	}
}

// A list entry follows the same rule for the two names of the accelerator
// claim.
func TestParseSessionListAcceleratorClaimNames(t *testing.T) {
	body := readTestdata(t, "session_list.json")
	renamed := bytes.ReplaceAll(body, []byte(`"gpu_attested":`), []byte(`"no_unattested_accelerators":`))
	if bytes.Equal(renamed, body) {
		t.Fatal("test did not change the list")
	}
	sessions, _, err := ParseSessionList(renamed)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if _, ok := s.Claims["no_unattested_accelerators"]; !ok || len(s.Unknown) != 0 {
			t.Errorf("session %s: claims %v, members not defined %q", s.ID, s.Claims, s.Unknown)
		}
	}
	removed := bytes.Replace(renamed, []byte(`"no_unattested_accelerators":`), []byte(`"not_a_claim":`), 1)
	if _, _, err := ParseSessionList(removed); err == nil {
		t.Error("list entry without an accelerator claim accepted")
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
		"fraction":         strings.Replace(string(body), `"established_at":1794555115`, `"established_at":1794555115.5`, 1),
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
		"digest mismatch":   part("<a>", digestOf("[]"), "{}") + "--b--\r\n",
		"other algorithm":   part("<a>", "md5=mZFLkyvTelC5g8XnyQrpOw==", "{}") + "--b--\r\n",
		"duplicate part id": good + good + "--b--\r\n",
		"no parts":          "--b--\r\n",
		"no Content-ID":     "--b\r\nContent-Type: application/json\r\nDigest: " + digestOf("{}") + "\r\n\r\n{}\r\n--b--\r\n",
	} {
		e := &SessionEvidence{MediaType: "multipart/mixed", Params: map[string]string{"boundary": "b"}, Data: []byte(bundle)}
		if _, err := e.Parts(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := &SessionEvidence{MediaType: "multipart/mixed", Params: map[string]string{"boundary": "b"}, Data: []byte(good + "--b--\r\n")}
	if parts, err := ok.Parts(); err != nil || len(parts) != 1 || string(parts[0].Body) != "{}" {
		t.Fatalf("good bundle: %v %v", parts, err)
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
