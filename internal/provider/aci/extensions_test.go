package aci

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"strings"
	"testing"
)

func TestGPUOmissionClaim(t *testing.T) {
	original := fixtureBody(t)
	var base map[string]json.RawMessage
	if err := json.Unmarshal(original, &base); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	for _, tc := range []struct {
		claim      string
		hasPayload bool
		ok         bool
	}{
		{"true", false, true}, {"false", false, false}, {"null", false, false}, {`"true"`, false, false}, {"0", false, false},
		{"true", true, false}, {"false", true, true},
	} {
		fields := maps.Clone(base)
		if tc.hasPayload {
			fields["nvidia_payload"] = json.RawMessage(`"present"`)
		} else {
			delete(fields, "nvidia_payload")
		}
		fields["gpu_evidence_omitted"] = json.RawMessage(tc.claim)
		changed, err := json.Marshal(fields)
		if err != nil {
			t.Fatalf("encode mutated fixture: %v", err)
		}
		raw, err := Parse(t.Context(), changed, "venice")
		if (err == nil) != tc.ok {
			t.Errorf("claim %s with payload=%t: %v", tc.claim, tc.hasPayload, err)
		}
		if err == nil {
			for _, name := range raw.UnknownFields {
				if name == "gpu_evidence_omitted" {
					t.Error("unrecognized omission marker")
				}
			}
		}
	}
}

func TestSharedACIExtensions(t *testing.T) {
	for _, file := range []string{canonicalImageProvenanceFile, variantImageProvenanceFile} {
		body := readImageProvenanceVector(t, file)
		parse := ParseCanonical
		if file == variantImageProvenanceFile {
			parse = Parse
		}
		for _, tc := range []struct {
			key, pattern string
			bad          []string
		}{
			{"tee_only", `(?:true|false)`, []string{"false", "null", "1", `"true"`}},
			{"build_output_sha256", `"[a-fA-F0-9]{64}"`, []string{"null", "true", `""`, `"00"`, `"` + strings.Repeat("z", 64) + `"`}},
		} {
			pattern := regexp.MustCompile(`"` + tc.key + `"\s*:\s*` + tc.pattern)
			for _, bad := range tc.bad {
				changed := pattern.ReplaceAll(body, []byte(`"`+tc.key+`":`+bad))
				if bytes.Equal(changed, body) {
					t.Fatal("missing extension in vector")
				}
				if raw, err := parse(t.Context(), changed, "test"); err == nil || raw != nil {
					t.Errorf("%s accepted invalid %s=%s", file, tc.key, bad)
				}
			}
		}
	}
}

func TestACIReportDataCrossCheck(t *testing.T) {
	for _, tc := range []struct {
		name  string
		file  string
		parse func(file []byte) error
	}{
		{"canonical", canonicalImageProvenanceFile, func(b []byte) error {
			_, err := ParseCanonical(t.Context(), b, "test")
			return err
		}},
		{"compatibility", variantImageProvenanceFile, func(b []byte) error {
			_, err := Parse(t.Context(), b, "test")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := readImageProvenanceVector(t, tc.file)
			if err := tc.parse(body); err != nil {
				t.Fatalf("baseline %s parse failed: %v", tc.name, err)
			}
			// Mutate quote_report_data so it diverges from attestation.report_data.
			re := regexp.MustCompile(`"quote_report_data"\s*:\s*"([0-9a-fA-F]+)"`)
			mutated := re.ReplaceAllFunc(body, func(match []byte) []byte {
				if bytes.HasSuffix(match, []byte(`0"`)) {
					return append(bytes.Clone(match[:len(match)-2]), []byte(`1"`)...)
				}
				return append(bytes.Clone(match[:len(match)-2]), []byte(`0"`)...)
			})
			if bytes.Equal(mutated, body) {
				t.Fatal("quote_report_data not found in fixture")
			}
			if err := tc.parse(mutated); err == nil {
				t.Errorf("%s accepted mismatched attestation.report_data and quote_report_data", tc.name)
			}
			rdRe := regexp.MustCompile(`"report_data"\s*:\s*"[0-9a-fA-F]+"`)
			for _, bad := range []struct {
				label string
				rd    string
				qrd   string
			}{
				{"empty report_data", "", "keep"},
				{"empty quote_report_data", "keep", ""},
				{"bare 0x", "0x", "0x"},
				{"non-hex", "not-hex", "not-hex"},
				{"short hex", "abcd", "abcd"},
			} {
				t.Run(bad.label, func(t *testing.T) {
					alt := body
					if bad.rd != "keep" {
						alt = rdRe.ReplaceAll(alt, []byte(`"report_data":"`+bad.rd+`"`))
					}
					if bad.qrd != "keep" {
						alt = re.ReplaceAll(alt, []byte(`"quote_report_data":"`+bad.qrd+`"`))
					}
					if err := tc.parse(alt); err == nil {
						t.Errorf("%s accepted %s", tc.name, bad.label)
					}
				})
			}
			if tc.name == "canonical" {
				bothEmpty := rdRe.ReplaceAll(re.ReplaceAll(body, []byte(`"quote_report_data":""`)), []byte(`"report_data":""`))
				if err := tc.parse(bothEmpty); err == nil {
					t.Error("canonical accepted both report_data and quote_report_data empty")
				}
				// Canonical report_data must be 32 bytes (64 hex), not 64 bytes (128 hex).
				full64 := strings.Repeat("aa", 64)
				wrongLen := rdRe.ReplaceAll(re.ReplaceAll(body, []byte(`"quote_report_data":"`+full64+`"`)), []byte(`"report_data":"`+full64+`"`))
				if err := tc.parse(wrongLen); err == nil {
					t.Error("canonical accepted 64-byte report_data")
				}
			} else {
				// Compatibility report_data must be 64 bytes (128 hex), not 32 bytes (64 hex).
				short32 := strings.Repeat("bb", 32)
				padded64 := short32 + strings.Repeat("00", 32)
				wrongLen := rdRe.ReplaceAll(re.ReplaceAll(body, []byte(`"quote_report_data":"`+padded64+`"`)), []byte(`"report_data":"`+short32+`"`))
				if err := tc.parse(wrongLen); err == nil {
					t.Error("compatibility accepted 32-byte report_data")
				}
			}
		})
	}
}
