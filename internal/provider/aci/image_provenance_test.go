package aci

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
)

// The two test vectors are attestation bodies of a live capture of
// 2026-12-06: the canonical report of Phala Cloud (deepseek/deepseek-v3.2)
// and the gateway variant of NanoGPT (TEE/gpt-oss-120b). The gateway served
// commit 9bbd127f, which fills source_provenance.image_provenance with an
// object and adds the extension member build_output_sha256.
const (
	canonicalImageProvenanceFile = "testdata/canonical_report_image_provenance.json"
	variantImageProvenanceFile   = "testdata/gateway_variant_image_provenance.json"
)

func readImageProvenanceVector(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// capturedImageProvenance returns the image_provenance object of the body's
// attestation and fails the test when it is not an object with string
// members launcher_source and source_sha256.
func capturedImageProvenance(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var top struct {
		Attestation struct {
			SourceProvenance struct {
				ImageProvenance map[string]any `json:"image_provenance"`
			} `json:"source_provenance"`
		} `json:"attestation"`
	}
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatal(err)
	}
	obj := top.Attestation.SourceProvenance.ImageProvenance
	for _, k := range []string{"launcher_source", "source_sha256"} {
		if _, ok := obj[k].(string); !ok {
			t.Fatalf("test vector image_provenance = %v, want a string %s", obj, k)
		}
	}
	return obj
}

// ACI/1 §4 allows any JSON value in image_provenance. The parsers accept
// the captured object, and report the extension member build_output_sha256
// in UnknownFields (response_schema) without refusing the report.
func TestParseAcceptsImageProvenanceObject(t *testing.T) {
	for _, tc := range []struct {
		name, file, provider string
		parse                func(context.Context, []byte, string) (*attestation.RawAttestation, error)
	}{
		{"canonical report", canonicalImageProvenanceFile, "phalacloud", ParseCanonical},
		{"gateway variant", variantImageProvenanceFile, "nanogpt", Parse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := readImageProvenanceVector(t, tc.file)
			capturedImageProvenance(t, body)
			raw, err := tc.parse(context.Background(), body, tc.provider)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			unknown := raw.UnknownFields
			if !slices.ContainsFunc(unknown, func(p string) bool { return strings.HasSuffix(p, "build_output_sha256") }) {
				t.Errorf("UnknownFields = %v, want build_output_sha256 reported", unknown)
			}
			if slices.ContainsFunc(unknown, func(p string) bool { return strings.Contains(p, "image_provenance") }) {
				t.Errorf("UnknownFields = %v, want no member of image_provenance", unknown)
			}
		})
	}
}

// The gateway variant requires all_attestations[0] to equal the top-level
// fields. checkAllAttestations compares canonical encodings, so an
// object-valued image_provenance compares by value: another member order
// passes, and another value fails.
func TestGatewayVariantComparesImageProvenanceObject(t *testing.T) {
	setEntryProvenance := func(t *testing.T, value any) []byte {
		t.Helper()
		var top map[string]any
		if err := json.Unmarshal(readImageProvenanceVector(t, variantImageProvenanceFile), &top); err != nil {
			t.Fatal(err)
		}
		entry := top["all_attestations"].([]any)[0].(map[string]any)
		entry["attestation"].(map[string]any)["source_provenance"].(map[string]any)["image_provenance"] = value
		out, err := json.Marshal(top)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	captured := capturedImageProvenance(t, readImageProvenanceVector(t, variantImageProvenanceFile))

	// json.Marshal writes map members in sorted order, so a raw object with
	// the members reversed is another encoding of the same value.
	reversed := json.RawMessage(`{"source_sha256":"` + captured["source_sha256"].(string) +
		`","launcher_source":"` + captured["launcher_source"].(string) + `"}`)
	if _, err := Parse(context.Background(), setEntryProvenance(t, reversed), "nanogpt"); err != nil {
		t.Errorf("same object, other member order: %v", err)
	}

	changed := map[string]any{"launcher_source": captured["launcher_source"], "source_sha256": strings.Repeat("0", 64)}
	_, err := Parse(context.Background(), setEntryProvenance(t, changed), "nanogpt")
	if err == nil || !strings.Contains(err.Error(), "differs from the top-level field") {
		t.Errorf("other object: err = %v, want all_attestations[0] refused", err)
	}
}

// image_provenance accepts every JSON value that ACI/1 §4 allows, also the
// null and string forms that the gateway sent before.
func TestParseCanonicalAcceptsEveryImageProvenanceValue(t *testing.T) {
	for name, value := range map[string]any{
		"null":   nil,
		"string": "sha256:00",
		"array":  []any{"a", 1},
		"number": 1,
	} {
		t.Run(name, func(t *testing.T) {
			var top map[string]any
			if err := json.Unmarshal(readImageProvenanceVector(t, canonicalImageProvenanceFile), &top); err != nil {
				t.Fatal(err)
			}
			top["attestation"].(map[string]any)["source_provenance"].(map[string]any)["image_provenance"] = value
			body, err := json.Marshal(top)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseCanonical(context.Background(), body, "phalacloud"); err != nil {
				t.Fatalf("ParseCanonical: %v", err)
			}
		})
	}
}
