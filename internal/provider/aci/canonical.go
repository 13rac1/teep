package aci

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
	"golang.org/x/crypto/curve25519"
)

// CanonicalPath is the path of the ACI/1 attestation report (§4). ACI/1
// verifiers use the /v1/aci/* routes; other routes are optional for a
// service.
const CanonicalPath = "/v1/aci/attestation"

// aciCanonicalReport is the ACI/1 §4.1 report that GET /v1/aci/attestation
// serves. Unlike the Venice and the gateway variants of the compatibility
// route, it carries no dstack-compatible fields, and its quote binds the
// whole workload keyset through the §3.2 statement.
type aciCanonicalReport struct {
	APIVersion           string         `json:"api_version"`
	WorkloadKeysetDigest string         `json:"workload_keyset_digest"`
	Attestation          aciAttestation `json:"attestation"`
	ServiceCapabilities  aciServiceCaps `json:"service_capabilities"`
}

// otherVariantMembers holds the top-level members that the attestation
// response variants define (aciResponse) and the canonical report does not
// (aciCanonicalReport).
var otherVariantMembers = func() map[string]bool {
	canonical := map[string]bool{}
	for _, name := range jsonMemberNames(reflect.TypeFor[aciCanonicalReport]()) {
		canonical[name] = true
	}
	other := map[string]bool{}
	for _, name := range jsonMemberNames(reflect.TypeFor[aciResponse]()) {
		if !canonical[name] {
			other[name] = true
		}
	}
	return other
}()

// jsonMemberNames returns the JSON member names of the exported fields of t.
func jsonMemberNames(t reflect.Type) []string {
	var names []string
	for f := range t.Fields() {
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}

// ParseCanonical parses the ACI/1 report of /v1/aci/attestation. At every
// depth, a member that §4.1 defines must be present, and duplicate member
// names fail, and so does a member whose name differs from a defined one
// only in letter case (an ambiguous document). A member that teep does not
// define is returned in UnknownFields (response_schema) and read by no
// check; inside workload_keyset it stays in the keyset digest (digestValue).
// The secp256k1 key remains necessary for custody verification even
// when the keyset requires v2.1. Only the keyset controls suite selection.
func ParseCanonical(ctx context.Context, body []byte, provider string) (*attestation.RawAttestation, error) {
	var report aciCanonicalReport
	unknown, missing, err := jsonstrict.Unmarshal(body, &report)
	if err != nil {
		return nil, fmt.Errorf("%s aci/1: unmarshal attestation report: %w", provider, err)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%s aci/1: attestation report lacks fields %q", provider, missing)
	}
	// A member of the Venice or the gateway variant of the attestation
	// response is not unknown: it marks that document, which is not the
	// canonical report.
	var other []string
	for _, name := range unknown {
		if otherVariantMembers[name] {
			other = append(other, name)
		}
	}
	if len(other) > 0 {
		return nil, fmt.Errorf("%s aci/1: the document carries %q of the attestation response variants; it is not the report of %s", provider, other, CanonicalPath)
	}
	if report.APIVersion != "aci/1" {
		return nil, fmt.Errorf("%s aci/1: attestation report api_version is %q, want aci/1", provider, report.APIVersion)
	}
	key, err := canonicalE2EEKey(&report.Attestation.WorkloadKeyset)
	if err != nil {
		return nil, fmt.Errorf("%s aci/1: %w", provider, err)
	}
	raw, err := aciToRaw(ctx, &aciResponse{
		APIVersion:           report.APIVersion,
		WorkloadKeysetDigest: report.WorkloadKeysetDigest,
		Attestation:          report.Attestation,
		ServiceCapabilities:  report.ServiceCapabilities,
		SigningKey:           key,
	}, unknown, nil, body, provider, true)
	if err != nil {
		return nil, err
	}
	raw.ACICanonicalReport = true
	ks := &report.Attestation.WorkloadKeyset
	selected, permitV2, err := canonicalSuite(ks)
	if err != nil {
		return nil, fmt.Errorf("%s aci/1: %w", provider, err)
	}
	raw.ACIV2Permitted = permitV2
	if selected != nil {
		raw.ACIV21Key, raw.ACIV21KeyID = selected.PublicKey, selected.KeyID
	}
	for _, k := range ks.ReceiptSigningKeys {
		raw.ACIReceiptKeys = append(raw.ACIReceiptKeys, attestation.ACIReceiptKey{KeyID: k.KeyID, Algo: k.Algo, PublicKey: strings.ToLower(k.PublicKey)})
	}
	notAfter, err := ks.NotAfter.Int64()
	if err != nil {
		return nil, fmt.Errorf("%s aci/1: keyset not_after: %w", provider, err)
	}
	raw.ACIKeysetNotAfter = notAfter
	return raw, nil
}

const (
	x25519Algo = "x25519-aes-256-gcm-hkdf-sha256"
	ohttpAlgo  = "ohttp-mlkem768-x25519-hkdf-sha256-aes-256-gcm"
)

// canonicalSuite runs after canonicalE2EEKey found the unique secp256k1
// key. ACI E2EE §10.1 permits the two X25519 suites to share a key ID.
// A v2.1 entry always requires v2.1. An unknown suite cannot authorize v2.
func canonicalSuite(ks *aciWorkloadKeyset) (*aciKey, bool, error) {
	var selected, legacy *aciKey
	unknown, ohttp := false, false
	for i := range ks.E2EEPublicKeys {
		key := &ks.E2EEPublicKeys[i]
		switch key.Algo {
		case e2ee.ACIv2Algo:
		case ohttpAlgo:
			ohttp = true
		case x25519Algo:
			if legacy != nil {
				return nil, false, errors.New("duplicate v2 X25519 key")
			}
			legacy = key
		case e2ee.ACIv21Algo:
			if selected != nil {
				return nil, false, errors.New("duplicate v2.1 X25519 key")
			}
			selected = key
		default:
			unknown = true
		}
	}
	if ohttp && selected == nil {
		return nil, false, errors.New("OHTTP requires a separate v2.1 key for chat")
	}
	if selected == nil {
		return nil, !unknown, nil
	}
	if unknown {
		return nil, false, errors.New("unknown encryption suite alongside v2.1")
	}
	if strings.TrimSpace(selected.KeyID) == "" || strings.TrimSpace(selected.KeyID) != selected.KeyID {
		return nil, false, errors.New("invalid v2.1 key ID")
	}
	public, err := decodeX25519(selected.PublicKey)
	if err != nil {
		return nil, false, err
	}
	for _, key := range ks.E2EEPublicKeys {
		if key.Algo == e2ee.ACIv21Algo || key.KeyID != selected.KeyID {
			continue
		}
		legacyPublic, err := decodeX25519(key.PublicKey)
		if key.Algo != x25519Algo || err != nil || subtle.ConstantTimeCompare(legacyPublic, public) != 1 {
			return nil, false, errors.New("conflicting v2.1 key ID")
		}
	}
	// X25519 rejects low-order points on agreement. A public scalar
	// suffices for validation. The request session generates its own secret.
	if _, err := curve25519.X25519(curve25519.Basepoint, public); err != nil {
		return nil, false, errors.New("invalid v2.1 X25519 public key")
	}
	// Normalize a copy only. The canonical statement binds the keyset
	// with each public key encoded exactly as the gateway served it.
	normalized := *selected
	normalized.PublicKey = hex.EncodeToString(public)
	return &normalized, false, nil
}

// E2EE §4 permits hex public keys with an optional 0x prefix.
func decodeX25519(key string) ([]byte, error) {
	key = strings.TrimPrefix(key, "0x")
	if len(key) != 2*curve25519.PointSize {
		return nil, errors.New("v2.1 requires a 32-byte X25519 public key")
	}
	public, err := hex.DecodeString(key)
	if err != nil {
		return nil, errors.New("invalid v2.1 X25519 public key encoding")
	}
	return public, nil
}

// canonicalE2EEKey returns the public key of the single keyset E2EE entry of
// the E2EE v2 secp256k1 suite, a 130-hex-character uncompressed key.
func canonicalE2EEKey(keyset *aciWorkloadKeyset) (string, error) {
	var key string
	var seen bool
	for i := range keyset.E2EEPublicKeys {
		if keyset.E2EEPublicKeys[i].Algo != e2ee.ACIv2Algo {
			continue
		}
		if seen {
			return "", fmt.Errorf("workload keyset lists more than one %s key", e2ee.ACIv2Algo)
		}
		seen = true
		key = keyset.E2EEPublicKeys[i].PublicKey
	}
	if len(key) != 130 || key[:2] != "04" {
		return "", fmt.Errorf("workload keyset has no uncompressed %s key", e2ee.ACIv2Algo)
	}
	return key, nil
}

// StatementReportDataVerifier verifies the REPORTDATA of the canonical
// ACI/1 report: sha256 of the §3.2 statement over the workload keyset digest
// and the client nonce, followed by 32 zero bytes. It recomputes the keyset
// digest from the keyset, so the quote binds every keyset field: the E2EE,
// receipt and TLS keys and the expiry.
type StatementReportDataVerifier struct{}

// VerifyReportData implements provider.ReportDataVerifier.
func (StatementReportDataVerifier) VerifyReportData(reportData [64]byte, raw *attestation.RawAttestation, nonce attestation.Nonce) (string, error) {
	if !raw.ACICanonicalReport {
		return "", errors.New("the ACI/1 statement binding needs the report of " + CanonicalPath)
	}
	keyset, ok := raw.ACIWorkloadKeyset.(*aciWorkloadKeyset)
	if !ok || keyset == nil {
		return "", errors.New("ACI/1 workload keyset not available")
	}
	value, err := keyset.digestValue()
	if err != nil {
		return "", fmt.Errorf("canonicalize workload keyset: %w", err)
	}
	digest, err := jcsSHA256Hex(value)
	if err != nil {
		return "", fmt.Errorf("workload keyset digest: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(digest), []byte(raw.ACIWorkloadKeysetDigest)) != 1 {
		return "", fmt.Errorf("declared workload_keyset_digest %q is not the digest of the keyset (%s)", raw.ACIWorkloadKeysetDigest, digest)
	}
	statement := `{"keyset_digest":"` + digest + `","nonce":"` + nonce.Hex() + `","purpose":"aci.report_data.v1"}`
	sum := sha256.Sum256([]byte(statement))
	var want [64]byte
	copy(want[:32], sum[:])
	if subtle.ConstantTimeCompare(reportData[:], want[:]) != 1 {
		return "", errors.New("REPORTDATA is not sha256 of the ACI/1 statement over the keyset digest and the client nonce")
	}
	if len(raw.ACIQuoteReportData) > 0 && subtle.ConstantTimeCompare(raw.ACIQuoteReportData, reportData[:]) != 1 {
		return "", errors.New("attestation.evidence.quote_report_data does not match quote REPORTDATA")
	}
	return fmt.Sprintf("REPORTDATA binds the keyset digest %s... and the client nonce (ACI/1 §3.2)", digest[:min(len(digest), 23)]), nil
}

// TLSKeyForDomain returns the SPKI SHA-256 fingerprint (64 lowercase hex
// characters) that the canonical report's keyset lists for domain. The
// keyset must list exactly one entry for the domain, and the report's
// downstream_tls_binding must name the same domain and fingerprint (ACI/1
// §4.2). The quote binds the keyset through the §3.2 statement, so the
// fingerprint is hardware-bound once StatementReportDataVerifier passes.
func TLSKeyForDomain(raw *attestation.RawAttestation, domain string) (string, error) {
	if !raw.ACICanonicalReport {
		return "", errors.New("the keyset TLS key needs the report of " + CanonicalPath)
	}
	keyset, ok := raw.ACIWorkloadKeyset.(*aciWorkloadKeyset)
	if !ok || keyset == nil {
		return "", errors.New("ACI/1 workload keyset not available")
	}
	var spki string
	var seen bool
	for i := range keyset.TLSPublicKeys {
		if keyset.TLSPublicKeys[i].Domain != domain {
			continue
		}
		if seen {
			return "", fmt.Errorf("workload keyset lists more than one TLS key for %s", domain)
		}
		seen = true
		spki = strings.ToLower(keyset.TLSPublicKeys[i].SPKISHA256)
	}
	if len(spki) != 64 {
		return "", fmt.Errorf("workload keyset lists no TLS key for %s", domain)
	}
	if raw.ACIDownstreamTLSDomain != domain ||
		subtle.ConstantTimeCompare([]byte(strings.ToLower(raw.ACIDownstreamTLSSPKI)), []byte(spki)) != 1 {
		return "", fmt.Errorf("downstream_tls_binding names %q, not the keyset TLS key of %s", raw.ACIDownstreamTLSDomain, domain)
	}
	return spki, nil
}
