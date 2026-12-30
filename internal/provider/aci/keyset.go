// Package aci verifies the ACI/1 attestation format of the dstack
// private-ai-gateway: the response parser, the workload keyset digest, the
// keyset expiry and the dstack-KMS key custody chain. Every provider that
// answers with ACI/1 uses this package with the pins of the gateway it
// reaches.
package aci

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// This file verifies the two mechanisms that connect the ACI/1 workload
// keyset to the gateway's TDX quote:
//
//  1. Keyset digest: workload_keyset_digest = "sha256:" + hex(sha256(JCS
//     (workload_keyset))), recomputed from the parsed keyset. The digest is
//     self-asserted, so this check alone proves internal consistency, not
//     hardware binding.
//  2. dstack-KMS key custody: each workload key carries a two-signature
//     chain — the app key signs "{purpose}:{compressed kms_public_key}",
//     and the KMS root signs "dstack-kms-issued:" || app_id || compressed
//     app key. Both are 65-byte recoverable secp256k1 signatures over
//     keccak256 of the message; the recovered root must be an accepted
//     dstack-KMS root, and app_id comes from the quote-bound RTMR3 "app-id"
//     event.
//
// Canonical REPORTDATA binds the complete keyset. A compatibility
// report binds only the secp256k1 signing key and nonce. Both use the
// KMS chain for that key with app_id measured into RTMR3. A canonical
// v2.1 report also requires the chain for the X25519 role counterpart.
// The signature on the counterpart does not prove X25519 derivation.
//
// SEE: verify_dstack_kms_receipt_custody in
// https://github.com/Dstack-TEE/private-ai-gateway src/aci/verifier/dstack.rs
// — the reference verifier this implementation matches.

// e2eeCustodyPurpose identifies the secp256k1 key that v2 uses for
// encryption. The KMS record for this key is mandatory for both suites.
const e2eeCustodyPurpose = "aci.e2ee.v1"

// Pins are the accepted identities of one ACI/1 gateway deployment.
type Pins struct {
	// Identities lists the accepted pairs of a dstack-KMS root and a gateway
	// app id. A root is accepted only with an app id of its own pair.
	Identities []GatewayIdentity
}

// GatewayIdentity is one accepted gateway identity: a dstack-KMS root public
// key (compressed secp256k1, hex) and a dstack app id (hex, the RTMR3
// "app-id" event payload) that the KMS serves.
type GatewayIdentity struct {
	KMSRoot string
	AppID   string
}

// gatewayIdentityAllow lists the accepted identities of the Phala
// private-ai-gateway deployment that Venice, Phala Cloud and NanoGPT reach.
//
// The app id is the dstack-KMS application identity; pinning it is what says
// "this key belongs to the private-ai-gateway", not merely to some tenant of
// the same KMS. The value is authenticated: the RTMR3 event log replay
// recomputes the app-id event digest, and gateway_event_log_integrity checks
// the replay against the quote. Each KMS contract is on one chain, and an
// app address on one chain is not the same app on another, so a root is
// accepted only with the app ids of its own contract.
//
// DANGER: an attacker who adds a pair here makes teep accept that dstack app
// of that KMS as the gateway, for every ACI/1 model. A new app id fails
// aci_key_custody closed, which is correct; corroborate the pair against the
// KMS contract (Phala publishes the KMS root on-chain) before adding it.
// SEE: docs/attestation_gaps/aci_gateway.md.
var gatewayIdentityAllow = []GatewayIdentity{
	// Recovered from the custody signature chains of live Venice
	// attestations of two different models on 2026-08-25, trust-on-first-use;
	// live Phala Cloud and NanoGPT attestations of 2026-10-27 give the same
	// pair. Not checked against a KMS contract.
	{
		KMSRoot: "0334c76e0c3f52ec64cbf9bbf5c910c272330166fd656c0a86bb330963e46910e1",
		AppID:   "fdb7a14e5a6675f752e2cb69c9067a98ca402918",
	},
	// Observed on 2026-11-12 on the Phala Cloud, NanoGPT and Venice ACI/1
	// routes, with the gateway MRTD 7fe60787. The KMS CA key in the RTMR3
	// key-provider event of the gateway quote equals caPubkey in kmsInfo()
	// of Phala's Base KMS contract 0x2f83172A49584C017F2B256F0FB2Dca14126Ba9C
	// (address from docs.phala.com/phala-cloud/key-management/
	// cloud-vs-onchain-kms) at block 56,649,485; kmsInfo() pairs it with
	// this root, and registeredApps() returns true for this app id. The
	// quote in kmsInfo() is empty; rootEpoch(0) names the evidence of the
	// KMS that generated the root (evidences/kms/base/epoch-0 on
	// cloud-api.phala.com), which teep does not fetch. Not checked: the
	// contract's owner and upgrade history.
	{
		KMSRoot: "02a335aea3df11d46ae0a373d3f26fbd1d208572ecc87e630e618dac693b7af721",
		AppID:   "89c51ab856bee41efe78c40309a4deb277a02a0f",
	},
	// The dstack-0.6.7 gateways on the Fast Ethereum KMS of Phala, contract
	// 0xe9C5ea4D434574a74b56e3F266738dcD3Bd8E72a on Ethereum mainnet
	// (address from docs.phala.com/phala-cloud/key-management/
	// cloud-vs-onchain-kms). At block 26,639,461, kmsInfo() returns this root
	// and the CA key that is the key_provider_id of the two releases. The
	// quote in kmsInfo() is empty; rootEpoch(0) names the evidence of the KMS
	// that generated the root (evidences/kms/fast-eth/epoch-0 on
	// cloud-api.phala.com), which teep does not fetch. owner() of the KMS
	// contract returned 0x3926658a072f82baea5e5a15e1fed8a776f4a663 on
	// 2026-12-16, another account than the owner of the two app contracts
	// below. In DstackKms.sol (dstack cff41d01), only the owner sets
	// allowedOsImages, the OS images that receive keys, and only the owner
	// can upgrade the contract. Not checked: the contract's upgrade history.
	//
	// 62cd9121... is the app of the gateway-rapid-2026-12-14 and later rapid
	// releases (rapid.inference.phala.com); the custody chain of live
	// attestation recovered this root for it on 2026-12-16. 6d86f662... is
	// the app of the gateway-stable-2026-12-19 release, which replaces
	// 89c51ab8... on tee.redpill.ai, inference.phala.com and api.redpill.ai
	// on 2026-12-20; its source is the measurements.json of that release, and
	// the custody chain of live attestation of tee.redpill.ai recovered this
	// root for it on 2026-12-21 (observed live; its capture comes with the
	// next weekly capture). At the same block, the app contract of each id
	// has the owner 0x1F2309c1856B73821919Dc3fEe40845703C87D4C (a Safe with threshold 2 of
	// 3), and allowedComposeHashes() is true for the compose hash of its
	// release. registeredApps() of the KMS contract is also true for both,
	// but any account can call registerApp (kms/auth-eth/contracts/
	// DstackKms.sol, dstack cff41d01), so it shows no approval by Phala.
	{
		KMSRoot: "026f8ca0d039b0b110583a126420fbc738c5bea4870175a2247f8ea22044635bee",
		AppID:   "62cd912177da86a54a98a01cab6a5425c96eb127",
	},
	{
		KMSRoot: "026f8ca0d039b0b110583a126420fbc738c5bea4870175a2247f8ea22044635bee",
		AppID:   "6d86f66284694c6aa0db98edcf538248aeb3f10f",
	},
}

// GatewayPins returns a copy of the pins of the Phala private-ai-gateway
// deployment, so that a caller cannot change the accepted identities.
func GatewayPins() Pins {
	return Pins{Identities: slices.Clone(gatewayIdentityAllow)}
}

// ---------------------------------------------------------------------------
// Canonical value builders
// ---------------------------------------------------------------------------
//
// These build any-typed trees that the canonical serializer below converts
// to deterministic bytes, matching the ACI/1 JCS (RFC 8785) digest rules,
// including correct integer representation (no float64 precision loss).

func (k *aciKey) toCanonicalValue() map[string]any {
	return map[string]any{
		"key_id":     k.KeyID,
		"algo":       k.Algo,
		"public_key": k.PublicKey,
	}
}

func (t *aciTLSBinding) toCanonicalValue() map[string]any {
	m := map[string]any{"spki_sha256": t.SPKISHA256}
	if t.Domain != "" {
		m["domain"] = t.Domain
	}
	return m
}

// digestValue returns the value that the ACI/1 §3.1 keyset digest covers:
// the keyset object as served, members that teep does not define included,
// so that such a member does not change the digest. teep decides only on
// the typed members, so the served object must hold every typed member
// with the same value (servedHolds); otherwise the digest would cover
// values other than the ones teep checked.
func (ks *aciWorkloadKeyset) digestValue() (any, error) {
	if ks.served == nil {
		if ks.servedErr != nil {
			return nil, fmt.Errorf("served keyset: %w", ks.servedErr)
		}
		return nil, errors.New("served keyset: not recorded")
	}
	typed, err := ks.toCanonicalValue()
	if err != nil {
		return nil, err
	}
	if err := servedHolds(typed, ks.served, "workload_keyset"); err != nil {
		return nil, err
	}
	return ks.served, nil
}

// servedHolds requires served to hold every member of typed with the same
// canonical value: objects member by member, lists entry by entry with the
// same length, other values by their JCS bytes. served may have more
// members than typed.
func servedHolds(typed, served any, at string) error {
	switch t := typed.(type) {
	case map[string]any:
		s, ok := served.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: the served value is not an object", at)
		}
		for name, tv := range t {
			sv, ok := s[name]
			if !ok {
				return fmt.Errorf("%s.%s: not in the served object", at, name)
			}
			if err := servedHolds(tv, sv, at+"."+name); err != nil {
				return err
			}
		}
		return nil
	case []any:
		s, ok := served.([]any)
		if !ok || len(s) != len(t) {
			return fmt.Errorf("%s: the served list differs in length", at)
		}
		for i := range t {
			if err := servedHolds(t[i], s[i], fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
		return nil
	default:
		tb, err := canonicalize(typed)
		if err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		sb, err := canonicalize(served)
		if err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if subtle.ConstantTimeCompare(tb, sb) != 1 {
			return fmt.Errorf("%s: the served value differs from the decoded value", at)
		}
		return nil
	}
}

// notAfterCanonical parses the not_after JSON number strictly as uint64.
func notAfterCanonical(n string) (uint64, error) {
	na, err := strconv.ParseUint(n, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse not_after %q: %w", n, err)
	}
	return na, nil
}

func (ks *aciWorkloadKeyset) toCanonicalValue() (map[string]any, error) {
	na, err := notAfterCanonical(ks.NotAfter.String())
	if err != nil {
		return nil, err
	}

	receiptKeys := make([]any, len(ks.ReceiptSigningKeys))
	for i := range ks.ReceiptSigningKeys {
		receiptKeys[i] = ks.ReceiptSigningKeys[i].toCanonicalValue()
	}
	e2eeKeys := make([]any, len(ks.E2EEPublicKeys))
	for i := range ks.E2EEPublicKeys {
		e2eeKeys[i] = ks.E2EEPublicKeys[i].toCanonicalValue()
	}
	tlsKeys := make([]any, len(ks.TLSPublicKeys))
	for i := range ks.TLSPublicKeys {
		tlsKeys[i] = ks.TLSPublicKeys[i].toCanonicalValue()
	}

	// Subject is nullable: an untyped nil serializes as JSON null.
	var subject any
	if ks.Subject != nil {
		subject = *ks.Subject
	}
	return map[string]any{
		"subject":              subject,
		"not_after":            na,
		"receipt_signing_keys": receiptKeys,
		"e2ee_public_keys":     e2eeKeys,
		"tls_public_keys":      tlsKeys,
	}, nil
}

// ---------------------------------------------------------------------------
// Canonical JSON serializer (RFC 8785 subset for ACI)
// ---------------------------------------------------------------------------
//
// SYNC: canonicalize, writeCanonicalString, and utf16Compare must produce
// byte-identical output to the JCS serializer in the private-ai-gateway
// Rust implementation (https://github.com/Dstack-TEE/private-ai-gateway);
// the keyset digest cross-check fails on any divergence.
//
// Rejects float64 values — ACI/1's canonical value space defines only
// integer numerics (see toCanonicalValue above), so a float64 reaching here
// indicates a builder bug rather than legitimate input.

func canonicalize(v any) ([]byte, error) {
	buf := make([]byte, 0, 256)
	return writeCanonicalValue(buf, v)
}

func writeCanonicalValue(buf []byte, v any) ([]byte, error) {
	switch val := v.(type) {
	case nil:
		return append(buf, "null"...), nil
	case bool:
		if val {
			return append(buf, "true"...), nil
		}
		return append(buf, "false"...), nil
	case string:
		return writeCanonicalString(buf, val), nil
	case int:
		return append(buf, strconv.Itoa(val)...), nil
	case int64:
		return append(buf, strconv.FormatInt(val, 10)...), nil
	case uint64:
		return append(buf, strconv.FormatUint(val, 10)...), nil
	case float64:
		return nil, errors.New("float64 not allowed in ACI canonical value space")
	case []any:
		buf = append(buf, '[')
		for i, item := range val {
			if i > 0 {
				buf = append(buf, ',')
			}
			var err error
			buf, err = writeCanonicalValue(buf, item)
			if err != nil {
				return nil, err
			}
		}
		return append(buf, ']'), nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, utf16Compare)
		buf = append(buf, '{')
		for i, key := range keys {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = writeCanonicalString(buf, key)
			buf = append(buf, ':')
			var err error
			buf, err = writeCanonicalValue(buf, val[key])
			if err != nil {
				return nil, err
			}
		}
		return append(buf, '}'), nil
	default:
		return nil, fmt.Errorf("unsupported type %T in ACI canonical value", v)
	}
}

// writeCanonicalString implements RFC 8785 §3.2.2.2 string serialization.
func writeCanonicalString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	for _, c := range s {
		switch c {
		case '"':
			buf = append(buf, '\\', '"')
		case '\\':
			buf = append(buf, '\\', '\\')
		case '\b':
			buf = append(buf, '\\', 'b')
		case '\t':
			buf = append(buf, '\\', 't')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\f':
			buf = append(buf, '\\', 'f')
		case '\r':
			buf = append(buf, '\\', 'r')
		default:
			if c < 0x20 {
				buf = append(buf, fmt.Sprintf("\\u%04x", c)...)
			} else {
				buf = append(buf, string(c)...)
			}
		}
	}
	return append(buf, '"')
}

// utf16Compare orders strings by UTF-16 code unit sequence (RFC 8785 §3.2.3).
func utf16Compare(a, b string) int {
	au := utf16.Encode([]rune(a))
	bu := utf16.Encode([]rune(b))
	for i := 0; i < len(au) && i < len(bu); i++ {
		if au[i] != bu[i] {
			if au[i] < bu[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(au) < len(bu):
		return -1
	case len(au) > len(bu):
		return 1
	default:
		return 0
	}
}

// ---------------------------------------------------------------------------
// Keyset verification
// ---------------------------------------------------------------------------

// jcsSHA256Hex returns "sha256:<hex>" for the canonical serialization of v.
func jcsSHA256Hex(v any) (string, error) {
	canonical, err := canonicalize(v)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// VerifyKeyset performs ACI/1 workload keyset verification using fields
// from a RawAttestation: the keyset digest recompute, the signing-key
// membership check, the dstack-KMS custody chain for the E2EE key, the
// gateway identity pins, and the keyset expiry. Returns nil for non-ACI/1
// formats. app_id is read from the RTMR3 "app-id" event in
// raw.GatewayEventLog; the enforced gateway_event_log_integrity factor is
// what proves that log matches the quote. now is the verification time (the
// capture time on replay); a zero value resolves to the wall clock.
func VerifyKeyset(raw *attestation.RawAttestation, now time.Time, pins Pins) *attestation.ACIKeysetResult {
	if raw.BackendFormat != attestation.FormatACI1 {
		return nil
	}
	keyset, ok := raw.ACIWorkloadKeyset.(*aciWorkloadKeyset)
	if !ok || keyset == nil {
		return &attestation.ACIKeysetResult{
			Err: errors.New("ACI/1 workload keyset not available"),
		}
	}
	custody, ok := raw.ACIKeyCustody.(*aciKeyCustody)
	if !ok || custody == nil {
		return &attestation.ACIKeysetResult{
			Err: errors.New("ACI/1 key custody not available"),
		}
	}
	appID, err := appIDFromEventLog(raw.GatewayEventLog)
	if err != nil {
		return &attestation.ACIKeysetResult{Err: err}
	}
	if now.IsZero() {
		now = time.Now()
	}
	result, secpRoot := verifyKeysetWithIdentity(keyset, custody, raw.ACIWorkloadKeysetDigest, raw.SigningKey,
		appID, now, pins.Identities)
	if raw.ACICanonicalReport && result.Err == nil && (result.CustodyChainValid || result.UnlistedIdentityOnly) {
		x25519Root, err := verifyCanonicalSelection(raw, keyset, custody, appID, pins)
		if err != nil {
			var x25519Unlisted *unlistedIdentityError
			sameUnlisted := result.UnlistedIdentityOnly && secpRoot != "" && errors.As(err, &x25519Unlisted) &&
				subtle.ConstantTimeCompare([]byte(x25519Unlisted.KMSRoot), []byte(secpRoot)) == 1 &&
				subtle.ConstantTimeCompare([]byte(x25519Unlisted.AppID), []byte(hex.EncodeToString(appID))) == 1
			if sameUnlisted {
				result.ACIV21Key, result.ACIV21KeyID = raw.ACIV21Key, raw.ACIV21KeyID
				result.Detail += ", X25519 role counterpart signature chain recovered the same unlisted KMS identity"
			} else {
				result.Err = err
				result.CustodyChainValid = false
				result.GatewayIdentityValid = false
				result.UnlistedIdentityOnly = false
			}
		} else if raw.ACIV21Key != "" {
			if secpRoot == "" || x25519Root == "" || subtle.ConstantTimeCompare([]byte(x25519Root), []byte(secpRoot)) != 1 {
				result.Err = errors.New("X25519 and secp256k1 custody chains recovered different KMS roots")
				result.CustodyChainValid = false
				result.GatewayIdentityValid = false
				result.UnlistedIdentityOnly = false
			} else {
				result.ACIV21Key, result.ACIV21KeyID = raw.ACIV21Key, raw.ACIV21KeyID
				result.Detail += ", X25519 role counterpart signature chain verified"
			}
		}
	}
	return result
}

// appIDFromEventLog returns the payload of the single RTMR3 dstack-runtime
// "app-id" event. It requires the runtime event type so the value is one the
// RTMR replay authenticated (an "app-id" event of any other type carries an
// unchecked digest), and returns an error on a duplicate so an attacker
// cannot append a second entry that this reader would prefer. Returns nil,
// nil when no such event exists — the caller fails closed on a nil app id.
func appIDFromEventLog(entries []attestation.EventLogEntry) ([]byte, error) {
	var found []byte
	for i := range entries {
		e := entries[i]
		if e.IMR != 3 || e.Event != "app-id" || e.EventType != attestation.DstackRuntimeEventType {
			continue
		}
		if found != nil {
			return nil, errors.New("multiple app-id events in the gateway event log")
		}
		b, err := hex.DecodeString(e.EventPayload)
		if err != nil {
			return nil, fmt.Errorf("decode app-id event payload: %w", err)
		}
		found = b
	}
	return found, nil
}

// verifyKeyset performs the three ACI/1 keyset checks:
//
//  1. Recompute sha256(JCS(workload_keyset)) and cross-check against the
//     declared workload_keyset_digest.
//  2. Check that signingKeyHex (the top-level signing_public_key, which the
//     gateway quote's REPORTDATA binds and which teep encrypts E2EE traffic
//     to) is a member of workload_keyset.e2ee_public_keys.
//  3. Verify the dstack-KMS custody chain for the e2eeCustodyPurpose entry:
//     the entry's public_key must equal the signing key, the app key
//     recovered from signature_chain[0] over
//     "{purpose}:{compressed kms_public_key}" must be endorsed by
//     signature_chain[1] over "dstack-kms-issued:" || appID || compressed
//     app key, the recovered root must be in kmsRootAllow, and appID must be
//     in appIDAllow.
//  4. Check that a non-null keyset subject restates the accepted app id as
//     "app-id:0x<hex>".
//
// Check 3 is what connects the keys to an authority outside the response, and
// the appID pin is what says the chain belongs to the accepted gateway rather
// than to any tenant of the same KMS; checks 1 and 2 alone prove only that
// the response is self-consistent around the REPORTDATA-bound signing key.
func verifyKeyset(
	keyset *aciWorkloadKeyset,
	custody *aciKeyCustody,
	declaredKeysetDigest string,
	signingKeyHex string,
	appID []byte,
	now time.Time,
	identities []GatewayIdentity,
) *attestation.ACIKeysetResult {
	res, _ := verifyKeysetWithIdentity(keyset, custody, declaredKeysetDigest, signingKeyHex, appID, now, identities)
	return res
}

func verifyKeysetWithIdentity(
	keyset *aciWorkloadKeyset,
	custody *aciKeyCustody,
	declaredKeysetDigest string,
	signingKeyHex string,
	appID []byte,
	now time.Time,
	identities []GatewayIdentity,
) (res *attestation.ACIKeysetResult, recoveredRoot string) {
	// Check 1: keyset digest recompute.
	keysetValue, err := keyset.digestValue()
	if err != nil {
		return &attestation.ACIKeysetResult{Err: fmt.Errorf("build keyset canonical value: %w", err)}, ""
	}
	computedDigest, err := jcsSHA256Hex(keysetValue)
	if err != nil {
		return &attestation.ACIKeysetResult{Err: fmt.Errorf("compute keyset digest: %w", err)}, ""
	}
	keysetDigestMatch := subtle.ConstantTimeCompare([]byte(computedDigest), []byte(declaredKeysetDigest)) == 1

	// Check 2: the REPORTDATA-bound signing key is a keyset E2EE key.
	signingKeyInKeyset := keysetContainsE2EEKey(keyset, signingKeyHex)

	// Check 3: dstack-KMS custody chain to an accepted root for an accepted app.
	custodyRoot, custodyDetail, custodyErr := verifyKeyCustody(custody, signingKeyHex, appID, identities)

	// Check 4: a non-null subject must restate the accepted app id.
	subjectErr := verifyKeysetSubject(keyset.Subject, appID)

	// Check 5: the keyset must not have expired.
	notExpired, expiryDetail := keysetNotExpired(keyset.NotAfter.String(), now)

	// Only the identity decision can be waived. Recover both keys first
	// so an unknown app cannot hide malformed custody evidence.
	var unlisted *unlistedIdentityError
	unlistedOnly := keysetDigestMatch && signingKeyInKeyset && notExpired && subjectErr == nil && errors.As(custodyErr, &unlisted)
	result := &attestation.ACIKeysetResult{
		UnlistedIdentityOnly: unlistedOnly,
		KeysetDigestMatch:    keysetDigestMatch,
		SigningKeyInKeyset:   signingKeyInKeyset,
		CustodyChainValid:    custodyErr == nil,
		GatewayIdentityValid: custodyErr == nil && subjectErr == nil,
		KeysetNotExpired:     notExpired,
	}

	var parts []string
	if keysetDigestMatch {
		parts = append(parts, "keyset digest matches")
	} else {
		parts = append(parts, fmt.Sprintf("keyset digest mismatch: computed %s, declared %s", computedDigest, declaredKeysetDigest))
	}
	if signingKeyInKeyset {
		parts = append(parts, "signing key is a keyset e2ee key")
	} else {
		parts = append(parts, "signing key is not in the keyset e2ee_public_keys")
	}
	if custodyErr == nil {
		parts = append(parts, custodyDetail)
	} else {
		parts = append(parts, fmt.Sprintf("key custody: %v", custodyErr))
	}
	if subjectErr != nil {
		parts = append(parts, fmt.Sprintf("keyset subject: %v", subjectErr))
	}
	if !notExpired {
		parts = append(parts, expiryDetail)
	}
	result.Detail = strings.Join(parts, "; ")
	if custodyErr == nil {
		return result, custodyRoot
	}
	if unlistedOnly {
		return result, unlisted.KMSRoot
	}
	return result, ""
}

// maxKeysetLifetime bounds how far after the verification time a keyset's
// not_after may lie. ACI/1 §3.1 says a verifier "SHOULD reject an
// implausibly distant not_after"; the observed gateway keysets expire 25 to
// 29 days after capture.
const maxKeysetLifetime = 365 * 24 * time.Hour

// keysetNotExpired reports whether the keyset not_after (a unix-seconds
// timestamp) is in the future at now and not more than maxKeysetLifetime
// after it. An unparseable value is treated as expired (fail closed) with a
// describing detail.
//
// NOTE: not_after is self-asserted. The gateway REPORTDATA binds only
// the E2EE signing key and nonce (SEE: venice.ReportDataVerifier), not the
// keyset digest, so this is a rotation bound that holds against an honest
// gateway, not a hardware-enforced expiry.
// SEE: docs/attestation_gaps/aci_gateway.md#relay-and-compatibility-route-gaps.
func keysetNotExpired(notAfter string, now time.Time) (ok bool, detail string) {
	na, err := notAfterCanonical(notAfter)
	if err != nil {
		return false, fmt.Sprintf("keyset not_after is unparseable: %v", err)
	}
	tooDistant := func() string {
		return fmt.Sprintf("keyset not_after %d is more than %d days after %d", na, int(maxKeysetLifetime.Hours()/24), now.Unix())
	}
	if na > math.MaxInt64 {
		return false, tooDistant()
	}
	notAfterUnix := int64(na)
	if now.Unix() >= notAfterUnix {
		return false, fmt.Sprintf("keyset expired: not_after %d is not after %d", na, now.Unix())
	}
	if notAfterUnix > now.Add(maxKeysetLifetime).Unix() {
		return false, tooDistant()
	}
	return true, ""
}

// verifyKeysetSubject checks that a non-null keyset subject restates the
// accepted app id as "app-id:0x<hex>". A null subject is accepted (the
// custody chain's app-id pin is the binding); a present subject that names a
// different app is rejected.
func verifyKeysetSubject(subject *string, appID []byte) error {
	if subject == nil {
		return nil
	}
	want := "app-id:0x" + hex.EncodeToString(appID)
	if subtle.ConstantTimeCompare([]byte(*subject), []byte(want)) != 1 {
		return fmt.Errorf("subject %q does not name the accepted app id", *subject)
	}
	return nil
}

// keysetContainsE2EEKey reports whether signingKeyHex decodes to the same
// bytes as the unique keyset e2ee_public_keys entry whose algo is the E2EE v2
// secp256k1 suite. Duplicate E2EE v2 entries, undecodable hex, or empty keys
// fail closed.
func keysetContainsE2EEKey(keyset *aciWorkloadKeyset, signingKeyHex string) bool {
	signingKey, err := hex.DecodeString(signingKeyHex)
	if err != nil || len(signingKey) == 0 {
		return false
	}
	matched := false
	v2Count := 0
	for i := range keyset.E2EEPublicKeys {
		if keyset.E2EEPublicKeys[i].Algo != e2ee.ACIv2Algo {
			continue
		}
		v2Count++
		if v2Count > 1 {
			return false
		}
		endorsed, err := hex.DecodeString(keyset.E2EEPublicKeys[i].PublicKey)
		if err != nil || len(endorsed) != len(signingKey) {
			continue
		}
		if subtle.ConstantTimeCompare(endorsed, signingKey) == 1 {
			matched = true
		}
	}
	return matched
}

// verifyKeyCustody verifies the dstack-KMS custody chain for the E2EE key
// entry (purpose e2eeCustodyPurpose) and returns a detail string on success.
// SEE: the file comment for the chain definition and the reference
// implementation.
func verifyKeyCustody(custody *aciKeyCustody, signingKeyHex string, appID []byte, identities []GatewayIdentity) (rootHex, detail string, err error) {
	if custody.Provider != "dstack-kms" {
		return "", "", fmt.Errorf("unsupported key custody provider %q", custody.Provider)
	}
	if len(appID) != 20 {
		return "", "", errors.New("expected a 20-byte dstack app-id in the gateway event log")
	}
	appIDHex := hex.EncodeToString(appID)
	entry, err := custodyEntryForPurpose(custody, e2eeCustodyPurpose)
	if err != nil {
		return "", "", err
	}
	if err := custodyKeyMatchesSigningKey(entry, signingKeyHex); err != nil {
		return "", "", err
	}
	rootHex, err = verifyCustodyChain(entry, appID, identities)
	if err != nil {
		return "", "", err
	}
	return rootHex, fmt.Sprintf("e2ee key custody chain verified to accepted KMS root (%s...) for app %s...", rootHex[:16], appIDHex[:16]), nil
}

// The KMS signs a secp256k1 counterpart for the X25519 role. The quote
// authenticates the selected X25519 key. Neither proves that the two
// public keys derive from the same secret.
func verifyCanonicalSelection(raw *attestation.RawAttestation, ks *aciWorkloadKeyset, custody *aciKeyCustody, appID []byte, pins Pins) (string, error) {
	selected, permitV2, err := canonicalSuite(ks)
	if err != nil {
		return "", err
	}
	if raw.ACIV2Permitted != permitV2 {
		return "", errors.New("canonical suite selection differs from the keyset")
	}
	if selected == nil {
		if raw.ACIV21Key != "" || raw.ACIV21KeyID != "" {
			return "", errors.New("keyset lacks the selected v2.1 key")
		}
		return "", nil
	}
	if selected.KeyID != raw.ACIV21KeyID || subtle.ConstantTimeCompare([]byte(selected.PublicKey), []byte(raw.ACIV21Key)) != 1 {
		return "", errors.New("selected v2.1 key differs from the keyset")
	}
	const purpose = "aci.e2ee.x25519.v1"
	entry, err := custodyEntryForPurpose(custody, purpose)
	if err != nil {
		return "", err
	}
	if entry.Role != "e2ee-x25519" || entry.Path != "aci/e2ee-x25519/v1" || entry.Algo != x25519Algo {
		return "", errors.New("invalid X25519 custody role, path or algorithm")
	}
	for i := range custody.Keys {
		other := &custody.Keys[i]
		if other != entry && (other.Role == entry.Role || other.Path == entry.Path || other.Algo == entry.Algo) {
			return "", errors.New("ambiguous X25519 custody record")
		}
	}
	public, err := decodeX25519(entry.PublicKey)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(public)), []byte(selected.PublicKey)) != 1 {
		return "", errors.New("X25519 custody public key differs from the v2.1 key")
	}
	if len(entry.KMSPublicKey) != 66 {
		return "", errors.New("X25519 role requires a compressed secp256k1 counterpart")
	}
	rootHex, err := verifyCustodyChain(entry, appID, pins.Identities)
	if err != nil {
		return "", fmt.Errorf("X25519 role signature chain: %w", err)
	}
	return rootHex, nil
}

func verifyCustodyChain(entry *aciCustodyKey, appID []byte, identities []GatewayIdentity) (string, error) {
	appIDHex := hex.EncodeToString(appID)
	if len(entry.SignatureChain) != 2 {
		return "", fmt.Errorf("signature_chain must contain 2 signatures, got %d", len(entry.SignatureChain))
	}

	kmsPubCompressed, err := compressedK256Hex(entry.KMSPublicKey)
	if err != nil {
		return "", fmt.Errorf("kms_public_key: %w", err)
	}
	purposeSig, err := hex.DecodeString(entry.SignatureChain[0])
	if err != nil {
		return "", fmt.Errorf("decode signature_chain[0]: %w", err)
	}
	appKey, err := recoverK256([]byte(entry.Purpose+":"+kmsPubCompressed), purposeSig)
	if err != nil {
		return "", fmt.Errorf("recover app key from purpose signature: %w", err)
	}

	rootSig, err := hex.DecodeString(entry.SignatureChain[1])
	if err != nil {
		return "", fmt.Errorf("decode signature_chain[1]: %w", err)
	}
	rootMessage := append([]byte("dstack-kms-issued:"), appID...)
	rootMessage = append(rootMessage, appKey.SerializeCompressed()...)
	rootKey, err := recoverK256(rootMessage, rootSig)
	if err != nil {
		return "", fmt.Errorf("recover KMS root from app signature: %w", err)
	}

	rootHex := hex.EncodeToString(rootKey.SerializeCompressed())
	if !identityAccepted(GatewayIdentity{KMSRoot: rootHex, AppID: appIDHex}, identities) {
		return "", &unlistedIdentityError{KMSRoot: rootHex, AppID: appIDHex}
	}
	return rootHex, nil
}

// custodyEntryForPurpose returns the custody entry whose purpose matches, or
// an error when absent or duplicated.
func custodyEntryForPurpose(custody *aciKeyCustody, purpose string) (*aciCustodyKey, error) {
	var found *aciCustodyKey
	for i := range custody.Keys {
		if custody.Keys[i].Purpose == purpose {
			if found != nil {
				return nil, fmt.Errorf("multiple key custody entries with purpose %q", purpose)
			}
			found = &custody.Keys[i]
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no key custody entry with purpose %q", purpose)
	}
	return found, nil
}

// custodyKeyMatchesSigningKey checks that the custody entry describes the
// REPORTDATA-bound signing key: its public_key equals the signing key, and
// its kms_public_key is the compressed form of the same point.
func custodyKeyMatchesSigningKey(entry *aciCustodyKey, signingKeyHex string) error {
	entryKey, err := hex.DecodeString(entry.PublicKey)
	if err != nil {
		return fmt.Errorf("decode custody public_key: %w", err)
	}
	signingKey, err := hex.DecodeString(signingKeyHex)
	if err != nil || len(signingKey) == 0 {
		return errors.New("signing key is empty or not valid hex")
	}
	if len(entryKey) != len(signingKey) || subtle.ConstantTimeCompare(entryKey, signingKey) != 1 {
		return errors.New("custody e2ee public_key does not match the signing key")
	}
	entryCompressed, err := compressedK256Hex(entry.KMSPublicKey)
	if err != nil {
		return fmt.Errorf("kms_public_key: %w", err)
	}
	signingCompressed, err := compressedK256Hex(signingKeyHex)
	if err != nil {
		return fmt.Errorf("signing key: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(entryCompressed), []byte(signingCompressed)) != 1 {
		return errors.New("custody kms_public_key does not match the signing key")
	}
	return nil
}

type unlistedIdentityError GatewayIdentity

func (id *unlistedIdentityError) Error() string {
	return fmt.Sprintf("recovered KMS root %s is not an accepted dstack-KMS root for gateway app id %s", id.KMSRoot, id.AppID)
}

// identityAccepted reports whether want is an accepted identity: its KMS
// root and app id are those of one listed pair. It compares in constant
// time and without short-circuiting on the first match.
func identityAccepted(want GatewayIdentity, identities []GatewayIdentity) bool {
	accepted := 0
	for _, id := range identities {
		accepted |= subtle.ConstantTimeCompare([]byte(id.KMSRoot), []byte(want.KMSRoot)) &
			subtle.ConstantTimeCompare([]byte(id.AppID), []byte(want.AppID))
	}
	return accepted == 1
}

// recoverK256 recovers the secp256k1 public key from a 65-byte r||s||v
// recoverable signature over keccak256(message). The v byte accepts both
// the 0..3 and 27..30 encodings.
func recoverK256(message, sig []byte) (*secp256k1.PublicKey, error) {
	if len(sig) != 65 {
		return nil, fmt.Errorf("recoverable signature must be 65 bytes, got %d", len(sig))
	}
	v := sig[64]
	if v < 27 {
		v += 27
	}
	// ecdsa.RecoverCompact expects the recovery byte first.
	compact := make([]byte, 0, 65)
	compact = append(compact, v)
	compact = append(compact, sig[:64]...)
	h := sha3.NewLegacyKeccak256()
	h.Write(message)
	pub, _, err := ecdsa.RecoverCompact(compact, h.Sum(nil))
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// compressedK256Hex normalizes a hex secp256k1 public key (compressed or
// uncompressed) to its compressed hex form.
func compressedK256Hex(pubHex string) (string, error) {
	b, err := hex.DecodeString(pubHex)
	if err != nil {
		return "", fmt.Errorf("not valid hex: %w", err)
	}
	pub, err := secp256k1.ParsePubKey(b)
	if err != nil {
		return "", fmt.Errorf("not a valid secp256k1 public key: %w", err)
	}
	return hex.EncodeToString(pub.SerializeCompressed()), nil
}
