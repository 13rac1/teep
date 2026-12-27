package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/tlsct"
)

// PoCPeers lists the Proof of Cloud trust-server endpoints operated by
// alliance members. These are the three known peers of the threshold
// multisig. Source: https://github.com/proofofcloud/trust-server/blob/main/public_info/peers_list.txt
var PoCPeers = []string{
	"https://trust-server.scrtlabs.com",
	"https://trust-server.nillion.network",
	"https://trust-server.iex.ec",
}

const (
	// PoCQuorum is the number of peers that must return a stage 1 nonce for
	// the multisig threshold.
	PoCQuorum = 3
)

// PoCResult holds the result of a Proof of Cloud registry lookup.
type PoCResult struct {
	Registered bool
	MachineID  string
	Label      string
	JWT        string // the signed EdDSA JWT from the final signer
	// Err is a network or parse error, distinct from "not registered". It is
	// a *pocShortfallError when fewer peers than the quorum returned a
	// usable stage 1 nonce, so teep could not ask for the registration.
	Err error
}

// pocPeerFailure is the stage 1 error from one trust-server peer. Each
// stage 1 error names its peer URL, so pocShortfallError prints only Err.
type pocPeerFailure struct {
	Peer string
	Err  error
}

// pocShortfallError records a stage 1 quorum shortfall: the number of peers
// contacted, the number that returned a usable nonce, the quorum, and the
// error from each peer that failed. A shortfall says nothing about the
// hardware; a peer's 403 answer ("not registered") is not a shortfall.
type pocShortfallError struct {
	Contacted int
	Responded int
	Quorum    int
	Failures  []pocPeerFailure
}

// Error gives the counts first, then the error from each failed peer.
func (s *pocShortfallError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d of %d peers responded, need %d; registration not checked", s.Responded, s.Contacted, s.Quorum)
	for _, f := range s.Failures {
		b.WriteString("; ")
		b.WriteString(f.Err.Error())
	}
	return b.String()
}

// Unwrap returns the error from each failed peer, so that errors.Is and
// errors.As on a shortfall find the cause of each failure, such as a
// connection or capacity error.
func (s *pocShortfallError) Unwrap() []error {
	errs := make([]error, len(s.Failures))
	for i, f := range s.Failures {
		errs[i] = f.Err
	}
	return errs
}

// failedPeers returns the URLs of the peers that failed.
func (s *pocShortfallError) failedPeers() []string {
	peers := make([]string, len(s.Failures))
	for i, f := range s.Failures {
		peers[i] = f.Peer
	}
	return peers
}

// PoCClient queries Proof of Cloud trust-servers using threshold multisig.
type PoCClient struct {
	peers            []string // trust-server base URLs
	quorum           int
	client           *http.Client
	verificationTime time.Time
}

// NewPoCClient creates a PoCClient with the given trust-server peer URLs.
func NewPoCClient(peers []string, quorum int, client *http.Client) *PoCClient {
	return &PoCClient{peers: peers, quorum: quorum, client: client}
}

// WithVerificationTime returns c configured to validate captured PoC JWT
// freshness at t. A zero time restores live wall-clock validation.
func (c *PoCClient) WithVerificationTime(t time.Time) *PoCClient {
	c.verificationTime = t
	return c
}

// maxPoCDiagBytes bounds Proof of Cloud peer-supplied values formatted into
// errors and verification report details.
const maxPoCDiagBytes = 128

// pocJWTClaims holds the subset of JWT claims used by PoC trust-server tokens.
type pocJWTClaims struct {
	ExpiresAt *int64 `json:"exp"`
	MachineID string `json:"machine_id"`
	QuoteHash string `json:"quote_hash"`
	Label     string `json:"label"` // optional informational field; empty is accepted
	Timestamp *int64 `json:"timestamp"`
}

// verifyPoCJWTClaims decodes the JWT payload (without verifying the
// cryptographic signature) and validates:
//   - The JWT is structurally valid (three base64url-encoded parts).
//   - The quote_hash claim matches sha256(decoded binary quote) (fail closed if absent).
//   - The timestamp claim is within ±10 minutes of now (fail closed if absent).
//   - If the exp claim is present, the token is not expired (absent exp is logged at DEBUG).
//   - When expectedMachineID is non-empty, the machine_id claim matches.
//
// Channel integrity is provided by TLS (with CT checks). This is the sole JWT
// validation path.
func verifyPoCJWTClaims(ctx context.Context, jwtStr, hexQuote, expectedMachineID string) (*pocJWTClaims, error) {
	return verifyPoCJWTClaimsAt(ctx, jwtStr, hexQuote, expectedMachineID, time.Now())
}

func verifyPoCJWTClaimsAt(ctx context.Context, jwtStr, hexQuote, expectedMachineID string, now time.Time) (*pocJWTClaims, error) {
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed JWT: expected 3 dot-separated parts, got %d", len(parts))
	}

	// Decode the payload part (index 1).
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}

	var claims pocJWTClaims
	if _, _, err := jsonstrict.UnmarshalWarn(payload, &claims, "PoC claims"); err != nil {
		return nil, fmt.Errorf("parse JWT claims: %w", err)
	}

	// Verify quote_hash: sha256 of the decoded binary quote (fail closed if absent).
	if claims.QuoteHash == "" {
		return nil, errors.New("JWT missing quote_hash claim")
	}
	quoteBytes, err := hex.DecodeString(hexQuote)
	if err != nil {
		return nil, fmt.Errorf("decode hex quote: %w", err)
	}
	sum := sha256.Sum256(quoteBytes)
	expectedHash := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(claims.QuoteHash), []byte(expectedHash)) != 1 {
		return nil, fmt.Errorf("JWT quote_hash mismatch: got %q, want %s", truncate(claims.QuoteHash, maxPoCDiagBytes), expectedHash)
	}

	// Verify timestamp freshness (fail closed if absent).
	if claims.Timestamp == nil {
		return nil, errors.New("JWT missing timestamp claim")
	}
	const timestampWindow = 10 * time.Minute
	if diff := now.Sub(time.Unix(*claims.Timestamp, 0)); diff < -timestampWindow || diff > timestampWindow {
		return nil, fmt.Errorf("JWT timestamp %d is outside ±%v window", *claims.Timestamp, timestampWindow)
	}

	if claims.ExpiresAt == nil {
		slog.DebugContext(ctx, "PoC JWT missing exp claim; accepting without expiry check (timestamp freshness window still enforced)")
	} else if now.Unix() > *claims.ExpiresAt {
		return nil, fmt.Errorf("JWT has expired (exp=%d)", *claims.ExpiresAt)
	}

	if expectedMachineID != "" {
		if claims.MachineID == "" {
			return nil, fmt.Errorf("JWT missing machine_id claim, expected %q", truncate(expectedMachineID, maxPoCDiagBytes))
		}
		if subtle.ConstantTimeCompare([]byte(claims.MachineID), []byte(expectedMachineID)) != 1 {
			return nil, fmt.Errorf("JWT machine_id %q does not match stage-1 machineId %q",
				truncate(claims.MachineID, maxPoCDiagBytes), truncate(expectedMachineID, maxPoCDiagBytes))
		}
	}

	return &claims, nil
}

// stage1Response is the nonce response from a trust-server in multisig mode.
type stage1Response struct {
	MachineID string `json:"machineId"`
	Moniker   string `json:"moniker"`
	Nonce     string `json:"nonce"`
}

// stage2Response is a partial signature response or the final JWT response.
// When the final signer returns a JWT, MachineID and Label are cross-checked
// against the JWT claims (fail closed on mismatch). The result is always
// populated from the JWT payload — the wrapper fields are unauthenticated.
type stage2Response struct {
	MachineID string `json:"machineId,omitempty"`
	Label     string `json:"label,omitempty"`
	JWT       string `json:"jwt,omitempty"`
}

// nonceEntry holds a nonce collected from one trust-server peer in stage 1.
type nonceEntry struct {
	peerURL   string
	moniker   string
	nonce     string
	machineID string // from stage1Response; used for cross-peer consistency and JWT check
}

// checkMachineIDConsistency returns an error if any nonce has an empty machineId
// or a machineId that disagrees with the first nonce.
func checkMachineIDConsistency(nonces []nonceEntry) error {
	for _, n := range nonces {
		if n.machineID == "" {
			return fmt.Errorf("stage 1: peer %s returned empty machineId", n.peerURL)
		}
		if subtle.ConstantTimeCompare([]byte(n.machineID), []byte(nonces[0].machineID)) != 1 {
			return fmt.Errorf("stage 1: peer %s machineId %q disagrees with %q",
				n.peerURL, truncate(n.machineID, maxPoCDiagBytes), truncate(nonces[0].machineID, maxPoCDiagBytes))
		}
	}
	return nil
}

// checkMonikerUniqueness returns an error if any two nonces share a moniker.
// A duplicate moniker from a compromised peer would silently overwrite the
// legitimate peer's nonce in the nonces map, reducing effective quorum.
func checkMonikerUniqueness(nonces []nonceEntry) error {
	seen := make(map[string]string, len(nonces)) // moniker → peerURL
	for _, n := range nonces {
		if prev, dup := seen[n.moniker]; dup {
			return fmt.Errorf("stage 1: duplicate moniker %q from peers %s and %s",
				truncate(n.moniker, maxPoCDiagBytes), prev, n.peerURL)
		}
		seen[n.moniker] = n.peerURL
	}
	return nil
}

// CheckQuote runs the full multisig protocol against the trust-server
// peers and returns the registration result.
//
// Stage 1 nonces are collected in parallel from all peers (F-41); quorum is
// confirmed before proceeding to the sequential Stage 2 signature chain.
func (c *PoCClient) CheckQuote(ctx context.Context, hexQuote string) *PoCResult {
	// Stage 1: Collect nonces from quorum peers IN PARALLEL (F-41).
	// All configured peers are contacted concurrently; we proceed once quorum
	// have responded. A cancellable child context stops remaining goroutines.
	type collectResult struct {
		peer      string
		n         nonceEntry
		err       error
		forbidden bool
	}

	ctx1, cancel1 := context.WithCancel(ctx)
	defer cancel1()

	collectCh := make(chan collectResult, len(c.peers))
	for _, peer := range c.peers {
		go func() {
			body := map[string]string{"quote": hexQuote}
			resp, err := c.postJSON(ctx1, peer, "/get_jwt", body)
			if err != nil {
				collectCh <- collectResult{peer: peer, err: fmt.Errorf("stage 1 POST to %s: %w", peer, err)}
				return
			}
			if resp.statusCode == 403 {
				slog.DebugContext(ctx1, "PoC: peer returned 403 (not whitelisted)", "peer", peer)
				collectCh <- collectResult{peer: peer, forbidden: true}
				return
			}
			if resp.statusCode != 200 {
				collectCh <- collectResult{peer: peer, err: fmt.Errorf("stage 1: %s returned HTTP %d: %q",
					peer, resp.statusCode, truncate(string(resp.body), 256))}
				return
			}
			var s1 stage1Response
			if _, _, err := jsonstrict.UnmarshalWarn(resp.body, &s1, "PoC stage 1 response"); err != nil {
				collectCh <- collectResult{peer: peer, err: fmt.Errorf("stage 1: parse response from %s: %w", peer, err)}
				return
			}
			if s1.Moniker == "" || s1.Nonce == "" {
				collectCh <- collectResult{peer: peer, err: fmt.Errorf("stage 1: missing moniker/nonce from %s", peer)}
				return
			}
			slog.DebugContext(ctx1, "PoC: nonce collected", "peer", peer, "moniker", s1.Moniker)
			collectCh <- collectResult{peer: peer, n: nonceEntry{
				peerURL:   peer,
				moniker:   s1.Moniker,
				nonce:     s1.Nonce,
				machineID: s1.MachineID,
			}}
		}()
	}

	// Collect results; return on first 403 or once quorum is reached.
	var nonces []nonceEntry
	var failures []pocPeerFailure
	for range len(c.peers) {
		r := <-collectCh
		if r.forbidden {
			cancel1()
			return &PoCResult{Registered: false}
		}
		if r.err != nil {
			failures = append(failures, pocPeerFailure{Peer: r.peer, Err: r.err})
			continue
		}
		nonces = append(nonces, r.n)
		if len(nonces) >= c.quorum {
			cancel1()
			break
		}
	}

	if len(nonces) < c.quorum {
		// Peer order, so the report names the failures in the same order
		// each run.
		slices.SortFunc(failures, func(a, b pocPeerFailure) int { return strings.Compare(a.Peer, b.Peer) })
		shortfall := &pocShortfallError{Contacted: len(c.peers), Responded: len(nonces), Quorum: c.quorum, Failures: failures}
		slog.WarnContext(ctx, "Proof of Cloud quorum not reached; registration not checked",
			"responded", shortfall.Responded, "contacted", shortfall.Contacted, "quorum", shortfall.Quorum,
			"failed_peers", shortfall.failedPeers())
		return &PoCResult{Err: shortfall}
	}

	// Deterministic peer order for stage 2: goroutine scheduling is
	// non-deterministic, so the nonces slice arrives in random order.
	// Sorting ensures stage 2 POST bodies (which include partial_sigs
	// from prior peers) are identical across runs — required for
	// capture/replay round-tripping.
	sort.Slice(nonces, func(i, j int) bool {
		return nonces[i].peerURL < nonces[j].peerURL
	})

	// Cross-peer machineId consistency: all stage-1 peers must agree (fail closed).
	if err := checkMachineIDConsistency(nonces); err != nil {
		return &PoCResult{Err: err}
	}

	// Moniker uniqueness: duplicate monikers would silently collapse nonces,
	// reducing effective quorum (fail closed).
	if err := checkMonikerUniqueness(nonces); err != nil {
		return &PoCResult{Err: err}
	}

	// Use the machine ID from the first stage-1 responder for JWT consistency.
	expectedMachineID := nonces[0].machineID

	// Build the nonces map: moniker → nonce_pub.
	noncesMap := make(map[string]string, len(nonces))
	for _, n := range nonces {
		noncesMap[n.moniker] = n.nonce
	}

	// Stage 2: Chain partial signatures through each peer (sequential by design).
	var partialSigs map[string]string

	for i, n := range nonces {
		reqBody := map[string]any{
			"quote":  hexQuote,
			"nonces": noncesMap,
		}
		if len(partialSigs) > 0 {
			reqBody["partial_sigs"] = partialSigs
		}

		resp, err := c.postJSON(ctx, n.peerURL, "/get_jwt", reqBody)
		if err != nil {
			return &PoCResult{Err: fmt.Errorf("stage 2 POST to %s: %w", n.peerURL, err)}
		}
		if resp.statusCode == 403 {
			return &PoCResult{Registered: false}
		}
		if resp.statusCode != 200 {
			return &PoCResult{Err: fmt.Errorf("stage 2: %s returned HTTP %d: %q", n.peerURL, resp.statusCode, truncate(string(resp.body), 256))}
		}

		// Check if this is the final response (has jwt field). The body may be
		// either a final JWT object or a map of partial sigs, so plain Unmarshal
		// is used here; unknown moniker keys in partial-sig responses are expected.
		var s2 stage2Response
		if err := json.Unmarshal(resp.body, &s2); err != nil {
			return &PoCResult{Err: fmt.Errorf("stage 2: parse response from %s: %w", n.peerURL, err)}
		}

		if s2.JWT != "" {
			slog.DebugContext(ctx, "PoC: final JWT received", "peer", n.peerURL)

			// Validate JWT claims: quote_hash binding, timestamp freshness,
			// expiry, and machine_id consistency with stage-1 peers.
			claims, err := verifyPoCJWTClaimsAt(ctx, s2.JWT, hexQuote, expectedMachineID, c.jwtVerificationTime())
			if err != nil {
				slog.WarnContext(ctx, "PoC JWT claims validation failed", "peer", n.peerURL, "err", err)
				return &PoCResult{Err: fmt.Errorf("PoC JWT validation: %w", err)}
			}

			// Cross-check wrapper fields against JWT claims (fail closed).
			// Only the JWT is authenticated; the wrapper fields are not.
			// A mismatch indicates a misbehaving final peer.
			if s2.MachineID != "" && s2.MachineID != claims.MachineID {
				return &PoCResult{Err: fmt.Errorf("stage 2: peer %s wrapper machineId %q disagrees with JWT claim %q",
					n.peerURL, truncate(s2.MachineID, maxPoCDiagBytes), truncate(claims.MachineID, maxPoCDiagBytes))}
			}
			if s2.Label != "" && s2.Label != claims.Label {
				return &PoCResult{Err: fmt.Errorf("stage 2: peer %s wrapper label %q disagrees with JWT claim %q",
					n.peerURL, truncate(s2.Label, maxPoCDiagBytes), truncate(claims.Label, maxPoCDiagBytes))}
			}

			return &PoCResult{
				Registered: true,
				MachineID:  claims.MachineID,
				Label:      claims.Label,
				JWT:        s2.JWT,
			}
		}

		// Not the final signer — accumulate partial signatures.
		// Re-unmarshal as map[string]string: s2.JWT was empty so this is a
		// partial-sig response with moniker→sig entries (unknown keys expected).
		var sigs map[string]string
		if err := json.Unmarshal(resp.body, &sigs); err != nil {
			return &PoCResult{Err: fmt.Errorf("stage 2: parse partial sigs from %s: %w", n.peerURL, err)}
		}
		partialSigs = sigs
		slog.DebugContext(ctx, "PoC: partial sig collected", "peer", n.peerURL, "signer", i+1, "of", c.quorum)
	}

	return &PoCResult{Err: errors.New("stage 2 completed without final JWT")}
}

func (c *PoCClient) jwtVerificationTime() time.Time {
	if c.verificationTime.IsZero() {
		return time.Now()
	}
	return c.verificationTime
}

type httpResult struct {
	statusCode int
	body       []byte
}

func (c *PoCClient) postJSON(ctx context.Context, baseURL, path string, payload any) (*httpResult, error) {
	jsonBody, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	url := strings.TrimRight(baseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	tlsct.SetUserAgent(req)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	const maxPoCResponseBytes = 1 << 20 // 1 MiB max
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPoCResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxPoCResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxPoCResponseBytes)
	}

	return &httpResult{statusCode: resp.StatusCode, body: body}, nil
}
