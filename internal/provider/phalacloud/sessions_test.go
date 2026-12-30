package phalacloud

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"github.com/google/go-tdx-guest/pcs"
	"golang.org/x/net/http2"
)

// The attester lists the sessions of the model, fetches the bundle of the
// Phala model CVM, then the Chutes bundle that covers the most sessions,
// and rebuilds the other sessions of that bundle. Fetching stops at the
// evidence limit. Every request goes over the client pinned to the
// report's TLS key. The sessions of a bundle share one decoded evidence.
// The audit pins the sessions that pass every check.
func TestFetchSessionsSelectsBoundedBundles(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		files := map[string][]byte{}
		for id, name := range map[string]string{phalaDirectSessionID: "session_phala_direct.json", chutesSessionID: "session_chutes.json"} {
			body, err := os.ReadFile("../aci/testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			files[id] = body
		}
		list, err := os.ReadFile("../aci/testdata/session_list.json")
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var requests []string
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			requests = append(requests, r.URL.RequestURI())
			mu.Unlock()
			if r.Header.Get("Authorization") != "Bearer key" {
				t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
			}
			if r.URL.Path == aci.SessionsPath {
				if r.URL.Query().Get("model") != "qwen/qwen3.8-27b" {
					t.Errorf("list query %q", r.URL.RawQuery)
				}
				_, _ = w.Write(list)
				return
			}
			body, ok := files[strings.TrimPrefix(r.URL.Path, aci.SessionsPath+"/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(body)
		}))
		a := NewAttester(ts.URL, "key", true)
		set := a.fetchSessions(context.Background(), "qwen/qwen3.8-27b", serverIdentity(t, ts))
		if set.err != nil {
			t.Fatal(set.err)
		}
		// The list, the Phala model CVM bundle, the Chutes bundle of six
		// sessions, then the Chutes bundle of three sessions, which this
		// server does not serve.
		if len(requests) != 4 || !strings.HasPrefix(requests[0], aci.SessionsPath+"?") ||
			requests[1] != aci.SessionsPath+"/"+phalaDirectSessionID || requests[2] != aci.SessionsPath+"/"+chutesSessionID {
			t.Fatalf("requests %q", requests)
		}
		if len(set.sessions) != 7 {
			t.Fatalf("fetched %d sessions, want 7 (1 Phala model CVM, 6 Chutes of one bundle)", len(set.sessions))
		}
		for _, other := range set.sessions[2:] {
			if other.Evidence != set.sessions[1].Evidence {
				t.Errorf("session %s holds its own copy of the bundle evidence", other.ID)
			}
		}
		if len(set.refused) != 3 {
			t.Errorf("refused %d sessions before the audit, want 3", len(set.refused))
		}

		raw := &attestation.RawAttestation{ACISessions: set}
		auditor := SessionAuditor{TDX: attestation.NewTDXVerifier(true, nil, time.Unix(1796923400, 0)), Offline: true}
		result := AuditSessions(context.Background(), auditor, raw)
		if result.Err != nil {
			t.Fatal(result.Err)
		}
		// The Phala model CVM session and the six Chutes sessions of the
		// fetched bundle pass; the others were not fetched.
		if got := len(result.Pinned); got != 7 || result.Pinned[0].ID != phalaDirectSessionID {
			t.Errorf("pinned %d sessions (%v), want 7 starting with the Phala model CVM", got, result.Pinned)
		}
		if got := len(result.Refused); got != 3 {
			t.Errorf("refused %d sessions, want 3", got)
		}
	})
}

// A session list that cannot be fetched fails the audit.
func TestAuditSessionsWithoutSessions(t *testing.T) {
	auditor := SessionAuditor{TDX: attestation.NewTDXVerifier(true, nil, time.Now()), Offline: true}
	for _, raw := range []*attestation.RawAttestation{{}, {ACISessions: &sessionSet{err: context.DeadlineExceeded}}} {
		if r := AuditSessions(context.Background(), auditor, raw); r.Err == nil || len(r.Pinned) != 0 {
			t.Errorf("result %+v, want an error", r)
		}
	}
}

// Every bundle of the Phala model CVM comes first, then Chutes bundles by
// the number of sessions they cover; sessions of other verifiers are
// refused.
func TestSelectBundles(t *testing.T) {
	entry := func(id, verifier, digest string, at int64) *aci.Session {
		return &aci.Session{ID: id, VerifierID: verifier, EvidenceDigest: digest, EstablishedAt: at}
	}
	entries := []*aci.Session{
		entry("c1", verifierChutes, "d1", 1),
		entry("c2", verifierChutes, "d2", 2),
		entry("c3", verifierChutes, "d2", 3),
		entry("o1", "private-ai-verifier/other/v1", "d3", 4),
		entry("p1", verifierPhalaDirect, "d4", 5),
		entry("c4", verifierChutes, "d5", 9),
		entry("n1", verifierNearGateway, "d6", 6),
	}
	set := &sessionSet{}
	order := make([]string, 0, 4)
	for _, b := range selectBundles(entries, set) {
		order = append(order, b[0].ID)
	}
	if strings.Join(order, " ") != "p1 c2 c4 c1 n1" {
		t.Errorf("order %q, want p1 c2 c4 c1 n1", order)
	}
	if len(set.refused) != 1 || set.refused[0].ID != "o1" {
		t.Errorf("refused %+v, want the session of the other verifier", set.refused)
	}
}

// serverIdentity returns the transport identity of the TLS key of ts.
func serverIdentity(t *testing.T, ts *httptest.Server) tlsct.TransportIdentity {
	t.Helper()
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
	identity, err := tlsct.NewTransportIdentity(u.Host, hex.EncodeToString(fp[:]))
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

// The session requests carry the API key, so they go only to the TLS key
// that the report binds: a server of another key receives no request.
func TestFetchSessionsPinsTheReportKey(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var calls atomic.Int32
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
		}))
		u, err := url.Parse(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		other, err := tlsct.NewTransportIdentity(u.Host, strings.Repeat("ab", 32))
		if err != nil {
			t.Fatal(err)
		}
		set := NewAttester(ts.URL, "key", true).fetchSessions(context.Background(), "m", other)
		if set.err == nil || calls.Load() != 0 {
			t.Fatalf("err %v, %d requests; want no request to another key", set.err, calls.Load())
		}
	})
}

// At most maxModelCVMBundles bundles of the Phala model CVM are fetched;
// the others are refused before any request.
func TestFetchSessionsBoundsModelCVMBundles(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var doc struct {
			APIVersion string           `json:"api_version"`
			Sessions   []map[string]any `json:"sessions"`
		}
		body, err := os.ReadFile("../aci/testdata/session_list.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		var entry map[string]any
		for _, e := range doc.Sessions {
			if e["verifier_id"] == verifierPhalaDirect {
				entry = e
			}
		}
		sessions := make([]map[string]any, 0, maxModelCVMBundles+2)
		for i := range maxModelCVMBundles + 2 {
			e := maps.Clone(entry)
			e["session_id"] = fmt.Sprintf("%064x", i+1)
			e["evidence"] = map[string]any{"digest": fmt.Sprintf("sha256:%064x", i+1)}
			sessions = append(sessions, e)
		}
		list, err := json.Marshal(map[string]any{"api_version": "aci/1", "sessions": sessions})
		if err != nil {
			t.Fatal(err)
		}
		var records atomic.Int32
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == aci.SessionsPath {
				_, _ = w.Write(list)
				return
			}
			records.Add(1)
			http.NotFound(w, r)
		}))
		set := NewAttester(ts.URL, "key", true).fetchSessions(context.Background(), "m", serverIdentity(t, ts))
		if set.err != nil {
			t.Fatal(set.err)
		}
		if got := records.Load(); got != maxModelCVMBundles {
			t.Errorf("%d record requests, want %d", got, maxModelCVMBundles)
		}
		limited := 0
		for _, r := range set.refused {
			if strings.Contains(r.Reason, "Phala model CVM bundles") {
				limited++
			}
		}
		if limited != 2 || len(set.refused) != maxModelCVMBundles+2 {
			t.Errorf("refused %d, %d by the limit; want %d and 2", len(set.refused), limited, maxModelCVMBundles+2)
		}
	})
}

// When the session list holds a session of a model host, teep refuses the
// NEAR AI gateway sessions without fetching their records: they cannot be
// pinned, so their evidence would cost requests and Intel PCS lookups for
// nothing.
func TestFetchSessionsSkipsGatewayScopeWhenHostListed(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var doc struct {
			Sessions []map[string]any `json:"sessions"`
		}
		body, err := os.ReadFile("../aci/testdata/session_list.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		var host map[string]any
		for _, e := range doc.Sessions {
			if e["verifier_id"] == verifierPhalaDirect {
				host = e
			}
		}
		gateway := maps.Clone(host)
		gateway["verifier_id"] = verifierNearGateway
		gateway["session_id"] = nearGatewaySessionID
		gateway["evidence"] = map[string]any{"digest": fmt.Sprintf("sha256:%064x", 1)}
		list, err := json.Marshal(map[string]any{"api_version": "aci/1", "sessions": []map[string]any{host, gateway}})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var records []string
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == aci.SessionsPath {
				_, _ = w.Write(list)
				return
			}
			mu.Lock()
			records = append(records, strings.TrimPrefix(r.URL.Path, aci.SessionsPath+"/"))
			mu.Unlock()
			http.NotFound(w, r)
		}))
		set := NewAttester(ts.URL, "key", true).fetchSessions(context.Background(), "m", serverIdentity(t, ts))
		if set.err != nil {
			t.Fatal(set.err)
		}
		if slices.Contains(records, nearGatewaySessionID) {
			t.Errorf("record requests %q, want none for the gateway session", records)
		}
		var reason string
		for _, r := range set.refused {
			if r.ID == nearGatewaySessionID {
				reason = r.Reason
			}
		}
		if reason != notPinnedGatewayScope {
			t.Errorf("gateway session refused with %q, want %q", reason, notPinnedGatewayScope)
		}
	})
}

// Checked holds the checks that the audit made for every pinned session:
// the Phala model CVM adds the event-log replay and the compose binding, and
// with the dstack 0.6 MRTD the release image; a Chutes session does not, and
// only an online audit checks the TCB.
func TestAuditSessionsChecked(t *testing.T) {
	phala := loadSession(t, "session_phala_direct.json", phalaDirectSessionID)
	qwen25 := loadSession(t, "session_phala_direct_qwen2_5.json", phalaDirectQwen25SessionID)
	chutesSession := loadSession(t, "session_chutes.json", chutesSessionID)
	audit := func(auditor SessionAuditor, sessions ...*aci.Session) *attestation.ACISessionResult {
		r := AuditSessions(context.Background(), auditor, &attestation.RawAttestation{ACISessions: &sessionSet{sessions: sessions}})
		if len(r.Pinned) != len(sessions) {
			t.Fatalf("pinned %d of %d sessions: %+v", len(r.Pinned), len(sessions), r.Refused)
		}
		return r
	}
	offline := offlineAuditor(phala)
	only := audit(offline, phala)
	for _, c := range []string{auditCheckBinding, auditCheckQuote, auditCheckMeasurements, auditCheckReportData, auditCheckGPU, auditCheckEventLog, auditCheckCompose, auditCheckImage} {
		if !slices.Contains(only.Checked, c) {
			t.Errorf("Phala model CVM: %q not in %q", c, only.Checked)
		}
	}
	if slices.Contains(only.Checked, auditCheckTCB) {
		t.Errorf("offline audit lists the TCB check: %q", only.Checked)
	}
	// The quote of phala with the MRTD of dstack-nvidia-0.5.15, which the
	// model CVM policy allows: the audit makes no release image check for
	// that session.
	phalaQuote := func() string {
		ev, err := sessionEvidenceOf(context.Background(), phala)
		if err != nil {
			t.Fatal(err)
		}
		return ev.raw.IntelQuote
	}()
	nvidiaMRTD, err := hex.DecodeString("e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae")
	if err != nil {
		t.Fatal(err)
	}
	otherMRTD := SessionAuditor{Offline: true, TDX: func(ctx context.Context, hexQuote string) *attestation.TDXVerifyResult {
		r := offline.TDX(ctx, hexQuote)
		if hexQuote == phalaQuote {
			r.MRTD = nvidiaMRTD
		}
		return r
	}}
	if r := audit(otherMRTD, phala); slices.Contains(r.Checked, auditCheckImage) {
		t.Errorf("release image check listed for an MRTD other than dstack 0.6: %q", r.Checked)
	}
	if r := audit(otherMRTD, phala, qwen25); slices.Contains(r.Checked, auditCheckImage) || !slices.Contains(r.Checked, auditCheckCompose) {
		t.Errorf("dstack 0.6 and another MRTD pinned: %q, want the compose binding and no release image", r.Checked)
	}
	mixed := audit(offline, phala, chutesSession)
	for _, c := range []string{auditCheckEventLog, auditCheckCompose, auditCheckImage} {
		if slices.Contains(mixed.Checked, c) {
			t.Errorf("%q listed with a Chutes session pinned: %q", c, mixed.Checked)
		}
	}
	if !slices.Contains(mixed.Checked, auditCheckQuote) {
		t.Errorf("quote check not listed: %q", mixed.Checked)
	}

	upToDate := SessionAuditor{TDX: func(ctx context.Context, hexQuote string) *attestation.TDXVerifyResult {
		r := offline.TDX(ctx, hexQuote)
		r.CollateralErr, r.TcbStatus = nil, pcs.TcbComponentStatusUpToDate
		return r
	}}
	if online := audit(upToDate, phala); !slices.Contains(online.Checked, auditCheckTCB) {
		t.Errorf("online audit does not list the TCB check: %q", online.Checked)
	}
}

// A NEAR AI gateway session that passes the audit is pinned only when the
// session list holds no session of a model host. When it holds one, the
// gateway session is refused, whether the model host session passes or
// not, so that the gateway cannot route the request to a host that teep
// did not verify; Checked then keeps the GPU check.
func TestAuditSessionsGatewayScope(t *testing.T) {
	phala := loadSession(t, "session_phala_direct.json", phalaDirectSessionID)
	near := loadSession(t, "session_near_ai_gateway.json", nearGatewaySessionID)
	// One offline TDX verifier for both fixtures: each quote is verified at
	// the establishment time of its own session.
	tdx := func(ctx context.Context, hexQuote string) *attestation.TDXVerifyResult {
		for _, s := range []*aci.Session{phala, near} {
			if ev, err := sessionEvidenceOf(ctx, s); err == nil && ev.raw.IntelQuote == hexQuote {
				return offlineAuditor(s).TDX(ctx, hexQuote)
			}
		}
		t.Fatal("unknown quote")
		return nil
	}
	auditor := SessionAuditor{TDX: tdx, Offline: true}
	audit := func(sessions ...*aci.Session) *attestation.ACISessionResult {
		set := &sessionSet{sessions: sessions, hostListed: listsModelHost(sessions)}
		return AuditSessions(context.Background(), auditor, &attestation.RawAttestation{ACISessions: set})
	}

	alone := audit(near)
	if len(alone.Pinned) != 1 || alone.Pinned[0].ID != nearGatewaySessionID || len(alone.Refused) != 0 {
		t.Fatalf("gateway session alone: pinned %+v, refused %+v", alone.Pinned, alone.Refused)
	}
	if slices.Contains(alone.Checked, auditCheckGPU) {
		t.Errorf("gateway session alone: Checked lists the GPU check: %q", alone.Checked)
	}
	if p := alone.Pinned[0]; !p.GatewayScope || p.VerifierID != verifierNearGateway {
		t.Errorf("gateway session alone: pinned %+v, want gateway scope", p)
	}

	for _, order := range [][]*aci.Session{{phala, near}, {near, phala}} {
		mixed := audit(order...)
		if len(mixed.Pinned) != 1 || mixed.Pinned[0].ID != phalaDirectSessionID {
			t.Fatalf("mixed: pinned %+v, want only the Phala model CVM", mixed.Pinned)
		}
		if len(mixed.Refused) != 1 || mixed.Refused[0].ID != nearGatewaySessionID || mixed.Refused[0].Reason != notPinnedGatewayScope {
			t.Fatalf("mixed: refused %+v, want the gateway session with %q", mixed.Refused, notPinnedGatewayScope)
		}
		if mixed.Pinned[0].GatewayScope {
			t.Error("mixed: the Phala model CVM is pinned with gateway scope")
		}
		if !slices.Contains(mixed.Checked, auditCheckGPU) {
			t.Errorf("mixed: Checked lacks the GPU check: %q", mixed.Checked)
		}
	}

	// A model host session that the audit refuses blocks the model: the
	// gateway session does not take its place.
	failPhala := SessionAuditor{Offline: true, TDX: func(ctx context.Context, hexQuote string) *attestation.TDXVerifyResult {
		r := tdx(ctx, hexQuote)
		if ev, err := sessionEvidenceOf(ctx, phala); err == nil && ev.raw.IntelQuote == hexQuote {
			r.SignatureErr = errors.New("test signature failure")
		}
		return r
	}}
	for _, order := range [][]*aci.Session{{phala, near}, {near, phala}} {
		set := &sessionSet{sessions: order, hostListed: listsModelHost(order)}
		blocked := AuditSessions(context.Background(), failPhala, &attestation.RawAttestation{ACISessions: set})
		if len(blocked.Pinned) != 0 {
			t.Fatalf("refused host: pinned %+v, want none", blocked.Pinned)
		}
		reasons := map[string]string{}
		for _, r := range blocked.Refused {
			reasons[r.ID] = r.Reason
		}
		if len(blocked.Refused) != 2 || !strings.Contains(reasons[phalaDirectSessionID], "test signature failure") || reasons[nearGatewaySessionID] != notPinnedGatewayScope {
			t.Fatalf("refused host: refused %+v", blocked.Refused)
		}
	}

	// A model host session that teep refused before the audit (here: not
	// fetched) blocks the model too.
	set := &sessionSet{
		sessions:   []*aci.Session{near},
		refused:    []attestation.ACISessionRefusal{{ID: phalaDirectSessionID, VerifierID: verifierPhalaDirect, Reason: "not fetched: test"}},
		hostListed: true,
	}
	unfetched := AuditSessions(context.Background(), auditor, &attestation.RawAttestation{ACISessions: set})
	if len(unfetched.Pinned) != 0 || len(unfetched.Refused) != 2 || unfetched.Refused[1].Reason != notPinnedGatewayScope {
		t.Fatalf("unfetched host: pinned %+v, refused %+v", unfetched.Pinned, unfetched.Refused)
	}
}

// Every entry that is not of gateway scope is a model host session, also
// one of a verifier that teep does not verify.
func TestListsModelHost(t *testing.T) {
	for _, tc := range []struct {
		verifiers []string
		want      bool
	}{
		{[]string{verifierNearGateway}, false},
		{[]string{verifierNearGateway, verifierChutes}, true},
		{[]string{verifierNearGateway, "private-ai-verifier/tinfoil/v1"}, true},
	} {
		entries := make([]*aci.Session, 0, len(tc.verifiers))
		for _, v := range tc.verifiers {
			entries = append(entries, &aci.Session{VerifierID: v})
		}
		if got := listsModelHost(entries); got != tc.want {
			t.Errorf("%q: hostListed %v, want %v", tc.verifiers, got, tc.want)
		}
	}
}

func TestSelectBundlesAndAuditRefuseExtensionChannelBinding(t *testing.T) {
	privatemode := &aci.Session{
		ID:              strings.Repeat("aa", 32),
		VerifierID:      "privatemode-proxy/co-deployed-contrast/v1",
		EvidenceDigest:  "sha256:" + strings.Repeat("11", 32),
		ChannelBindings: []aci.ChannelBinding{{Type: "proxy_image_sha256", Unsupported: true}},
	}
	phalaExtension := &aci.Session{
		ID:             strings.Repeat("bb", 32),
		VerifierID:     verifierPhalaDirect,
		EvidenceDigest: "sha256:" + strings.Repeat("22", 32),
		ChannelBindings: []aci.ChannelBinding{
			{Type: aci.BindingTLSSPKI, Origin: "https://model.phala.example", SPKISHA256: strings.Repeat("33", 32)},
			{Type: "proxy_image_sha256", Unsupported: true},
		},
	}
	phalaValid := &aci.Session{
		ID:              phalaDirectSessionID,
		VerifierID:      verifierPhalaDirect,
		EvidenceDigest:  "sha256:" + strings.Repeat("44", 32),
		ChannelBindings: []aci.ChannelBinding{{Type: aci.BindingTLSSPKI, Origin: "https://model.phala.example", SPKISHA256: strings.Repeat("55", 32)}},
	}
	nearGateway := &aci.Session{
		ID:              nearGatewaySessionID,
		VerifierID:      verifierNearGateway,
		EvidenceDigest:  "sha256:" + strings.Repeat("66", 32),
		ChannelBindings: []aci.ChannelBinding{{Type: aci.BindingTLSSPKI, Origin: "https://cloud-api.near.ai", SPKISHA256: strings.Repeat("77", 32)}},
	}

	set := &sessionSet{}
	bundles := selectBundles([]*aci.Session{privatemode, phalaExtension, phalaValid}, set)
	if len(bundles) != 1 || len(bundles[0]) != 1 || bundles[0][0].ID != phalaDirectSessionID {
		t.Fatalf("selectBundles kept %+v, want only valid phala-direct session", bundles)
	}
	if len(set.refused) != 2 {
		t.Fatalf("refused = %+v, want 2 refused entries", set.refused)
	}
	if !strings.Contains(set.refused[0].Reason, "privatemode-proxy/co-deployed-contrast/v1") {
		t.Errorf("refused[0] = %+v, want unsupported verifier reason", set.refused[0])
	}
	if !strings.Contains(set.refused[1].Reason, `channel_binding type "proxy_image_sha256"`) {
		t.Errorf("refused[1] = %+v, want unsupported channel_binding reason", set.refused[1])
	}

	// Extension-binding model-host session prevents downgrading to a gateway-scope session.
	if !listsModelHost([]*aci.Session{privatemode, nearGateway}) {
		t.Fatal("listsModelHost returned false for privatemode + near-ai-gateway")
	}
	near := loadSession(t, "session_near_ai_gateway.json", nearGatewaySessionID)
	gwOnlySet := &sessionSet{
		sessions:   []*aci.Session{near},
		refused:    []attestation.ACISessionRefusal{{ID: privatemode.ID, VerifierID: privatemode.VerifierID, Reason: "teep does not verify the evidence of " + privatemode.VerifierID}},
		hostListed: listsModelHost([]*aci.Session{privatemode, near}),
	}
	gwResult := AuditSessions(context.Background(), offlineAuditor(near), &attestation.RawAttestation{ACISessions: gwOnlySet})
	if len(gwResult.Pinned) != 0 || len(gwResult.Refused) != 2 {
		t.Fatalf("privatemode + near gateway: pinned %+v, refused %+v; want zero pinned", gwResult.Pinned, gwResult.Refused)
	}

	// Defense in depth: Audit refuses a session carrying an unsupported binding directly.
	if _, err := (SessionAuditor{Offline: true}).Audit(context.Background(), phalaExtension); err == nil || !strings.Contains(err.Error(), `channel_binding type "proxy_image_sha256"`) {
		t.Fatalf("Audit(phalaExtension) = %v, want unsupported channel_binding error", err)
	}
}

func TestFetchSessionsDoesNotFetchExtensionChannelBinding(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		phalaBody, err := os.ReadFile("../aci/testdata/session_phala_direct.json")
		if err != nil {
			t.Fatal(err)
		}
		listRaw, err := os.ReadFile("../aci/testdata/session_list.json")
		if err != nil {
			t.Fatal(err)
		}
		var list map[string]any
		if err := json.Unmarshal(listRaw, &list); err != nil {
			t.Fatal(err)
		}
		sessions := list["sessions"].([]any)
		var phalaEntry map[string]any
		for _, item := range sessions {
			m := item.(map[string]any)
			if m["session_id"] == phalaDirectSessionID {
				phalaEntry = m
				break
			}
		}
		if phalaEntry == nil {
			t.Fatalf("session_list.json missing %s", phalaDirectSessionID)
		}
		// Keep the valid phala-direct session plus a cloned phala-direct
		// entry carrying an unsupported extension channel_binding.
		var extEntry map[string]any
		rawFirst, err := json.Marshal(phalaEntry)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(rawFirst, &extEntry); err != nil {
			t.Fatal(err)
		}
		extID := strings.Repeat("ee", 32)
		extEntry["session_id"] = extID
		extEntry["evidence"].(map[string]any)["digest"] = "sha256:" + strings.Repeat("ef", 32)
		extEntry["channel_binding"] = []any{map[string]any{
			"type":               "proxy_image_sha256",
			"provider":           "privatemode",
			"proxy_image_digest": "sha256:" + strings.Repeat("12", 32),
		}}
		list["sessions"] = []any{extEntry, phalaEntry}
		listBytes, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		var paths []string
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			switch r.URL.Path {
			case aci.SessionsPath:
				_, _ = w.Write(listBytes)
			case aci.SessionsPath + "/" + phalaDirectSessionID:
				_, _ = w.Write(phalaBody)
			default:
				t.Errorf("unexpected session fetch %s", r.URL.Path)
				http.NotFound(w, r)
			}
		}))

		a := NewAttester(ts.URL, "key", true)
		set := a.fetchSessions(context.Background(), "qwen/qwen3.8-27b", serverIdentity(t, ts))
		if set.err != nil {
			t.Fatal(set.err)
		}
		if slices.Contains(paths, aci.SessionsPath+"/"+extID) {
			t.Fatalf("fetchSessions fetched refused extension-binding session %s", extID)
		}
		if len(set.sessions) != 1 || set.sessions[0].ID != phalaDirectSessionID {
			t.Fatalf("fetched sessions = %+v, want only %s", set.sessions, phalaDirectSessionID)
		}
		if len(set.refused) != 1 || set.refused[0].ID != extID || !strings.Contains(set.refused[0].Reason, `channel_binding type "proxy_image_sha256"`) {
			t.Fatalf("refused = %+v, want refusal for %s", set.refused, extID)
		}
	})
}

func TestAuditSessionsPreservesRefusalError(t *testing.T) {
	phala := loadSession(t, "session_phala_direct.json", phalaDirectSessionID)
	capErr := errors.New("outbound connection capacity exhausted")
	auditor := SessionAuditor{
		Offline: false,
		TDX: func(_ context.Context, _ string) *attestation.TDXVerifyResult {
			return &attestation.TDXVerifyResult{CollateralErr: capErr}
		},
	}
	set := &sessionSet{sessions: []*aci.Session{phala}, hostListed: true}
	res := AuditSessions(context.Background(), auditor, &attestation.RawAttestation{ACISessions: set})
	if len(res.Refused) != 1 || !errors.Is(res.Refused[0].Err, capErr) {
		t.Fatalf("refused = %+v, want preserved cause %v", res.Refused, capErr)
	}
	in := &attestation.ReportInput{ACISessions: res}
	if !errors.Is(in.VerificationErrors(), capErr) {
		t.Fatalf("VerificationErrors() = %v, want %v", in.VerificationErrors(), capErr)
	}
}

func TestNewAttesterUsesPooledTransport(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var protoMajor atomic.Int32
		ts := authority.NewTLSServerWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			protoMajor.Store(int32(r.ProtoMajor))
			w.WriteHeader(http.StatusInternalServerError)
		}), func(s *httptest.Server) {
			s.Config.TLSConfig = s.TLS
			if err := http2.ConfigureServer(s.Config, &http2.Server{}); err != nil {
				t.Fatal(err)
			}
		})
		a := NewAttester(ts.URL, "key", true)
		defer a.CloseIdleConnections()
		_, _ = a.FetchAttestation(t.Context(), "model", attestation.NewNonce())
		if got := protoMajor.Load(); got != 2 {
			t.Fatalf("NewAttester negotiated HTTP/%d, want HTTP/2 via tlsct.NewPooledTransport", got)
		}
	})
}
