package attestation

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The private-ai-gateway composes the observatory recorded from 15 Oct to 17
// Nov (a baseline and nine changes) and the one live on 22 Nov, in order.
// testdata/aci_gateway holds each raw app_compose, named by its sha256, and
// releases.json the commit and OS measurements its quote carried.
type gatewayRelease struct {
	ComposeHash string `json:"compose_hash"`
	Commit      string `json:"commit"`
	OSImage     string `json:"os_image"`
	MRTD        string `json:"mrtd"`
	MRSeam      string `json:"mrseam"`
	RTMR1       string `json:"rtmr1"`
	RTMR2       string `json:"rtmr2"`
	compose     string
}

const (
	gatewayLauncher = "c083ff9e6a5ddf10f6c9e9bb1f74cc618deebecfea5208b563c574399db4637c"
	// gatewayTemplateNow is the template of the compose live since 22 Nov
	// (261760d0).
	gatewayTemplateNow = "2b59a4d0c56f4833356d3aadb9171e334fccfc0ae7595e59698aa83ed35bef2a"
	// branchOnlyCommit is on a branch of the gateway repository but not on
	// its main branch.
	branchOnlyCommit = "9c2b3bceee4ab284c442efdaf667cf465218383c"
)

// gatewayTemplatesRecorded are the seven templates of the ten changes. The
// dstack-verifier and Privatemode proxy digests are part of the template.
var gatewayTemplatesRecorded = []string{
	"f9e6d7ea321cfd3576ff427ba2f106e21c21ce5224a78fa01d2162e09a8633ae", // 303472: adds privatemode-proxy
	"6d1e0771aff0ea7741f52060912966d8672e08d5c26f68fc2a90db7564a0b03f", // 170fb2: dstack-ingress 2.8, no CAA
	"ba37330378fc513a2baffd43aefe866005c472fe8bf558fb66c4b148d6b371b1", // 4dbdcd: drops DSTACK_ROOT_PUBLIC_KEY, new proxy flags
	"60ccbca45c816ac1c1f6afe1b3b33b2988907487983c06077a4ab2de1a7aeff2", // aa767d: allows DSTACK_ROOT_PUBLIC_KEY again
	"a3b0c1887870ba6716ae0e1adf0f143353e7a05a340f220de66e5ecb589fcaf5", // 3dcf9d: new sidecar digest
	"b14536db26bd93d03dac5c03ae7b7f125aa9b610e931e0d7ec9d78732ae012e7", // 66e91a: pre-launch script v0.0.20, new Privatemode credential
	gatewayTemplateNow, // 261760: new sidecar digest
}

func loadGatewayReleases(t *testing.T) []gatewayRelease {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "aci_gateway", "releases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rels []gatewayRelease
	if err := json.Unmarshal(b, &rels); err != nil {
		t.Fatal(err)
	}
	for i := range rels {
		f, err := os.Open(filepath.Join("testdata", "aci_gateway", rels[i].ComposeHash+".json.gz"))
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(zr)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != rels[i].ComposeHash {
			t.Fatalf("fixture %s does not hash to its name", rels[i].ComposeHash)
		}
		rels[i].compose = string(raw)
	}
	if len(rels) != 11 {
		t.Fatalf("%d recorded composes, want 11", len(rels))
	}
	return rels
}

// fakeGitHub answers compare for the gateway repository. refs/heads/main...<commit> is
// "behind" for published commits, "diverged" for branchOnlyCommit, 404
// otherwise. <base>...<commit> of two published commits is "ahead" when the
// commit comes later in published, "behind" when it comes earlier. It counts
// the requests it receives.
type fakeGitHub struct {
	*httptest.Server
	requests atomic.Int64
}

func newFakeGitHub(t *testing.T, published []string) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		spec, ok := strings.CutPrefix(r.URL.Path, "/repos/Dstack-TEE/private-ai-gateway/compare/")
		base, commit, _ := strings.Cut(spec, "...")
		bi, ci := slices.Index(published, base), slices.Index(published, commit)
		var status string
		switch {
		case !ok:
		case base == "refs/heads/main" && commit == branchOnlyCommit:
			status = "diverged"
		case base == "refs/heads/main" && ci >= 0:
			status = "behind"
		case bi >= 0 && ci > bi:
			status = "ahead"
		case bi >= 0 && ci == bi:
			status = "identical"
		case bi >= 0 && ci >= 0:
			status = "behind"
		}
		if status == "" {
			http.NotFound(w, r)
			return
		}
		if base == "refs/heads/main" {
			base = strings.Repeat("f", 40)
		}
		behind := 117
		if status == "identical" {
			behind = 0
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "url": r.URL.String(), "base_commit": map[string]string{"sha": base}, "merge_base_commit": map[string]string{"sha": commit}, "ahead_by": 0, "behind_by": behind, "total_commits": 0, "commits": []string{}, "files": []string{}})
	}))
	t.Cleanup(f.Close)
	return f
}

// sources returns a GatewaySources that asks f, with the clock now.
func (f *fakeGitHub) sources(now func() time.Time) *GatewaySources {
	return newGatewaySources(nil, f.URL, f.Client(), false, now)
}

func hexSet(t *testing.T, values ...string) map[string]struct{} {
	t.Helper()
	m := map[string]struct{}{}
	for _, v := range values {
		m[v] = struct{}{}
	}
	return m
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// gatewayInput is the gateway half of a report for one recorded release,
// with a valid quote that binds the compose, and the rule applied by g.
func gatewayInput(t *testing.T, g *GatewaySources, rel *gatewayRelease, policy MeasurementPolicy) *ReportInput {
	t.Helper()
	tdx := &TDXVerifyResult{MRTD: mustHex(t, rel.MRTD), MRSeam: mustHex(t, rel.MRSeam)}
	copy(tdx.RTMRs[1][:], mustHex(t, rel.RTMR1))
	copy(tdx.RTMRs[2][:], mustHex(t, rel.RTMR2))
	compose := &ComposeBindingResult{Checked: true}
	return &ReportInput{
		Raw:            &RawAttestation{GatewayAppCompose: rel.compose},
		GatewayTDX:     tdx,
		GatewayCompose: compose,
		GatewaySource:  g.Check(context.Background(), rel.compose, tdx, compose, policy),
		GatewayPolicy:  policy,
	}
}

func gatewayRulePolicy(t *testing.T, templates []string, rels []gatewayRelease) MeasurementPolicy {
	t.Helper()
	p := MeasurementPolicy{
		Compose: &GatewayComposePolicy{
			TemplateAllow:       hexSet(t, templates...),
			LauncherDigestAllow: hexSet(t, gatewayLauncher),
			MinCommit:           rels[0].Commit,
		},
		MRTDAllow:   map[string]struct{}{},
		MRSeamAllow: map[string]struct{}{},
	}
	p.RTMRAllow[1] = map[string]struct{}{}
	p.RTMRAllow[2] = map[string]struct{}{}
	for i := range rels {
		r := &rels[i]
		p.MRTDAllow[r.MRTD] = struct{}{}
		p.MRSeamAllow[r.MRSeam] = struct{}{}
		p.RTMRAllow[1][r.RTMR1] = struct{}{}
		p.RTMRAllow[2][r.RTMR2] = struct{}{}
	}
	return p
}

// TestGatewayComposeTemplateReplay checks every recorded gateway change
// against one rule: the seven recorded templates, the one launcher, a commit
// published on the main branch, and the OS measurements of dstack 0.5.9
// and 0.5.12.
func TestGatewayComposeTemplateReplay(t *testing.T) {
	rels := loadGatewayReleases(t)
	commits := make([]string, 0, len(rels))
	for i := range rels {
		commits = append(commits, rels[i].Commit)
	}
	g := newFakeGitHub(t, commits).sources(time.Now)
	policy := gatewayRulePolicy(t, gatewayTemplatesRecorded, rels)

	if len(policy.MRTDAllow) != 2 || len(policy.RTMRAllow[1]) != 2 || len(policy.RTMRAllow[2]) != 2 {
		t.Fatalf("want the OS measurements of two dstack releases, got MRTD %d RTMR1 %d RTMR2 %d",
			len(policy.MRTDAllow), len(policy.RTMRAllow[1]), len(policy.RTMRAllow[2]))
	}
	sameTemplate := 0
	prev, err := ParseGatewayComposeTemplate(rels[0].compose)
	if err != nil || slices.Contains(gatewayTemplatesRecorded, prev.Hash) {
		t.Fatalf("baseline has no privatemode-proxy and its template %s is not listed: %v", prev.Hash, err)
	}
	for i := range rels[1:] {
		rel := &rels[i+1]
		tmpl, err := ParseGatewayComposeTemplate(rel.compose)
		if err != nil {
			t.Fatalf("%s: %v", rel.ComposeHash[:8], err)
		}
		if tmpl.Commit != rel.Commit || tmpl.Repo != "Dstack-TEE/private-ai-gateway" || tmpl.LauncherDigest != gatewayLauncher {
			t.Errorf("%s: slots %+v disagree with the attested source %s", rel.ComposeHash[:8], tmpl, rel.Commit)
		}
		if tmpl.Hash == prev.Hash {
			sameTemplate++
		}
		prev = tmpl
		in := gatewayInput(t, g, rel, policy)
		if detail, err := gatewayComposeRuleDetail(in.GatewaySource); err != nil || !strings.Contains(detail, "refs/heads/main") {
			t.Error("missing trusted branch confirmation")
		}
		for _, got := range [][]FactorResult{evalGatewayComposeBinding(in), evalGatewayMeasurement(in), evalGatewayBootConfig(in)} {
			if got[0].Status != Pass {
				t.Errorf("%s (%s): %s %v: %s", rel.ComposeHash[:8], rel.OSImage, got[0].Name, got[0].Status, got[0].Detail)
			}
		}
	}
	// Changes that kept the template of the compose before them, and so
	// needed no new template entry: 59841f and 04d79a. f9c6a9 returned to
	// an earlier template. 3dcf9d and 261760 changed only a sidecar digest
	// and needed a new template.
	if sameTemplate != 2 {
		t.Errorf("%d changes kept the previous template, want 2", sameTemplate)
	}
}

// TestGatewayComposeTemplateRefusals starts from the compose live on 22 Nov
// under a table that lists only the current template. A compose, quote or OS
// that fails a check of the rule sends no request to GitHub.
func TestGatewayComposeTemplateRefusals(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	otherDigest := strings.Repeat("ab", 32)
	commits := make([]string, 0, len(rels))
	for i := range rels {
		commits = append(commits, rels[i].Commit)
	}

	edit := func(old, repl string) func(string) string {
		return func(s string) string {
			if strings.Count(s, old) != 1 {
				t.Fatalf("anchor %q occurs %d times", old, strings.Count(s, old))
			}
			return strings.Replace(s, old, repl, 1)
		}
	}
	same := func(s string) string { return s }
	tests := []struct {
		name     string
		compose  func(string) string
		change   func(*ReportInput)
		want     string
		requests int64
	}{
		{"current", same, nil, "", 2},
		{"other launcher", edit(gatewayLauncher, otherDigest), nil, "gateway_launcher_digest_allow", 0},
		{"commit on a branch only", edit(now.Commit, branchOnlyCommit), nil, `is "diverged"`, 1},
		{"unknown commit", edit(now.Commit, strings.Repeat("0", 40)), nil, "HTTP 404", 1},
		{"older than the minimum", edit(now.Commit, rels[len(rels)-2].Commit), nil, `is "ahead", want "behind"`, 2},
		{"extra service", edit(`\n  dstack-verifier:\n`, `\n  extra:\n    image: alpine@sha256:`+otherDigest+`\n\n  dstack-verifier:\n`), nil, "gateway_compose_template_allow", 0},
		{"root key allowed", edit(`"allowed_envs":[`, `"allowed_envs":["DSTACK_ROOT_PUBLIC_KEY",`), nil, "gateway_compose_template_allow", 0},
		{"other ingress", edit(`dstack-ingress:2.8@sha256:60e6`, `dstack-ingress:2.8@sha256:60e7`), nil, "gateway_compose_template_allow", 0},
		{"other privatemode-proxy", edit(`privatemode-proxy@sha256:cf04`, `privatemode-proxy@sha256:cf05`), nil, "gateway_compose_template_allow", 0},
		{"other dstack-verifier", edit(`dstack-verifier:0.6.5@sha256:a8f4`, `dstack-verifier:0.6.5@sha256:a8f5`), nil, "gateway_compose_template_allow", 0},
		{"quote signature", same, func(in *ReportInput) { in.GatewayTDX.SignatureErr = errors.New("bad") }, "no valid gateway TDX quote", 0},
		{"quote certificate chain", same, func(in *ReportInput) { in.GatewayTDX.CertChainErr = errors.New("bad") }, "no valid gateway TDX quote", 0},
		{"debug quote", same, func(in *ReportInput) { in.GatewayTDX.DebugEnabled = true }, "no valid gateway TDX quote", 0},
		{"no quote", same, func(in *ReportInput) { in.GatewayTDX = nil }, "no valid gateway TDX quote", 0},
		{"compose not bound", same, func(in *ReportInput) { in.GatewayCompose.Err = errors.New("mismatch") }, "binding failed", 0},
		{"other MRSEAM", same, func(in *ReportInput) { in.GatewayTDX.MRSeam[0] ^= 1 }, "MRSEAM", 0},
		{"missing MRSEAM", same, func(in *ReportInput) { in.GatewayTDX.MRSeam = nil }, "MRSEAM", 0},
		{"no MRSEAM policy", same, func(in *ReportInput) { in.GatewayPolicy.MRSeamAllow = nil }, "gateway_mrseam_allow", 0},
		{"other MRTD", same, func(in *ReportInput) { in.GatewayTDX.MRTD = make([]byte, 48) }, "MRTD", 0},
		{"other RTMR2", same, func(in *ReportInput) { in.GatewayTDX.RTMRs[2][0] ^= 1 }, "RTMR2", 0},
		{"no RTMR1 policy", same, func(in *ReportInput) { in.GatewayPolicy.RTMRAllow[1] = nil }, "needs gateway_mrtd_allow", 0},
		{"no MRTD policy", same, func(in *ReportInput) { in.GatewayPolicy.MRTDAllow = nil }, "needs gateway_mrtd_allow", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t, commits)
			rel := now
			rel.compose = tt.compose(now.compose)
			in := gatewayInput(t, gh.sources(time.Now), &rel, gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:]))
			if tt.change != nil {
				tt.change(in)
				gh.requests.Store(0) // the requests of gatewayInput, before the change
				in.GatewaySource = gh.sources(time.Now).Check(context.Background(), rel.compose, in.GatewayTDX, in.GatewayCompose, in.GatewayPolicy)
			}
			got := evalGatewayComposeBinding(in)[0]
			switch {
			case tt.want == "" && got.Status != Pass:
				t.Fatalf("want Pass, got %v: %s", got.Status, got.Detail)
			case tt.want != "" && (got.Status != Fail || !strings.Contains(got.Detail, tt.want)):
				t.Fatalf("want Fail naming %q, got %v: %s", tt.want, got.Status, got.Detail)
			}
			if n := gh.requests.Load(); n != tt.requests {
				t.Errorf("%d GitHub requests, want %d", n, tt.requests)
			}
		})
	}

	// The 22 Oct compose allowed DSTACK_ROOT_PUBLIC_KEY; today's table refuses it.
	g := newFakeGitHub(t, []string{now.Commit}).sources(time.Now)
	got := evalGatewayComposeBinding(gatewayInput(t, g, &rels[5], gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels)))[0]
	if got.Status != Fail || !strings.Contains(got.Detail, "gateway_compose_template_allow") {
		t.Errorf("aa767d: want Fail on its template, got %v: %s", got.Status, got.Detail)
	}
}

// The OS check of the rule blocks with the default ACI/1 allow_fail list,
// which allows gateway_tee_measurement and gateway_tee_boot_config to fail:
// gateway_compose_binding fails and is enforced.
func TestGatewayComposeRuleOSBlocks(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	g := newFakeGitHub(t, []string{now.Commit}).sources(time.Now)
	for _, field := range []string{"MRSEAM", "RTMR1"} {
		in := gatewayInput(t, g, &now, gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:]))
		if in.GatewaySource.Err != nil {
			t.Fatal(in.GatewaySource.Err)
		}
		name := FactorGWBootConfig
		if field == "MRSEAM" {
			in.GatewayTDX.MRSeam[0] ^= 1
			name = FactorGWMeasurement
		} else {
			in.GatewayTDX.RTMRs[1][0] ^= 1
		}
		in.GatewaySource = g.Check(context.Background(), now.compose, in.GatewayTDX, in.GatewayCompose, in.GatewayPolicy)
		in.Provider, in.Model, in.Nonce = "phalacloud", "m", NewNonce()
		for _, allowFail := range [][]string{ACIDefaultAllowFail, PhalaCloudACIDefaultAllowFail} {
			in.AllowFail = allowFail
			r := BuildReport(in)
			if f := findFactor(t, r, name); f.Status != Fail || f.Enforced {
				t.Errorf("%s = %+v, want an allowed failure", name, f)
			}
			if f := findFactor(t, r, FactorGWComposeBinding); f.Status != Fail || !f.Enforced || !strings.Contains(f.Detail, field) || !r.Blocked() {
				t.Errorf("gateway_compose_binding = %+v blocked=%v, want an enforced failure on %s that blocks", f, r.Blocked(), field)
			}
		}
	}
}

// TestGatewaySourcesCache covers what GatewaySources keeps: a confirmed
// commit until its TTL, a refusal that GitHub answered for a short time, a
// rate limit answer for every commit, and no transport error. Offline, an
// unconfirmed commit fails without a request.
func TestGatewaySourcesCache(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	other := rels[len(rels)-2]
	policy := gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:])
	clock := time.Unix(1_800_000_000, 0)
	tick := func() time.Time { return clock }
	check := func(g *GatewaySources, commit string) error {
		compose := strings.Replace(now.compose, now.Commit, commit, 1)
		in := gatewayInput(t, g, &gatewayRelease{compose: compose, MRTD: now.MRTD, MRSeam: now.MRSeam, RTMR1: now.RTMR1, RTMR2: now.RTMR2}, policy)
		return in.GatewaySource.Err
	}

	gh := newFakeGitHub(t, []string{now.Commit})
	g := gh.sources(tick)
	if r := g.Check(context.Background(), now.compose, nil, nil, MeasurementPolicy{}); r != nil {
		t.Fatalf("no template policy: want nil, got %+v", r)
	}
	if err := check(g, now.Commit); err != nil {
		t.Fatalf("published: %v", err)
	}
	clock = clock.Add(gatewaySourceConfirmedTTL - time.Second)
	if err := check(g, now.Commit); err != nil || gh.requests.Load() != 2 {
		t.Fatalf("within the TTL: err %v, %d requests, want the cached answer", err, gh.requests.Load())
	}
	clock = clock.Add(2 * time.Second)
	if err := check(g, now.Commit); err != nil || gh.requests.Load() != 4 {
		t.Fatalf("after the TTL: err %v, %d requests, want a new request", err, gh.requests.Load())
	}

	unknown := strings.Repeat("0", 40)
	for range 2 {
		if err := check(g, unknown); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
			t.Fatalf("unknown commit: %v", err)
		}
	}
	if gh.requests.Load() != 5 {
		t.Errorf("a refused commit was asked %d times within the failure TTL, want once", gh.requests.Load()-4)
	}
	clock = clock.Add(gatewaySourceFailureTTL)
	_ = check(g, unknown)
	if gh.requests.Load() != 6 {
		t.Errorf("after the failure TTL: %d requests, want 6", gh.requests.Load())
	}

	gh.Close()
	if err := check(g, other.Commit); err == nil {
		t.Fatal("GitHub down: want an error")
	}
	gh2 := newFakeGitHub(t, []string{now.Commit, other.Commit})
	g.baseURL, g.client = gh2.URL, gh2.Client()
	if err := check(g, other.Commit); err != nil {
		t.Errorf("a transport error was kept: %v", err)
	}

	off := newGatewaySources(nil, gh2.URL, gh2.Client(), true, tick)
	if err := check(off, now.Commit); err == nil || !strings.Contains(err.Error(), "offline") || gh2.requests.Load() != 2 {
		t.Errorf("offline: err %v, %d requests", err, gh2.requests.Load())
	}
}

// A rate limit answer (HTTP 403 or 429) stops every request until GitHub
// allows the next one: Retry-After for the secondary limit,
// x-ratelimit-reset for the primary. The wait is capped at
// gatewaySourceMaxBackoff, and a reset time that has passed or a missing
// header waits gatewaySourceFailureTTL.
func TestGatewaySourcesRateLimit(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	policy := gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:])
	clock := time.Unix(1_800_000_000, 0)
	reset := func(d time.Duration) http.Header {
		return http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Ratelimit-Reset": {strconv.FormatInt(clock.Add(d).Unix(), 10)}}
	}
	const secondary = `{"message":"You have exceeded a secondary rate limit. Please wait a few minutes before you try again.","documentation_url":"https://docs.github.com/rest/overview/rate-limits-for-the-rest-api","status":"403"}`
	for name, tc := range map[string]struct {
		code   int
		header http.Header
		body   string
		wait   time.Duration
	}{
		"Retry-After":                   {http.StatusForbidden, http.Header{"Retry-After": {"120"}}, "", 120 * time.Second},
		"429":                           {http.StatusTooManyRequests, http.Header{"Retry-After": {"120"}}, "", 120 * time.Second},
		"x-ratelimit-reset":             {http.StatusForbidden, reset(120 * time.Second), "", 120 * time.Second},
		"Retry-After over the cap":      {http.StatusForbidden, http.Header{"Retry-After": {"9300000000"}}, "", gatewaySourceMaxBackoff},
		"reset over the cap":            {http.StatusForbidden, reset(10 * time.Hour), "", gatewaySourceMaxBackoff},
		"reset in the past":             {http.StatusForbidden, reset(-time.Hour), "", gatewaySourceFailureTTL},
		"no header":                     {http.StatusTooManyRequests, http.Header{}, "", gatewaySourceFailureTTL},
		"403 message names a limit":     {http.StatusForbidden, http.Header{}, secondary, gatewaySourceFailureTTL},
		"403 message in other case":     {http.StatusForbidden, http.Header{}, `{"message":"API Rate Limit exceeded for 192.0.2.1."}`, gatewaySourceFailureTTL},
		"Retry-After as a date":         {http.StatusForbidden, http.Header{"Retry-After": {clock.Add(300 * time.Second).UTC().Format(http.TimeFormat)}}, "", 300 * time.Second},
		"Retry-After past int64":        {http.StatusForbidden, http.Header{"Retry-After": {"99999999999999999999"}}, "", gatewaySourceMaxBackoff},
		"Retry-After 0":                 {http.StatusForbidden, http.Header{"Retry-After": {"0"}}, "", 0},
		"Retry-After date in the past":  {http.StatusForbidden, http.Header{"Retry-After": {clock.Add(-time.Hour).UTC().Format(http.TimeFormat)}}, "", 0},
		"Retry-After date over the cap": {http.StatusForbidden, http.Header{"Retry-After": {clock.Add(10 * time.Hour).UTC().Format(http.TimeFormat)}}, "", gatewaySourceMaxBackoff},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int64
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				maps.Copy(w.Header(), tc.header)
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := clock
			g := newGatewaySources(nil, srv.URL, srv.Client(), false, func() time.Time { return c })
			ask := func(commit string) error {
				compose := strings.Replace(now.compose, now.Commit, commit, 1)
				return gatewayInput(t, g, &gatewayRelease{compose: compose, MRTD: now.MRTD, MRSeam: now.MRSeam, RTMR1: now.RTMR1, RTMR2: now.RTMR2}, policy).GatewaySource.Err
			}
			if err := ask(now.Commit); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", tc.code)) {
				t.Fatalf("first answer: %v", err)
			}
			c = clock.Add(tc.wait - time.Second)
			if err := ask(strings.Repeat("1", 40)); err == nil || !strings.Contains(err.Error(), "rate limit") || requests.Load() != 1 {
				t.Fatalf("another commit within the limit: err %v, %d requests", err, requests.Load())
			}
			c = clock.Add(tc.wait + time.Second)
			_ = ask(strings.Repeat("1", 40))
			if requests.Load() != 2 {
				t.Errorf("after the limit: %d requests, want 2", requests.Load())
			}
		})
	}
}

// An HTTP 403 that is not a rate limit (no Retry-After, x-ratelimit-remaining
// not 0, a message that names no rate limit) refuses its own commit for
// gatewaySourceFailureTTL and does not stop the request for another commit.
func TestGatewaySourcesForbiddenNotRateLimit(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	policy := gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:])
	clock := time.Unix(1_800_000_000, 0)
	for name, body := range map[string]string{
		"no body":       "",
		"other message": `{"message":"Resource not accessible by integration","status":"403"}`,
		"not JSON":      "rate limit",
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int64
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("X-Ratelimit-Remaining", "59")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, body)
			}))
			defer srv.Close()
			c := clock
			g := newGatewaySources(nil, srv.URL, srv.Client(), false, func() time.Time { return c })
			ask := func(commit string) error {
				compose := strings.Replace(now.compose, now.Commit, commit, 1)
				return gatewayInput(t, g, &gatewayRelease{compose: compose, MRTD: now.MRTD, MRSeam: now.MRSeam, RTMR1: now.RTMR1, RTMR2: now.RTMR2}, policy).GatewaySource.Err
			}
			if err := ask(now.Commit); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
				t.Fatalf("first answer: %v", err)
			}
			if err := ask(strings.Repeat("1", 40)); err == nil || strings.Contains(err.Error(), "rate limit") || requests.Load() != 2 {
				t.Fatalf("another commit: err %v, %d requests; want its own answer and 2 requests", err, requests.Load())
			}
			c = clock.Add(gatewaySourceFailureTTL - time.Second)
			if err := ask(now.Commit); err == nil || requests.Load() != 2 {
				t.Fatalf("same commit within the failure time: err %v, %d requests; want the kept refusal", err, requests.Load())
			}
		})
	}
}

// retryAfterWait refuses a negative or unreadable Retry-After, so the header
// counts as absent. A 403 with only such a header is then not a rate limit
// (rateLimitRetryAt), and a 429 with it waits gatewaySourceFailureTTL.
func TestRetryAfterWaitRefusesNegativeAndMalformed(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	for _, value := range []string{"-10", "invalid", "1.5", "", "-99999999999999999999"} {
		if wait, ok := retryAfterWait(value, clock); ok {
			t.Errorf("retryAfterWait(%q) = %v, true; want false", value, wait)
		}
		header := http.Header{"Retry-After": {value}}
		forbidden := &http.Response{StatusCode: http.StatusForbidden, Header: header}
		if got := rateLimitRetryAt(forbidden, nil, clock); !got.IsZero() {
			t.Errorf("403 with Retry-After %q: block until %v, want no block", value, got)
		}
		tooMany := &http.Response{StatusCode: http.StatusTooManyRequests, Header: header}
		if got, want := rateLimitRetryAt(tooMany, nil, clock), clock.Add(gatewaySourceFailureTTL); !got.Equal(want) {
			t.Errorf("429 with Retry-After %q: block until %v, want %v", value, got, want)
		}
	}
}

// A shorter wait from a request already in progress does not end an active block early.
func TestGatewaySourcesBlockNotShortened(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	g := newGatewaySources(nil, "", nil, false, func() time.Time { return clock })
	key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", commit: strings.Repeat("1", 40)}
	for _, wait := range []time.Duration{50 * time.Minute, time.Minute} {
		g.record(key, &githubAnswerError{err: errors.New("HTTP 403"), retryAt: clock.Add(wait)})
	}
	if want := clock.Add(50 * time.Minute); !g.blockedUntil.Equal(want) {
		t.Errorf("blockedUntil = %v, want %v", g.blockedUntil, want)
	}
}

// The caches of answers keep at most maxGatewaySourceEntries entries each.
func TestGatewaySourcesCacheBound(t *testing.T) {
	commits := make([]string, maxGatewaySourceEntries+2)
	for i := range commits {
		commits[i] = fmt.Sprintf("%040x", i+1)
	}
	gh := newFakeGitHub(t, commits)
	g := gh.sources(time.Now)
	for i, c := range commits[1:] {
		key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", minCommit: commits[0], commit: c}
		if err := g.checkPublished(context.Background(), key); err != nil {
			t.Fatalf("published %s: %v", c, err)
		}
		key.commit = fmt.Sprintf("f%039x", i)
		if err := g.checkPublished(context.Background(), key); err == nil {
			t.Fatalf("unknown %s: want an error", key.commit)
		}
	}
	if len(g.confirmed) > maxGatewaySourceEntries || len(g.failed) > maxGatewaySourceEntries {
		t.Errorf("%d confirmed and %d failed entries, want at most %d each", len(g.confirmed), len(g.failed), maxGatewaySourceEntries)
	}
}

// Each slot occurs exactly once, and the compose names one GitHub source
// repository.
func TestParseGatewayComposeTemplateSlots(t *testing.T) {
	rels := loadGatewayReleases(t)
	compose := rels[len(rels)-1].compose
	if _, err := ParseGatewayComposeTemplate(compose); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ compose, want string }{
		"second commit":     {compose + `PRIVATE_AI_GATEWAY_REPO_COMMIT=` + strings.Repeat("a", 40), "2 commit slots"},
		"second config_rev": {compose + `private-ai-gateway.config-rev: \"7\"`, "2 config_rev slots"},
		"second launcher":   {compose + `image: ghcr.io/redpill-ai/private-ai-launcher@sha256:` + strings.Repeat("a", 64), "2 launcher slots"},
		"no launcher":       {strings.Replace(compose, "private-ai-launcher@sha256:", "private-ai-launcher@sha512:", 1), "0 launcher slots"},
		"second repository": {compose + `PRIVATE_AI_GATEWAY_REPO_URL=https://github.com/other/gateway.git\n`, "names 2 GitHub source repositories"},
		"no repository":     {strings.Replace(compose, "https://github.com/Dstack-TEE", "https://gitlab.com/Dstack-TEE", 1), "names 0 GitHub source repositories"},
	} {
		if _, err := ParseGatewayComposeTemplate(tc.compose); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

// The compare answer must carry status; members teep does not read are
// accepted, and an answer over the read limit fails.
func TestGatewaySourcesCompareAnswer(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	policy := gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:])
	complete := fmt.Sprintf(`{"status":"identical","base_commit":{"sha":%q},"merge_base_commit":{"sha":%q},"ahead_by":0,"behind_by":0,"total_commits":0,"commits":[],"files":[],"extra":true}`, now.Commit, now.Commit)
	const testCompareLimit = 1024
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"extra members":   {complete, ""},
		"status only":     {`{"status":"identical"}`, "incomplete"},
		"missing base":    {strings.Replace(complete, "base_commit", "ignored", 1), "incomplete"},
		"null count":      {strings.Replace(complete, `"behind_by":0`, `"behind_by":null`, 1), "incomplete"},
		"other ancestor":  {strings.ReplaceAll(complete, now.Commit, strings.Repeat("e", 40)), "inconsistent"},
		"forward changes": {strings.Replace(complete, `"total_commits":0`, `"total_commits":1`, 1), "inconsistent"},
		"nonempty files":  {strings.Replace(complete, `"files":[]`, `"files":[{}]`, 1), "inconsistent"},
		"wrong count":     {strings.Replace(complete, `"behind_by":0`, `"behind_by":1`, 1), "inconsistent"},
		"no status":       {`{"ahead_by":0}`, "no status"},
		"malformed":       {`{"status":`, "no status"},
		"too large":       {`{"status":"behind","x":"` + strings.Repeat("a", testCompareLimit) + `"}`, "more than"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			g := newGatewaySources(nil, srv.URL, srv.Client(), false, time.Now)
			g.maxCompareBytes = testCompareLimit
			err := gatewayInput(t, g, &now, policy).GatewaySource.Err
			if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// Concurrent checks share one GatewaySources.
func TestGatewaySourcesConcurrent(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	policy := gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:])
	gh := newFakeGitHub(t, []string{now.Commit})
	g := gh.sources(time.Now)
	g.maxEntries = 2
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			commit := now.Commit
			if i%2 == 1 {
				commit = fmt.Sprintf("%040x", i)
			}
			compose := strings.Replace(now.compose, now.Commit, commit, 1)
			err := gatewayInput(t, g, &gatewayRelease{compose: compose, MRTD: now.MRTD, MRSeam: now.MRSeam, RTMR1: now.RTMR1, RTMR2: now.RTMR2}, policy).GatewaySource.Err
			if (commit == now.Commit) != (err == nil) {
				t.Errorf("commit %s: %v", commit, err)
			}
		})
	}
	wg.Wait()
}

// Concurrent first checks of one commit send one pair of GitHub compare
// requests, and every check gets the answer. The fake GitHub holds each
// request until all checks have started or 200 ms have passed, so checks
// that do not share the requests each send their own.
func TestGatewaySourcesConcurrentFirstChecksShareRequests(t *testing.T) {
	const checks = 8
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	policy := gatewayRulePolicy(t, []string{gatewayTemplateNow}, rels[len(rels)-1:])
	gh := newFakeGitHub(t, []string{now.Commit})
	release := make(chan struct{})
	var held atomic.Int64
	next := gh.Config.Handler
	gh.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if held.Add(1) == checks {
			close(release)
		}
		select {
		case <-release:
		case <-time.After(200 * time.Millisecond):
		}
		next.ServeHTTP(w, r)
	})
	g := gh.sources(time.Now)
	var wg sync.WaitGroup
	for range checks {
		wg.Go(func() {
			if err := gatewayInput(t, g, &now, policy).GatewaySource.Err; err != nil {
				t.Errorf("check: %v", err)
			}
		})
	}
	wg.Wait()
	if n := gh.requests.Load(); n != 2 {
		t.Fatalf("%d concurrent first checks sent %d GitHub requests, want 2", checks, n)
	}
}

// A caller whose context ends stops waiting, but the shared requests go on
// and another caller of the same key gets GitHub's answer. The test does not
// show whether the second caller joined the shared call or read the answer
// that it recorded; either way only the requests of the first caller are
// sent, which shows that they were not ended with its context.
func TestGatewaySourcesSharedCheckOutlivesCanceledCaller(t *testing.T) {
	rels := loadGatewayReleases(t)
	now := rels[len(rels)-1]
	gh := newFakeGitHub(t, []string{now.Commit})
	release := make(chan struct{})
	arrived := make(chan struct{}, 8)
	next := gh.Config.Handler
	gh.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		next.ServeHTTP(w, r)
	})
	g := gh.sources(time.Now)
	key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", minCommit: now.Commit, commit: now.Commit}

	ctx, cancel := context.WithCancel(t.Context())
	canceled := make(chan error, 1)
	go func() { canceled <- g.checkPublished(ctx, key) }()
	<-arrived
	waiting := make(chan error, 1)
	go func() { waiting <- g.checkPublished(t.Context(), key) }()
	cancel()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller: err = %v, want context.Canceled", err)
	}
	close(release)
	if err := <-waiting; err != nil {
		t.Fatalf("other caller: %v", err)
	}
	if n := gh.requests.Load(); n != 2 {
		t.Fatalf("%d GitHub requests, want 2", n)
	}
}

// panicTransport panics on every request and counts the requests.
type panicTransport struct{ n *atomic.Int64 }

func (p panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	p.n.Add(1)
	panic("test: transport panic")
}

// A panic in the shared check becomes an error for the caller instead of
// ending the process, and is not cached: the next check sends a request.
func TestGatewaySourcesSharedCheckPanicIsError(t *testing.T) {
	var requests atomic.Int64
	g := newGatewaySources(nil, "https://github.invalid", &http.Client{Transport: panicTransport{&requests}}, false, time.Now)
	key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", minCommit: strings.Repeat("1", 40), commit: strings.Repeat("2", 40)}
	for i := range 2 {
		err := g.checkPublished(t.Context(), key)
		if err == nil || !strings.Contains(err.Error(), "panicked: test: transport panic") {
			t.Fatalf("check %d: err = %v, want the panic as an error", i, err)
		}
	}
	if n := requests.Load(); n != 2 {
		t.Fatalf("%d requests, want 2: a panic must not be cached", n)
	}
}

// Closing the stop channel ends a shared check that is still waiting for
// GitHub, and the caller gets an error.
func TestGatewaySourcesStopEndsSharedCheck(t *testing.T) {
	arrived := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	stop := make(chan struct{})
	g := newGatewaySources(stop, srv.URL, srv.Client(), false, time.Now)
	key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", minCommit: strings.Repeat("1", 40), commit: strings.Repeat("2", 40)}
	done := make(chan error, 1)
	go func() { done <- g.checkPublished(t.Context(), key) }()
	<-arrived
	close(stop)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(gatewaySourceTimeout / 2):
		t.Fatal("the shared check did not end when stop closed")
	}
}

// countTransport answers every request with HTTP 404 and counts the requests.
type countTransport struct{ n *atomic.Int64 }

func (c countTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
}

// A caller whose context has already ended gets its context error and
// starts no shared check, so no GitHub request is sent for it.
func TestGatewaySourcesCanceledCallerSendsNoRequest(t *testing.T) {
	var requests atomic.Int64
	g := newGatewaySources(nil, "https://github.invalid", &http.Client{Transport: countTransport{&requests}}, false, time.Now)
	key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", minCommit: strings.Repeat("1", 40), commit: strings.Repeat("2", 40)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := g.checkPublished(ctx, key); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	// Do joins a shared check of key that is still in progress and waits
	// for it, so the count below includes the requests of such a check.
	ran := false
	_, _, _ = g.flight.Do(key.id(), func() (any, error) { ran = true; return true, nil })
	if !ran {
		t.Error("the canceled caller started a shared check")
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("%d GitHub requests for a canceled caller, want 0", n)
	}
}

// After the stop channel has closed, a check sends no GitHub request and
// the caller gets an error.
func TestGatewaySourcesStoppedSendsNoRequest(t *testing.T) {
	var requests atomic.Int64
	stop := make(chan struct{})
	close(stop)
	g := newGatewaySources(stop, "https://github.invalid", &http.Client{Transport: countTransport{&requests}}, false, time.Now)
	key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", minCommit: strings.Repeat("1", 40), commit: strings.Repeat("2", 40)}
	for i := range 20 {
		if err := g.checkPublished(t.Context(), key); !errors.Is(err, context.Canceled) {
			t.Fatalf("check %d: err = %v, want context.Canceled", i, err)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("%d GitHub requests after stop closed, want 0", n)
	}
}

func TestGatewayUntrustedHEAD(t *testing.T) {
	// A branch or tag named HEAD would accept the candidate. The trusted
	// branch is absent, so no comparison with the minimum is permitted.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/compare/refs/heads/main...") {
			http.NotFound(w, r)
			return
		}
		t.Error("used ambiguous HEAD or queried minimum after missing branch")
		_, _ = w.Write([]byte(`{"status":"identical"}`))
	}))
	defer srv.Close()
	gh := &fakeGitHub{Server: srv}
	key := gatewaySourceKey{repo: "Dstack-TEE/private-ai-gateway", minCommit: strings.Repeat("1", 40), commit: strings.Repeat("2", 40)}
	if err := gh.sources(time.Now).checkPublished(t.Context(), key); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Error("missing trusted branch must fail")
	}
}

func TestGatewayAncestryCase(t *testing.T) {
	head := strings.Repeat("a", 40)
	body := fmt.Sprintf(`{"status":"behind","base_commit":{"sha":%q},"merge_base_commit":{"sha":%q},"ahead_by":0,"behind_by":1,"total_commits":0,"commits":[],"files":[]}`, strings.ToUpper(head), head)
	if err := verifyAncestry([]byte(body), gatewayPublicationBranch, head); err == nil {
		t.Fatal("same commit with a positive distance passed")
	}
}
