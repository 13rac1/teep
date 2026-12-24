package attestation

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// gatewayTemplateSlots are the values of the private-ai-gateway app_compose
// that a gateway release may change without changing its template: the
// gateway source commit, the config revision label and the launcher image
// digest. Each must occur exactly once. Everything else in the app_compose,
// including the dstack-verifier and Privatemode proxy images, the pre-launch
// script, allowed_envs, the service set and the dstack-ingress image, is
// fixed by the template hash.
var gatewayTemplateSlots = []struct {
	name string
	re   *regexp.Regexp
}{
	{"commit", regexp.MustCompile(`PRIVATE_AI_GATEWAY_REPO_COMMIT=([0-9a-f]{40})`)},
	{"config_rev", regexp.MustCompile(`private-ai-gateway\.config-rev: \\"(\d+)\\"`)},
	{"launcher", regexp.MustCompile(`image: ghcr\.io/redpill-ai/private-ai-launcher@sha256:([0-9a-f]{64})`)},
}

var gatewayRepoRe = regexp.MustCompile(`PRIVATE_AI_GATEWAY_REPO_URL=https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\.git\\n`)

// GatewayComposeTemplate is an ACI gateway app_compose split into its
// template and its slot values.
type GatewayComposeTemplate struct {
	// Hash is the hex sha256 of the raw app_compose with each slot value
	// replaced by "{" + slot name + "}".
	Hash           string
	Repo           string // owner/name on github.com
	Commit         string
	LauncherDigest string
}

// ParseGatewayComposeTemplate splits a raw private-ai-gateway app_compose
// into its template hash and slot values.
func ParseGatewayComposeTemplate(appCompose string) (GatewayComposeTemplate, error) {
	var t GatewayComposeTemplate
	repos := gatewayRepoRe.FindAllStringSubmatch(appCompose, -1)
	if len(repos) != 1 {
		return t, fmt.Errorf("gateway app_compose names %d GitHub source repositories, want 1", len(repos))
	}
	t.Repo = repos[0][1]
	vals := map[string]string{}
	s := appCompose
	for _, slot := range gatewayTemplateSlots {
		loc := slot.re.FindAllStringSubmatchIndex(s, -1)
		if len(loc) != 1 {
			return t, fmt.Errorf("gateway app_compose has %d %s slots, want 1", len(loc), slot.name)
		}
		vals[slot.name] = s[loc[0][2]:loc[0][3]]
		s = s[:loc[0][2]] + "{" + slot.name + "}" + s[loc[0][3]:]
	}
	sum := sha256.Sum256([]byte(s))
	t.Hash = hex.EncodeToString(sum[:])
	t.Commit = vals["commit"]
	t.LauncherDigest = vals["launcher"]
	return t, nil
}

// gitHubAPIURL is the GitHub REST API that GatewaySources asks.
const gitHubAPIURL = "https://api.github.com"

const (
	// gatewaySourceTimeout bounds one GatewaySources.Check, inside the
	// longer deadline of the verification that calls it.
	gatewaySourceTimeout = 30 * time.Second
	// gatewaySourceConfirmedTTL is how long a confirmed commit is not asked
	// about again. A force-push can remove a commit from the main branch.
	gatewaySourceConfirmedTTL = time.Hour
	// gatewaySourceFailureTTL is how long an answer of GitHub that refused a
	// commit is kept, so that one response cannot use up the request quota.
	gatewaySourceFailureTTL = time.Minute
	// gatewaySourceMaxBackoff bounds the wait that a rate limit answer sets.
	gatewaySourceMaxBackoff = time.Hour
	// maxGatewaySourceEntries bounds each cache of one GatewaySources.
	maxGatewaySourceEntries = 1024
	maxGitHubCompareBytes   = 1 << 20
)

// GatewaySourceResult is the result of the gateway compose rule.
type GatewaySourceResult struct {
	Template GatewayComposeTemplate
	Err      error
}

// Operator-approved templates must publish their source on this branch.
const gatewayPublicationBranch = "refs/heads/main"

// gatewaySourceKey names one question to GitHub.
type gatewaySourceKey struct{ repo, minCommit, commit string }

// id returns the key under which GatewaySources caches and shares the answer
// for k. It names all three fields.
func (k gatewaySourceKey) id() string { return k.repo + "\x00" + k.minCommit + "\x00" + k.commit }

type gatewaySourceFailure struct {
	err   error
	until time.Time
}

// githubAnswerError is a refusal that GitHub answered, which GatewaySources
// keeps for gatewaySourceFailureTTL. retryAt is set by a rate limit answer.
type githubAnswerError struct {
	err     error
	retryAt time.Time
}

func (e *githubAnswerError) Error() string { return e.err.Error() }

// GatewaySources applies the gateway compose rule (gateway_compose_template_allow)
// and asks GitHub whether the gateway's source commit is published. It keeps
// confirmed commits for gatewaySourceConfirmedTTL and refusals that GitHub
// answered for gatewaySourceFailureTTL, and sends no request while a rate
// limit answer is in effect. It is safe for concurrent use.
type GatewaySources struct {
	baseURL         string
	client          *http.Client
	offline         bool
	timeout         time.Duration
	now             func() time.Time
	maxEntries      int
	maxCompareBytes int64
	// stop closes when the owner of the GatewaySources shuts down; it ends
	// shared requests that are still running.
	stop <-chan struct{}

	// flight combines concurrent checks of one key into one pair of
	// GitHub requests.
	flight singleflight.Group

	mu           sync.Mutex
	confirmed    map[string]time.Time
	failed       map[string]gatewaySourceFailure
	blockedUntil time.Time
}

// NewGatewaySources returns a GatewaySources that asks api.github.com with
// client. Offline, it sends no request. Requests that are still running end
// when stop closes; the proxy passes the Done channel of its lifecycle.
func NewGatewaySources(stop <-chan struct{}, client *http.Client, offline bool) *GatewaySources {
	return newGatewaySources(stop, gitHubAPIURL, client, offline, time.Now)
}

func newGatewaySources(stop <-chan struct{}, baseURL string, client *http.Client, offline bool, now func() time.Time) *GatewaySources {
	return &GatewaySources{baseURL: baseURL, client: client, offline: offline, timeout: gatewaySourceTimeout, now: now,
		maxEntries: maxGatewaySourceEntries, maxCompareBytes: maxGitHubCompareBytes, stop: stop, confirmed: map[string]time.Time{}, failed: map[string]gatewaySourceFailure{}}
}

// Check applies the gateway compose rule of p to the gateway's app_compose.
// It returns nil when p sets no compose template. It checks, in this order,
// that the template and the launcher are listed, that the gateway quote is
// valid and binds the app_compose, and that the gateway OS is listed, before
// it asks GitHub. A compose that fails any of these sends no request.
func (g *GatewaySources) Check(ctx context.Context, appCompose string, tdx *TDXVerifyResult, compose *ComposeBindingResult, p MeasurementPolicy) *GatewaySourceResult {
	if !p.HasComposeTemplatePolicy() {
		return nil
	}
	t, err := checkGatewayRule(appCompose, tdx, compose, p)
	r := &GatewaySourceResult{Template: t, Err: err}
	if err == nil {
		r.Err = g.checkPublished(ctx, gatewaySourceKey{repo: t.Repo, minCommit: p.Compose.MinCommit, commit: t.Commit})
	}
	return r
}

// checkGatewayRule makes the checks of the rule that need no network.
func checkGatewayRule(appCompose string, tdx *TDXVerifyResult, compose *ComposeBindingResult, p MeasurementPolicy) (GatewayComposeTemplate, error) {
	t, err := ParseGatewayComposeTemplate(appCompose)
	switch {
	case err != nil:
		return t, err
	case !containsAllowlist(p.Compose.TemplateAllow, t.Hash):
		return t, fmt.Errorf("gateway compose template %s not in gateway_compose_template_allow", t.Hash)
	case !containsAllowlist(p.Compose.LauncherDigestAllow, t.LauncherDigest):
		return t, fmt.Errorf("gateway launcher sha256:%s not in gateway_launcher_digest_allow", t.LauncherDigest)
	case tdx == nil || tdx.ParseErr != nil || tdx.CertChainErr != nil || tdx.SignatureErr != nil || tdx.DebugEnabled:
		return t, errors.New("gateway compose rule: no valid gateway TDX quote (parse, certificate chain, signature, debug off)")
	case compose == nil || !compose.Checked || compose.Err != nil:
		return t, errors.New("gateway compose rule: the gateway quote does not bind the app_compose")
	}
	return t, checkGatewayOS(tdx, p)
}

// The compose rule requires both the Intel TDX module and the guest OS
// measurements even when the separate measurement factors may fail.
func checkGatewayOS(tdx *TDXVerifyResult, p MeasurementPolicy) error {
	if !p.HasMRTDPolicy() || !p.HasMRSeamPolicy() || !p.HasRTMRPolicy(1) || !p.HasRTMRPolicy(2) {
		return errors.New("gateway_compose_template_allow needs gateway_mrtd_allow, gateway_mrseam_allow, gateway_rtmr1_allow and gateway_rtmr2_allow")
	}
	for _, m := range []struct {
		name  string
		allow map[string]struct{}
		value []byte
	}{
		{"MRSEAM", p.MRSeamAllow, tdx.MRSeam},
		{"MRTD", p.MRTDAllow, tdx.MRTD},
		{"RTMR1", p.RTMRAllow[1], tdx.RTMRs[1][:]},
		{"RTMR2", p.RTMRAllow[2], tdx.RTMRs[2][:]},
	} {
		v := hex.EncodeToString(m.value)
		matched := 0
		for allowed := range m.allow {
			matched |= subtle.ConstantTimeCompare([]byte(allowed), []byte(v))
		}
		if len(m.value) != 48 || matched != 1 {
			return fmt.Errorf("gateway compose rule: gateway %s %s... not in its allowlist", m.name, prefixHex(v))
		}
	}
	return nil
}

// checkPublished asks GitHub whether the commit is on the main branch of
// the repository and descends from the minimum commit, unless a cached
// answer or a rate limit decides. This proves that the commit is published,
// not that anyone reviewed it and not that it is recent. Offline,
// or with GitHub unreachable, a commit not confirmed fails. A transport or
// context error is not kept.
//
// Concurrent checks of one key share one pair of requests. The shared
// requests do not stop when one caller's context ends: g.timeout and the
// stop channel of the owner bound them, and each caller waits only as long
// as its own context allows.
func (g *GatewaySources) checkPublished(ctx context.Context, key gatewaySourceKey) error {
	if done, err := g.cached(key); done {
		return err
	}
	if g.offline {
		return errors.New("offline: publication of the gateway commit not checked")
	}
	// A caller whose context has already ended starts no shared check: the
	// shared requests would run on for g.timeout with no caller to wait for.
	if err := ctx.Err(); err != nil {
		return compareError(key.repo, err)
	}
	ch := g.flight.DoChan(key.id(), func() (any, error) {
		return nil, g.askShared(ctx, key)
	})
	select {
	case r := <-ch:
		return r.Err
	case <-ctx.Done():
		return compareError(key.repo, ctx.Err())
	}
}

// askShared runs the shared check of key, for every caller that waits on it.
// It runs in the singleflight goroutine, not in a caller's goroutine, so a
// panic would end the process: a panic becomes an error for the callers, with
// a warning, and is not cached. The requests run on a context that keeps the
// values of ctx but not its cancellation, bounded by g.timeout and ended
// when g.stop closes.
func (g *GatewaySources) askShared(ctx context.Context, key gatewaySourceKey) (err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("GitHub publication check panicked", "repo", key.repo, "commit", key.commit, "panic", r)
			err = fmt.Errorf("GitHub publication check of github.com/%s panicked: %v", key.repo, r)
		}
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.timeout)
	defer cancel()
	if g.stop != nil {
		// A closed stop channel cancels ctx before askGitHub reads it, so no
		// request starts after the owner has stopped.
		select {
		case <-g.stop:
			cancel()
		default:
			go func() {
				select {
				case <-g.stop:
					cancel()
				case <-ctx.Done():
				}
			}()
		}
	}
	return g.askGitHub(ctx, key)
}

// askGitHub sends the two compare requests for key and records the answer.
// It reads the cache again first: a shared call that ended after this
// caller's first read has recorded its answer. A cached answer is returned
// even when ctx has ended; otherwise an ended ctx sends no request.
func (g *GatewaySources) askGitHub(ctx context.Context, key gatewaySourceKey) error {
	if done, err := g.cached(key); done {
		return err
	}
	// http.Client sends a request on an ended context to a transport that
	// does not check the context, so check it here.
	if err := ctx.Err(); err != nil {
		return compareError(key.repo, err)
	}
	err := g.compare(ctx, key.repo, gatewayPublicationBranch, key.commit)
	if err == nil {
		err = g.compare(ctx, key.repo, key.commit, key.minCommit)
	}
	g.record(key, err)
	return err
}

func (g *GatewaySources) cached(key gatewaySourceKey) (bool, error) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if exp, ok := g.confirmed[key.id()]; ok && now.Before(exp) {
		return true, nil
	}
	if f, ok := g.failed[key.id()]; ok && now.Before(f.until) {
		return true, f.err
	}
	if now.Before(g.blockedUntil) {
		return true, fmt.Errorf("GitHub rate limit: no request until %s", g.blockedUntil.UTC().Format(time.RFC3339))
	}
	return false, nil
}

func (g *GatewaySources) record(key gatewaySourceKey, err error) {
	now := g.now()
	var answer *githubAnswerError
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case err == nil:
		if len(g.confirmed) >= g.maxEntries {
			clear(g.confirmed)
		}
		g.confirmed[key.id()] = now.Add(gatewaySourceConfirmedTTL)
	case errors.As(err, &answer):
		if len(g.failed) >= g.maxEntries {
			clear(g.failed)
		}
		g.failed[key.id()] = gatewaySourceFailure{err: err, until: now.Add(gatewaySourceFailureTTL)}
		if t := minTime(answer.retryAt, now.Add(gatewaySourceMaxBackoff)); t.After(g.blockedUntil) {
			g.blockedUntil = t
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// compareError gives err the prefix of a failed GitHub compare request for
// repo, keeping err for errors.Is and errors.As.
func compareError(repo string, err error) error {
	return fmt.Errorf("GitHub compare for github.com/%s: %w", repo, err)
}

// Put the expected ancestor last. A successful comparison then has no
// forward commits or changed files, even across a long release history.
func (g *GatewaySources) compare(ctx context.Context, repo, base, head string) error {
	url := fmt.Sprintf("%s/repos/%s/compare/%s...%s?per_page=1", g.baseURL, repo, base, head)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := g.client.Do(req)
	if err != nil {
		return compareError(repo, err)
	}
	defer resp.Body.Close()
	limit := g.maxCompareBytes
	if limit <= 0 {
		limit = maxGitHubCompareBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return compareError(repo, err)
	}
	if resp.StatusCode != http.StatusOK {
		return &githubAnswerError{err: fmt.Errorf("GitHub compare %s...%s in github.com/%s: HTTP %d", base, head, repo, resp.StatusCode),
			retryAt: rateLimitRetryAt(resp, body, g.now())}
	}
	if int64(len(body)) > limit {
		return &githubAnswerError{err: fmt.Errorf("GitHub compare for github.com/%s: more than %d bytes", repo, limit)}
	}
	if err := verifyAncestry(body, base, head); err != nil {
		return &githubAnswerError{err: fmt.Errorf("GitHub compare for github.com/%s: %w", repo, err)}
	}
	return nil
}

type comparedCommit struct {
	SHA string `json:"sha"`
}

func verifyAncestry(body []byte, base, head string) error {
	var cmp struct {
		Status  string         `json:"status"`
		Base    comparedCommit `json:"base_commit"`
		Merge   comparedCommit `json:"merge_base_commit"`
		Ahead   *int           `json:"ahead_by"`
		Behind  *int           `json:"behind_by"`
		Total   *int           `json:"total_commits"`
		Commits []struct{}     `json:"commits"`
		Files   []struct{}     `json:"files"`
	}
	_, missing, err := jsonstrict.Unmarshal(body, &cmp)
	if err != nil || cmp.Status == "" {
		return errors.New("invalid comparison or no status")
	}
	if cmp.Status != "behind" && cmp.Status != "identical" {
		return fmt.Errorf("compare %s...%s is %q, want %q or identical", base, head, cmp.Status, "behind")
	}
	if len(missing) > 0 || cmp.Ahead == nil || cmp.Behind == nil || cmp.Total == nil || cmp.Commits == nil || cmp.Files == nil {
		return errors.New("incomplete GitHub comparison")
	}
	if *cmp.Ahead != 0 || *cmp.Total != 0 || len(cmp.Commits) > 0 || len(cmp.Files) > 0 || *cmp.Behind < 0 {
		return errors.New("inconsistent comparison counts")
	}
	baseBytes, err := hex.DecodeString(cmp.Base.SHA)
	if err != nil || len(baseBytes) != 20 || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(baseBytes)), []byte(cmp.Base.SHA)) != 1 || (base != gatewayPublicationBranch && subtle.ConstantTimeCompare([]byte(cmp.Base.SHA), []byte(base)) != 1) || subtle.ConstantTimeCompare([]byte(cmp.Merge.SHA), []byte(head)) != 1 {
		return errors.New("inconsistent comparison base or ancestor")
	}
	same := subtle.ConstantTimeCompare([]byte(cmp.Base.SHA), []byte(head)) == 1
	if same != (cmp.Status == "identical") || same != (*cmp.Behind == 0) {
		return errors.New("inconsistent ancestry status")
	}
	return nil
}

// rateLimitRetryAt returns when GitHub allows the next request after a rate
// limit answer, or zero for another answer. GitHub answers a rate limit with
// HTTP 403 or 429 (docs.github.com, "Rate limits for the REST API"). An
// HTTP 429 is always a rate limit. An HTTP 403 is one when it has
// Retry-After, when x-ratelimit-remaining is 0, or when the message of its
// body names a rate limit (messageNamesRateLimit); any other 403 refuses
// only its own commit. A secondary rate limit sends Retry-After; the primary
// limit sends x-ratelimit-remaining 0 and x-ratelimit-reset in Unix seconds.
// Without either, or with a reset time that has passed, teep waits
// gatewaySourceFailureTTL, as GitHub asks ("at least one minute").
func rateLimitRetryAt(resp *http.Response, body []byte, now time.Time) time.Time {
	wait, hasRetryAfter := retryAfterWait(resp.Header.Get("Retry-After"), now)
	exhausted := resp.Header.Get("X-Ratelimit-Remaining") == "0"
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		// Always a rate limit; the wait is chosen below.
	case http.StatusForbidden:
		if !hasRetryAfter && !exhausted && !messageNamesRateLimit(body) {
			return time.Time{}
		}
	default:
		return time.Time{}
	}
	if hasRetryAfter {
		return now.Add(wait)
	}
	if exhausted {
		if reset, err := strconv.ParseInt(resp.Header.Get("X-Ratelimit-Reset"), 10, 64); err == nil && time.Unix(reset, 0).After(now) {
			return time.Unix(reset, 0)
		}
	}
	return now.Add(gatewaySourceFailureTTL)
}

// retryAfterWait parses a Retry-After value, either seconds or an HTTP date
// (RFC 9110, section 10.2.3), into a wait from now. It reports false for a
// missing or unreadable value, or for negative seconds. A date that has
// passed gives a wait of zero. Seconds are parsed as int64 on every platform,
// and a positive value past the int64 range counts as the largest wait. The
// wait is capped at gatewaySourceMaxBackoff before seconds become a duration,
// so a large value cannot overflow.
func retryAfterWait(value string, now time.Time) (time.Duration, bool) {
	seconds, err := strconv.ParseInt(value, 10, 64)
	if errors.Is(err, strconv.ErrRange) && seconds > 0 {
		err = nil // ParseInt returned math.MaxInt64.
	}
	if err == nil {
		if seconds < 0 {
			return 0, false
		}
		return time.Duration(min(seconds, int64(gatewaySourceMaxBackoff/time.Second))) * time.Second, true
	}
	date, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	return min(max(date.Sub(now), 0), gatewaySourceMaxBackoff), true
}

// messageNamesRateLimit reports whether body is a GitHub error object whose
// message contains "rate limit", in any letter case. A body that is not a
// JSON object with a string message does not.
func messageNamesRateLimit(body []byte) bool {
	// GitHub's error object has other members (documentation_url, status),
	// which teep does not read.
	var answer struct {
		Message string `json:"message"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &answer); err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(answer.Message), "rate limit")
}
