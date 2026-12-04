package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// maxComposeManagerActions bounds the action log of one compose-manager
// attestation.
const maxComposeManagerActions = 10_000

// ComposeManagerAction is one entry of the compose-manager action log, with
// the members that nearai/compose-manager defines (DeploymentAction).
type ComposeManagerAction struct {
	Timestamp  string    `json:"timestamp"`
	Action     string    `json:"action"`
	Tag        string    `json:"tag,omitempty"`
	Commit     string    `json:"commit,omitempty"`
	File       string    `json:"file,omitempty"`
	FileSHA256 string    `json:"file_sha256,omitempty"`
	Services   []*string `json:"services,omitempty"`
	Container  string    `json:"container,omitempty"`
	Image      string    `json:"image,omitempty"`
}

// composeManagerEvidence is the compose_manager_attestation member of a NEAR
// model entry, as served by compose-manager's /v1/attestation/report.
type composeManagerEvidence struct {
	Actions     json.RawMessage `json:"actions"`
	ActionsHash string          `json:"actions_hash"`
	Nonce       string          `json:"nonce"`
	NonceSource string          `json:"nonce_source"`
	Quote       string          `json:"quote"`
	EventLog    string          `json:"event_log"`
	ReportData  string          `json:"report_data"`
	VMConfig    string          `json:"vm_config,omitempty"`
}

// ComposeManagerResult is the verification of the compose_manager_attestation
// of a NEAR model instance. NEAR's model CVM compose runs compose-manager,
// which starts the inference proxy and the model server after boot from
// files of nearai/cvm-compose-files, so neither is in RTMR3 or MRConfigID.
// compose-manager records each deployment in an action log and serves a
// second TDX quote whose REPORTDATA is sha256(canonical action log) followed
// by the client nonce.
type ComposeManagerResult struct {
	// Err is set when the evidence is missing or malformed.
	Err error
	// Quote is the verification of the compose-manager quote.
	Quote *TDXVerifyResult
	// MeasurementErr is set when the instance quote is not verified, or when
	// a TD measurement of the quote differs from the instance quote.
	MeasurementErr error
	// BindErr is set when REPORTDATA is not sha256(actions) || nonce.
	BindErr error
	// Actions is the action log that the quote binds when BindErr is nil.
	Actions []ComposeManagerAction
	// Deployments are the compose files of the bound log, Running is the
	// image of its last compose_manager_started entry, and SourceErr is why
	// they fail the rule, when the quote binds the log to the instance and
	// the nonce.
	Deployments []ComposeDeployment
	Running     string
	SourceErr   error
}

// VerifyComposeManager verifies the compose_manager_attestation of a NEAR
// model entry: the quote with verify, the measurements of instance (the
// verified quote of the entry), and REPORTDATA = sha256(canonical actions)
// || nonce. Only when composeManagerQuoteErr finds no failure does it check
// what the log runs against the rule of sources, so an unverified log
// causes no request to GitHub. It returns nil for every other backend
// format. sources is required: a nil sources panics.
func VerifyComposeManager(ctx context.Context, raw *RawAttestation, instance *TDXVerifyResult, nonce Nonce, verify TDXVerifier, sources *ComposeSources) *ComposeManagerResult {
	if sources == nil {
		panic("attestation.VerifyComposeManager: nil ComposeSources")
	}
	if raw.BackendFormat != FormatNear {
		return nil
	}
	log, err := parseComposeManager(raw.ComposeManagerAttestation)
	if err != nil {
		return &ComposeManagerResult{Err: err}
	}
	r := &ComposeManagerResult{Quote: verify(ctx, log.quote), Actions: log.actions}
	if r.Quote.ParseErr != nil {
		return r
	}
	r.MeasurementErr = sameMeasurements(instance, r.Quote)
	want := append(log.digest[:], nonce[:]...)
	if subtle.ConstantTimeCompare(r.Quote.ReportData[:], want) != 1 {
		r.BindErr = fmt.Errorf("REPORTDATA %s is not sha256(actions) %s || nonce %s",
			hex.EncodeToString(r.Quote.ReportData[:]), hex.EncodeToString(log.digest[:]), nonce.Hex())
	}
	if composeManagerQuoteErr(r) != nil {
		return r
	}
	r.Deployments, r.Running, r.SourceErr = ComposeManagerDeployments(log.actions)
	if r.SourceErr == nil {
		r.SourceErr = sources.Check(ctx, r.Deployments)
	}
	return r
}

// composeManagerLog is the decoded compose_manager_attestation: the quote,
// the typed actions and sha256 of the canonical action list.
type composeManagerLog struct {
	quote   string
	actions []ComposeManagerAction
	digest  [32]byte
}

// parseComposeManager decodes the evidence strictly.
func parseComposeManager(data []byte) (composeManagerLog, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return composeManagerLog{}, errors.New("model entry has no compose_manager_attestation")
	}
	var ev composeManagerEvidence
	unknown, err := jsonstrict.UnmarshalObject(data, &ev, "compose_manager_attestation")
	if err != nil {
		return composeManagerLog{}, err
	}
	if len(unknown) != 0 {
		return composeManagerLog{}, fmt.Errorf("compose_manager_attestation has unknown members %v", unknown)
	}
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	wrapped := append(append([]byte(`{"items":`), ev.Actions...), '}')
	if _, _, err := jsonstrict.Unmarshal(wrapped, &list); err != nil || list.Items == nil {
		return composeManagerLog{}, errors.New("compose_manager_attestation.actions: expected an array")
	}
	items := list.Items
	if len(items) > maxComposeManagerActions {
		return composeManagerLog{}, fmt.Errorf("compose_manager_attestation.actions: %d entries, more than %d", len(items), maxComposeManagerActions)
	}
	actions := make([]ComposeManagerAction, len(items))
	for i, item := range items {
		path := fmt.Sprintf("compose_manager_attestation.actions[%d]", i)
		unknown, err := jsonstrict.UnmarshalObject(item, &actions[i], path)
		if err != nil {
			return composeManagerLog{}, err
		}
		if len(unknown) != 0 {
			return composeManagerLog{}, fmt.Errorf("%s has unknown members %v", path, unknown)
		}
		if slices.Contains(actions[i].Services, nil) {
			return composeManagerLog{}, fmt.Errorf("%s.services: null is not permitted", path)
		}
	}
	canonical, err := canonicalJSON(ev.Actions)
	if err != nil {
		return composeManagerLog{}, fmt.Errorf("compose_manager_attestation.actions: %w", err)
	}
	return composeManagerLog{ev.Quote, actions, sha256.Sum256(canonical)}, nil
}

// canonicalJSON re-encodes data with object keys sorted, no whitespace, no
// HTML escaping and U+2028 and U+2029 written raw: the encoding of
// compose-manager's canonicalize_actions and of Python's
// json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False) for
// strings of valid UTF-8. Two differences remain: invalid UTF-8 becomes
// U+FFFD, and a number keeps its served spelling, which Python can write
// differently. Every member of an action is a string or a list of strings.
func canonicalJSON(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return rawLineSeparators(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// rawLineSeparators replaces the escapes \u2028 and \u2029, which
// encoding/json always writes, with the raw characters. It reads the JSON
// text escape by escape, so an escaped backslash followed by "u2028" stays
// as it is.
func rawLineSeparators(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			out = append(out, b[i])
			continue
		}
		switch string(b[i : i+min(6, len(b)-i)]) {
		case `\u2028`:
			out = append(out, "\u2028"...)
			i += 5
		case `\u2029`:
			out = append(out, "\u2029"...)
			i += 5
		default:
			out = append(out, b[i], b[i+1])
			i++
		}
	}
	return out
}

// measurementPair is one TD measurement of the instance quote (a) and of the
// compose-manager quote (b).
type measurementPair struct {
	name string
	a, b []byte
}

// sameMeasurements returns an error unless instance is a verified quote and
// cm has every TD measurement and attribute of it: MRTD, MRSEAM,
// MRSIGNERSEAM, MRCONFIGID, MROWNER, MROWNERCONFIG, RTMR0-3,
// TD_ATTRIBUTES, XFAM and TEE_TCB_SVN. RTMR3 carries the instance-id event,
// so it separates two instances of one image. Equal measurements do not
// prove one TD: dstack derives the instance id from a seed that the host
// supplies.
func sameMeasurements(instance, cm *TDXVerifyResult) error {
	switch {
	case instance == nil || instance.ParseErr != nil:
		return errors.New("the instance quote did not parse")
	case instance.CertChainErr != nil:
		return fmt.Errorf("the instance quote certificate chain: %w", instance.CertChainErr)
	case instance.SignatureErr != nil:
		return fmt.Errorf("the instance quote signature: %w", instance.SignatureErr)
	case instance.DebugEnabled:
		return errors.New("the instance quote has the TD debug bit set")
	}
	fields := []measurementPair{
		{"MRTD", instance.MRTD, cm.MRTD},
		{"MRSEAM", instance.MRSeam, cm.MRSeam},
		{"MRSIGNERSEAM", instance.MRSignerSeam, cm.MRSignerSeam},
		{"MRCONFIGID", instance.MRConfigID, cm.MRConfigID},
		{"MROWNER", instance.MROwner, cm.MROwner},
		{"MROWNERCONFIG", instance.MROwnerConfig, cm.MROwnerConfig},
		{"TD_ATTRIBUTES", instance.TDAttributes, cm.TDAttributes},
		{"XFAM", instance.XFAM, cm.XFAM},
		{"TEE_TCB_SVN", instance.TeeTCBSVN, cm.TeeTCBSVN},
	}
	for i := range instance.RTMRs {
		fields = append(fields, measurementPair{fmt.Sprintf("RTMR%d", i), instance.RTMRs[i][:], cm.RTMRs[i][:]})
	}
	for _, f := range fields {
		if len(f.a) == 0 || subtle.ConstantTimeCompare(f.a, f.b) != 1 {
			return fmt.Errorf("%s differs from the instance quote: %s, instance %s", f.name, hex.EncodeToString(f.b), hex.EncodeToString(f.a))
		}
	}
	return nil
}

// ComposeFilesRepo is the GitHub repository whose files NEAR's compose-manager
// deploys (GITHUB_REPO in the measured model compose).
const ComposeFilesRepo = "nearai/cvm-compose-files"

// rawGitHubURL serves the files of a GitHub repository at a commit.
const rawGitHubURL = "https://raw.githubusercontent.com"

// maxComposeFileBytes bounds one fetched compose file.
const maxComposeFileBytes = 4 << 20

// maxComposeDeployments bounds the distinct files of one action log, each
// one fetch. Instance 7bb9af0a in testdata/near_compose_manager.json names
// 22.
const maxComposeDeployments = 128

// composeCheckTimeout bounds one ComposeSources.Check, inside the longer
// deadline of the verification that calls it.
const composeCheckTimeout = 30 * time.Second

// maxAcceptedComposeFiles bounds the files that one ComposeSources keeps.
const maxAcceptedComposeFiles = 4096

// composeManagerImageRE matches the compose-manager image the measured
// launcher may run: its repository, pinned by digest.
var composeManagerImageRE = regexp.MustCompile(`^nearaidev/compose-manager@sha256:[0-9a-f]{64}$`)

// composeImageRE matches an image reference pinned by digest, with an
// optional tag and no interpolation.
var composeImageRE = regexp.MustCompile(`^[^\s$@]+@sha256:[0-9a-f]{64}$`)

var (
	hex40RE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// pathElementRE matches one element of a file path that goes into the
	// URL unchanged: no "/", "%", "?", "#" or "\\".
	pathElementRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// checkComposeFileName requires file to be a relative path of plain
// elements, none of them "." or "..".
func checkComposeFileName(file string) error {
	for elem := range strings.SplitSeq(file, "/") {
		if !pathElementRE.MatchString(elem) || elem == "." || elem == ".." {
			return fmt.Errorf("file %q is not a relative path of plain elements", file)
		}
	}
	return nil
}

// ComposeDeployment is a compose file that the action log stages or brings up.
type ComposeDeployment struct {
	Commit, File, FileSHA256 string
}

// ComposeManagerDeployments returns the distinct compose files that the log
// stages or brings up, and the image of its last compose_manager_started
// entry. Every action that can run code names what it runs: compose_up and
// compose_stage (which pulls and builds) a file at a commit,
// compose_manager_started the image. The other actions compose-manager records start nothing new:
// compose_down, docker_restart, docker_clean (prune), docker_evict (removes
// cached weights), launcher_restart (the measured launcher), the
// dstack_agent_* systemctl actions, the kernel_algif_blacklist_* script and
// env_override_set/unset (key names only; see the README on env values). Any
// other action fails, and a log without a compose_manager_started entry does
// not attest the running compose-manager.
func ComposeManagerDeployments(actions []ComposeManagerAction) (deps []ComposeDeployment, running string, err error) {
	for i := range actions {
		a := &actions[i]
		switch a.Action {
		case "compose_up", "compose_stage":
			if !hex40RE.MatchString(a.Commit) {
				return nil, "", fmt.Errorf("actions[%d] %s: commit %q is not 40 lowercase hex", i, a.Action, a.Commit)
			}
			if !hex64RE.MatchString(a.FileSHA256) {
				return nil, "", fmt.Errorf("actions[%d] %s: file_sha256 %q is not 32 bytes of lowercase hex", i, a.Action, a.FileSHA256)
			}
			if err := checkComposeFileName(a.File); err != nil {
				return nil, "", fmt.Errorf("actions[%d] %s: %w", i, a.Action, err)
			}
			d := ComposeDeployment{a.Commit, a.File, a.FileSHA256}
			if !slices.Contains(deps, d) {
				if len(deps) == maxComposeDeployments {
					return nil, "", fmt.Errorf("the action log names more than %d compose files", maxComposeDeployments)
				}
				deps = append(deps, d)
			}
		case "compose_manager_started":
			if !composeManagerImageRE.MatchString(a.Image) {
				return nil, "", fmt.Errorf("actions[%d] compose_manager_started: image %q is not nearaidev/compose-manager pinned by digest", i, a.Image)
			}
			running = a.Image
		case "compose_down", "docker_restart", "docker_clean", "docker_evict", "launcher_restart",
			"dstack_agent_start", "dstack_agent_stop", "dstack_agent_restart", "dstack_agent_status",
			"kernel_algif_blacklist_ok", "kernel_algif_blacklist_script_failed", "kernel_algif_blacklist_invocation_failed",
			"env_override_set", "env_override_unset":
		default:
			return nil, "", fmt.Errorf("actions[%d]: unknown action %q", i, a.Action)
		}
	}
	if running == "" {
		return nil, "", errors.New("the action log has no compose_manager_started entry")
	}
	return deps, running, nil
}

// ComposeSources checks compose files of ComposeFilesRepo against the rule
// and keeps up to maxAccepted files that pass. Content at a commit does not
// change. It is safe for concurrent use.
type ComposeSources struct {
	baseURL     string
	client      *http.Client
	offline     bool
	timeout     time.Duration
	maxAccepted int
	mu          sync.Mutex
	accepted    map[ComposeDeployment]struct{}
}

// NewComposeSources returns a ComposeSources that fetches files from
// raw.githubusercontent.com with client. Offline, it fetches nothing.
func NewComposeSources(client *http.Client, offline bool) *ComposeSources {
	return newComposeSources(rawGitHubURL, client, offline)
}

func newComposeSources(baseURL string, client *http.Client, offline bool) *ComposeSources {
	return &ComposeSources{baseURL: baseURL, client: client, offline: offline, timeout: composeCheckTimeout,
		maxAccepted: maxAcceptedComposeFiles, accepted: make(map[ComposeDeployment]struct{})}
}

// Check applies the rule to every deployment, stopping at the first that
// fails: raw.githubusercontent.com serves the file at that commit under
// ComposeFilesRepo, it hashes to file_sha256, and every service in it runs an
// image pinned by digest (checkComposeImages). Offline, or with GitHub
// unreachable, a deployment not already accepted fails. Check stops at its
// own deadline. When the kept files reach maxAccepted, it forgets them all.
// Concurrent calls that miss the same file both fetch it; the content at a
// commit does not change, so both reach the same result.
func (c *ComposeSources) Check(ctx context.Context, deps []ComposeDeployment) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	for _, d := range deps {
		c.mu.Lock()
		_, ok := c.accepted[d]
		c.mu.Unlock()
		if ok {
			continue
		}
		if c.offline {
			return fmt.Errorf("offline: %s at %s not checked", d.File, d.Commit)
		}
		if err := c.checkSource(ctx, d); err != nil {
			return fmt.Errorf("%s at %s: %w", d.File, d.Commit, err)
		}
		c.mu.Lock()
		if len(c.accepted) >= c.maxAccepted {
			clear(c.accepted)
		}
		c.accepted[d] = struct{}{}
		c.mu.Unlock()
	}
	return nil
}

// checkSource fetches the file at its commit under ComposeFilesRepo. GitHub
// also serves a commit of a fork of the repository under this path, so the
// fetch does not show that the commit is on a branch of ComposeFilesRepo.
func (c *ComposeSources) checkSource(ctx context.Context, d ComposeDeployment) error {
	url := fmt.Sprintf("%s/%s/%s/%s", c.baseURL, ComposeFilesRepo, d.Commit, d.File)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxComposeFileBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxComposeFileBytes {
		return fmt.Errorf("GET %s: more than %d bytes", url, maxComposeFileBytes)
	}
	want, err := hex.DecodeString(d.FileSHA256)
	if err != nil {
		return err
	}
	if got := sha256.Sum256(body); subtle.ConstantTimeCompare(got[:], want) != 1 {
		return fmt.Errorf("served file hashes to %x, the log says %s", got, d.FileSHA256)
	}
	return checkComposeImages(body)
}

// checkComposeImages requires every service of a compose file to run an image
// pinned by digest, so the file names what runs. It refuses a build (the
// image would be whatever the build produces), extends and include (another
// file decides), interpolation in an image (unlogged env decides), and a
// second YAML document, which yaml.Unmarshal would not read.
func checkComposeImages(data []byte) error {
	var doc struct {
		Include  any                       `yaml:"include"`
		Services map[string]map[string]any `yaml:"services"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("compose file: %w", err)
	}
	var next yaml.Node
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		return errors.New("compose file has more than one YAML document")
	}
	if doc.Include != nil {
		return errors.New("compose file uses include")
	}
	if len(doc.Services) == 0 {
		return errors.New("compose file has no services")
	}
	for _, name := range slices.Sorted(maps.Keys(doc.Services)) {
		svc := doc.Services[name]
		for _, k := range []string{"build", "extends"} {
			if _, ok := svc[k]; ok {
				return fmt.Errorf("service %s uses %s", name, k)
			}
		}
		img, _ := svc["image"].(string)
		if !composeImageRE.MatchString(img) {
			return fmt.Errorf("service %s image %q is not pinned by digest", name, svc["image"])
		}
	}
	return nil
}
