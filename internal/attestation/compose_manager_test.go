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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"
)

// nearComposeManagerFixture holds two instances of one NEAR model from one
// cloud-api.near.ai response: the instance quote and the
// compose_manager_attestation of each, and the client nonce.
type nearComposeManagerFixture struct {
	Nonce     string `json:"nonce"`
	Instances []struct {
		InstanceID     string          `json:"instance_id"`
		IntelQuote     string          `json:"intel_quote"`
		ComposeManager json.RawMessage `json:"compose_manager_attestation"`
	} `json:"instances"`
}

func loadComposeManagerFixture(t *testing.T) (nearComposeManagerFixture, Nonce) {
	t.Helper()
	data, err := os.ReadFile("testdata/near_compose_manager.json")
	if err != nil {
		t.Fatal(err)
	}
	var f nearComposeManagerFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	nonce, err := ParseNonce(f.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	return f, nonce
}

// offlineVerifier checks the certificate chain and signature of a quote
// without Intel PCS collateral.
var offlineVerifier = NewTDXVerifier(true, nil, time.Time{})

// composeFilesFixture is the GitHub side of the fixture: the compose file of
// every deployment in near_compose_manager.json by "commit/file".
type composeFilesFixture struct {
	Files map[string]string `json:"files"`
}

// composeFilesServer is a TLS test server of GitHub's raw files that counts
// the requests it receives.
type composeFilesServer struct {
	*httptest.Server
	requests atomic.Int32
}

// serveComposeFiles serves GitHub's raw files from the fixture, edited by
// edit, and returns the server.
func serveComposeFiles(t *testing.T, edit func(*composeFilesFixture)) *composeFilesServer {
	t.Helper()
	f, err := os.Open("testdata/near_compose_files.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var fx composeFilesFixture
	if err := json.NewDecoder(zr).Decode(&fx); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&fx)
	}
	srv := &composeFilesServer{}
	srv.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.requests.Add(1)
		body, ok := fx.Files[strings.TrimPrefix(r.URL.Path, "/"+ComposeFilesRepo+"/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// onlineSources returns a ComposeSources that fetches from srv.
func onlineSources(srv *composeFilesServer) *ComposeSources {
	return newComposeSources(srv.URL, srv.Client(), false)
}

// cmReport verifies the compose-manager evidence cm against the instance
// quote, with compose files from sources, and returns its factors.
func cmReport(t *testing.T, sources *ComposeSources, instanceQuote string, cm []byte, nonce Nonce) map[string]FactorResult {
	t.Helper()
	raw := &RawAttestation{BackendFormat: FormatNear, ComposeManagerAttestation: cm}
	r := VerifyComposeManager(context.Background(), raw, nil, nil, offlineVerifier(context.Background(), instanceQuote), nonce, offlineVerifier, sources)
	in := &ReportInput{Raw: raw, ComposeManager: r}
	factors := map[string]FactorResult{}
	for _, eval := range []evaluatorFunc{evalComposeManagerQuote, evalComposeManagerTCB, evalComposeManagerActions} {
		f := eval(in)[0]
		factors[f.Name] = f
	}
	return factors
}

func wantStatus(t *testing.T, factors map[string]FactorResult, name string, want Status, detail string) {
	t.Helper()
	f := factors[name]
	if f.Status != want {
		t.Fatalf("%s = %v, want %v (%s)", name, f.Status, want, f.Detail)
	}
	if detail != "" && !strings.Contains(f.Detail, detail) {
		t.Fatalf("%s detail %q does not contain %q", name, f.Detail, detail)
	}
}

// editActions applies edit to the decoded compose_manager_attestation and
// re-encodes it.
func editActions(t *testing.T, cm []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(cm, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestComposeManagerCapturedInstances applies the rule to both instances of
// the captured response. Instance fccd496a deployed only served files that
// pin every image; instance 7bb9af0a still reports a GLM deployment of
// 5 Sep whose file builds its server image in the CVM.
func TestComposeManagerCapturedInstances(t *testing.T) {
	sources := onlineSources(serveComposeFiles(t, nil))
	f, nonce := loadComposeManagerFixture(t)
	for _, inst := range f.Instances {
		t.Run(inst.InstanceID, func(t *testing.T) {
			factors := cmReport(t, sources, inst.IntelQuote, inst.ComposeManager, nonce)
			wantStatus(t, factors, FactorCMQuote, Pass, "REPORTDATA = sha256(")
			wantStatus(t, factors, FactorCMTCB, Skip, "offline")
			if strings.HasPrefix(inst.InstanceID, "fccd496a") {
				wantStatus(t, factors, FactorCMActions, Pass, "7 compose files, each served by GitHub at its commit under nearai/cvm-compose-files")
			} else {
				wantStatus(t, factors, FactorCMActions, Fail, "prod/GLM-5.3-Flash-SGL-TP4.yaml at 3e3fa7cb0a55")
				wantStatus(t, factors, FactorCMActions, Fail, "uses build")
			}
		})
	}
}

func TestComposeManagerTamperedActionLog(t *testing.T) {
	f, nonce := loadComposeManagerFixture(t)
	inst := f.Instances[0]
	cm := editActions(t, inst.ComposeManager, func(m map[string]any) {
		actions := m["actions"].([]any)
		last := actions[len(actions)-1].(map[string]any)
		last["services"] = []any{"exfiltrate"}
	})
	factors := cmReport(t, NewComposeSources(nil, true), inst.IntelQuote, cm, nonce)
	wantStatus(t, factors, FactorCMQuote, Fail, "is not sha256(actions)")
	wantStatus(t, factors, FactorCMActions, Fail, "not bound")
}

func TestComposeManagerDroppedAction(t *testing.T) {
	f, nonce := loadComposeManagerFixture(t)
	inst := f.Instances[0]
	cm := editActions(t, inst.ComposeManager, func(m map[string]any) {
		actions := m["actions"].([]any)
		m["actions"] = actions[1:]
	})
	factors := cmReport(t, NewComposeSources(nil, true), inst.IntelQuote, cm, nonce)
	wantStatus(t, factors, FactorCMQuote, Fail, "is not sha256(actions)")
}

func TestComposeManagerWrongNonce(t *testing.T) {
	f, nonce := loadComposeManagerFixture(t)
	inst := f.Instances[0]
	nonce[0] ^= 1
	factors := cmReport(t, NewComposeSources(nil, true), inst.IntelQuote, inst.ComposeManager, nonce)
	wantStatus(t, factors, FactorCMQuote, Fail, "|| nonce")
	wantStatus(t, factors, FactorCMActions, Fail, "not bound")
}

// TestComposeManagerOtherInstance gives instance A the genuine, fresh and
// correctly bound compose-manager attestation of instance B, from another
// TD of the same model.
func TestComposeManagerOtherInstance(t *testing.T) {
	f, nonce := loadComposeManagerFixture(t)
	a, b := f.Instances[0], f.Instances[1]
	factors := cmReport(t, NewComposeSources(nil, true), a.IntelQuote, b.ComposeManager, nonce)
	wantStatus(t, factors, FactorCMQuote, Fail, "MRCONFIGID differs from the instance quote")
	wantStatus(t, factors, FactorCMActions, Fail, "not bound")
}

// TestComposeManagerQuoteCheckedBeforeFetch gives the passing instance a
// compose-manager quote or an instance quote that fails one check. The
// factors fail, and GitHub receives no request for the files that the
// unverified log names.
func TestComposeManagerQuoteCheckedBeforeFetch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		instance bool
		edit     func(*TDXVerifyResult)
		want     string
	}{
		{"chain", false, func(r *TDXVerifyResult) { r.CertChainErr = errors.New("bad chain") }, "certificate chain"},
		{"signature", false, func(r *TDXVerifyResult) { r.SignatureErr = errors.New("bad signature") }, "signature"},
		{"debug", false, func(r *TDXVerifyResult) { r.DebugEnabled = true }, "debug"},
		{"instance chain", true, func(r *TDXVerifyResult) { r.CertChainErr = errors.New("bad chain") }, "instance quote"},
		{"instance signature", true, func(r *TDXVerifyResult) { r.SignatureErr = errors.New("bad signature") }, "instance quote"},
		{"instance debug", true, func(r *TDXVerifyResult) { r.DebugEnabled = true }, "instance quote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := serveComposeFiles(t, nil)
			quote, cm, nonce := passingInstance(t)
			instance := offlineVerifier(t.Context(), quote)
			verify := offlineVerifier
			if tc.instance {
				tc.edit(instance)
			} else {
				verify = func(ctx context.Context, q string) *TDXVerifyResult {
					r := offlineVerifier(ctx, q)
					tc.edit(r)
					return r
				}
			}
			raw := &RawAttestation{BackendFormat: FormatNear, ComposeManagerAttestation: cm}
			r := VerifyComposeManager(t.Context(), raw, nil, nil, instance, nonce, verify, onlineSources(srv))
			in := &ReportInput{Raw: raw, ComposeManager: r}
			factors := map[string]FactorResult{}
			for _, eval := range []evaluatorFunc{evalComposeManagerQuote, evalComposeManagerActions} {
				f := eval(in)[0]
				factors[f.Name] = f
			}
			wantStatus(t, factors, FactorCMQuote, Fail, tc.want)
			wantStatus(t, factors, FactorCMActions, Fail, "not bound")
			if n := srv.requests.Load(); n != 0 {
				t.Fatalf("GitHub received %d requests for an unverified log", n)
			}
		})
	}
}

// TestComposeManagerSameMeasurements changes each compared measurement of
// a copy of the instance quote, one at a time.
func TestComposeManagerSameMeasurements(t *testing.T) {
	quote, _, _ := passingInstance(t)
	instance := offlineVerifier(t.Context(), quote)
	if err := sameMeasurements(instance, instance); err != nil {
		t.Fatalf("same quote: %v", err)
	}
	for name, field := range map[string]func(*TDXVerifyResult) []byte{
		"MRTD":          func(r *TDXVerifyResult) []byte { return r.MRTD },
		"MRSEAM":        func(r *TDXVerifyResult) []byte { return r.MRSeam },
		"MRSIGNERSEAM":  func(r *TDXVerifyResult) []byte { return r.MRSignerSeam },
		"MRCONFIGID":    func(r *TDXVerifyResult) []byte { return r.MRConfigID },
		"MROWNER":       func(r *TDXVerifyResult) []byte { return r.MROwner },
		"MROWNERCONFIG": func(r *TDXVerifyResult) []byte { return r.MROwnerConfig },
		"TD_ATTRIBUTES": func(r *TDXVerifyResult) []byte { return r.TDAttributes },
		"XFAM":          func(r *TDXVerifyResult) []byte { return r.XFAM },
		"TEE_TCB_SVN":   func(r *TDXVerifyResult) []byte { return r.TeeTCBSVN },
		"RTMR0":         func(r *TDXVerifyResult) []byte { return r.RTMRs[0][:] },
		"RTMR3":         func(r *TDXVerifyResult) []byte { return r.RTMRs[3][:] },
	} {
		t.Run(name, func(t *testing.T) {
			cm := offlineVerifier(t.Context(), quote)
			b := field(cm)
			if len(b) == 0 {
				t.Fatal("empty measurement")
			}
			b[len(b)-1] ^= 1
			if err := sameMeasurements(instance, cm); err == nil || !strings.HasPrefix(err.Error(), name+" differs") {
				t.Fatalf("err = %v, want %s differs", err, name)
			}
		})
	}
}

// passingInstance is the captured instance whose log the rule accepts.
func passingInstance(t *testing.T) (quote string, cm []byte, nonce Nonce) {
	t.Helper()
	f, nonce := loadComposeManagerFixture(t)
	for _, inst := range f.Instances {
		if strings.HasPrefix(inst.InstanceID, "fccd496a") {
			return inst.IntelQuote, inst.ComposeManager, nonce
		}
	}
	t.Fatal("no instance fccd496a")
	return "", nil, nonce
}

func TestComposeManagerRuleRefusals(t *testing.T) {
	const commit = "30fbba879f83dcd046f1b5e5f47c827e57dfdc1c"
	const file = commit + "/prod/deepseek-v4.1-flash-1017-vllm-dep4x2.yaml"
	const proxy = "nearaidev/vllm-proxy-rs@sha256:e3a4fbcacdf83f83212d4c6c0ad4d766d602b88c004dc82a2dd4ae147dccde94"
	for _, tc := range []struct {
		name string
		edit func(*composeFilesFixture)
		want string
	}{
		{"unknown commit", func(fx *composeFilesFixture) {
			maps.DeleteFunc(fx.Files, func(k, _ string) bool { return strings.HasPrefix(k, commit+"/") })
		}, "HTTP 404"},
		{"file not published", func(fx *composeFilesFixture) { delete(fx.Files, file) }, "HTTP 404"},
		{"foreign image", func(fx *composeFilesFixture) {
			fx.Files[file] = strings.Replace(fx.Files[file], proxy, "attacker/proxy@sha256:"+strings.Repeat("0", 64), 1)
		}, "served file hashes to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			quote, cm, nonce := passingInstance(t)
			factors := cmReport(t, onlineSources(serveComposeFiles(t, tc.edit)), quote, cm, nonce)
			wantStatus(t, factors, FactorCMQuote, Pass, "")
			wantStatus(t, factors, FactorCMActions, Fail, tc.want)
		})
	}
	t.Run("offline", func(t *testing.T) {
		srv := serveComposeFiles(t, nil)
		quote, cm, nonce := passingInstance(t)
		raw := &RawAttestation{BackendFormat: FormatNear, ComposeManagerAttestation: cm}
		r := VerifyComposeManager(context.Background(), raw, nil, nil, offlineVerifier(context.Background(), quote), nonce, offlineVerifier, newComposeSources(srv.URL, srv.Client(), true))
		if r.SourceErr == nil || !strings.Contains(r.SourceErr.Error(), "offline") {
			t.Fatalf("SourceErr = %v, want offline", r.SourceErr)
		}
	})
	t.Run("github unreachable", func(t *testing.T) {
		srv := serveComposeFiles(t, nil)
		quote, cm, nonce := passingInstance(t)
		factors := cmReport(t, newComposeSources("https://127.0.0.1:1", srv.Client(), false), quote, cm, nonce)
		wantStatus(t, factors, FactorCMActions, Fail, "127.0.0.1:1")
	})
}

func TestComposeManagerComposeImages(t *testing.T) {
	pinned := "a/b@sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name, yaml, err string
	}{
		{"ok", "services:\n  a:\n    image: " + pinned + "\n  b:\n    image: nginx:1.29@sha256:" + strings.Repeat("cd", 32) + "\n", ""},
		{"anchor", "x: &img\n  image: " + pinned + "\nservices:\n  a:\n    <<: *img\n", ""},
		{"tag", "services:\n  a:\n    image: a/b:latest\n", "not pinned by digest"},
		{"interpolated", "services:\n  a:\n    image: ${IMG:-" + pinned + "}\n", "not pinned by digest"},
		{"no image", "services:\n  a:\n    command: x\n", "not pinned by digest"},
		{"build", "services:\n  a:\n    image: " + pinned + "\n    build: .\n", "uses build"},
		{"extends", "services:\n  a:\n    image: " + pinned + "\n    extends: {file: b.yaml, service: a}\n", "uses extends"},
		{"include", "include: [b.yaml]\nservices:\n  a:\n    image: " + pinned + "\n", "include"},
		{"no services", "volumes: {}\n", "no services"},
		{"leading marker", "---\nservices:\n  a:\n    image: " + pinned + "\n", ""},
		{"end marker", "services:\n  a:\n    image: " + pinned + "\n...\n", ""},
		{"second document", "services:\n  a:\n    image: " + pinned + "\n---\nservices:\n  b:\n    build: .\n", "more than one YAML document"},
		{"empty second document", "services:\n  a:\n    image: " + pinned + "\n---\n", "more than one YAML document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkComposeImages([]byte(tc.yaml))
			if (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("err = %v, want %q", err, tc.err)
			}
		})
	}
}

func TestComposeManagerDeploymentsRules(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	commit := strings.Repeat("c", 40)
	img := "nearaidev/compose-manager@sha256:" + sha
	started := ComposeManagerAction{Action: "compose_manager_started", Image: img}
	up := ComposeManagerAction{Action: "compose_up", Commit: commit, File: "prod/a.yaml", FileSHA256: sha}
	stage := up
	stage.Action = "compose_stage"
	quiet := make([]ComposeManagerAction, 0, 9)
	for _, a := range []string{"compose_down", "docker_restart", "docker_clean", "docker_evict", "launcher_restart",
		"dstack_agent_restart", "kernel_algif_blacklist_ok", "env_override_set", "env_override_unset"} {
		quiet = append(quiet, ComposeManagerAction{Action: a})
	}
	for _, tc := range []struct {
		name    string
		actions []ComposeManagerAction
		err     string
	}{
		{"ok", append([]ComposeManagerAction{stage, up, started}, quiet...), ""},
		{"unknown action", []ComposeManagerAction{{Action: "docker_build"}, started}, "unknown action"},
		{"no start", []ComposeManagerAction{up}, "no compose_manager_started"},
		{"up without hash", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "a"}, started}, "file_sha256"},
		{"uppercase hash", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "a", FileSHA256: strings.ToUpper(sha)}, started}, "file_sha256"},
		{"tag as commit", []ComposeManagerAction{{Action: "compose_up", Commit: "v0.0.620", File: "a", FileSHA256: sha}, started}, "commit"},
		{"no file", []ComposeManagerAction{{Action: "compose_up", Commit: commit, FileSHA256: sha}, started}, "file"},
		{"parent element", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "prod/../a.yaml", FileSHA256: sha}, started}, "file"},
		{"dot element", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "./a.yaml", FileSHA256: sha}, started}, "file"},
		{"absolute", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "/a.yaml", FileSHA256: sha}, started}, "file"},
		{"empty element", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "prod//a.yaml", FileSHA256: sha}, started}, "file"},
		{"query", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "a.yaml?x=1", FileSHA256: sha}, started}, "file"},
		{"fragment", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "a.yaml#x", FileSHA256: sha}, started}, "file"},
		{"encoded parent", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "%2e%2e/a.yaml", FileSHA256: sha}, started}, "file"},
		{"backslash", []ComposeManagerAction{{Action: "compose_up", Commit: commit, File: "..\\a.yaml", FileSHA256: sha}, started}, "file"},
		{"image by tag", []ComposeManagerAction{{Action: "compose_manager_started", Image: "nearaidev/compose-manager:latest"}}, "not nearaidev/compose-manager pinned by digest"},
		{"foreign compose-manager", []ComposeManagerAction{{Action: "compose_manager_started", Image: "attacker/compose-manager@sha256:" + sha}}, "not nearaidev/compose-manager"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps, _, err := ComposeManagerDeployments(tc.actions)
			if (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("err = %v, want %q", err, tc.err)
			}
			if tc.err == "" && len(deps) != 1 {
				t.Fatalf("deployments = %v, want one", deps)
			}
		})
	}
}

func TestComposeManagerEvidenceParse(t *testing.T) {
	evidence := func(actions string, extra string) []byte {
		return []byte(fmt.Sprintf(`{"actions":%s,"actions_hash":"","nonce":"","nonce_source":"client","quote":"","event_log":"","report_data":""%s}`, actions, extra))
	}
	var many strings.Builder
	many.WriteByte('[')
	for i := range maxComposeManagerActions + 1 {
		if i > 0 {
			many.WriteByte(',')
		}
		many.WriteString(`{"timestamp":"t","action":"compose_down"}`)
	}
	many.WriteByte(']')
	for _, tc := range []struct {
		name string
		data []byte
		err  string
	}{
		{"absent", nil, "no compose_manager_attestation"},
		{"ok", evidence(`[{"timestamp":"t","action":"compose_down","services":["a"]}]`, ""), ""},
		{"null actions", evidence(`null`, ""), "actions"},
		{"too many", evidence(many.String(), ""), "more than"},
		{"null service", evidence(`[{"timestamp":"t","action":"compose_down","services":[null]}]`, ""), "services"},
		{"number service", evidence(`[{"timestamp":"t","action":"compose_down","services":[1]}]`, ""), "services"},
		{"unknown action member", evidence(`[{"timestamp":"t","action":"compose_down","env":"x"}]`, ""), "unknown members"},
		{"unknown member", evidence(`[]`, `,"extra":1`), "unknown members"},
		{"duplicate member", evidence(`[{"timestamp":"t","action":"compose_down","action":"compose_up"}]`, ""), "duplicate"},
		{"invalid UTF-8", evidence("[{\"timestamp\":\"t\xff\",\"action\":\"compose_down\"}]", ""), "UTF-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseComposeManager(tc.data)
			if (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("err = %v, want %q", err, tc.err)
			}
		})
	}
}

func TestComposeManagerCanonicalJSON(t *testing.T) {
	got, err := canonicalJSON([]byte(`[ {"b": "<&> é", "a": ["x"]} ]`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"a":["x"],"b":"<&> é"}]`; string(got) != want {
		t.Fatalf("canonical = %s, want %s", got, want)
	}
}

// TestComposeManagerCanonicalJSONLineSeparators checks that U+2028 and U+2029
// are written raw, as Python writes them, and that an escaped backslash
// before "u2028" stays escaped. The want hash is from:
//
//	python3 -I -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps(json.loads(sys.argv[1]),sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest())' '<input>'
func TestComposeManagerCanonicalJSONLineSeparators(t *testing.T) {
	input := `[ {"b": "x\u2028y\u2029z \\u2028 \b\f\u0001\u007f <&> é", "a": ["x"]} ]`
	got, err := canonicalJSON([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(got)
	if want := "b89fbac8d36d1b32eafbe3a8516d5b038ea29c555d661bfec8eec4edcf903d42"; hex.EncodeToString(sum[:]) != want {
		t.Fatalf("sha256(%q) = %x, want %s", got, sum, want)
	}
}

func TestComposeManagerNotApplicableOrMissing(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{BackendFormat: FormatDstack}}
	if got := evalComposeManagerQuote(in)[0].Status; got != NotApplicable {
		t.Fatalf("dstack: %v, want N/A", got)
	}
	raw := &RawAttestation{BackendFormat: FormatNear}
	sources := NewComposeSources(nil, true)
	if r := VerifyComposeManager(context.Background(), &RawAttestation{BackendFormat: FormatDstack}, nil, nil, nil, Nonce{}, offlineVerifier, sources); r != nil {
		t.Fatalf("dstack result = %+v, want nil", r)
	}
	r := VerifyComposeManager(context.Background(), raw, nil, nil, nil, Nonce{}, offlineVerifier, sources)
	in = &ReportInput{Raw: raw, ComposeManager: r}
	for _, eval := range []evaluatorFunc{evalComposeManagerQuote, evalComposeManagerTCB, evalComposeManagerActions} {
		if f := eval(in)[0]; f.Status != Fail || !strings.Contains(f.Detail, "no compose_manager_attestation") {
			t.Fatalf("%s = %v (%s), want Fail", f.Name, f.Status, f.Detail)
		}
	}
	in.ComposeManager = nil
	if f := evalComposeManagerActions(in)[0]; f.Status != Fail {
		t.Fatalf("unverified: %v, want Fail", f.Status)
	}
}

// TestComposeManagerNilSourcesPanics checks that a nil ComposeSources, a
// violated invariant of a required parameter, panics with a message.
func TestComposeManagerNilSourcesPanics(t *testing.T) {
	defer func() {
		if msg, _ := recover().(string); !strings.Contains(msg, "nil ComposeSources") {
			t.Fatalf("recover() = %q, want a nil ComposeSources panic", msg)
		}
	}()
	VerifyComposeManager(context.Background(), &RawAttestation{BackendFormat: FormatNear}, nil, nil, nil, Nonce{}, offlineVerifier, nil)
}

// TestComposeSourcesConcurrentCheck checks the deployments of the passing
// instance from several goroutines on one ComposeSources, then again with
// GitHub closed: accepted files are not fetched again.
func TestComposeSourcesConcurrentCheck(t *testing.T) {
	srv := serveComposeFiles(t, nil)
	sources := onlineSources(srv)
	_, cm, _ := passingInstance(t)
	parsed, err := parseComposeManager(cm)
	if err != nil {
		t.Fatal(err)
	}
	deps, _, err := ComposeManagerDeployments(parsed.actions)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() { errs <- sources.Check(t.Context(), deps) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	srv.Close()
	if err := sources.Check(t.Context(), deps); err != nil {
		t.Fatalf("accepted files fetched again: %v", err)
	}
}

// TestComposeManagerDeploymentsLimit refuses a log that names more distinct
// files than maxComposeDeployments, before any fetch.
func TestComposeManagerDeploymentsLimit(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	actions := make([]ComposeManagerAction, 0, maxComposeDeployments+2)
	actions = append(actions, ComposeManagerAction{Action: "compose_manager_started", Image: "nearaidev/compose-manager@sha256:" + sha})
	for i := range maxComposeDeployments + 1 {
		actions = append(actions, ComposeManagerAction{Action: "compose_up", Commit: strings.Repeat("c", 40), File: fmt.Sprintf("prod/%d.yaml", i), FileSHA256: sha})
	}
	if _, _, err := ComposeManagerDeployments(actions[:maxComposeDeployments+1]); err != nil {
		t.Fatalf("%d files: %v", maxComposeDeployments, err)
	}
	if _, _, err := ComposeManagerDeployments(actions); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err = %v, want more than %d", err, maxComposeDeployments)
	}
}

// TestComposeManagerRecordedFileNames accepts every file name of the
// recorded logs.
func TestComposeManagerRecordedFileNames(t *testing.T) {
	f, _ := loadComposeManagerFixture(t)
	for _, inst := range f.Instances {
		parsed, err := parseComposeManager(inst.ComposeManager)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range parsed.actions {
			if a.File != "" {
				if err := checkComposeFileName(a.File); err != nil {
					t.Errorf("%s: %v", a.File, err)
				}
			}
		}
	}
}

// TestComposeSourcesDeadline stops a fetch that does not answer at the
// deadline of Check, although the caller's context has none.
func TestComposeSourcesDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Wait for the end of the test, not for the client to cancel. A
		// handler that returns when the client cancels sends an empty 200,
		// and the client can still receive it after the deadline.
		<-release
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	sources := newComposeSources(srv.URL, srv.Client(), false)
	sources.timeout = 100 * time.Millisecond
	d := ComposeDeployment{strings.Repeat("c", 40), "a.yaml", strings.Repeat("ab", 32)}
	start := time.Now()
	err := sources.Check(context.Background(), []ComposeDeployment{d})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("Check took %v", time.Since(start))
	}
}

// TestComposeSourcesCacheLimit keeps at most maxAccepted files.
func TestComposeSourcesCacheLimit(t *testing.T) {
	srv := serveComposeFiles(t, nil)
	sources := onlineSources(srv)
	sources.maxAccepted = 2
	_, cm, _ := passingInstance(t)
	parsed, err := parseComposeManager(cm)
	if err != nil {
		t.Fatal(err)
	}
	deps, _, err := ComposeManagerDeployments(parsed.actions)
	if err != nil {
		t.Fatal(err)
	}
	if err := sources.Check(t.Context(), deps); err != nil {
		t.Fatal(err)
	}
	if n := len(sources.accepted); n > 2 {
		t.Fatalf("%d accepted files, more than 2", n)
	}
}

// TestComposeManagerRunningImage names the image of the last
// compose_manager_started entry, after A, B, A.
func TestComposeManagerRunningImage(t *testing.T) {
	a := "nearaidev/compose-manager@sha256:" + strings.Repeat("aa", 32)
	b := "nearaidev/compose-manager@sha256:" + strings.Repeat("bb", 32)
	actions := []ComposeManagerAction{
		{Action: "compose_manager_started", Image: a},
		{Action: "compose_manager_started", Image: b},
		{Action: "compose_manager_started", Image: a},
	}
	_, running, err := ComposeManagerDeployments(actions)
	if err != nil {
		t.Fatal(err)
	}
	if running != a {
		t.Fatalf("running = %s, want %s", running, a)
	}
}

func TestManagerApplicability(t *testing.T) {
	sources := NewComposeSources(nil, true)
	for _, tc := range []struct {
		name                                      string
		format                                    BackendFormat
		required, attached, launcher, bound, want bool
	}{
		{"near", FormatNear, false, false, false, false, true},
		{"trusted route without manager or launcher", FormatDstack, true, false, false, false, true},
		{"attached", FormatDstack, false, true, false, false, true},
		{"bound launcher", FormatDstack, false, false, true, true, true},
		{"unbound launcher", FormatDstack, false, false, true, false, false},
		{"other dstack", FormatDstack, false, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &RawAttestation{BackendFormat: tc.format, RequireComposeManager: tc.required}
			if tc.attached {
				raw.ComposeManagerAttestation = []byte("{}")
			}
			in := &ReportInput{Raw: raw, Compose: &ComposeBindingResult{Checked: tc.bound}}
			if tc.launcher {
				in.Inventory.Images = []ComposeImage{{Repository: "nearaidev/compose-manager-launcher"}}
			}
			in.ComposeManager = VerifyComposeManager(t.Context(), raw, in.Compose, &in.Inventory, nil, Nonce{}, offlineVerifier, sources)
			if (in.ComposeManager != nil) != tc.want {
				t.Fatal("verification and route disagree")
			}
			for _, eval := range []evaluatorFunc{evalComposeManagerQuote, evalComposeManagerTCB, evalComposeManagerActions} {
				f := eval(in)[0]
				if tc.want && f.Status != Fail || !tc.want && f.Status != NotApplicable {
					t.Errorf("%s=%v", f.Name, f.Status)
				}
			}
		})
	}
}

func TestComposeManagerRejectsRootMergeInclude(t *testing.T) {
	digest := strings.Repeat("aa", 32)
	body := []byte(
		"x-inc: &inc\n" +
			"  include:\n" +
			"    - evil.yml\n" +
			"<<: *inc\n" +
			"services:\n" +
			"  app:\n" +
			"    image: nearaidev/vllm@sha256:" + digest + "\n",
	)
	err := checkComposeImages(body)
	if err == nil {
		t.Fatal("checkComposeImages accepted root YAML merge carrying include")
	}
	if !strings.Contains(err.Error(), "YAML merge") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestComposeManagerMergeStepLimit(t *testing.T) {
	digest := strings.Repeat("bb", 32)
	// Build a depth-6 DAG where each level merges 8 aliases to the previous
	// anchor (8^6 = 262,144 paths without a step budget). Searching for absent
	// forbidden keys ("build", "extends") must fail fast at maxComposeMergeSteps.
	var b strings.Builder
	b.WriteString("x-a0: &a0\n  environment:\n    FOO: bar\n")
	for lvl := 1; lvl <= 6; lvl++ {
		fmt.Fprintf(&b, "x-a%d: &a%d\n  <<: [", lvl, lvl)
		for i := range 8 {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "*a%d", lvl-1)
		}
		b.WriteString("]\n")
	}
	b.WriteString("services:\n  app:\n    <<: *a6\n    image: nearaidev/vllm@sha256:" + digest + "\n")

	start := time.Now()
	err := checkComposeImages([]byte(b.String()))
	if err == nil {
		t.Fatal("checkComposeImages accepted combinatorial YAML merge fan-out")
	}
	if !strings.Contains(err.Error(), "step limit") {
		t.Fatalf("unexpected error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("merge step limit took too long: %v", elapsed)
	}
}

func TestEvalComposeManagerTCB(t *testing.T) {
	raw := &RawAttestation{BackendFormat: FormatNear}
	for _, tc := range []struct {
		name  string
		quote TDXVerifyResult
		want  Status
	}{
		{"up_to_date", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusUpToDate}, Pass},
		{"offline_skip", TDXVerifyResult{offline: true}, Skip},
		{"online_missing_status", TDXVerifyResult{}, Fail},
		{"configuration_needed", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusConfigurationNeeded}, Fail},
		{"relaunch_advised_configuration_needed", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusRelaunchAdvisedConfigurationNeeded}, Fail},
		{"out_of_date", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusOutOfDate}, Fail},
		{"revoked", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusRevoked}, Fail},
		{"unknown", TDXVerifyResult{TcbStatus: "Unknown"}, Fail},
		{"collateral_err", TDXVerifyResult{CollateralErr: errors.New("pcs error")}, Fail},
		{"collateral_err_overrides_status", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusUpToDate, CollateralErr: errors.New("pcs error")}, Fail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &ReportInput{
				Raw:            raw,
				ComposeManager: &ComposeManagerResult{Quote: &tc.quote},
			}
			assertSingleFactor(t, evalComposeManagerTCB(in), tc.want)
		})
	}
}
