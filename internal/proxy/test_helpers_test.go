package proxy

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// heldReportAttester holds every attestation fetch until the test releases it.
// It records the context of each fetch to show who owns the verification.
type heldReportAttester struct {
	calls      atomic.Int32
	release    chan struct{}
	err        error
	signingKey string
	chuteMat   *provider.E2EEMaterial
	mu         sync.Mutex
	contexts   []context.Context
}

func newHeldReportAttester(err error) *heldReportAttester {
	return &heldReportAttester{release: make(chan struct{}), err: err, signingKey: "attested-key"}
}

func (a *heldReportAttester) FetchAttestation(ctx context.Context, _ string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	a.calls.Add(1)
	a.mu.Lock()
	a.contexts = append(a.contexts, ctx)
	a.mu.Unlock()
	select {
	case <-a.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if a.err != nil {
		return nil, a.err
	}
	raw := &attestation.RawAttestation{
		Nonce:       nonce.Hex(),
		NonceSource: "client",
		SigningKey:  a.signingKey,
		IntelQuote:  testQuote,
	}
	if a.chuteMat != nil {
		raw.InstanceID = a.chuteMat.InstanceID
		raw.E2ENonce = a.chuteMat.E2ENonce
		raw.ChuteID = a.chuteMat.ChuteID
	}
	return raw, nil
}

// testQuote is the TDX quote of the test evidence. It does not parse, so the
// default policy blocks the test evidence. Tests of real evidence under the
// default policy replay captured fixtures in internal/integration.
const testQuote = "test-quote"

// bindTestEvidence makes the verification of the test evidence pass the
// REPORTDATA binding factor: the quote verifier accepts testQuote and the
// REPORTDATA verifier accepts its binding. Other factors still fail, so it
// also selects the force policy, which gives a report that passes with a
// signing key that REPORTDATA binds.
func bindTestEvidence(s *Server, prov *provider.Provider) {
	s.cfg.Force = true
	s.verifyQuote = func(context.Context, string) *attestation.TDXVerifyResult { return &attestation.TDXVerifyResult{} }
	prov.ReportDataVerifier = &mockReportDataVerifier{}
}

func localRoutes() []config.VeniceRoute {
	ids := []string{"model", "test-model", "test", "llama-3", "whisper", "m"}
	out := make([]config.VeniceRoute, 0, len(ids))
	for _, id := range ids {
		out = append(out, config.VeniceRoute{Model: id, Upstream: "test/model", Protocol: "v1", Format: "dstack"})
	}
	return out
}

// newReportTestServer builds the production server for an unpinned provider
// with the default factor enforcement and the test attester.
func newReportTestServer(t *testing.T, attester provider.Attester) (*Server, *provider.Provider) {
	t.Helper()
	s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{"venice": {Name: "venice", Routes: localRoutes(), BaseURL: "https://venice.test", APIKey: "test-key"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	prov := s.providers["venice"]
	if prov.UsesTLSBinding {
		t.Fatal("test provider must not require TLS binding")
	}
	prov.Attester = attester
	return s, prov
}

func waitForCondition(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// recordingEncryptor records the signing key and single-use material of each
// request that it encrypts.
type recordingEncryptor struct {
	mu         sync.Mutex
	keys       []string
	material   []string
	newSession func() e2ee.Decryptor
}

func (e *recordingEncryptor) EncryptRequest(_ []byte, raw *attestation.RawAttestation, _ e2ee.EndpointType) (e2ee.EncryptResult, error) {
	e.mu.Lock()
	e.keys = append(e.keys, raw.SigningKey)
	e.material = append(e.material, raw.InstanceID+"/"+raw.E2ENonce)
	newSession := e.newSession
	e.mu.Unlock()
	var sess e2ee.Decryptor
	if newSession != nil {
		sess = newSession()
	}
	return e2ee.EncryptResult{Body: []byte("encrypted"), Session: sess}, nil
}

// CoversE2EE covers every endpoint, so the test reaches EncryptRequest.
func (*recordingEncryptor) CoversE2EE(e2ee.EndpointType) bool { return true }

func (e *recordingEncryptor) encrypted() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.keys...)
}

func (e *recordingEncryptor) materials() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.material...)
}

// bindingReport returns a passing report whose REPORTDATA binding passed, so
// that a request uses E2EE with it.
func bindingReport() *attestation.VerificationReport {
	return &attestation.VerificationReport{Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}}}
}

const publicationTestBody = `{"model":"model","messages":[{"role":"user","content":"hello"}],"stream":true}`

// newVeniceSigningKey returns the hex of a new uncompressed secp256k1 public
// key, which the production Venice encryptor accepts as a signing key.
func newVeniceSigningKey(t *testing.T) string {
	t.Helper()
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key.PubKey().SerializeUncompressed())
}

// keyAttester returns attestation that echoes the nonce and names key.
type keyAttester struct{ key string }

func (a keyAttester) FetchAttestation(_ context.Context, _ string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	return &attestation.RawAttestation{Nonce: nonce.Hex(), NonceSource: "client", SigningKey: a.key, IntelQuote: testQuote}, nil
}

// publicationUpstream is a Venice E2EE upstream. It records the model key of
// each request. If decrypt is true, it encrypts its reply to the client key of
// the request; otherwise it replies with plaintext content, which the proxy
// must treat as a decryption failure.
type publicationUpstream struct {
	decrypt bool
	mu      sync.Mutex
	keys    []string
}

func (u *publicationUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.keys = append(u.keys, r.Header.Get("X-Venice-Tee-Model-Pub-Key"))
	u.mu.Unlock()
	content := "plaintext"
	if u.decrypt {
		raw, err := hex.DecodeString(r.Header.Get("X-Venice-Tee-Client-Pub-Key"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		clientKey, err := secp256k1.ParsePubKey(raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if content, err = e2ee.EncryptVenice([]byte("hello"), clientKey); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = w.Write([]byte(`data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"model","choices":[{"index":0,"delta":{"role":"assistant","content":"` + content + `"},"finish_reason":null}]}` + "\n\ndata: [DONE]\n\n"))
}

func (u *publicationUpstream) modelKeys() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.keys...)
}

// newPublicationTestServer builds the production NanoGPT server with the
// Venice field encryptor and a TLS upstream that the production client trusts.
func newPublicationTestServer(t *testing.T, authority *testtls.Authority, attester provider.Attester, upstream http.Handler) (*Server, *provider.Provider) {
	t.Helper()
	cp := &config.Provider{Name: "nanogpt", BaseURL: authority.NewTLSServer(t, upstream).URL, E2EE: true, APIKey: "test-key"}
	s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{cp.Name: cp}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	prov := s.providers[cp.Name]
	prov.Attester = attester
	prov.Encryptor = venice.NewE2EE()
	prov.Preparer = venice.NewPreparer(cp.APIKey)
	prov.AuthorizationKey = provider.AuthorizationKeySecp256k1
	prov.AuthorizationKeyFormats = nil
	return s, prov
}

// newChutesAuthTestServer builds the production Chutes provider pointed at
// upstreamURL, optionally pre-populating an authorization for model with
// cachedKey.
func newChutesAuthTestServer(t *testing.T, upstreamURL string, attester provider.Attester, fetcher provider.E2EEMaterialFetcher, cachedKey string) (*Server, *provider.Provider, *authorization) {
	t.Helper()
	s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{"chutes": {Name: "chutes", BaseURL: upstreamURL, APIKey: "test-key", E2EE: true}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	prov := s.providers["chutes"]
	route, err := provider.NewResolvedRoute(upstreamURL, "")
	if err != nil {
		t.Fatal(err)
	}
	prov.BaseURL = upstreamURL
	prov.StaticRoute = route
	prov.Preparer = chutes.NewPreparer(prov.APIKey, upstreamURL)
	prov.Attester = attester
	if fetcher != nil {
		prov.E2EEMaterialFetcher = fetcher
	}
	if cachedKey == "" {
		return s, prov, nil
	}
	key, err := route.AuthorizationKey(prov, "model")
	if err != nil {
		t.Fatal(err)
	}
	report := bindingReport()
	report.Provider = prov.Name
	report.Model = "model"
	candidate, err := newAuthorization(key, report, cachedKey, true, false, keyPolicyOf(prov))
	if err != nil {
		t.Fatal(err)
	}
	return s, prov, loadTestAuthorization(t, s.authorizations, key, candidate)
}

// A blocked client must not extend the lifetime of a failed authorization.
type blockedRelayWriter struct {
	*inferenceRecorder
	started, release chan struct{}
	stream           bool
}

func (w *blockedRelayWriter) Flush() {
	if w.stream && strings.Contains(w.Body.String(), "event: error") {
		close(w.started)
		<-w.release
	}
	w.inferenceRecorder.Flush()
}

func (w *blockedRelayWriter) WriteHeader(code int) {
	if !w.stream && code >= 400 {
		close(w.started)
		<-w.release
	}
	w.inferenceRecorder.WriteHeader(code)
}
