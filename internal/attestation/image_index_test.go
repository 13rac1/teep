package attestation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	launcherRepo     = "nearaidev/compose-manager-launcher"
	launcherManifest = "079a14b41deb11e0e27f9b69648e8b3d89bd6fb9ccf6071643b8f447fa415085"
	otherManifest    = "c3e4bbb110835c63ed355bba05b9dbd6b127f44d1b509c32025f79c6a622e1f2"
)

// launcherPolicy mirrors NEAR's policy for the launcher: signed by the
// nearai/compose-manager build workflow on master.
var launcherPolicy = SupplyChainPolicy{Images: []ImageProvenance{{
	Repo: launcherRepo, ModelTier: true, Provenance: FulcioSigned, NoDSSE: true,
	OIDCIssuer:     "https://token.actions.githubusercontent.com",
	OIDCIdentities: []string{"https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master"},
	SourceRepos:    []string{"nearai/compose-manager"},
}}}

func indexJSON(amd64Digest, arch string) []byte {
	return []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` +
		`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + amd64Digest + `","size":1433,"platform":{"architecture":"` + arch + `","os":"linux"}},` +
		`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + otherManifest + `","size":565,` +
		`"annotations":{"vnd.docker.reference.digest":"sha256:` + launcherManifest + `","vnd.docker.reference.type":"attestation-manifest"},` +
		`"platform":{"architecture":"unknown","os":"unknown"}}]}`)
}

type indexFixture struct {
	index    []byte // bytes the registry serves for the index
	indexDig string // digest that the hub tag names
	verifier string // PEM of the Rekor entry for indexDig; "" = no entry
}

// serve runs one TLS server that plays Docker Hub, its token service, the
// registry and Rekor.
func (f indexFixture) serve(t *testing.T) (*RekorClient, *RegistryClient) {
	t.Helper()
	pubPEM, buildVerified := newTestRekorSigner(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/repositories/" + launcherRepo + "/tags":
			// Docker Hub lists the platform images of each tag; the prod
			// tag names the manifest, the stamped tag names the index.
			page := map[string]any{"next": nil, "results": []map[string]any{
				{"name": "prod", "digest": "sha256:" + launcherManifest, "images": []map[string]string{{"digest": "sha256:" + launcherManifest}}},
				{"name": "prod-20260702-8e07c35", "digest": "sha256:" + f.indexDig, "images": []map[string]string{{"digest": "sha256:" + launcherManifest}}},
			}}
			_ = json.NewEncoder(w).Encode(page)
		case "/token":
			_, _ = w.Write([]byte(`{"token":"t"}`))
		case "/v2/" + launcherRepo + "/manifests/sha256:" + f.indexDig:
			if r.Header.Get("Authorization") != "Bearer t" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write(f.index)
		case "/api/v1/index/retrieve":
			var body struct {
				Hash string `json:"hash"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if f.verifier != "" && body.Hash == "sha256:"+f.indexDig {
				_ = json.NewEncoder(w).Encode([]string{testEntryID})
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case "/api/v1/log/entries/retrieve":
			if f.verifier == "unsigned-rekor" {
				_, _ = w.Write(buildMockEntryResponse(testEntryID, buildMockDSSEBody(realFulcioCertPEM)))
				return
			}
			_, _ = w.Write(buildVerified(testEntryID, buildMockDSSEBody(f.verifier)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return NewRekorClientWithKey(ts.URL, pubPEM, ts.Client()), NewRegistryClientWithBase(ts.URL, ts.URL, ts.URL+"/token", ts.Client())
}

func digestOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestResolveSignedIndexes(t *testing.T) {
	good := indexJSON(launcherManifest, "amd64")
	arm := indexJSON(launcherManifest, "arm64")
	attOnly := indexJSON(otherManifest, "amd64")
	// The index also lists a linux/amd64 image with a variant.
	withVariant := []byte(strings.Replace(string(good), `"manifests":[`,
		`"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:`+otherManifest+
			`","size":1433,"platform":{"architecture":"amd64","os":"linux","variant":"v3"}},`, 1))
	for _, tc := range []struct {
		name    string
		fix     indexFixture
		wantErr string
	}{
		{"signed index lists the manifest", indexFixture{good, digestOf(good), realFulcioCertPEM}, ""},
		{"manifest listed for another platform", indexFixture{arm, digestOf(arm), realFulcioCertPEM}, "not only sha256:" + launcherManifest},
		{"manifest named only by the attestation manifest", indexFixture{attOnly, digestOf(attOnly), realFulcioCertPEM}, "not only sha256:" + launcherManifest},
		{"index lists another linux/amd64 image with a variant", indexFixture{withVariant, digestOf(withVariant), realFulcioCertPEM}, "not only sha256:" + launcherManifest},
		{"index bytes do not hash to the tag digest", indexFixture{good, strings.Repeat("ab", 32), realFulcioCertPEM}, "registry returned bytes with digest"},
		{"index signed by another identity", indexFixture{good, digestOf(good), realPublicKeyPEM}, "expected Fulcio certificate but entry has raw key"},
		{"index Rekor entry missing SET and inclusion proof", indexFixture{good, digestOf(good), "unsigned-rekor"}, "Rekor SET verification failed"},
		{"index not in Rekor", indexFixture{good, digestOf(good), ""}, "no Rekor entries"},
		{"tag names a digest shorter than 64 characters", indexFixture{good, "abc", realFulcioCertPEM}, "names the malformed digest"},
		{"tag names a digest with upper-case characters", indexFixture{good, strings.ToUpper(digestOf(good)), realFulcioCertPEM}, "names the malformed digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, reg := tc.fix.serve(t)
			memo := NewSupplyChainMemo()
			digestToRepo := map[string]string{launcherManifest: launcherRepo}
			results := memo.CheckSigstoreDigests(t.Context(), rc, []string{launcherManifest})
			results = memo.ResolveSignedIndexes(t.Context(), rc, reg, results, digestToRepo, nil, &launcherPolicy)
			factors := evalSigstoreVerification(&ReportInput{Sigstore: results, Inventory: testInventory(digestToRepo), SupplyChainPolicy: &launcherPolicy})
			if tc.wantErr != "" {
				if results[0].OK || results[0].Err == nil || !strings.Contains(results[0].Err.Error(), tc.wantErr) {
					t.Fatalf("result = %+v, want error containing %q", results[0], tc.wantErr)
				}
				if factors[0].Status != Fail || !strings.Contains(factors[0].Detail, "could not verify image index coverage") || !strings.Contains(factors[0].Detail, tc.wantErr) {
					t.Fatalf("sigstore_verification = %+v, want Fail", factors[0])
				}
				return
			}
			if !results[0].OK || results[0].Index != tc.fix.indexDig {
				t.Fatalf("result = %+v, want OK through index %s", results[0], tc.fix.indexDig)
			}
			if factors[0].Status != Pass || !strings.Contains(factors[0].Detail, "Direct Rekor matches: 0. Image index matches: 1") || !strings.Contains(factors[0].Detail, "through image index sha256:"+tc.fix.indexDig[:16]) {
				t.Fatalf("sigstore_verification = %+v", factors[0])
			}
			rekor := memo.FetchRekorForResults(t.Context(), rc, results, digestToRepo, nil, &launcherPolicy)
			if len(rekor) != 1 || rekor[0].Digest != launcherManifest || rekor[0].SourceRepo != "nearai/compose-manager" {
				t.Fatalf("rekor = %+v, want the index provenance under the pinned digest", rekor)
			}
		})
	}
}

// A digest whose repository has no signer policy keeps its Rekor miss.
func TestResolveSignedIndexesNeedsSignerPolicy(t *testing.T) {
	good := indexJSON(launcherManifest, "amd64")
	rc, reg := indexFixture{good, digestOf(good), realFulcioCertPEM}.serve(t)
	results := []SigstoreResult{{Digest: launcherManifest, Status: http.StatusNotFound}}
	got := NewSupplyChainMemo().ResolveSignedIndexes(t.Context(), rc, reg, results, map[string]string{launcherManifest: "example/other"}, nil, &launcherPolicy)
	if got[0].OK || got[0].Err != nil || got[0].Index != "" {
		t.Fatalf("result = %+v, want the unchanged Rekor miss", got[0])
	}
}

// FindIndex refuses a manifest digest that is not 64 lower-case hex
// characters before it sends a request.
func TestFindIndexRejectsMalformedManifest(t *testing.T) {
	reg := NewRegistryClient(http.DefaultClient)
	for _, m := range []string{"", "abc", strings.ToUpper(launcherManifest), launcherManifest + "0"} {
		_, err := reg.FindIndex(t.Context(), launcherRepo, m, func(string) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "not 64 lower-case hex characters") {
			t.Fatalf("manifest %q: err = %v", m, err)
		}
	}
}

func TestFindIndexRejectsOtherRegistries(t *testing.T) {
	reg := NewRegistryClient(http.DefaultClient)
	_, err := reg.FindIndex(t.Context(), "ghcr.io/example/image", launcherManifest, func(string) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "Docker Hub repositories only") {
		t.Fatalf("err = %v", err)
	}
}

// Two instances of one verification name the same digest under different
// repositories. The index found for one repository must not pass the other:
// its tags list no index, so its lookup fails.
func TestResolveSignedIndexesMemoKeysByRepository(t *testing.T) {
	good := indexJSON(launcherManifest, "amd64")
	rc, reg := indexFixture{good, digestOf(good), realFulcioCertPEM}.serve(t)
	const otherRepo = "example/other"
	other := launcherPolicy.Images[0]
	other.Repo = otherRepo
	policy := SupplyChainPolicy{Images: []ImageProvenance{launcherPolicy.Images[0], other}}
	var registryRequests atomic.Int32
	reg.httpClient = &http.Client{Transport: countingTransport{reg.httpClient.Transport, &registryRequests}}
	memo := NewSupplyChainMemo()
	resolve := func(repo string) SigstoreResult {
		t.Helper()
		digestToRepo := map[string]string{launcherManifest: repo}
		results := memo.CheckSigstoreDigests(t.Context(), rc, []string{launcherManifest})
		return memo.ResolveSignedIndexes(t.Context(), rc, reg, results, digestToRepo, nil, &policy)[0]
	}
	if r := resolve(launcherRepo); !r.OK || r.Index != digestOf(good) {
		t.Fatalf("%s: result = %+v, want OK through the index", launcherRepo, r)
	}
	if r := resolve(otherRepo); r.OK || r.Err == nil || !strings.Contains(r.Err.Error(), "docker hub tags") {
		t.Fatalf("%s: result = %+v, want the failed lookup of its own tags", otherRepo, r)
	}
	before := registryRequests.Load()
	if r := resolve(launcherRepo); !r.OK || r.Index != digestOf(good) {
		t.Fatalf("%s again: result = %+v, want the memo result", launcherRepo, r)
	}
	if n := registryRequests.Load() - before; n != 0 {
		t.Fatalf("%s again: %d registry requests, want 0 from the memo", launcherRepo, n)
	}
}

// countingTransport counts the requests that it sends.
type countingTransport struct {
	rt http.RoundTripper
	n  *atomic.Int32
}

func (c countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.rt.RoundTrip(r)
}

// stalledHub serves a Docker Hub that does not answer and a Rekor that has an
// entry for directDigest only. hubRequests counts the tag listings.
func stalledHub(t *testing.T) (rc *RekorClient, reg *RegistryClient, hubRequests *atomic.Int32) {
	t.Helper()
	hubRequests = new(atomic.Int32)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/index/retrieve":
			var body struct {
				Hash string `json:"hash"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Hash == "sha256:"+directDigest {
				_ = json.NewEncoder(w).Encode([]string{testEntryID})
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case "/api/v1/log/entries/retrieve":
			_, _ = w.Write(buildMockEntryResponse(testEntryID, buildMockDSSEBody(realFulcioCertPEM)))
		default:
			hubRequests.Add(1)
			<-r.Context().Done()
		}
	}))
	t.Cleanup(ts.Close)
	reg = NewRegistryClientWithBase(ts.URL, ts.URL, ts.URL+"/token", ts.Client())
	reg.lookupLimit = 100 * time.Millisecond
	return NewRekorClientWithBase(ts.URL, ts.Client()), reg, hubRequests
}

const directDigest = "1111111111111111111111111111111111111111111111111111111111111111"

// A Docker Hub that does not answer fails the index lookup at its own limit.
// The provenance of a digest that Rekor names directly is still fetched
// within the deadline of the verification.
func TestResolveSignedIndexesLeavesTimeForOtherDigests(t *testing.T) {
	rc, reg, _ := stalledHub(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	memo := NewSupplyChainMemo()
	digestToRepo := map[string]string{launcherManifest: launcherRepo, directDigest: launcherRepo}
	results := memo.CheckSigstoreDigests(ctx, rc, []string{launcherManifest, directDigest})
	results = memo.ResolveSignedIndexes(ctx, rc, reg, results, digestToRepo, nil, &launcherPolicy)
	if r := results[0]; r.OK || r.Err == nil || !strings.Contains(r.Err.Error(), "reached their limit of 100ms") {
		t.Fatalf("index lookup = %+v, want the lookup limit", r)
	}
	if _, ok := errors.AsType[*lookupError](results[0].Err); !ok || strings.Contains(results[0].Err.Error(), "no signed image index") {
		t.Errorf("lost lookup error or claimed absence: %v", results[0].Err)
	}
	rekor := memo.FetchRekorForResults(ctx, rc, results, digestToRepo, nil, &launcherPolicy)
	if len(rekor) != 1 || rekor[0].Digest != directDigest || rekor[0].Err != nil {
		t.Fatalf("rekor = %+v, want the provenance of the direct digest", rekor)
	}
}

// The limit is for all lookups of one verification: after one lookup used
// it, the lookup of another digest fails without a request.
func TestResolveSignedIndexesSharesLimit(t *testing.T) {
	rc, reg, hubRequests := stalledHub(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	memo := NewSupplyChainMemo()
	for i, d := range []string{launcherManifest, otherManifest} {
		results := []SigstoreResult{{Digest: d, Status: http.StatusNotFound}}
		got := memo.ResolveSignedIndexes(ctx, rc, reg, results, map[string]string{d: launcherRepo}, nil, &launcherPolicy)[0]
		if got.OK || got.Err == nil || !strings.Contains(got.Err.Error(), "reached their limit of 100ms") {
			t.Fatalf("lookup %d = %+v, want the lookup limit", i, got)
		}
	}
	if n := hubRequests.Load(); n > 1 {
		t.Fatalf("%d Docker Hub requests, want at most 1", n)
	}
}

// candidateHub serves a Docker Hub whose tags name n candidate indexes. The
// registry answers the first pull with status and each later pull with an
// index that lists launcherManifest and hashes to its digest.
type candidateHub struct {
	tokens, pulls atomic.Int32
}

func (h *candidateHub) serve(t *testing.T, n, status int) *RegistryClient {
	t.Helper()
	indexes := make(map[string][]byte, n)
	results := make([]map[string]any, 0, n)
	for i := range n {
		body := []byte(strings.Replace(string(indexJSON(launcherManifest, "amd64")), `"size":565`, fmt.Sprintf(`"size":%d`, 1000+i), 1))
		indexes[digestOf(body)] = body
		// Two tags name each index: a candidate is counted once.
		tag := map[string]any{"digest": "sha256:" + digestOf(body), "images": []map[string]string{{"digest": "sha256:" + launcherManifest}}}
		results = append(results, tag, tag)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/tags"):
			_ = json.NewEncoder(w).Encode(map[string]any{"next": nil, "results": results})
		case r.URL.Path == "/token":
			h.tokens.Add(1)
			_, _ = w.Write([]byte(`{"token":"t"}`))
		default:
			if h.pulls.Add(1) == 1 && status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			_, _ = w.Write(indexes[r.URL.Path[strings.LastIndex(r.URL.Path, ":")+1:]])
		}
	}))
	t.Cleanup(ts.Close)
	return NewRegistryClientWithBase(ts.URL, ts.URL, ts.URL+"/token", ts.Client())
}

// One lookup sends a bounded number of requests to the registry: it refuses
// too many candidates before the first pull, uses one token, and stops when
// the registry refuses.
func TestFindIndexBoundsRegistryRequests(t *testing.T) {
	unsigned := errors.New("unsigned")
	for _, tc := range []struct {
		name          string
		candidates    int
		status        int // of the first pull
		signed        error
		tokens, pulls int32
		wantErr       string
	}{
		{"most candidates, none signed", maxIndexCandidates, http.StatusOK, unsigned, 1, maxIndexCandidates, "unsigned"},
		{"too many candidates", maxIndexCandidates + 1, http.StatusOK, nil, 0, 0, "name more than 10 image indexes"},
		{"rate limit ends the lookup", 3, http.StatusTooManyRequests, nil, 1, 1, "HTTP 429"},
		{"server error ends the lookup", 3, http.StatusServiceUnavailable, nil, 1, 1, "HTTP 503"},
		{"a missing index does not end the lookup", 3, http.StatusNotFound, nil, 1, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hub candidateHub
			reg := hub.serve(t, tc.candidates, tc.status)
			_, err := reg.FindIndex(t.Context(), launcherRepo, launcherManifest, func(string) error { return tc.signed })
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
			if got, want := hub.tokens.Load(), tc.tokens; got != want {
				t.Errorf("%d token requests, want %d", got, want)
			}
			if got, want := hub.pulls.Load(), tc.pulls; got != want {
				t.Errorf("%d manifest pulls, want %d", got, want)
			}
		})
	}
}

// registryFixture serves Docker Hub tag pages, a token and one index, each
// of which a test can make malformed.
type registryFixture struct {
	page  func(hubURL string, page int) map[string]any // nil: one page that names index
	token string
	index []byte
	pages atomic.Int32
}

// tagFor returns a tag with digest d whose images include launcherManifest.
func tagFor(d string) map[string]any {
	return map[string]any{"digest": "sha256:" + d, "images": []map[string]string{{"digest": "sha256:" + launcherManifest}}}
}

func (f *registryFixture) find(t *testing.T) (string, error) {
	t.Helper()
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	mux.HandleFunc("/v2/repositories/", func(w http.ResponseWriter, _ *http.Request) {
		n := int(f.pages.Add(1))
		page := map[string]any{"next": nil, "results": []map[string]any{tagFor(digestOf(f.index))}}
		if f.page != nil {
			page = f.page(ts.URL, n)
		}
		_ = json.NewEncoder(w).Encode(page)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"token": f.token})
	})
	mux.HandleFunc("/v2/"+launcherRepo+"/manifests/", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(f.index) })
	reg := NewRegistryClientWithBase(ts.URL, ts.URL, ts.URL+"/token", ts.Client())
	return reg.FindIndex(t.Context(), launcherRepo, launcherManifest, func(string) error { return nil })
}

// FindIndex reads each tag page, up to the limit, and only from Docker Hub.
func TestFindIndexTagPages(t *testing.T) {
	good := indexJSON(launcherManifest, "amd64")
	tagsURL := func(hubURL string) string { return hubURL + "/v2/repositories/" + launcherRepo + "/tags" }
	t.Run("index on the last allowed page", func(t *testing.T) {
		f := &registryFixture{token: "t", index: good, page: func(hubURL string, n int) map[string]any {
			if n == maxHubTagPages {
				return map[string]any{"next": nil, "results": []map[string]any{tagFor(digestOf(good))}}
			}
			return map[string]any{"next": tagsURL(hubURL), "results": []map[string]any{}}
		}}
		if index, err := f.find(t); err != nil || index != digestOf(good) {
			t.Fatalf("index = %q, %v; want %s", index, err, digestOf(good))
		}
	})
	t.Run("too many pages", func(t *testing.T) {
		f := &registryFixture{token: "t", index: good, page: func(hubURL string, n int) map[string]any {
			if n > maxHubTagPages {
				return map[string]any{"next": nil, "results": []map[string]any{tagFor(digestOf(good))}}
			}
			return map[string]any{"next": tagsURL(hubURL), "results": []map[string]any{}}
		}}
		_, err := f.find(t)
		if err == nil || !strings.Contains(err.Error(), "more than 20 tag pages") || f.pages.Load() != maxHubTagPages {
			t.Fatalf("err = %v after %d pages, want the page limit", err, f.pages.Load())
		}
	})
	t.Run("next page on another host", func(t *testing.T) {
		var other atomic.Int32
		ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
		defer ts.Close()
		f := &registryFixture{token: "t", index: good, page: func(string, int) map[string]any {
			return map[string]any{"next": tagsURL(ts.URL), "results": []map[string]any{tagFor(digestOf(good))}}
		}}
		_, err := f.find(t)
		if err == nil || !strings.Contains(err.Error(), "leaves https://") || other.Load() != 0 {
			t.Fatalf("err = %v, %d requests to the other host; want a refusal and no request", err, other.Load())
		}
	})
	for _, field := range []string{"next", "results"} {
		t.Run("page without "+field, func(t *testing.T) {
			f := &registryFixture{token: "t", index: good, page: func(string, int) map[string]any {
				page := map[string]any{"next": nil, "results": []map[string]any{tagFor(digestOf(good))}}
				delete(page, field)
				return page
			}}
			if index, err := f.find(t); index != "" || err == nil || !strings.Contains(err.Error(), "no next or results field") {
				t.Fatalf("index = %q, %v; want the missing field", index, err)
			}
		})
	}
	t.Run("only tags of the manifest itself", func(t *testing.T) {
		f := &registryFixture{token: "t", index: good, page: func(string, int) map[string]any {
			return map[string]any{"next": nil, "results": []map[string]any{tagFor(launcherManifest)}}
		}}
		if index, err := f.find(t); index != "" || err == nil || !strings.Contains(err.Error(), "no Docker Hub tag") {
			t.Fatalf("index = %q, %v; want no candidate", index, err)
		}
	})
}

// FindIndex refuses a registry response that is not an image index in the
// expected form, although its bytes hash to the digest of the tag.
func TestFindIndexResponseForm(t *testing.T) {
	good := string(indexJSON(launcherManifest, "amd64"))
	replace := func(from, to string) string {
		if !strings.Contains(good, from) {
			t.Fatalf("index has no %s", from)
		}
		return strings.Replace(good, from, to, 1)
	}
	for _, tc := range []struct{ name, index, token, wantErr string }{
		{"OCI index", good, "t", ""},
		{"Docker manifest list", replace(ociIndexMediaType, dockerListMediaType), "t", ""},
		{"amd64 image of another system", replace(`"manifests":[`, `"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:`+
			otherManifest+`","size":1,"platform":{"architecture":"amd64","os":"windows"}},`), "t", ""},
		{"unknown field", replace(`{"schemaVersion"`, `{"extra":1,"schemaVersion"`), "t", "unknown fields [extra]"},
		{"missing field", replace(`"size":1433,`, ``), "t", "lacks fields"},
		{"other schema version", replace(`"schemaVersion":2`, `"schemaVersion":1`), "t", "not an image index: schemaVersion 1"},
		{"media type of a manifest", replace(ociIndexMediaType, "application/vnd.oci.image.manifest.v1+json"), "t", "not an image index: schemaVersion 2"},
		{"too large", good + strings.Repeat(" ", maxRegistryBody), "t", "response exceeds 1048576 bytes"},
		{"empty token", good, "", "empty token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &registryFixture{token: tc.token, index: []byte(tc.index)}
			index, err := f.find(t)
			if tc.wantErr == "" {
				if err != nil || index != digestOf(f.index) {
					t.Fatalf("index = %q, %v; want %s", index, err, digestOf(f.index))
				}
				return
			}
			if index != "" || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("index = %q, %v; want an error containing %q", index, err, tc.wantErr)
			}
		})
	}
}

// Text that the registry chooses reaches the report escaped and bounded.
func TestResolveSignedIndexesErrorText(t *testing.T) {
	for _, tc := range []struct{ name, member, want string }{
		{"control characters", "\x1b[2K\r\u202ePASS\n  [PASS] x", `\x1b[2K\r\u202ePASS;   [PASS] x`},
		{"long member name", strings.Repeat("a", 900_000), "aaaa..."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			member, err := json.Marshal(tc.member)
			if err != nil {
				t.Fatal(err)
			}
			index := []byte(`{` + string(member) + `:1,` + string(indexJSON(launcherManifest, "amd64")[1:]))
			rc, reg := indexFixture{index, digestOf(index), realFulcioCertPEM}.serve(t)
			digestToRepo := map[string]string{launcherManifest: launcherRepo}
			results := []SigstoreResult{{Digest: launcherManifest, Status: http.StatusNotFound}}
			results = NewSupplyChainMemo().ResolveSignedIndexes(t.Context(), rc, reg, results, digestToRepo, nil, &launcherPolicy)
			detail := evalSigstoreVerification(&ReportInput{Sigstore: results, Inventory: testInventory(digestToRepo), SupplyChainPolicy: &launcherPolicy})[0].Detail
			if !strings.Contains(detail, "unknown fields") || !strings.Contains(detail, tc.want) {
				t.Errorf("detail = %.300q, want it to contain %q", detail, tc.want)
			}
			if i := strings.IndexFunc(detail, func(r rune) bool { return !strconv.IsPrint(r) }); i >= 0 {
				t.Errorf("detail has the raw character %q", detail[i:i+1])
			}
			if len(detail) > maxLookupErrorText+200 {
				t.Errorf("detail has %d bytes", len(detail))
			}
		})
	}
}

// A Rekor that refuses ends the lookup: it is not a fault of the candidate.
func TestResolveSignedIndexesStopsWhenRekorRefuses(t *testing.T) {
	for _, path := range []string{"/api/v1/index/retrieve", "/api/v1/log/entries/retrieve"} {
		t.Run(path, func(t *testing.T) {
			var requests atomic.Int32
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path {
					requests.Add(1)
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				_ = json.NewEncoder(w).Encode([]string{testEntryID})
			}))
			defer ts.Close()
			var hub candidateHub
			reg := hub.serve(t, 3, http.StatusOK)
			results := []SigstoreResult{{Digest: launcherManifest, Status: http.StatusNotFound}}
			got := NewSupplyChainMemo().ResolveSignedIndexes(t.Context(), NewRekorClientWithBase(ts.URL, ts.Client()), reg,
				results, map[string]string{launcherManifest: launcherRepo}, nil, &launcherPolicy)[0]
			if got.OK || got.Err == nil || !strings.Contains(got.Err.Error(), "HTTP 429") {
				t.Errorf("result = %+v, want the refusal of Rekor", got)
			}
			if got.Err == nil || !strings.Contains(got.Err.Error(), "could not verify image index coverage") || strings.Contains(got.Err.Error(), "no signed image index") {
				t.Errorf("inaccurate lookup result: %v", got.Err)
			}
			if hub.pulls.Load() != 1 || requests.Load() != 1 {
				t.Errorf("%d manifest pulls, %d refused Rekor requests; want 1 and 1", hub.pulls.Load(), requests.Load())
			}
		})
	}
}

// Rekor has two entries for each index and refuses the first. The lookup
// passes when the second satisfies the policy. Otherwise it ends with the
// refusal: the entry that teep did not read could satisfy the policy.
func TestResolveSignedIndexesRekorRefusesOneEntry(t *testing.T) {
	for _, tc := range []struct{ name, second, wantErr string }{
		{"second entry of the signer", realFulcioCertPEM, ""},
		{"second entry of another signer", realPublicKeyPEM, "HTTP 429"},
		{"second entry is malformed", "not PEM", "HTTP 429"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pubPEM, buildVerified := newTestRekorSigner(t)
			var refused atomic.Int32
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				switch {
				case r.URL.Path == "/api/v1/index/retrieve":
					_ = json.NewEncoder(w).Encode([]string{testEntryID, otherEntryID})
				case strings.Contains(string(body), testEntryID):
					refused.Add(1)
					w.WriteHeader(http.StatusTooManyRequests)
				default:
					_, _ = w.Write(buildVerified(otherEntryID, buildMockDSSEBody(tc.second)))
				}
			}))
			defer ts.Close()
			var hub candidateHub
			reg := hub.serve(t, 3, http.StatusOK)
			results := []SigstoreResult{{Digest: launcherManifest, Status: http.StatusNotFound}}
			got := NewSupplyChainMemo().ResolveSignedIndexes(t.Context(), NewRekorClientWithKey(ts.URL, pubPEM, ts.Client()), reg,
				results, map[string]string{launcherManifest: launcherRepo}, nil, &launcherPolicy)[0]
			if tc.wantErr == "" && !got.OK || tc.wantErr != "" && (got.OK || got.Err == nil || !strings.Contains(got.Err.Error(), tc.wantErr)) {
				t.Errorf("result = %+v, want error %q", got, tc.wantErr)
			}
			if hub.pulls.Load() != 1 || refused.Load() != 1 {
				t.Errorf("%d manifest pulls, %d refused Rekor requests; want 1 and 1", hub.pulls.Load(), refused.Load())
			}
		})
	}
}

// roundTripFunc is a transport that does not check the context of a request.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The end of the context during the candidate loop ends the lookup: the
// transport gets no request for the next candidate.
func TestFindIndexStopsWhenContextEnds(t *testing.T) {
	var hub candidateHub
	reg := hub.serve(t, 3, http.StatusOK)
	inner := reg.httpClient.Transport
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var late atomic.Int32
	reg.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if ctx.Err() != nil {
			late.Add(1)
		}
		return inner.RoundTrip(r)
	})}
	index, err := reg.FindIndex(ctx, launcherRepo, launcherManifest, func(string) error {
		cancel()
		return errors.New("record of another signer")
	})
	if index != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("index = %q, %v; want context.Canceled", index, err)
	}
	if hub.pulls.Load() != 1 || late.Load() != 0 {
		t.Errorf("%d manifest pulls, %d requests after the context ended; want 1 and 0", hub.pulls.Load(), late.Load())
	}
}

func TestRekorPolicyMatchWithoutPublisherSignature(t *testing.T) {
	rule := launcherPolicy.Images[0]
	in := &ReportInput{Rekor: []RekorProvenance{{
		Digest: launcherManifest, HasCert: true, OIDCIssuer: rule.OIDCIssuer, SubjectURI: rule.OIDCIdentities[0], SourceRepo: rule.SourceRepos[0],
		SETVerified: true, InclusionVerified: true, SignatureErr: errors.New("no verified DSSE signature"),
	}}, Inventory: testInventory(map[string]string{launcherManifest: launcherRepo})}
	f := rekorProvenanceResult(in, &launcherPolicy)
	if f.Status != Pass || !strings.Contains(f.Detail, "Fulcio certificate claims") || strings.Contains(f.Detail, "verified by Fulcio") {
		t.Errorf("provenance detail = %+v", f)
	}
}

func TestSigstoreCoverageByRepository(t *testing.T) {
	model := ComposeDigests{Images: []ComposeImage{
		{Repository: launcherRepo, Digest: launcherManifest},
		{Repository: "other/launcher", Digest: launcherManifest},
		{Repository: "other/service", Digest: directDigest},
		{Repository: "other/service", Digest: directDigest},
		{Repository: "other/config", Digest: otherManifest},
	}}
	other := launcherPolicy.Images[0]
	other.Repo = "other/launcher"
	policy := &SupplyChainPolicy{Images: []ImageProvenance{
		launcherPolicy.Images[0], other, {Repo: "other/config", ModelTier: true, Provenance: ComposeBindingOnly},
	}}
	inv := ComposeComponents(&model, &ComposeDigests{}, policy)
	index := digestOf(indexJSON(launcherManifest, "amd64"))
	results, _ := inv.LookUp(func(batch ImageBatch) ([]SigstoreResult, []RekorProvenance) {
		var out []SigstoreResult
		for _, d := range batch.Digests {
			r := SigstoreResult{Digest: d, OK: true}
			switch batch.Repositories[d] {
			case "other/config":
				t.Fatal("requested a compose-only lookup")
			case launcherRepo, "other/launcher":
				r.Index = index
				r.IndexProvenance = &RekorProvenance{Digest: index}
			}
			out = append(out, r)
		}
		return out, nil
	})
	in := &ReportInput{Sigstore: results, Inventory: inv, SupplyChainPolicy: policy}
	f := evalSigstoreVerification(in)[0]
	if f.Status != Pass || !strings.Contains(f.Detail, "Direct Rekor matches: 1. Image index matches: 2") ||
		strings.Count(f.Detail, "through image index sha256:"+index[:16]) != 2 ||
		!strings.Contains(f.Detail, "compose-only images") || strings.Contains(f.Detail, "found in Sigstore") {
		t.Errorf("unexpected coverage: %+v", f)
	}
}

func TestSigstoreLookupFailureDetail(t *testing.T) {
	for _, tc := range []struct {
		status       int
		want, reject string
	}{
		{http.StatusOK, "Rekor returned no entries", "HTTP 404"},
		{http.StatusNotFound, "HTTP 404", "Rekor returned no entries"},
	} {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte("[]"))
		}))
		rc := NewRekorClientWithBase(ts.URL, ts.Client())
		results := rc.CheckSigstoreDigests(t.Context(), []string{directDigest})
		ts.Close()
		f := evalSigstoreVerification(&ReportInput{Sigstore: results})[0]
		if f.Status != Fail || !strings.Contains(f.Detail, tc.want) || strings.Contains(f.Detail, tc.reject) {
			t.Errorf("HTTP %d: %+v", tc.status, f)
		}
	}
}

func TestRekorSearchIdentifiers(t *testing.T) {
	valid := strings.Repeat("Af", 32)
	for _, tc := range []struct {
		name, response string
		want           int
	}{
		{"empty", "[]", 0},
		{"both lengths", fmt.Sprintf(`[%q,%q]`, valid, valid+valid[:16]), 2},
		{"null", "null", -1},
		{"null entry", "[null]", -1},
		{"empty entry", `[""]`, -1},
		{"short", fmt.Sprintf(`[%q]`, valid[:62]), -1},
		{"wrong length", fmt.Sprintf(`[%q]`, valid+"ab"), -1},
		{"invalid hex", fmt.Sprintf(`[%q]`, valid[:63]+"g"), -1},
		{"mixed", fmt.Sprintf(`[%q,null]`, valid), -1},
		{"wrong type", "[123]", -1},
		{"trailing value", "[] []", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var other atomic.Int32
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/index/retrieve" {
					other.Add(1)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, tc.response)
			}))
			defer ts.Close()
			rc := NewRekorClientWithBase(ts.URL, ts.Client())
			ids, err := rc.fetchRekorUUIDs(t.Context(), launcherManifest)
			if tc.want >= 0 {
				if err != nil || len(ids) != tc.want || (tc.want > 0 && (ids[0] != valid || ids[1] != valid+valid[:16])) {
					t.Fatalf("unexpected identifiers: %v, %v", ids, err)
				}
				return
			}
			if err == nil || ids != nil || strings.Contains(err.Error(), valid) {
				t.Error("accepted or exposed malformed search results")
			}
			memo := NewSupplyChainMemo()
			results := memo.CheckSigstoreDigests(t.Context(), rc, []string{launcherManifest})
			reg := NewRegistryClientWithBase(ts.URL, ts.URL, ts.URL+"/token", ts.Client())
			repos := map[string]string{launcherManifest: launcherRepo}
			results = memo.ResolveSignedIndexes(t.Context(), rc, reg, results, repos, nil, &launcherPolicy)
			f := evalSigstoreVerification(&ReportInput{Sigstore: results, Inventory: testInventory(repos), SupplyChainPolicy: &launcherPolicy})[0]
			prov := rc.FetchRekorProvenance(t.Context(), launcherManifest)
			if f.Status != Fail || results[0].Err == nil || prov.Err == nil || other.Load() != 0 {
				t.Error("invalid search permitted coverage, index lookup or entry retrieval")
			}
		})
	}
}
