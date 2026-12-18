package attestation

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/tlsct"
)

// indexLookupLimit bounds the time of all signed image index lookups of one
// verification, inside the longer deadline of that verification. The lookups
// serve sigstore_verification only. Without a limit of their own, a slow
// Docker Hub takes the time of the checks that follow them.
const indexLookupLimit = 20 * time.Second

const (
	maxHubTagPages = 20
	// maxIndexCandidates bounds the candidates of one lookup. Each costs a
	// manifest pull, which Docker Hub counts against its pull rate limit, and
	// the HTTP client can send a pull that fails more than once.
	maxIndexCandidates  = 10
	maxRegistryBody     = 1 << 20
	ociIndexMediaType   = "application/vnd.oci.image.index.v1+json"
	dockerListMediaType = "application/vnd.docker.distribution.manifest.list.v2+json"
)

// dockerHubRepoRe matches a Docker Hub repository with a namespace, the only
// form RegistryClient looks up.
var dockerHubRepoRe = regexp.MustCompile(`^[a-z0-9_-]+/[a-z0-9][a-z0-9_.-]*$`)

// RegistryClient finds an image index that lists a platform manifest. Docker
// Hub's tag listing supplies candidate indexes; each candidate is fetched from
// the registry by digest. A candidate counts only when its bytes hash to its
// digest and it lists the manifest as its only linux/amd64 image, so the tag
// listing selects candidates and proves nothing.
type RegistryClient struct {
	httpClient  *http.Client
	hubURL      string
	registryURL string
	authURL     string
	lookupLimit time.Duration // indexLookupLimit, except in tests
}

// NewRegistryClient returns a RegistryClient for Docker Hub.
func NewRegistryClient(httpClient *http.Client) *RegistryClient {
	return NewRegistryClientWithBase("https://hub.docker.com", "https://registry-1.docker.io", "https://auth.docker.io/token", httpClient)
}

// NewRegistryClientWithBase returns a RegistryClient with custom endpoints,
// for tests.
func NewRegistryClientWithBase(hubURL, registryURL, authURL string, httpClient *http.Client) *RegistryClient {
	return &RegistryClient{httpClient: httpClient, hubURL: hubURL, registryURL: registryURL, authURL: authURL, lookupLimit: indexLookupLimit}
}

// FindIndex returns the digest of an image index of repo that a Docker Hub tag
// names, that lists manifest as its only linux/amd64 image, and for which
// signed returns nil. Digests are hex without the "sha256:" prefix.
// It goes on to the next candidate only for a fault of the candidate. A
// registry that refuses or does not answer, for example with HTTP 429, ends
// the lookup, because the next request would add to its load. An error of
// signed that is a *serviceError ends it for the same reason. The end of ctx
// ends it too: no request to Docker Hub or the registry follows.
func (c *RegistryClient) FindIndex(ctx context.Context, repo, manifest string, signed func(index string) error) (string, error) {
	if !dockerHubRepoRe.MatchString(repo) {
		return "", fmt.Errorf("image index lookup supports Docker Hub repositories only, not %q", repo)
	}
	if !hex64RE.MatchString(manifest) {
		return "", fmt.Errorf("manifest digest %q is not 64 lower-case hex characters", manifest)
	}
	candidates, err := c.hubCandidates(ctx, repo, manifest)
	if err != nil {
		return "", err
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no Docker Hub tag of %s names an image index that lists sha256:%s", repo, manifest[:16])
	}
	token, err := c.pullToken(ctx, repo)
	if err != nil {
		return "", err
	}
	var errs []error
	for _, index := range candidates {
		body, err := c.get(ctx, c.registryURL+"/v2/"+repo+"/manifests/sha256:"+index, token, ociIndexMediaType+", "+dockerListMediaType)
		if err != nil {
			errs = append(errs, fmt.Errorf("index sha256:%s: registry: %w", index[:16], err))
			if errors.Is(err, errNotFound) {
				continue
			}
			break
		}
		err = checkIndex(body, index, manifest)
		if err == nil {
			err = signed(index)
		}
		if err == nil {
			return index, nil
		}
		errs = append(errs, fmt.Errorf("index sha256:%s: %w", index[:16], err))
		if _, ok := errors.AsType[*serviceError](err); ok {
			break
		}
	}
	return "", errors.Join(errs...)
}

type hubTagImage struct {
	Digest string `json:"digest"`
}

type hubTagPage struct {
	Next    *string `json:"next"`
	Results []struct {
		Digest string        `json:"digest"`
		Images []hubTagImage `json:"images"`
	} `json:"results"`
}

// hubCandidates returns the digests that Docker Hub's tags of repo name and
// that Docker Hub reports as listing manifest.
// A tag that lists manifest must name its own digest as "sha256:" and 64
// lower-case hex characters; any other form fails the lookup, because that
// digest goes into a registry URL and into error messages. More than
// maxIndexCandidates candidates also fail the lookup.
func (c *RegistryClient) hubCandidates(ctx context.Context, repo, manifest string) ([]string, error) {
	next := c.hubURL + "/v2/repositories/" + repo + "/tags?page_size=100"
	seen := map[string]bool{}
	var out []string
	for page := 0; next != ""; page++ {
		if page == maxHubTagPages {
			return nil, fmt.Errorf("docker hub lists more than %d tag pages for %s", maxHubTagPages, repo)
		}
		if !strings.HasPrefix(next, c.hubURL+"/") {
			return nil, fmt.Errorf("docker hub tag page link %q leaves %s", next, c.hubURL)
		}
		body, err := c.get(ctx, next, "", "")
		if err != nil {
			return nil, fmt.Errorf("docker hub tags: %w", err)
		}
		// The listing only selects candidates, so fields it adds, or drops
		// from a tag, do not matter here; checkIndex verifies each
		// candidate. A page without next or results is not a tag listing:
		// read as the last or an empty page, it would hide a candidate.
		var p hubTagPage
		_, missing, err := jsonstrict.Unmarshal(body, &p)
		if err != nil {
			return nil, fmt.Errorf("docker hub tags: %w", err)
		}
		if slices.Contains(missing, "next") || slices.Contains(missing, "results") {
			return nil, errors.New("docker hub tags: the response has no next or results field")
		}
		for _, t := range p.Results {
			if !listsImage(t.Images, manifest) {
				continue
			}
			d, ok := strings.CutPrefix(t.Digest, "sha256:")
			if !ok || !hex64RE.MatchString(d) {
				return nil, fmt.Errorf("docker hub tags: a tag that lists sha256:%s names the malformed digest %q", manifest[:16], t.Digest)
			}
			if sameDigest(d, manifest) || seen[d] {
				continue
			}
			if len(out) == maxIndexCandidates {
				return nil, fmt.Errorf("docker hub tags of %s name more than %d image indexes that list sha256:%s", repo, maxIndexCandidates, manifest[:16])
			}
			seen[d] = true
			out = append(out, d)
		}
		next = ""
		if p.Next != nil {
			next = *p.Next
		}
	}
	return out, nil
}

// listsImage reports whether images names the digest sha256:manifest.
func listsImage(images []hubTagImage, manifest string) bool {
	for _, im := range images {
		if sameDigest(im.Digest, "sha256:"+manifest) {
			return true
		}
	}
	return false
}

type ociPlatform struct {
	Architecture string   `json:"architecture"`
	OS           string   `json:"os"`
	OSVersion    string   `json:"os.version,omitempty"`
	OSFeatures   []string `json:"os.features,omitempty"`
	Variant      string   `json:"variant,omitempty"`
	Features     []string `json:"features,omitempty"`
}

type ociDescriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	URLs         []string          `json:"urls,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	Data         string            `json:"data,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Platform     *ociPlatform      `json:"platform,omitempty"`
}

type ociIndex struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType,omitempty"`
	Manifests     []ociDescriptor   `json:"manifests"`
	Subject       *ociDescriptor    `json:"subject,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// checkIndex requires that body hashes to index and that manifest is the only
// linux/amd64 image of the image index in body.
// A linux/amd64 image with a variant, such as v3, counts as a linux/amd64
// image.
func checkIndex(body []byte, index, manifest string) error {
	sum := sha256.Sum256(body)
	if !sameDigest(hex.EncodeToString(sum[:]), index) {
		return fmt.Errorf("registry returned bytes with digest sha256:%x", sum[:8])
	}
	var idx ociIndex
	unknown, missing, err := jsonstrict.Unmarshal(body, &idx)
	if err != nil {
		return fmt.Errorf("decode image index: %w", err)
	}
	if len(unknown) > 0 || len(missing) > 0 {
		return fmt.Errorf("image index has unknown fields %v and lacks fields %v", unknown, missing)
	}
	if idx.SchemaVersion != 2 || (idx.MediaType != ociIndexMediaType && idx.MediaType != dockerListMediaType) {
		return fmt.Errorf("not an image index: schemaVersion %d, mediaType %q", idx.SchemaVersion, idx.MediaType)
	}
	var amd64 []string
	for _, m := range idx.Manifests {
		if m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == "amd64" {
			amd64 = append(amd64, m.Digest)
		}
	}
	if len(amd64) != 1 || !sameDigest(amd64[0], "sha256:"+manifest) {
		return fmt.Errorf("index lists linux/amd64 manifests %v, not only sha256:%s", amd64, manifest)
	}
	return nil
}

// pullToken returns an anonymous Docker Hub pull token for repo.
func (c *RegistryClient) pullToken(ctx context.Context, repo string) (string, error) {
	q := url.Values{"service": {"registry.docker.io"}, "scope": {"repository:" + repo + ":pull"}}
	body, err := c.get(ctx, c.authURL+"?"+q.Encode(), "", "")
	if err != nil {
		return "", fmt.Errorf("registry token: %w", err)
	}
	var t struct {
		Token string `json:"token"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &t); err != nil {
		return "", fmt.Errorf("registry token: %w", err)
	}
	if t.Token == "" {
		return "", errors.New("registry token: empty token")
	}
	return t.Token, nil
}

// errNotFound is the error of get for HTTP 404.
var errNotFound = errors.New("HTTP 404")

// get sends one GET request. It sends none when ctx has ended: http.Client
// passes such a request to its transport, which may not check the context.
func (c *RegistryClient) get(ctx context.Context, u, token, accept string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	tlsct.SetUserAgent(req)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryBody+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxRegistryBody {
		return nil, fmt.Errorf("response exceeds %d bytes", maxRegistryBody)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return body, nil
}

// serviceError is the failure of a service to answer a request, as opposed to
// an answer that fails a check.
type serviceError struct{ err error }

func (e *serviceError) Error() string { return e.err.Error() }
func (e *serviceError) Unwrap() error { return e.err }

// maxLookupErrorText bounds the text of a lookupError, in bytes.
const maxLookupErrorText = 2048

// lookupError is the error of a signed image index lookup. Docker Hub, the
// registry and Rekor choose parts of its text, such as a member name, and
// the report prints it. Error therefore escapes each character that is not
// printable, writes a line break as "; ", and limits the length.
type lookupError struct{ err error }

func (e *lookupError) Unwrap() error { return e.err }

func (e *lookupError) Error() string {
	var b strings.Builder
	for _, r := range e.err.Error() {
		switch {
		case r == '\n':
			b.WriteString("; ")
		case strconv.IsPrint(r):
			b.WriteRune(r)
		default:
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
		if b.Len() > maxLookupErrorText {
			return b.String() + "..."
		}
	}
	return b.String()
}

func sameDigest(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
