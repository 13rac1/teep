package attestation

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"

	"github.com/13rac1/teep/internal/jsonstrict"
	"go.yaml.in/yaml/v3"
)

// ComposeImage identifies one service in the bytes bound by the quote.
// Rule records the pre-classified tier-aware supply-chain policy entry
// populated by ComposeComponents.
type ComposeImage struct {
	Service    string
	Reference  string
	Repository string
	Digest     string
	Gateway    bool
	Rule       *ImageProvenance
}

// Keep the existing limit on distinct image lookups per manifest. Refuse
// overflow before sending any lookup for this document.
const maxImageDigests = 64

const (
	maxComposeMergeDepth = 8
	maxComposeMergeSteps = 256
)

type composeYAMLOptions struct {
	allowAnchors    bool
	allowDefaultVar bool
	requireDigest   bool
	maxImages       int
}

var (
	imageReference = regexp.MustCompile(`^((?:[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]+)?/)?[a-z0-9]+(?:(?:[._/]|__|-+)[a-z0-9]+)*)(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:([0-9a-f]{64}))?$`)
	imageDefault   = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*):-([^${}]+)\}$`)
	serviceName    = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

// parseComposeImages receives a size-bounded attestation field. Decode into
// nodes so the parser never expands anchors, interpolates or opens files.
func parseComposeImages(app string) ([]ComposeImage, []string, error) {
	var payload appComposePayload
	unknown, _, err := jsonstrict.Unmarshal([]byte(app), &payload)
	if err != nil {
		return nil, unknown, fmt.Errorf("decode app_compose: %w", err)
	}
	images, yamlUnknown, err := parseComposeYAML(payload.DockerComposeFile, composeYAMLOptions{
		allowDefaultVar: true,
		maxImages:       maxImageDigests,
	})
	return images, append(unknown, yamlUnknown...), err
}

// parseComposeYAML parses one Docker Compose YAML document using yaml.Node.
// It rejects multiple documents, explicit tags, duplicate keys, include,
// build, extends, and invalid image references.
func parseComposeYAML(yamlDoc string, opts composeYAMLOptions) ([]ComposeImage, []string, error) {
	dec := yaml.NewDecoder(strings.NewReader(yamlDoc))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil || len(root.Content) != 1 {
		return nil, nil, errors.New("expected a compose document")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("compose file has more than one YAML document")
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil, nil, errors.New("expected a compose mapping")
	}
	var logging *yaml.Node
	if !opts.allowAnchors {
		logging = composeField(doc, "x-cvm-logging")
	}
	if err := validateComposeNodes(doc, logging, opts.allowAnchors); err != nil {
		return nil, nil, err
	}
	if composeField(doc, "<<") != nil {
		return nil, nil, errors.New("compose root uses YAML merge")
	}
	if composeField(doc, "include") != nil {
		return nil, nil, errors.New("compose file uses include")
	}
	unknown := otherComposeFields(nil, doc, "docker_compose_file.", "services")
	services := composeField(doc, "services")
	if services == nil || services.Kind != yaml.MappingNode || len(services.Content) == 0 {
		return nil, unknown, errors.New("compose file has no services")
	}
	var images []ComposeImage
	unique := make(map[string]bool)
	for i := 0; i < len(services.Content); i += 2 {
		name, svc := services.Content[i].Value, services.Content[i+1]
		image, err := serviceImage(name, svc, opts)
		if err != nil {
			return nil, unknown, err
		}
		unknown = otherComposeFields(unknown, svc, "services.*.", "image")
		unique[repoKey(image.Digest, image.Repository)] = true
		if opts.maxImages > 0 && len(unique) > opts.maxImages {
			return nil, unknown, errors.New("too many distinct compose images")
		}
		images = append(images, image)
	}
	return images, unknown, nil
}

// validateComposeNodes enforces structural YAML safety. When allowAnchors is
// false, only the single x-cvm-logging extension alias under logging: is
// permitted. When allowAnchors is true, explicit tags and duplicate or
// non-string mapping keys are still rejected.
func validateComposeNodes(n, logging *yaml.Node, allowAnchors bool) error {
	if n.Style&yaml.TaggedStyle != 0 {
		return errors.New("unsupported YAML explicit tag")
	}
	if !allowAnchors && (n.Anchor != "" || n.Kind == yaml.AliasNode) {
		return errors.New("unsupported YAML anchor, alias or explicit tag")
	}
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return errors.New("unresolved YAML alias")
		}
		return nil
	}
	if n.Kind == yaml.MappingNode {
		keys := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			validKey := k.Kind == yaml.ScalarNode && (k.ShortTag() == "!!str" || (allowAnchors && k.ShortTag() == "!!merge" && k.Value == "<<"))
			if !validKey || keys[k.Value] || (!allowAnchors && k.Value == "<<") {
				return errors.New("ambiguous or duplicate compose key")
			}
			keys[k.Value] = true
			if err := validateComposeNodes(k, logging, allowAnchors); err != nil {
				return err
			}
			v := n.Content[i+1]
			if !allowAnchors && k.Value == "logging" && v.Kind == yaml.AliasNode && logging != nil && v.Alias == logging && logging.Kind == yaml.MappingNode && n != logging {
				continue
			}
			target := logging
			if v == logging {
				target = nil
			}
			if !allowAnchors && v == logging && v.Anchor != "" {
				// Validate the extension itself without permitting recursive references.
				extension := *v
				extension.Anchor = ""
				v = &extension
			}
			if err := validateComposeNodes(v, target, allowAnchors); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range n.Content {
		if err := validateComposeNodes(child, logging, allowAnchors); err != nil {
			return err
		}
	}
	return nil
}

// Return fields outside the image schema without repeating long service names.
func otherComposeFields(fields []string, n *yaml.Node, prefix, selected string) []string {
	for i := 0; i < len(n.Content); i += 2 {
		if key := n.Content[i].Value; key != selected {
			fields = append(fields, prefix+key)
		}
	}
	return fields
}

func composeField(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// serviceField looks up key on a service mapping node. When allowAnchors is
// true, it also searches non-cyclic YAML merge keys (<<) within bounded depth
// and total visit steps.
func serviceField(n *yaml.Node, key string, allowAnchors bool, depth int, seen map[*yaml.Node]bool, steps *int) (field *yaml.Node, found bool, err error) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, false, nil
	}
	if v := composeField(n, key); v != nil {
		return v, true, nil
	}
	if !allowAnchors {
		return nil, false, nil
	}
	merge := composeField(n, "<<")
	if merge == nil {
		return nil, false, nil
	}
	if depth >= maxComposeMergeDepth {
		return nil, false, errors.New("compose YAML merge depth exceeded")
	}
	if seen == nil {
		seen = map[*yaml.Node]bool{n: true}
	}
	if steps == nil {
		var count int
		steps = &count
	}
	var targets []*yaml.Node
	switch merge.Kind {
	case yaml.AliasNode:
		if merge.Alias == nil || merge.Alias.Kind != yaml.MappingNode {
			return nil, false, errors.New("compose YAML merge target must be a mapping")
		}
		targets = []*yaml.Node{merge.Alias}
	case yaml.SequenceNode:
		for _, elem := range merge.Content {
			if elem.Kind != yaml.AliasNode || elem.Alias == nil || elem.Alias.Kind != yaml.MappingNode {
				return nil, false, errors.New("compose YAML merge sequence element must be a mapping alias")
			}
			targets = append(targets, elem.Alias)
		}
	default:
		return nil, false, errors.New("unsupported compose YAML merge value")
	}
	for _, target := range targets {
		if seen[target] {
			return nil, false, errors.New("cyclic compose YAML merge")
		}
		*steps++
		if *steps > maxComposeMergeSteps {
			return nil, false, errors.New("compose YAML merge step limit exceeded")
		}
		seen[target] = true
		v, ok, err := serviceField(target, key, true, depth+1, seen, steps)
		delete(seen, target)
		if err != nil {
			return nil, false, err
		}
		if ok {
			return v, true, nil
		}
	}
	return nil, false, nil
}

func serviceImage(name string, svc *yaml.Node, opts composeYAMLOptions) (ComposeImage, error) {
	if !serviceName.MatchString(name) || svc.Kind != yaml.MappingNode {
		return ComposeImage{}, errors.New("unsupported compose service definition")
	}
	for _, forbidden := range []string{"build", "extends"} {
		_, found, err := serviceField(svc, forbidden, opts.allowAnchors, 0, nil, nil)
		if err != nil {
			return ComposeImage{}, err
		}
		if found {
			return ComposeImage{}, fmt.Errorf("service %s uses %s", name, forbidden)
		}
	}
	img, found, err := serviceField(svc, "image", opts.allowAnchors, 0, nil, nil)
	if err != nil {
		return ComposeImage{}, err
	}
	if !found || img.Kind != yaml.ScalarNode || img.ShortTag() != "!!str" {
		if opts.requireDigest {
			return ComposeImage{}, fmt.Errorf("service %s image is not pinned by digest", name)
		}
		return ComposeImage{}, errors.New("expected a literal service image")
	}
	ref := img.Value
	hasDefaultVar := false
	if opts.allowDefaultVar {
		if match := imageDefault.FindStringSubmatch(ref); match != nil {
			hasDefaultVar, ref = true, match[2]
		}
	}
	m := imageReference.FindStringSubmatch(ref)
	if len(m) != 3 || (hasDefaultVar && m[2] == "") || (opts.requireDigest && m[2] == "") {
		if opts.requireDigest {
			return ComposeImage{}, fmt.Errorf("service %s image %q is not pinned by digest", name, img.Value)
		}
		return ComposeImage{}, errors.New("unsupported compose image reference")
	}
	return ComposeImage{Service: name, Reference: ref, Repository: m[1], Digest: m[2]}, nil
}

// ComposeDigests retains the service declarations independently of lookups.
type ComposeDigests struct {
	Images  []ComposeImage
	Repos   []string
	Digests []string
	Unknown []string
	Err     error
}

// ExtractComposeDigests enumerates services only after the caller checks the binding.
func ExtractComposeDigests(app string) ComposeDigests {
	images, unknown, err := parseComposeImages(app)
	result := ComposeDigests{Images: images, Unknown: unknown, Err: err}
	repos := make(map[string]bool)
	digests := make(map[string]bool)
	for _, img := range images {
		if !repos[img.Repository] {
			result.Repos = append(result.Repos, img.Repository)
			repos[img.Repository] = true
		}
		if img.Digest != "" && !digests[img.Digest] {
			result.Digests = append(result.Digests, img.Digest)
			digests[img.Digest] = true
		}
	}
	return result
}

// ImageBatch groups independent repository lookups. A second repository or
// policy rule for the same digest needs its own batch entry, even with shared
// log bytes.
type ImageBatch struct {
	Digests      []string
	Repositories map[string]string
	Gateways     map[string]bool
	Rules        map[string]*ImageProvenance
}

// ComposeInventory separates service membership from shared lookup work.
type ComposeInventory struct {
	Images  []ComposeImage
	Batches []ImageBatch
	Err     error
}

// ComposeComponents plans the required lookups for both verified manifests and
// pre-classifies each image once against policy.LookupForTier.
func ComposeComponents(model, gateway *ComposeDigests, policy *SupplyChainPolicy) ComposeInventory {
	if unknown := len(model.Unknown) + len(gateway.Unknown); unknown > 0 {
		slog.Debug("additional compose fields outside image selection", "count", unknown)
	}
	if err := errors.Join(model.Err, gateway.Err); err != nil {
		slog.Warn("cannot enumerate compose images", "err", err)
		return ComposeInventory{Err: err}
	}
	var inv ComposeInventory
	type lookupKey struct {
		key     string
		gateway bool
		rule    *ImageProvenance
	}
	seen := make(map[lookupKey]bool)
	for tier, group := range [][]ComposeImage{model.Images, gateway.Images} {
		isGateway := tier == 1
		for _, img := range group {
			img.Gateway = isGateway
			img.Rule = policy.LookupForTier(img.Repository, isGateway)
			inv.Images = append(inv.Images, img)
			if img.Digest == "" {
				continue
			}
			// Scope lookup deduplication by tier whenever no explicit tier rule
			// matched (img.Rule == nil), so an unlisted or prohibited-tier repo
			// present in both model and gateway compose cannot reuse the other
			// tier's signer fallback. Recognized shared components with the
			// same non-nil rule deduplicate into a single batch lookup.
			key := lookupKey{key: repoKey(img.Digest, img.Repository), gateway: img.Rule == nil && isGateway, rule: img.Rule}
			if seen[key] {
				continue
			}
			seen[key] = true
			if img.Rule != nil && img.Rule.Provenance == ComposeBindingOnly {
				continue
			}
			inv.addLookup(&img)
		}
	}
	return inv
}

// Repos returns the deduplicated repository names in order for either the
// gateway tier (gateway == true) or the model tier (gateway == false).
func (inv *ComposeInventory) Repos(gateway bool) []string {
	var out []string
	seen := make(map[string]bool)
	for _, img := range inv.Images {
		if img.Gateway != gateway || img.Repository == "" || seen[img.Repository] {
			continue
		}
		seen[img.Repository] = true
		out = append(out, img.Repository)
	}
	return out
}

// HasComposeOnly reports whether any image in the inventory is classified as
// ComposeBindingOnly.
func (inv *ComposeInventory) HasComposeOnly(policy *SupplyChainPolicy) bool {
	for _, img := range inv.Images {
		rule := img.Rule
		if rule == nil && policy != nil {
			rule = policy.LookupForTier(img.Repository, img.Gateway)
		}
		if rule != nil && rule.Provenance == ComposeBindingOnly {
			return true
		}
	}
	return false
}

// LookUp keeps repository-specific results separate. The verification memo
// shares only the lookup material that applies to each batch.
func (inv *ComposeInventory) LookUp(fetch func(ImageBatch) ([]SigstoreResult, []RekorProvenance)) ([]SigstoreResult, []RekorProvenance) {
	var sig []SigstoreResult
	var rekor []RekorProvenance
	for i, batch := range inv.Batches {
		s, r := fetch(batch)
		for j := range s {
			s[j].batch = i
		}
		for j := range r {
			r[j].batch = i
		}
		sig = append(sig, s...)
		rekor = append(rekor, r...)
	}
	return sig, rekor
}

func (inv *ComposeInventory) addLookup(img *ComposeImage) {
	for i := 0; ; i++ {
		if i == len(inv.Batches) {
			inv.Batches = append(inv.Batches, ImageBatch{
				Repositories: make(map[string]string),
				Gateways:     make(map[string]bool),
				Rules:        make(map[string]*ImageProvenance),
			})
		}
		b := &inv.Batches[i]
		if _, exists := b.Repositories[img.Digest]; exists {
			continue
		}
		b.Digests = append(b.Digests, img.Digest)
		b.Repositories[img.Digest] = img.Repository
		b.Gateways[img.Digest] = img.Gateway
		b.Rules[img.Digest] = img.Rule
		return
	}
}

func (inv *ComposeInventory) repositoryFor(batch int, digest string) string {
	if batch < 0 || batch >= len(inv.Batches) {
		return ""
	}
	return inv.Batches[batch].Repositories[digest]
}

func (inv *ComposeInventory) isGateway(batch int, digest string) bool {
	if batch < 0 || batch >= len(inv.Batches) {
		return false
	}
	return inv.Batches[batch].Gateways[digest]
}

func (inv *ComposeInventory) ruleFor(batch int, digest string, policy *SupplyChainPolicy) *ImageProvenance {
	if batch >= 0 && batch < len(inv.Batches) {
		b := inv.Batches[batch]
		if rule := b.Rules[digest]; rule != nil {
			return rule
		}
		if policy != nil {
			return policy.LookupForTier(b.Repositories[digest], b.Gateways[digest])
		}
	}
	return nil
}
