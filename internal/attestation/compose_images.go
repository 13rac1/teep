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
// A literal default describes the compose file, not a runtime override.
type ComposeImage struct {
	Service         string
	Reference       string
	Repository      string
	Digest          string
	DefaultVariable string
	Gateway         bool
}

// Keep the existing limit on distinct image lookups per manifest. Refuse
// overflow before sending any lookup for this document.
const maxImageDigests = 64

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
	dec := yaml.NewDecoder(strings.NewReader(payload.DockerComposeFile))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil || len(root.Content) != 1 {
		return nil, unknown, errors.New("expected a compose document")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, unknown, errors.New("unexpected data after compose document")
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil, unknown, errors.New("expected a compose mapping")
	}
	if err := validateComposeNodes(doc, composeField(doc, "x-cvm-logging")); err != nil {
		return nil, unknown, err
	}
	if composeField(doc, "include") != nil {
		return nil, unknown, errors.New("expected a self-contained compose mapping")
	}
	unknown = otherComposeFields(unknown, doc, "docker_compose_file.", "services")
	services := composeField(doc, "services")
	if services == nil || services.Kind != yaml.MappingNode || len(services.Content) == 0 {
		return nil, unknown, errors.New("expected nonempty compose services")
	}
	var images []ComposeImage
	unique := make(map[string]bool)
	for i := 0; i < len(services.Content); i += 2 {
		name, svc := services.Content[i].Value, services.Content[i+1]
		image, err := serviceImage(name, svc)
		if err != nil {
			return nil, unknown, err
		}
		unknown = otherComposeFields(unknown, svc, "services.*.", "image")
		unique[repoKey(image.Digest, image.Repository)] = true
		if len(unique) > maxImageDigests {
			return nil, unknown, errors.New("too many distinct compose images")
		}
		images = append(images, image)
	}
	return images, unknown, nil
}

// The gateway uses one logging extension. Permit references to its mapping
// only as logging values. Never expand an alias or follow it for an image.
func validateComposeNodes(n, logging *yaml.Node) error {
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return errors.New("unsupported YAML anchor, alias or explicit tag")
	}
	if n.Kind == yaml.MappingNode {
		keys := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || k.Value == "<<" || keys[k.Value] {
				return errors.New("ambiguous or duplicate compose key")
			}
			keys[k.Value] = true
			if err := validateComposeNodes(k, logging); err != nil {
				return err
			}
			v := n.Content[i+1]
			if k.Value == "logging" && v.Kind == yaml.AliasNode && logging != nil && v.Alias == logging && logging.Kind == yaml.MappingNode && n != logging {
				continue
			}
			target := logging
			if v == logging {
				target = nil
			}
			if v == logging && v.Anchor != "" {
				// Validate the extension itself without permitting recursive references.
				extension := *v
				extension.Anchor = ""
				v = &extension
			}
			if err := validateComposeNodes(v, target); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range n.Content {
		if err := validateComposeNodes(child, logging); err != nil {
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

func serviceImage(name string, svc *yaml.Node) (ComposeImage, error) {
	if !serviceName.MatchString(name) || svc.Kind != yaml.MappingNode || composeField(svc, "build") != nil || composeField(svc, "extends") != nil {
		return ComposeImage{}, errors.New("unsupported compose service definition")
	}
	img := composeField(svc, "image")
	if img == nil || img.Kind != yaml.ScalarNode || img.ShortTag() != "!!str" {
		return ComposeImage{}, errors.New("expected a literal service image")
	}
	ref := img.Value
	var variable string
	if match := imageDefault.FindStringSubmatch(ref); match != nil {
		variable, ref = match[1], match[2]
	}
	m := imageReference.FindStringSubmatch(ref)
	if len(m) != 3 || variable != "" && m[2] == "" {
		return ComposeImage{}, errors.New("unsupported compose image reference")
	}
	return ComposeImage{Service: name, Reference: ref, Repository: m[1], Digest: m[2], DefaultVariable: variable}, nil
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
}

// ComposeInventory separates service membership from shared lookup work.
type ComposeInventory struct {
	Images  []ComposeImage
	Batches []ImageBatch
	Err     error
}

// ComposeComponents plans the required lookups for both verified manifests.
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
		key  string
		rule *ImageProvenance
	}
	seen := make(map[lookupKey]bool)
	for tier, group := range [][]ComposeImage{model.Images, gateway.Images} {
		isGateway := tier == 1
		for _, img := range group {
			img.Gateway = isGateway
			inv.Images = append(inv.Images, img)
			if img.Digest == "" {
				continue
			}
			rule := policy.LookupForTier(img.Repository, isGateway)
			key := lookupKey{key: repoKey(img.Digest, img.Repository), rule: rule}
			if seen[key] {
				continue
			}
			seen[key] = true
			if rule != nil && rule.Provenance == ComposeBindingOnly {
				continue
			}
			inv.addLookup(&img)
		}
	}
	return inv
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
			})
		}
		b := &inv.Batches[i]
		if _, exists := b.Repositories[img.Digest]; exists {
			continue
		}
		b.Digests = append(b.Digests, img.Digest)
		b.Repositories[img.Digest] = img.Repository
		b.Gateways[img.Digest] = img.Gateway
		return
	}
}

func (inv *ComposeInventory) repositoryWithTier(batch int, digest string) (repo string, gateway bool) {
	if batch < 0 || batch >= len(inv.Batches) {
		return "", false
	}
	b := inv.Batches[batch]
	return b.Repositories[digest], b.Gateways[digest]
}
