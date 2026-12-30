package aci

import (
	"slices"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
)

// The gateway image list names the images of the deployed gateway compose,
// gateway tier only, compose-pinned; the earlier dstacktee names are gone.
func TestGatewayImages(t *testing.T) {
	images := GatewayImages()
	repos := make([]string, 0, len(images))
	for _, img := range images {
		repos = append(repos, img.Repo)
		if !img.GatewayTier || img.ModelTier || img.Provenance != attestation.ComposeBindingOnly {
			t.Errorf("%s: gateway=%v model=%v provenance=%v, want compose-pinned gateway tier", img.Repo, img.GatewayTier, img.ModelTier, img.Provenance)
		}
	}
	want := []string{
		"ghcr.io/dstack-tee/dstack-ingress",
		"ghcr.io/redpill-ai/private-ai-launcher",
		"ghcr.io/dstack-tee/dstack-verifier",
		"ghcr.io/edgelesssys/privatemode/privatemode-proxy",
		"prom/node-exporter",
		"grafana/alloy",
		"ghcr.io/phala-network/cvm-log-collector",
	}
	if !slices.Equal(repos, want) {
		t.Fatalf("gateway images = %v, want %v", repos, want)
	}
	// Each call returns a new list.
	images[0].Repo = "changed"
	if GatewayImages()[0].Repo == "changed" {
		t.Fatal("GatewayImages returned a shared list")
	}
	if GatewayMeasurementPolicy().MRSeamAllow == nil {
		t.Fatal("gateway measurement policy has no MRSEAM allowlist")
	}
}

// The gateway policy lists the RTMR1 and RTMR2 of each release image and no
// RTMR0. Each call returns new maps.
func TestGatewayMeasurementPolicyRTMRs(t *testing.T) {
	p := GatewayMeasurementPolicy()
	if p.HasRTMRPolicy(0) || p.HasRTMRPolicy(3) {
		t.Fatal("gateway policy has an RTMR0 or RTMR3 list")
	}
	if len(p.RTMRAllow[1]) != len(gatewayImageRTMRs) || len(p.RTMRAllow[2]) != len(gatewayImageRTMRs) {
		t.Fatalf("RTMR1 list %d, RTMR2 list %d, want %d each", len(p.RTMRAllow[1]), len(p.RTMRAllow[2]), len(gatewayImageRTMRs))
	}
	for i, img := range gatewayImageRTMRs {
		if len(img.rtmr1) != 96 || len(img.rtmr2) != 96 {
			t.Errorf("image %d: RTMR1 or RTMR2 is not 48 bytes of hex", i)
		}
		if _, ok := p.RTMRAllow[1][img.rtmr1]; !ok {
			t.Errorf("image %d: RTMR1 not in the policy", i)
		}
		if _, ok := p.RTMRAllow[2][img.rtmr2]; !ok {
			t.Errorf("image %d: RTMR2 not in the policy", i)
		}
	}
	p.RTMRAllow[1]["changed"] = struct{}{}
	if _, ok := GatewayMeasurementPolicy().RTMRAllow[1]["changed"]; ok {
		t.Fatal("GatewayMeasurementPolicy returned a shared map")
	}
}
