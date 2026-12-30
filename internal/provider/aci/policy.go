package aci

import "github.com/13rac1/teep/internal/attestation"

// GatewayMeasurementPolicy returns the default TDX measurement allowlists for
// the private-ai-gateway CVM. The gateway runs a dstack image, so MRTD and
// MRSEAM come from the shared dstack gateway allowlist, and RTMR1 and RTMR2
// from the release images in gatewayImageRTMRs. RTMR0 depends on the CPU
// count and memory of the VM and has no list. gateway_tee_measurement,
// gateway_tee_hardware_config and gateway_tee_boot_config are allowed to
// fail by default (SEE: attestation.ACIDefaultAllowFail) because the
// compiled lists change only with a teep release.
func GatewayMeasurementPolicy() attestation.MeasurementPolicy {
	p := attestation.DstackGatewayMeasurementPolicy()
	p.RTMRAllow[1] = map[string]struct{}{}
	p.RTMRAllow[2] = map[string]struct{}{}
	for _, img := range gatewayImageRTMRs {
		p.RTMRAllow[1][img.rtmr1] = struct{}{}
		p.RTMRAllow[2][img.rtmr2] = struct{}{}
	}
	return p
}

// gatewayImageRTMRs holds the RTMR1 (kernel) and RTMR2 (kernel command line
// with the root file system hash, and initrd) of the non-dev dstack release
// images that the private-ai-gateway runs. A dev image built from the same
// source has another RTMR2. The values are reproduced with dstack-mr from
// the published release (docs/measurement_allowlists.md) and equal the
// rtmr1 and rtmr2 of the measurements.json of the gateway releases.
var gatewayImageRTMRs = []struct{ rtmr1, rtmr2 string }{
	{
		// dstack-0.5.12: gateway-prod-2026-11-05-2 to
		// gateway-prod-2026-11-23; the NearCloud gateway policy lists the
		// same image.
		rtmr1: "4ae609807c765916a31d724786ed74bcb97e168a9d937b04936aeef2015c907eba5ac352c6bcd749c246fd62ffb659ec",
		rtmr2: "764489f277a8540189761e72b4238ba36d4d647e11bd958d8ab5522af2a4867b0ff63e06b0c4967f1857236244040a5d",
	},
	{
		// dstack-0.5.15: gateway-stable-2026-12-01 to gateway-stable-2026-12-07.
		rtmr1: "786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec",
		rtmr2: "255b32bf5ea23ac7f1d2b94926a500abb532d6f640d26dd5c07eff7011bac2f271420a433a4c0041cad889009296ffae",
	},
	{
		// dstack-0.6.7: gateway-rapid-2026-12-14 and later,
		// gateway-stable-2026-12-19; the Phala model CVMs on dstack-0.6.7
		// run the same image (dstack06Images in internal/provider/phalacloud).
		rtmr1: "21d36d7a206505748362d8d6621add7d1ffd286f9f0621a9186f78f4cf83d7534453349f8ba88e4855e43c083628c33a",
		rtmr2: "d234c5ee806a40c0290470f72eba805ef56d002a03b671b663370d9567a4fde7e0e9b16860a12bf4c5bbafa75f5a85a6",
	},
}

// GatewayImages returns the supply chain policy entries for the images of
// the private-ai-gateway compose manifest. The manifest pins each image by
// sha256 digest and the gateway quote's MRConfigID measures the manifest, so
// ComposeBindingOnly is the evidence level the deployment provides.
//
// ghcr.io/edgelesssys/privatemode/privatemode-proxy is the Edgeless
// Privatemode proxy that the gateway runs as an upstream client. It is
// compose-pinned like the other images; its own attestation is not part of
// the gateway's evidence (SEE: docs/attestation_gaps/aci_gateway.md).
//
// The list matches the gateway compose deployed on 2026-12-24, observed in
// live Venice, Phala Cloud and NanoGPT attestations. The earlier
// dstacktee/dstack-ingress and dstacktee/dstack-verifier names are not
// listed: no deployed compose uses them.
func GatewayImages() []attestation.ImageProvenance {
	return []attestation.ImageProvenance{
		{Repo: "ghcr.io/dstack-tee/dstack-ingress", GatewayTier: true, Provenance: attestation.ComposeBindingOnly},
		{Repo: "ghcr.io/redpill-ai/private-ai-launcher", GatewayTier: true, Provenance: attestation.ComposeBindingOnly},
		{Repo: "ghcr.io/dstack-tee/dstack-verifier", GatewayTier: true, Provenance: attestation.ComposeBindingOnly},
		{Repo: "ghcr.io/edgelesssys/privatemode/privatemode-proxy", GatewayTier: true, Provenance: attestation.ComposeBindingOnly},
		{Repo: "prom/node-exporter", GatewayTier: true, Provenance: attestation.ComposeBindingOnly},
		{Repo: "grafana/alloy", GatewayTier: true, Provenance: attestation.ComposeBindingOnly},
		{Repo: "ghcr.io/phala-network/cvm-log-collector", GatewayTier: true, Provenance: attestation.ComposeBindingOnly},
	}
}
