package venice

import (
	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/neardirect"
)

// DefaultMeasurementPolicy returns the default TDX measurement allowlists for
// Venice model CVMs. The GPU image determines the boot measurements.
// RTMR0 has a separate hardware policy.
func DefaultMeasurementPolicy() attestation.MeasurementPolicy {
	p := attestation.DstackBaseMeasurementPolicy()
	p.RTMRAllow[0] = map[string]struct{}{
		"0cb94dba1a9773d741efad49370e1e909557409a904a24a4620b6305651360952cb8111f851b03fc2a35a6c3b7bb05f6": {},
	}
	p.RTMRAllow[1] = map[string]struct{}{
		"786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec": {},
		"c0445b704e4c48139496ae337423ddb1dcee3a673fd5fb60a53d562f127d235f11de471a7b4ee12c9027c829786757dc": {},
	}
	p.RTMRAllow[2] = map[string]struct{}{
		"41800152afda682372d33b484e357002e2b179f64b7882e0f0529ad2373ad93898a3b4d3ffb9a433f406b986d4f4f291": {},
		"564622c7ddc55a53272cc9f0956d29b3f7e0dd18ede432720b71fd89e5b5d76cb0b99be7b7ff2a6a92b89b6b01643135": {},
	}
	return p
}

// DefaultGatewayMeasurementPolicy returns the default TDX measurement
// allowlists for the ACI/1 private-ai-gateway CVM (SEE:
// aci.GatewayMeasurementPolicy).
func DefaultGatewayMeasurementPolicy() attestation.MeasurementPolicy {
	return aci.GatewayMeasurementPolicy()
}

// SupplyChainPolicy returns the supply chain policy for Venice. The model
// tier uses the same container images as neardirect (dstack models). The
// gateway tier lists the images of the ACI/1 private-ai-gateway compose
// manifest (SEE: aci.GatewayImages).
func SupplyChainPolicy() *attestation.SupplyChainPolicy {
	p := neardirect.SupplyChainPolicy()
	p.Images = append(p.Images, aci.GatewayImages()...)
	return p
}
