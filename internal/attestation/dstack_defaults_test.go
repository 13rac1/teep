package attestation

import (
	"encoding/hex"
	"testing"
)

func TestDstackMRSEAMAllow(t *testing.T) {
	if len(dstackMRSEAMAllow) != 7 {
		t.Errorf("dstackMRSEAMAllow has %d entries, want 7", len(dstackMRSEAMAllow))
	}
	// TDX modules 1.5.24 and 2.0.18, from Intel's table of module hashes.
	for _, tc := range []struct{ name, value string }{
		{"1.5.24", "489e585f1c54bc5a02066c8c6ec21619ff0334ec6f21e07e2a35202c59183789c8057e7d97dd591bb08314b185819e72"},
		{"2.0.18", "2d2de102461684f14c8d0984a09d895e3e9e15944ce020a03b977e1f114d5e1ed32ef666a47fd19a5851b3800eda3afa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := dstackMRSEAMAllow[tc.value]; !ok {
				t.Error("not in dstackMRSEAMAllow")
			}
		})
	}
	for h := range dstackMRSEAMAllow {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Errorf("invalid hex in dstackMRSEAMAllow: %s", h)
		}
		if len(b) != 48 {
			t.Errorf("dstackMRSEAMAllow entry %q decodes to %d bytes, want 48", h[:16], len(b))
		}
	}
}

func TestDstackMRTDAllow(t *testing.T) {
	if len(dstackMRTDAllow) != 4 {
		t.Errorf("dstackMRTDAllow has %d entries, want 4", len(dstackMRTDAllow))
	}
	const dstack0515 = "e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae"
	if _, ok := dstackMRTDAllow[dstack0515]; !ok {
		t.Error("dstack-nvidia-0.5.15 MRTD not in dstackMRTDAllow")
	}
	for h := range dstackMRTDAllow {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Errorf("invalid hex in dstackMRTDAllow: %s", h)
		}
		if len(b) != 48 {
			t.Errorf("dstackMRTDAllow entry %q decodes to %d bytes, want 48", h[:16], len(b))
		}
	}
}

// The gateway policy has the MRTDs of dstack-0.5.12, dstack-0.5.15 and
// dstack-0.6.7. The shared dstack policy, which GPU model CVMs use, has none
// of them.
func TestDstackGatewayMeasurementPolicy(t *testing.T) {
	if len(dstackGatewayMRTDAllow) != 3 {
		t.Errorf("dstackGatewayMRTDAllow has %d entries, want 3", len(dstackGatewayMRTDAllow))
	}
	for h := range dstackGatewayMRTDAllow {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Errorf("invalid hex in dstackGatewayMRTDAllow: %s", h)
		}
		if len(b) != 48 {
			t.Errorf("dstackGatewayMRTDAllow entry %q decodes to %d bytes, want 48", h[:16], len(b))
		}
	}
	for _, gatewayMRTD := range []string{
		"7fe60787222bd394cb516abca2435f22f035ab2cc9c0a4b4b3b148e46297f3d931a237b72f359052c6e657d8c1409173",
		"20038376b145055508e1a8538a864857e8180f989ea8aac4954d432c494872aa48e6946b381fe6bb28d8b9e703ed65d3",
		"2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
	} {
		if _, ok := DstackGatewayMeasurementPolicy().MRTDAllow[gatewayMRTD]; !ok {
			t.Errorf("gateway MRTD %s is absent from the gateway policy", gatewayMRTD[:16])
		}
		if _, ok := DstackBaseMeasurementPolicy().MRTDAllow[gatewayMRTD]; ok {
			t.Errorf("gateway MRTD %s is in the shared dstack policy", gatewayMRTD[:16])
		}
	}
}

func TestDstackBaseMeasurementPolicy(t *testing.T) {
	p := DstackBaseMeasurementPolicy()
	if !p.HasMRSeamPolicy() {
		t.Error("DstackBaseMeasurementPolicy should have MRSeamAllow")
	}
	if !p.HasMRTDPolicy() {
		t.Error("DstackBaseMeasurementPolicy should have MRTDAllow")
	}
	for i := range p.RTMRAllow {
		if p.HasRTMRPolicy(i) {
			t.Errorf("DstackBaseMeasurementPolicy should not have RTMR%d policy", i)
		}
	}
}

func TestDstackBaseMeasurementPolicyCopies(t *testing.T) {
	p1 := DstackBaseMeasurementPolicy()
	p2 := DstackBaseMeasurementPolicy()
	// Mutating one copy must not affect the other.
	p1.MRSeamAllow["deadbeef"] = struct{}{}
	if _, ok := p2.MRSeamAllow["deadbeef"]; ok {
		t.Error("DstackBaseMeasurementPolicy returns shared maps instead of copies")
	}
}
