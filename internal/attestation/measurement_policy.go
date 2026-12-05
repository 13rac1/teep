package attestation

// MeasurementPolicy defines optional allowlists for quote measurements.
// Empty allowlists mean "no policy" for that measurement.
type MeasurementPolicy struct {
	MRTDAllow   map[string]struct{}
	MRSeamAllow map[string]struct{}
	RTMRAllow   [4]map[string]struct{}
	// Compose is the gateway compose policy; only the gateway policy sets it.
	Compose *GatewayComposePolicy
}

// GatewayComposePolicy lists what the gateway's app_compose may be: its
// sha256 (HashAllow), or by rule its template and launcher image digest
// (TemplateAllow, LauncherDigestAllow; SEE: ParseGatewayComposeTemplate) and
// the oldest gateway commit accepted (MinCommit, required with the rule).
type GatewayComposePolicy struct {
	HashAllow           map[string]struct{}
	TemplateAllow       map[string]struct{}
	LauncherDigestAllow map[string]struct{}
	MinCommit           string
}

// HasComposeTemplatePolicy reports whether a compose template allowlist is
// configured.
func (p MeasurementPolicy) HasComposeTemplatePolicy() bool {
	return p.Compose != nil && len(p.Compose.TemplateAllow) > 0
}

// HasComposeHashPolicy reports whether a compose hash allowlist is configured.
func (p MeasurementPolicy) HasComposeHashPolicy() bool {
	return p.Compose != nil && len(p.Compose.HashAllow) > 0
}

// HasMRTDPolicy reports whether an MRTD allowlist is configured.
func (p MeasurementPolicy) HasMRTDPolicy() bool {
	return len(p.MRTDAllow) > 0
}

// HasMRSeamPolicy reports whether an MRSEAM allowlist is configured.
func (p MeasurementPolicy) HasMRSeamPolicy() bool {
	return len(p.MRSeamAllow) > 0
}

// HasRTMRPolicy reports whether an RTMR allowlist is configured for index i.
func (p MeasurementPolicy) HasRTMRPolicy(i int) bool {
	if i < 0 || i >= len(p.RTMRAllow) {
		return false
	}
	return len(p.RTMRAllow[i]) > 0
}
