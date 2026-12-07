package attestation

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/13rac1/teep/internal/tlsct"
	sevabi "github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	pb "github.com/google/go-sev-guest/proto/sevsnp"
	sevverify "github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
)

// AMDKDSHost is the hostname for AMD's Key Distribution Service.
// Used to route KDS requests through a TLS 1.2 fallback transport,
// since KDS does not support TLS 1.3.
const AMDKDSHost = "kdsintf.amd.com"

// sevClientHTTPSGetter adapts an *http.Client to the trust.HTTPSGetter
// interface used by go-sev-guest (which differs from go-tdx-guest's interface).
type sevClientHTTPSGetter struct{ client *http.Client }

func (g *sevClientHTTPSGetter) Get(url string) ([]byte, error) {
	return g.GetContext(context.Background(), url)
}

func (g *sevClientHTTPSGetter) GetContext(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	tlsct.SetUserAgent(req)
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, &SEVCertStatusError{URL: url, StatusCode: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCertResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxCertResponseSize {
		return nil, fmt.Errorf("KDS response body exceeds %d bytes", maxCertResponseSize)
	}
	return body, nil
}

// SEVCertStatusError reports a certificate server response with a status code
// that is not 2xx. A non-2xx status that reaches the getter is an
// SEVCertStatusError; certificate getters return it for AMD KDS and for the
// Tinfoil KDS proxy. With the shared attestation client, RetryTransport
// replaces a 5xx with a transport error before it reaches the getter, so a
// 5xx is a retrieval failure. rejectsRequest decides which statuses reject
// the evidence.
type SEVCertStatusError struct {
	URL        string
	StatusCode int
}

func (e *SEVCertStatusError) Error() string {
	return fmt.Sprintf("failed to retrieve %s, status code received %d", e.URL, e.StatusCode)
}

// rejectsRequest reports whether the server refused the certificate request
// itself. The VCEK URL contains the chip ID, reported TCB and product line
// from the report, which the provider controls. A 4xx for that URL is a
// rejection of the evidence, not a retrieval failure. 408 and 429 report
// server load or timing, not the request content, so they stay retrieval
// failures.
func (e *SEVCertStatusError) rejectsRequest() bool {
	switch e.StatusCode {
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return e.StatusCode >= 400 && e.StatusCode < 500
}

// SEVCertURLError reports a certificate URL that a getter refuses without
// sending a request. go-sev-guest builds each certificate URL on the AMD KDS
// host, and report fields, which the provider controls, select its path and
// query (product line, signing key, chip ID and TCB). A refused URL is
// therefore a rejection of the evidence, the same as a 4xx answer. It is not
// a retrieval failure. A host other than AMD KDS can come only from a change
// in go-sev-guest or teep; a getter refuses that URL too.
type SEVCertURLError struct {
	URL string
	Err error
}

func (e *SEVCertURLError) Error() string {
	return fmt.Sprintf("refused SEV-SNP certificate URL %s: %v", e.URL, e.Err)
}

func (e *SEVCertURLError) Unwrap() error { return e.Err }

// maxCertResponseSize is the maximum body size accepted from any
// AMD KDS or Intel PCS certificate endpoint.
const maxCertResponseSize = 256 << 10 // 256 KiB — typical cert chains are well under 10 KiB

// NewSEVCertGetter adapts the shared attestation client to certificate retrieval.
// The client owns retry policy, including immediate capacity-error rejection.
func NewSEVCertGetter(client *http.Client) trust.HTTPSGetter {
	return &sevClientHTTPSGetter{client: client}
}

// SEVTCBVersion contains the TCB version components from an SEV-SNP report.
type SEVTCBVersion struct {
	BlSpl    uint8
	TeeSpl   uint8
	SnpSpl   uint8
	UcodeSpl uint8
}

// SEVVerifyResult holds the structured outcome of SEV-SNP report parsing and
// verification. Fields are populated even on partial failure so the report
// builder can produce precise per-factor results.
type SEVVerifyResult struct {
	// ParseErr is non-nil if the binary report parse step failed.
	ParseErr error

	// SignatureErr is non-nil if the report signature verification failed.
	SignatureErr error

	// CertChainErr is non-nil if VCEK certificate chain verification failed.
	CertChainErr error

	// FetchErr is non-nil if the certificate getter failed to retrieve the
	// VCEK certificate or its ASK/ARK chain because of a transport error, a
	// 5xx response, a refused TLS connection or a capacity limit. The
	// certificate chain and report signature are then not verified, and
	// CertChainErr and SignatureErr are nil. A 4xx response, or a URL that
	// the getter refuses without a request (*SEVCertURLError), is a rejection
	// and sets CertChainErr and SignatureErr instead.
	FetchErr error

	// DebugEnabled is true if the guest policy debug bit is set.
	DebugEnabled bool

	// ReportData is the raw 64-byte REPORT_DATA field from the SEV-SNP report.
	ReportData [64]byte

	// Measurement is the 48-byte launch measurement from the report.
	Measurement []byte

	// GuestPolicy is the raw 8-byte guest policy from the report.
	GuestPolicy uint64

	// PolicyErr is non-nil if guest policy validation failed.
	PolicyErr error

	// TCBErr is non-nil if TCB minimum validation failed.
	TCBErr error

	// CurrentTCB contains the TCB version components from the report.
	CurrentTCB SEVTCBVersion

	// OnlineVerified is true when AMD KDS was contacted and the report
	// signature and VCEK cert chain were verified against the AMD root.
	OnlineVerified bool

	// ReportDataBindingErr is non-nil if REPORTDATA does not match the
	// expected binding. Set by the provider's ReportDataVerifier.
	ReportDataBindingErr error

	// ReportDataBindingDetail describes the verified binding on success.
	ReportDataBindingDetail string
}

// Guest policy minimums.
const (
	sevMinBuild        = 21
	sevMinMajorVersion = 1
	sevMinMinorVersion = 55
)

// TCB component minimums.
const (
	sevMinBlSpl    = 0x07
	sevMinTeeSpl   = 0x00
	sevMinSnpSpl   = 0x0e
	sevMinUcodeSpl = 0x48
)

// VerifySEVReportOffline parses the raw binary SEV-SNP attestation report,
// validates the guest policy and TCB version, and checks the debug flag.
// Signature and certificate chain verification are NOT performed offline
// because they require the VCEK certificate from AMD KDS.
//
// This function never panics. All errors are captured in the returned result.
func VerifySEVReportOffline(ctx context.Context, report []byte) *SEVVerifyResult {
	result := &SEVVerifyResult{}

	// Parse the binary report into a proto.
	parsed, err := sevabi.ReportToProto(report)
	if err != nil {
		result.ParseErr = fmt.Errorf("SEV-SNP report parse failed: %w", err)
		return result
	}

	slog.DebugContext(ctx, "SEV-SNP report parsed",
		"version", parsed.GetVersion(),
		"policy", parsed.GetPolicy(),
	)

	// Extract REPORT_DATA (64 bytes).
	copy(result.ReportData[:], parsed.GetReportData())

	// Extract measurement (48 bytes).
	result.Measurement = parsed.GetMeasurement()

	// Extract guest policy.
	result.GuestPolicy = parsed.GetPolicy()

	// Extract and decompose TCB version.
	tcb := kds.DecomposeTCBVersion(kds.TCBVersion(parsed.GetCurrentTcb()))
	result.CurrentTCB = SEVTCBVersion{
		BlSpl:    tcb.BlSpl,
		TeeSpl:   tcb.TeeSpl,
		SnpSpl:   tcb.SnpSpl,
		UcodeSpl: tcb.UcodeSpl,
	}

	slog.DebugContext(ctx, "SEV-SNP fields extracted",
		"measurement", hex.EncodeToString(result.Measurement),
		"report_data", hex.EncodeToString(result.ReportData[:]),
		"current_tcb_bl", tcb.BlSpl,
		"current_tcb_tee", tcb.TeeSpl,
		"current_tcb_snp", tcb.SnpSpl,
		"current_tcb_ucode", tcb.UcodeSpl,
	)

	// Check debug bit via parsed policy.
	policy, err := sevabi.ParseSnpPolicy(result.GuestPolicy)
	if err != nil {
		result.PolicyErr = fmt.Errorf("SEV-SNP policy parse failed: %w", err)
		return result
	}

	result.DebugEnabled = policy.Debug

	// Log the raw guest policy and platform_info bitmasks plus their
	// hazard/identity bits, decoded by name, so a changed value can be found by
	// text search in every attestation without decoding raw report bytes by
	// hand. platform_info is
	// a separate 8-byte little-endian field at report offset 0x40; go-sev-guest
	// parses it directly off the report proto.
	platformInfo := parsed.GetPlatformInfo()
	logArgs := []any{
		"guest_policy", fmt.Sprintf("0x%016x", result.GuestPolicy),
		"snp_debug", policy.Debug,
		"migrate_ma", policy.MigrateMA,
		"smt_allowed", policy.SMT,
		"platform_info", fmt.Sprintf("0x%016x", platformInfo),
	}
	platInfo, platErr := sevabi.ParseSnpPlatformInfo(platformInfo)
	if platErr != nil {
		slog.DebugContext(ctx, "SEV-SNP platform_info parse failed (non-fatal)", "err", platErr, "platform_info", fmt.Sprintf("0x%016x", platformInfo))
	} else {
		logArgs = append(logArgs, "smt_en", platInfo.SMTEnabled, "tsme_en", platInfo.TSMEEnabled)
	}
	slog.DebugContext(ctx, "SEV-SNP guest policy and platform info extracted", logArgs...)

	// Validate guest policy.
	result.PolicyErr = validateSEVPolicy(policy, parsed)

	// Validate TCB minimums.
	result.TCBErr = validateSEVTCB(result.CurrentTCB)

	return result
}

// validateSEVPolicy checks that the guest policy meets our security requirements.
func validateSEVPolicy(policy sevabi.SnpPolicy, report *pb.Report) error {
	if policy.MigrateMA {
		return errors.New("SEV-SNP policy: MigrateMA must be disabled")
	}
	if !policy.SMT {
		return errors.New("SEV-SNP policy: SMT must be enabled")
	}
	if policy.Debug {
		return errors.New("SEV-SNP policy: debug must be disabled")
	}
	if policy.SingleSocket {
		return errors.New("SEV-SNP policy: SingleSocket must be disabled")
	}

	build := report.GetCurrentBuild()
	if build < sevMinBuild {
		return fmt.Errorf("SEV-SNP policy: build %d < minimum %d", build, sevMinBuild)
	}

	major := report.GetCurrentMajor()
	minor := report.GetCurrentMinor()
	if major < sevMinMajorVersion || (major == sevMinMajorVersion && minor < sevMinMinorVersion) {
		return fmt.Errorf("SEV-SNP policy: version %d.%d < minimum %d.%d", major, minor, sevMinMajorVersion, sevMinMinorVersion)
	}

	return nil
}

// validateSEVTCB checks that the TCB version components meet minimum thresholds.
func validateSEVTCB(tcb SEVTCBVersion) error {
	if tcb.BlSpl < sevMinBlSpl {
		return fmt.Errorf("SEV-SNP TCB: BlSpl 0x%02x < minimum 0x%02x", tcb.BlSpl, sevMinBlSpl)
	}
	if tcb.TeeSpl < sevMinTeeSpl {
		return fmt.Errorf("SEV-SNP TCB: TeeSpl 0x%02x < minimum 0x%02x", tcb.TeeSpl, sevMinTeeSpl)
	}
	if tcb.SnpSpl < sevMinSnpSpl {
		return fmt.Errorf("SEV-SNP TCB: SnpSpl 0x%02x < minimum 0x%02x", tcb.SnpSpl, sevMinSnpSpl)
	}
	if tcb.UcodeSpl < sevMinUcodeSpl {
		return fmt.Errorf("SEV-SNP TCB: UcodeSpl 0x%02x < minimum 0x%02x", tcb.UcodeSpl, sevMinUcodeSpl)
	}
	return nil
}

// VerifySEVReportOnline calls VerifySEVReportOffline for policy/TCB validation,
// then uses the AMD Key Distribution Service to fetch the VCEK certificate and
// verify the report signature and certificate chain.
//
// getter is required. A nil getter is a teep configuration error, not a
// provider failure, so this function panics instead of recording it in the
// provider's result. All evidence and retrieval errors are captured in the
// returned result.
func VerifySEVReportOnline(ctx context.Context, report []byte, getter trust.HTTPSGetter) *SEVVerifyResult {
	requireSEVCertGetter(getter)
	result := VerifySEVReportOffline(ctx, report)
	if result.ParseErr != nil {
		return result
	}

	outcome := verifySEVEvidence(ctx, report, getter)
	switch {
	case outcome.fetchErr != nil:
		result.FetchErr = outcome.fetchErr
		slog.DebugContext(ctx, "SEV-SNP certificate retrieval failed", "err", outcome.fetchErr)
	case outcome.verifyErr != nil:
		result.CertChainErr = outcome.verifyErr
		result.SignatureErr = outcome.verifyErr
		slog.DebugContext(ctx, "SEV-SNP online verification failed", "err", outcome.verifyErr)
	default:
		result.OnlineVerified = true
	}

	return result
}

// SEVVerifier verifies a raw binary SEV-SNP attestation report.
// Obtain via NewSEVVerifier.
type SEVVerifier func(ctx context.Context, report []byte) *SEVVerifyResult

// NewSEVVerifier returns a SEVVerifier for the given mode. If offline is true,
// AMD KDS certs are not fetched and signature/cert chain verification is skipped,
// and getter can be nil. If offline is false, getter is required, and a nil
// getter causes a panic at construction.
func NewSEVVerifier(offline bool, getter trust.HTTPSGetter) SEVVerifier {
	if offline {
		return VerifySEVReportOffline
	}
	requireSEVCertGetter(getter)
	return func(ctx context.Context, report []byte) *SEVVerifyResult {
		return VerifySEVReportOnline(ctx, report, getter)
	}
}

// requireSEVCertGetter panics if getter is nil. Online verification cannot
// start without a getter, and the provider did not cause the fault, so the
// fault must not appear as a failed provider factor.
func requireSEVCertGetter(getter trust.HTTPSGetter) {
	if getter == nil {
		panic("attestation: teep configuration error: online SEV-SNP verification requires a SEV certificate getter, got nil; this is not a provider failure")
	}
}

// sevEvidenceOutcome holds at most one error. fetchErr means the getter did
// not deliver a certificate, so no verification decision was made. verifyErr
// means verification rejected the evidence or could not start.
type sevEvidenceOutcome struct {
	fetchErr  error
	verifyErr error
}

// sevGetterError is a go-sev-guest error caused by a certificate getter
// error. go-sev-guest already includes the getter error text in its own
// message, so Error shows that message once. Unwrap keeps the getter error
// for errors.Is and errors.As.
type sevGetterError struct {
	verify error
	getter error
}

func (e *sevGetterError) Error() string   { return e.verify.Error() }
func (e *sevGetterError) Unwrap() []error { return []error{e.verify, e.getter} }

// sevVerifyOptions returns the go-sev-guest options for online verification.
// verifySEVEvidence classifies getter errors as retrieval failures, which is
// only correct while every getter call aborts verification. Do not enable
// CheckRevocations or other options that make a getter call whose error
// verification can ignore. TestSEVVerifyOptionsAbortOnGetterError checks this.
func sevVerifyOptions(getter trust.HTTPSGetter) *sevverify.Options {
	return &sevverify.Options{Getter: getter}
}

// verifySEVEvidence verifies the certificate chain and report signature.
func verifySEVEvidence(ctx context.Context, raw []byte, getter trust.HTTPSGetter) sevEvidenceOutcome {
	report, err := sevabi.ReportToProto(raw)
	if err != nil {
		return sevEvidenceOutcome{verifyErr: err}
	}
	// go-sev-guest converts certificate fetch errors to text and uses the same
	// error type for fetch and parse failures. The getter errors recorded here
	// are the only exact retrieval signal. Each verification owns its record.
	//
	// A recorded getter error counts as a retrieval failure only while every
	// getter call aborts verification and CheckRevocations stays off. With
	// CheckRevocations, go-sev-guest ignores a failed CRL download when
	// another distribution point succeeds, so a recorded error would not
	// explain the final result.
	observed := &sevEvidenceGetter{base: getter}
	opts := sevVerifyOptions(observed)
	evidence, err := sevverify.GetAttestationFromReportContext(ctx, report, opts)
	if err == nil {
		err = sevverify.SnpAttestationContext(ctx, evidence, opts)
	}
	if err == nil {
		return sevEvidenceOutcome{}
	}
	getterErr := observed.failure()
	if getterErr == nil {
		return sevEvidenceOutcome{verifyErr: err}
	}
	wrapped := &sevGetterError{verify: err, getter: getterErr}
	if sevGetterRejects(getterErr) {
		return sevEvidenceOutcome{verifyErr: wrapped}
	}
	return sevEvidenceOutcome{fetchErr: wrapped}
}

// sevGetterRejects reports whether a getter error refuses the certificate URL
// itself. The URL contains report fields, so a refusal rejects the evidence.
func sevGetterRejects(err error) bool {
	if refused := (*SEVCertURLError)(nil); errors.As(err, &refused) {
		return true
	}
	status := (*SEVCertStatusError)(nil)
	return errors.As(err, &status) && status.rejectsRequest()
}
