package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/e2ee/aciv2test"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
)

// formatRecordingEncryptor records the attestation format of each request
// that it encrypts.
type formatRecordingEncryptor struct {
	mu      sync.Mutex
	formats []attestation.BackendFormat
}

func (e *formatRecordingEncryptor) EncryptRequest(_ []byte, raw *attestation.RawAttestation, _ e2ee.EndpointType) (e2ee.EncryptResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.formats = append(e.formats, raw.BackendFormat)
	return e2ee.EncryptResult{Body: []byte("encrypted"), Session: &noopDecryptor{}}, nil
}

// publishFormatAuthorization creates an authorization for format with signingKey.
func publishFormatAuthorization(t *testing.T, prov *provider.Provider, format attestation.BackendFormat, signingKey string) (*authorizedRequest, *authorization) {
	t.Helper()
	report := bindingReport()
	report.Provider = prov.Name
	report.Model = "model"
	report.BackendFormat = format
	if format == attestation.FormatACI1 {
		report.ACI = &attestation.ACIReportState{KeysetNotAfter: time.Now().Add(time.Hour).Unix(), V2Permitted: true}
		report.Factors = append(report.Factors, attestation.FactorResult{Name: attestation.FactorACIKeyCustody, Status: attestation.Pass})
	}
	route, key, err := resolveRequestRoute(t.Context(), prov, "model")
	if err != nil {
		t.Fatal(err)
	}
	input := &authorizedRequest{provider: prov, route: route, key: key, body: []byte(`{"model":"model","messages":[{"role":"user","content":"hi"}]}`), model: "model", path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json"}
	return input, &authorization{key: key, report: report, signingKey: signingKey}
}

// A request that uses an authorization passes the format of the report that
// published the key to the encryptor.
func TestPrepareAuthorizedRequestCarriesFormat(t *testing.T) {
	s, prov := newReportTestServer(t, &mockAttester{})
	prov.E2EE = true
	enc := &formatRecordingEncryptor{}
	prov.Encryptor = enc
	input, value := publishFormatAuthorization(t, prov, attestation.FormatACI1, "cached-key")
	if _, err := s.prepareAuthorizedRequest(t.Context(), input, value); err != nil {
		t.Fatal(err)
	}
	if len(enc.formats) != 1 || enc.formats[0] != attestation.FormatACI1 {
		t.Fatalf("encrypted formats = %v, want [%s]", enc.formats, attestation.FormatACI1)
	}
}

// E2EE v2 encrypts only to a key that an ACI/1 report published: a cached
// key of a dstack report fails before any request bytes are built.
func TestPrepareAuthorizedRequestACIv2RefusesOtherFormat(t *testing.T) {
	gw := aciv2test.New(t)
	for _, tc := range []struct {
		format  attestation.BackendFormat
		wantErr string
	}{
		{attestation.FormatACI1, ""},
		{attestation.FormatDstack, "requires an ACI/1 attestation"},
	} {
		t.Run(string(tc.format), func(t *testing.T) {
			s, prov := newReportTestServer(t, &mockAttester{})
			prov.E2EE = true
			prov.Encryptor = aci.NewE2EE()
			input, value := publishFormatAuthorization(t, prov, tc.format, gw.PubKeyHex())
			ur, err := s.prepareAuthorizedRequest(t.Context(), input, value)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer ur.Session.Zero()
			if _, ok := ur.Session.(*e2ee.ACIv2Session); !ok {
				t.Fatalf("session = %T, want *e2ee.ACIv2Session", ur.Session)
			}
		})
	}
}

// An E2EE v2 response confirms E2EE only after a field decrypted: a stream
// without a content field carries no ciphertext, so it must not mark the
// report's e2ee_usable factor.
func TestE2EEConfirmedRequiresDecryptedField(t *testing.T) {
	gw := aciv2test.New(t)
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: gw.PubKeyHex()}
	result, err := aci.NewE2EE().EncryptRequest([]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`), raw, e2ee.EndpointChat)
	if err != nil {
		t.Fatal(err)
	}
	session := result.Session.(*e2ee.ACIv2Session)
	defer session.Zero()
	if e2eeConfirmed(session, e2ee.EndpointChat) {
		t.Fatal("E2EE v2 session without a decrypted field is confirmed")
	}
	h := http.Header{}
	for k, v := range session.Headers() {
		h.Set(k, v)
	}
	r := gw.ReadRequest(h, result.Body)
	stream := gw.Stream(r, "id-1", []string{"x"}, true)
	if _, err := e2ee.RelayStream(t.Context(), httptest.NewRecorder(), strings.NewReader(stream), session, e2ee.EndpointChat); err != nil {
		t.Fatal(err)
	}
	if !e2eeConfirmed(session, e2ee.EndpointChat) {
		t.Fatal("E2EE v2 session with a decrypted field is not confirmed")
	}
}

func TestChatConfirmationRequiresDecryptedField(t *testing.T) {
	venice, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatal(err)
	}
	defer venice.Zero()
	near, err := e2ee.NewNearCloudSession()
	if err != nil {
		t.Fatal(err)
	}
	defer near.Zero()

	const roleOnly = `data: {"id":"chat","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n"
	for _, session := range []e2ee.Decryptor{near, venice} {
		if _, err := e2ee.RelayReassembledNonStream(t.Context(), httptest.NewRecorder(), strings.NewReader(roleOnly), session, e2ee.EndpointChat); err != nil {
			t.Fatal(err)
		}
		if e2eeConfirmed(session, e2ee.EndpointChat) {
			t.Errorf("%T confirmed E2EE without encrypted content", session)
		}
	}
	for _, ep := range []e2ee.EndpointType{
		e2ee.EndpointCompletions,
		e2ee.EndpointEmbeddings,
		e2ee.EndpointImages,
		e2ee.EndpointRerank,
	} {
		if e2eeConfirmed(near, ep) {
			t.Errorf("NearCloudSession confirmed E2EE on %v without a decrypted field", ep)
		}
	}
	if !e2eeConfirmed(near, e2ee.EndpointScore) || !e2eeConfirmed(nil, e2ee.EndpointChat) {
		t.Error("unexpected change to score or whole-response confirmation")
	}

	if _, err := venice.Decrypt("not-valid-ciphertext"); err == nil {
		t.Fatal("expected error for invalid Venice ciphertext")
	}
	if venice.DecryptedFields() != 0 || e2eeConfirmed(venice, e2ee.EndpointChat) {
		t.Fatalf("failed Venice decryption counted: DecryptedFields=%d", venice.DecryptedFields())
	}

	ciphertext, err := e2ee.EncryptVenice([]byte("reply"), venice.ClientPubKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := venice.Decrypt(ciphertext); err != nil {
		t.Fatal(err)
	}
	venice.Zero()
	if !e2eeConfirmed(venice, e2ee.EndpointChat) {
		t.Error("Venice decryption evidence lost during session cleanup")
	}
}

// CoversE2EE covers every endpoint, so the test reaches EncryptRequest.
func (*formatRecordingEncryptor) CoversE2EE(e2ee.EndpointType) bool { return true }
