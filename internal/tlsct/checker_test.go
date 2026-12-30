package tlsct_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/tlsct"
	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/loglist3"
	cttls "github.com/google/certificate-transparency-go/tls"
)

// selfSignedCert generates a throwaway self-signed certificate for tests.
func selfSignedCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

// mockRoundTripper is an in-process RoundTripper that serves canned responses.
type mockRoundTripper struct {
	handler func(req *http.Request) (*http.Response, error)
	calls   int
}

func (m *mockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	m.calls++
	return m.handler(req)
}

func handlerResponse(code int, body string) func(*http.Request) (*http.Response, error) {
	return func(_ *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.WriteHeader(code)
		rec.WriteString(body)
		return rec.Result(), nil
	}
}

// ---------- Group 1: isPrivateHost ----------

func TestIsPrivateHost(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"", true},
		{"   ", true},
		{"localhost", true},
		{"localhost:443", true},
		{"127.0.0.1", true},
		{"127.0.0.1:8080", true},
		{"::1", true},
		{"[::1]:443", true},
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"192.168.1.100", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"169.254.1.1", true}, // link-local unicast
		{"fe80::1", true},     // link-local unicast IPv6
		{"ff02::1", true},     // link-local multicast IPv6
		{"google.com", false},
		{"google.com:443", false},
		{"8.8.8.8", false},
		{"8.8.8.8:53", false},
		{"2001:4860:4860::8888", false},
		{"example.com", false},
		{"1.1.1.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			got := tlsct.IsPrivateHost(tt.host)
			if got != tt.want {
				t.Errorf("isPrivateHost(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

// ---------- Group 2: toCTChain ----------

func TestToCTChain(t *testing.T) {
	t.Run("nil", func(t *testing.T) {
		chain, err := tlsct.ToCTChain(nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chain) != 0 {
			t.Fatalf("expected empty chain, got %d", len(chain))
		}
	})

	t.Run("empty", func(t *testing.T) {
		chain, err := tlsct.ToCTChain([]*x509.Certificate{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chain) != 0 {
			t.Fatalf("expected empty chain, got %d", len(chain))
		}
	})

	t.Run("nil entries skipped", func(t *testing.T) {
		chain, err := tlsct.ToCTChain([]*x509.Certificate{nil, nil})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chain) != 0 {
			t.Fatalf("expected empty chain, got %d", len(chain))
		}
	})

	t.Run("valid cert", func(t *testing.T) {
		cert := selfSignedCert(t)
		chain, err := tlsct.ToCTChain([]*x509.Certificate{cert})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chain) != 1 {
			t.Fatalf("expected 1 cert, got %d", len(chain))
		}
	})

	t.Run("invalid raw bytes", func(t *testing.T) {
		bad := &x509.Certificate{Raw: []byte("not a certificate")}
		_, err := tlsct.ToCTChain([]*x509.Certificate{bad})
		if err == nil {
			t.Fatal("expected error for invalid cert")
		}
		if !strings.Contains(err.Error(), "parse cert 0:") {
			t.Fatalf("expected 'parse cert 0:' in error, got: %v", err)
		}
	})
}

// ---------- Group 3: ctModeFromOpt ----------

func TestCtModeFromOpt(t *testing.T) {
	tests := []struct {
		name string
		args []tlsct.CTMode
		want tlsct.CTMode
	}{
		{"no args defaults to CTLive", nil, tlsct.CTLive},
		{"explicit CTLive", []tlsct.CTMode{tlsct.CTLive}, tlsct.CTLive},
		{"explicit CTOffline", []tlsct.CTMode{tlsct.CTOffline}, tlsct.CTOffline},
		{"explicit CTDisabled", []tlsct.CTMode{tlsct.CTDisabled}, tlsct.CTDisabled},
		{"multiple args uses first", []tlsct.CTMode{tlsct.CTOffline, tlsct.CTLive}, tlsct.CTOffline},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tlsct.CtModeFromOpt(tt.args...)
			if got != tt.want {
				t.Errorf("ctModeFromOpt(%v) = %v, want %v", tt.args, got, tt.want)
			}
		})
	}
	if tlsct.CTModeForOffline(false) != tlsct.CTLive {
		t.Error("CTModeForOffline(false) != CTLive")
	}
	if tlsct.CTModeForOffline(true) != tlsct.CTOffline {
		t.Error("CTModeForOffline(true) != CTOffline")
	}
}

// ---------- Group 4: SetEnabled nil safety ----------

func TestSetEnabled_NilSafe(t *testing.T) {
	var c *tlsct.Checker
	c.SetEnabled(true)  // must not panic
	c.SetEnabled(false) // must not panic
}

// ---------- Group 5: CheckTLSState early returns ----------

func TestCheckTLSState_EarlyReturns(t *testing.T) {
	ctx := context.Background()

	t.Run("nil checker", func(t *testing.T) {
		var c *tlsct.Checker
		if err := c.CheckTLSState(ctx, "example.com", &tls.ConnectionState{}); err != nil {
			t.Fatalf("expected nil, got: %v", err)
		}
	})

	t.Run("disabled checker", func(t *testing.T) {
		c := tlsct.NewChecker()
		c.SetEnabled(false)
		if err := c.CheckTLSState(ctx, "example.com", &tls.ConnectionState{}); err != nil {
			t.Fatalf("expected nil, got: %v", err)
		}
	})

	t.Run("private host localhost", func(t *testing.T) {
		c := tlsct.NewChecker()
		if err := c.CheckTLSState(ctx, "localhost", &tls.ConnectionState{}); err != nil {
			t.Fatalf("expected nil, got: %v", err)
		}
	})

	t.Run("private host loopback", func(t *testing.T) {
		c := tlsct.NewChecker()
		if err := c.CheckTLSState(ctx, "127.0.0.1", &tls.ConnectionState{}); err != nil {
			t.Fatalf("expected nil, got: %v", err)
		}
	})

	t.Run("nil state", func(t *testing.T) {
		c := tlsct.NewChecker()
		err := c.CheckTLSState(ctx, "example.com", nil)
		if err == nil || err.Error() != "missing peer certificate" {
			t.Fatalf("expected 'missing peer certificate', got: %v", err)
		}
	})

	t.Run("empty PeerCertificates", func(t *testing.T) {
		c := tlsct.NewChecker()
		err := c.CheckTLSState(ctx, "example.com", &tls.ConnectionState{})
		if err == nil || err.Error() != "missing peer certificate" {
			t.Fatalf("expected 'missing peer certificate', got: %v", err)
		}
	})
}

// ---------- Group 6: cache hit ----------

func TestCheckTLSState_CacheHit(t *testing.T) {
	c := tlsct.NewChecker()
	cert := selfSignedCert(t)
	key := tlsct.CertCacheKey("example.com", cert)
	c.InjectCacheEntry(key, time.Now()) // fresh entry

	state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	err := c.CheckTLSState(context.Background(), "example.com", state)
	if err != nil {
		t.Fatalf("expected nil (cache hit), got: %v", err)
	}
}

// ---------- Group 7: cache expired ----------

func TestCheckTLSState_CacheExpired(t *testing.T) {
	c := tlsct.NewChecker()
	cert := selfSignedCert(t)
	key := tlsct.CertCacheKey("example.com", cert)
	c.InjectCacheEntry(key, time.Now().Add(-2*time.Hour)) // expired

	// Inject a failing log list HTTP so we can detect that it proceeded past cache.
	mock := &mockRoundTripper{handler: handlerResponse(http.StatusInternalServerError, "broken")} //nolint:bodyclose // closed by loadLogList
	c.SetLogListHTTP(&http.Client{Transport: mock})

	state := &tls.ConnectionState{
		PeerCertificates:            []*x509.Certificate{cert},
		SignedCertificateTimestamps: [][]byte{fabricateHandshakeSCT(t)},
	}
	err := c.CheckTLSState(context.Background(), "example.com", state)
	if err == nil {
		t.Fatal("expected error after cache miss")
	}
	if !strings.Contains(err.Error(), "load CT log list:") {
		t.Fatalf("expected 'load CT log list:' error, got: %v", err)
	}
	if mock.calls == 0 {
		t.Fatal("expected log list HTTP call after cache miss")
	}
	t.Logf("cache expired → loadLogList called (%d calls), error: %v", mock.calls, err)
}

// ---------- Group 8: loadLogList error ----------

func TestCheckTLSState_LoadLogListError(t *testing.T) {
	c := tlsct.NewChecker()
	mock := &mockRoundTripper{handler: handlerResponse(http.StatusInternalServerError, "server error\n\x1b[31mraw-body-leak")} //nolint:bodyclose // closed by loadLogList
	c.SetLogListHTTP(&http.Client{Transport: mock})

	cert := selfSignedCert(t)
	state := &tls.ConnectionState{
		PeerCertificates:            []*x509.Certificate{cert},
		SignedCertificateTimestamps: [][]byte{fabricateHandshakeSCT(t)},
	}
	err := c.CheckTLSState(context.Background(), "example.com", state)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "load CT log list:") {
		t.Fatalf("expected 'load CT log list:' in error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("expected HTTP 500 in error, got: %v", err)
	}
	for _, forbidden := range []string{"raw-body-leak", "\n", "\x1b"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("error %q leaked forbidden upstream text %q", err, forbidden)
		}
	}
	t.Logf("loadLogList error: %v", err)
}

// ---------- Group 9: no SCTs ----------

func TestCheckTLSState_NoSCTs(t *testing.T) {
	c := tlsct.NewChecker()
	c.InjectLogList(emptyLogList(t))

	cert := selfSignedCert(t)
	state := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		// No SignedCertificateTimestamps, self-signed has no embedded SCTs.
	}
	err := c.CheckTLSState(context.Background(), "example.com", state)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "no SCTs found") {
		t.Fatalf("expected 'no SCTs found' in error, got: %v", err)
	}
	t.Logf("no SCTs error: %v", err)
}

// emptyLogList creates a minimal valid LogList with no operators/logs.
func emptyLogList(t *testing.T) *loglist3.LogList {
	t.Helper()
	ll, err := loglist3.NewFromJSON([]byte(`{"operators":[]}`))
	if err != nil {
		t.Fatalf("create empty log list: %v", err)
	}
	return ll
}

// ---------- Group 10: SCT log ID not found ----------

func TestCheckTLSState_SCTLogNotFound(t *testing.T) {
	c := tlsct.NewChecker()
	c.InjectLogList(emptyLogList(t))

	cert := selfSignedCert(t)

	// Fabricate a TLS handshake SCT with a random log ID.
	sctBytes := fabricateHandshakeSCT(t)

	state := &tls.ConnectionState{
		PeerCertificates:            []*x509.Certificate{cert},
		SignedCertificateTimestamps: [][]byte{sctBytes},
	}
	err := c.CheckTLSState(context.Background(), "example.com", state)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "no valid SCTs") {
		t.Fatalf("expected 'no valid SCTs' in error, got: %v", err)
	}
	t.Logf("SCT not found error: %v", err)
}

// testLog is a CT log key for the SCT tests, with its ID and public key.
type testLog struct {
	key    *ecdsa.PrivateKey
	id     [32]byte
	pubDER []byte
}

func newTestLog(t *testing.T) testLog {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate log key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal log key: %v", err)
	}
	return testLog{key: key, id: sha256.Sum256(pubDER), pubDER: pubDER}
}

// checkSCT runs the CT check of cert with one handshake SCT against ll.
func checkSCT(t *testing.T, ll *loglist3.LogList, cert *x509.Certificate, sct []byte) error {
	t.Helper()
	c := tlsct.NewChecker()
	c.InjectLogList(ll)
	return c.CheckTLSState(context.Background(), "example.com", &tls.ConnectionState{
		PeerCertificates:            []*x509.Certificate{cert},
		SignedCertificateTimestamps: [][]byte{sct},
	})
}

// An SCT from a Static CT API (tiled) log verifies with the tiled log's key:
// a certificate whose SCTs all come from tiled logs passes. An SCT that the
// tiled log did not sign, or one from a log that is not listed, fails.
func TestCheckTLSState_TiledLogSCT(t *testing.T) {
	log := newTestLog(t)
	usable := &loglist3.LogStates{Usable: &loglist3.LogState{Timestamp: time.Now().Add(-24 * time.Hour)}}
	tiledOnly := &loglist3.LogList{Operators: []*loglist3.Operator{{
		Name:      "test operator",
		TiledLogs: []*loglist3.TiledLog{{Description: "test tiled log", LogID: log.id[:], Key: log.pubDER, State: usable}},
	}}}
	cert := selfSignedCert(t)
	now := time.Now()

	if err := checkSCT(t, tiledOnly, cert, signedTestSCT(t, log.key, log.id, cert, now)); err != nil {
		t.Errorf("SCT of a tiled log: %v", err)
	}

	// The log is found, so the failure must come from the signature check.
	other := newTestLog(t)
	err := checkSCT(t, tiledOnly, cert, signedTestSCT(t, other.key, log.id, cert, now))
	if err == nil {
		t.Error("SCT with the tiled log's ID but another key passed")
	} else if !strings.Contains(err.Error(), "no valid SCTs") || strings.Contains(err.Error(), "not found") {
		t.Errorf("SCT with another key: %v, want a signature failure of a found log", err)
	}
	if err := checkSCT(t, emptyLogList(t), cert, signedTestSCT(t, log.key, log.id, cert, now)); err == nil ||
		!strings.Contains(err.Error(), "SCT log ID not found in the CT log list") {
		t.Errorf("SCT of an unlisted log: %v", err)
	}
}

// Only an SCT of a log in a trusted state counts, for RFC 6962 logs and
// tiled logs alike: usable or qualified, read-only only for an SCT issued
// before that state began, and a certificate expiry inside the log's
// temporal interval. Retired, pending and rejected logs, and logs with no
// state, fail.
func TestCheckTLSState_LogState(t *testing.T) {
	now := time.Now()
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	at := func(ts time.Time) *loglist3.LogState { return &loglist3.LogState{Timestamp: ts} }
	cert := selfSignedCert(t) // expires in one hour
	tests := []struct {
		name     string
		state    *loglist3.LogStates
		interval *loglist3.TemporalInterval
		wantErr  string // empty: the SCT counts
	}{
		{"usable", &loglist3.LogStates{Usable: at(past)}, nil, ""},
		{"qualified", &loglist3.LogStates{Qualified: at(past)}, nil, ""},
		{"read-only after the SCT", &loglist3.LogStates{ReadOnly: &loglist3.ReadOnlyLogState{LogState: *at(future)}}, nil, ""},
		{"read-only before the SCT", &loglist3.LogStates{ReadOnly: &loglist3.ReadOnlyLogState{LogState: *at(past)}}, nil, "read-only"},
		{"retired after the SCT", &loglist3.LogStates{Retired: at(future)}, nil, "retired"},
		{"retired before the SCT", &loglist3.LogStates{Retired: at(past)}, nil, "retired"},
		{"pending", &loglist3.LogStates{Pending: at(past)}, nil, "pending"},
		{"rejected", &loglist3.LogStates{Rejected: at(past)}, nil, "rejected"},
		{"no state", nil, nil, "no state"},
		{"empty state", &loglist3.LogStates{}, nil, "no state"},
		{"expiry inside the interval", &loglist3.LogStates{Usable: at(past)},
			&loglist3.TemporalInterval{StartInclusive: past, EndExclusive: now.Add(2 * time.Hour)}, ""},
		{"expiry after the interval", &loglist3.LogStates{Usable: at(past)},
			&loglist3.TemporalInterval{StartInclusive: past.Add(-time.Hour), EndExclusive: past}, "temporal interval"},
		{"expiry before the interval", &loglist3.LogStates{Usable: at(past)},
			&loglist3.TemporalInterval{StartInclusive: now.Add(2 * time.Hour), EndExclusive: now.Add(3 * time.Hour)}, "temporal interval"},
		// Boundaries: the SCT carries now in milliseconds.
		{"read-only at the SCT time", &loglist3.LogStates{ReadOnly: &loglist3.ReadOnlyLogState{LogState: *at(time.UnixMilli(now.UnixMilli()))}}, nil, "read-only"},
		{"expiry at the interval start", &loglist3.LogStates{Usable: at(past)},
			&loglist3.TemporalInterval{StartInclusive: cert.NotAfter, EndExclusive: cert.NotAfter.Add(time.Hour)}, ""},
		{"expiry at the interval end", &loglist3.LogStates{Usable: at(past)},
			&loglist3.TemporalInterval{StartInclusive: past, EndExclusive: cert.NotAfter}, "temporal interval"},
		// A bound that the list leaves out decodes to the zero time.
		{"interval without a start", &loglist3.LogStates{Usable: at(past)},
			&loglist3.TemporalInterval{EndExclusive: now.Add(2 * time.Hour)}, "without a start or an end"},
		{"interval without an end", &loglist3.LogStates{Usable: at(past)},
			&loglist3.TemporalInterval{StartInclusive: past}, "without a start or an end"},
	}
	for _, kind := range []string{"rfc6962", "tiled"} {
		for _, tc := range tests {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				log := newTestLog(t)
				op := &loglist3.Operator{Name: "test operator"}
				if kind == "tiled" {
					op.TiledLogs = []*loglist3.TiledLog{{LogID: log.id[:], Key: log.pubDER, State: tc.state, TemporalInterval: tc.interval}}
				} else {
					op.Logs = []*loglist3.Log{{LogID: log.id[:], Key: log.pubDER, State: tc.state, TemporalInterval: tc.interval}}
				}
				err := checkSCT(t, &loglist3.LogList{Operators: []*loglist3.Operator{op}}, cert, signedTestSCT(t, log.key, log.id, cert, now))
				switch {
				case tc.wantErr == "" && err != nil:
					t.Errorf("SCT refused: %v", err)
				case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
					t.Errorf("err = %v, want one that names %q", err, tc.wantErr)
				}
			})
		}
	}
}

// signedTestSCT returns a TLS-marshalled SCT for cert, signed by key
// under logID at ts, with the leaf_index extension that a Static CT API log
// adds.
func signedTestSCT(t *testing.T, key *ecdsa.PrivateKey, logID [32]byte, cert *x509.Certificate, ts time.Time) []byte {
	t.Helper()
	return signedTestSCTMillis(t, key, logID, cert, uint64(ts.UnixMilli()))
}

// signedTestSCTMillis is signedTestSCT with the raw SCT timestamp, in
// milliseconds since 1970.
func signedTestSCTMillis(t *testing.T, key *ecdsa.PrivateKey, logID [32]byte, cert *x509.Certificate, millis uint64) []byte {
	t.Helper()
	sct := ct.SignedCertificateTimestamp{
		SCTVersion: ct.V1,
		LogID:      ct.LogID{KeyID: logID},
		Timestamp:  millis,
		Extensions: ct.CTExtensions{0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x2a},
	}
	leaf := ct.MerkleTreeLeaf{
		Version:  ct.V1,
		LeafType: ct.TimestampedEntryLeafType,
		TimestampedEntry: &ct.TimestampedEntry{
			Timestamp:  sct.Timestamp,
			EntryType:  ct.X509LogEntryType,
			X509Entry:  &ct.ASN1Cert{Data: cert.Raw},
			Extensions: sct.Extensions,
		},
	}
	input, err := ct.SerializeSCTSignatureInput(sct, ct.LogEntry{Leaf: leaf})
	if err != nil {
		t.Fatalf("serialize SCT signature input: %v", err)
	}
	digest := sha256.Sum256(input)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign SCT: %v", err)
	}
	sct.Signature = ct.DigitallySigned{
		Algorithm: cttls.SignatureAndHashAlgorithm{Hash: cttls.SHA256, Signature: cttls.ECDSA},
		Signature: sig,
	}
	raw, err := cttls.Marshal(sct)
	if err != nil {
		t.Fatalf("marshal SCT: %v", err)
	}
	return raw
}

// fabricateHandshakeSCT creates a TLS-marshalled SCT with a random LogID.
func fabricateHandshakeSCT(t *testing.T) []byte {
	t.Helper()
	sct := ct.SignedCertificateTimestamp{
		SCTVersion: ct.V1,
		Timestamp:  uint64(time.Now().UnixMilli()),
		Signature: ct.DigitallySigned{
			Algorithm: cttls.SignatureAndHashAlgorithm{
				Hash:      cttls.SHA256,
				Signature: cttls.ECDSA,
			},
			Signature: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, // minimal DER ECDSA sig
		},
	}
	// Random log ID
	if _, err := rand.Read(sct.LogID.KeyID[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	raw, err := cttls.Marshal(sct)
	if err != nil {
		t.Fatalf("marshal SCT: %v", err)
	}
	return raw
}

// ---------- Group 11: cache eviction ----------

func TestCacheEviction(t *testing.T) {
	t.Run("TTL sweep evicts expired entries", func(t *testing.T) {
		c := tlsct.NewChecker()
		// Fill 1025 entries with expired timestamps.
		for i := range 1025 {
			key := "host" + strconv.Itoa(i) + "\x00" + hex.EncodeToString(make([]byte, 32))
			c.InjectCacheEntry(key, time.Now().Add(-2*time.Hour))
		}
		if n := c.CacheLen(); n != 1025 {
			t.Fatalf("expected 1025 entries, got %d", n)
		}

		// Adding one more triggers eviction: all expired entries should be swept.
		tlsct.AddCacheEntry(c, "new-key")
		n := c.CacheLen()
		t.Logf("after TTL sweep: %d entries", n)
		if n > 2 {
			// The new entry survives; entries that raced with eviction may also survive.
			// All 1025 expired entries should have been evicted.
			t.Fatalf("expected ≤2 entries after TTL sweep, got %d", n)
		}
	})

	t.Run("hard cap evicts oldest when all fresh", func(t *testing.T) {
		c := tlsct.NewChecker()
		// Fill 1025 entries with fresh timestamps.
		for i := range 1025 {
			h := sha256.Sum256([]byte(strconv.Itoa(i)))
			key := "host\x00" + hex.EncodeToString(h[:])
			c.InjectCacheEntry(key, time.Now())
		}
		if n := c.CacheLen(); n != 1025 {
			t.Fatalf("expected 1025 entries, got %d", n)
		}

		// Adding one more triggers hard cap eviction.
		tlsct.AddCacheEntry(c, "brand-new-key")
		n := c.CacheLen()
		t.Logf("after hard cap eviction: %d entries", n)
		if n > 1025 {
			t.Fatalf("expected ≤1025 entries, got %d", n)
		}
	})
}

// ---------- Group 12: NewHTTPClientWithTransport ----------

func TestNewHTTPClientWithTransport(t *testing.T) {
	t.Run("nil base does not panic", func(t *testing.T) {
		c := tlsct.NewHTTPClientWithTransport(5*time.Second, nil, tlsct.CTDisabled)
		if c == nil {
			t.Fatal("expected non-nil client")
		}
	})

	t.Run("TLS 1.2 upgraded to 1.3", func(t *testing.T) {
		base := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		c := tlsct.NewHTTPClientWithTransport(5*time.Second, base, tlsct.CTDisabled)
		tr := c.Transport.(*http.Transport)
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3, got %d", tr.TLSClientConfig.MinVersion)
		}
	})

	t.Run("TLS 1.3 not downgraded", func(t *testing.T) {
		base := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
		c := tlsct.NewHTTPClientWithTransport(5*time.Second, base, tlsct.CTDisabled)
		tr := c.Transport.(*http.Transport)
		if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3, got %d", tr.TLSClientConfig.MinVersion)
		}
	})

	t.Run("nil TLSClientConfig gets TLS 1.3", func(t *testing.T) {
		base := &http.Transport{}
		c := tlsct.NewHTTPClientWithTransport(5*time.Second, base, tlsct.CTDisabled)
		tr := c.Transport.(*http.Transport)
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatal("expected TLS 1.3 config")
		}
	})

	t.Run("CT disabled returns plain transport", func(t *testing.T) {
		c := tlsct.NewHTTPClientWithTransport(5*time.Second, nil, tlsct.CTDisabled)
		if _, ok := c.Transport.(*http.Transport); !ok {
			t.Fatalf("expected *http.Transport when CT disabled, got %T", c.Transport)
		}
	})

	t.Run("CT enabled installs handshake verifier", func(t *testing.T) {
		c := tlsct.NewHTTPClientWithTransport(5*time.Second, nil, tlsct.CTLive)
		transport, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("Transport = %T, want *http.Transport", c.Transport)
		}
		if transport.TLSClientConfig == nil || transport.TLSClientConfig.VerifyConnection == nil {
			t.Fatal("CT handshake verifier was not installed")
		}
	})

	t.Run("CT enabled rejects custom TLS dialer", func(t *testing.T) {
		base := &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("unused")
			},
		}
		defer func() {
			if recover() == nil {
				t.Fatal("expected custom TLS dialer to panic")
			}
		}()
		_ = tlsct.NewHTTPClientWithTransport(5*time.Second, base, tlsct.CTLive)
	})

	for name, config := range map[string]*tls.Config{
		"InsecureSkipVerify": {InsecureSkipVerify: true},
		"custom roots":       {RootCAs: x509.NewCertPool()},
	} {
		t.Run("CT enabled rejects "+name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("expected %s to panic", name)
				}
			}()
			_ = tlsct.NewHTTPClientWithTransport(5*time.Second, &http.Transport{TLSClientConfig: config}, tlsct.CTLive)
		})
	}

	t.Run("timeout propagated", func(t *testing.T) {
		c := tlsct.NewHTTPClient(42*time.Second, tlsct.CTDisabled)
		if c.Timeout != 42*time.Second {
			t.Fatalf("expected 42s timeout, got %v", c.Timeout)
		}
	})

	t.Run("NewHTTPClientWithTransport default CT enabled", func(t *testing.T) {
		c := tlsct.NewHTTPClientWithTransport(5*time.Second, nil)
		transport, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("Transport = %T, want *http.Transport", c.Transport)
		}
		if transport.TLSClientConfig == nil || transport.TLSClientConfig.VerifyConnection == nil {
			t.Fatal("default CT handshake verifier was not installed")
		}
	})

	t.Run("TLS 1.3 enforced when CT enabled by default", func(t *testing.T) {
		base := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10}}
		_ = tlsct.NewHTTPClientWithTransport(5*time.Second, base)
		if base.TLSClientConfig.MinVersion != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3 enforcement, got %d", base.TLSClientConfig.MinVersion)
		}
	})
}

// ---------- Group 13: loadLogList ----------

func TestLoadLogList(t *testing.T) {
	// Minimal valid log list JSON.
	const validJSON = `{"operators":[]}`

	t.Run("successful fetch and caching", func(t *testing.T) {
		mock := &mockRoundTripper{handler: handlerResponse(http.StatusOK, validJSON)} //nolint:bodyclose // closed by loadLogList
		c := tlsct.NewChecker()
		c.SetLogListHTTP(&http.Client{Transport: mock})

		ll, err := tlsct.LoadLogList(context.Background(), c)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ll == nil {
			t.Fatal("expected non-nil log list")
		}
		if mock.calls != 1 {
			t.Fatalf("expected 1 HTTP call, got %d", mock.calls)
		}
		t.Logf("first call: log list fetched")

		// Second call should use cache.
		ll2, err := tlsct.LoadLogList(context.Background(), c)
		if err != nil {
			t.Fatalf("unexpected error on cached call: %v", err)
		}
		if ll2 == nil {
			t.Fatal("expected non-nil cached log list")
		}
		if mock.calls != 1 {
			t.Fatalf("expected 1 HTTP call (cached), got %d", mock.calls)
		}
		t.Logf("second call: served from cache (calls=%d)", mock.calls)
	})

	t.Run("HTTP 500 error", func(t *testing.T) {
		mock := &mockRoundTripper{handler: handlerResponse(http.StatusInternalServerError, "server error")} //nolint:bodyclose // closed by loadLogList
		c := tlsct.NewChecker()
		c.SetLogListHTTP(&http.Client{Transport: mock})

		_, err := tlsct.LoadLogList(context.Background(), c)
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("expected 'HTTP 500' in error, got: %v", err)
		}
		t.Logf("HTTP error: %v", err)
	})

	t.Run("invalid JSON", func(t *testing.T) {
		mock := &mockRoundTripper{handler: handlerResponse(http.StatusOK, "not json {")} //nolint:bodyclose // closed by loadLogList
		c := tlsct.NewChecker()
		c.SetLogListHTTP(&http.Client{Transport: mock})

		_, err := tlsct.LoadLogList(context.Background(), c)
		if err == nil {
			t.Fatal("expected error for invalid JSON")
		}
		t.Logf("invalid JSON error: %v", err)
	})

	// A list with a null entry is refused when it is fetched and is not
	// cached: the next call fetches the list again.
	t.Run("null entry", func(t *testing.T) {
		mock := &mockRoundTripper{handler: handlerResponse(http.StatusOK, `{"operators":[{"logs":[null]}]}`)} //nolint:bodyclose // closed by loadLogList
		c := tlsct.NewChecker()
		c.SetLogListHTTP(&http.Client{Transport: mock})
		for i := range 2 {
			if _, err := tlsct.LoadLogList(context.Background(), c); err == nil || !strings.Contains(err.Error(), "null operator or log entry") {
				t.Fatalf("call %d: err = %v, want a refusal of the null entry", i, err)
			}
		}
		if mock.calls != 2 {
			t.Fatalf("expected 2 HTTP calls (no caching), got %d", mock.calls)
		}
	})

	t.Run("pre-populated cache returns without HTTP", func(t *testing.T) {
		mock := &mockRoundTripper{handler: handlerResponse(http.StatusOK, validJSON)} //nolint:bodyclose // closed by loadLogList
		c := tlsct.NewChecker()
		c.SetLogListHTTP(&http.Client{Transport: mock})

		// Pre-populate.
		ll0, err := tlsct.LoadLogList(context.Background(), c)
		if err != nil {
			t.Fatalf("setup: %v", err)
		}
		if mock.calls != 1 {
			t.Fatalf("setup: expected 1 call, got %d", mock.calls)
		}

		// Now inject directly and reset mock.
		c.InjectLogList(ll0)
		mock.calls = 0

		ll, err := tlsct.LoadLogList(context.Background(), c)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ll == nil {
			t.Fatal("expected non-nil log list")
		}
		if mock.calls != 0 {
			t.Fatalf("expected 0 HTTP calls with injected cache, got %d", mock.calls)
		}
		t.Logf("injected cache: no HTTP calls")
	})
}

// ---------- Group 15: live integration test ----------

func TestLiveCheckTLSState(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live CT check in short mode")
	}
	if os.Getenv("TEEP_LIVE_TESTS") == "" {
		t.Skip("TEEP_LIVE_TESTS not set")
	}

	c := tlsct.NewChecker()
	conn, err := tls.Dial("tcp", "google.com:443", &tls.Config{MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("TLS dial google.com:443: %v", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	t.Logf("peer certs: %d, handshake SCTs: %d",
		len(state.PeerCertificates), len(state.SignedCertificateTimestamps))

	err = c.CheckTLSState(context.Background(), "google.com", &state)
	if err != nil {
		t.Fatalf("CheckTLSState: %v", err)
	}
	t.Logf("CT check passed, cache entries: %d", c.CacheLen())

	// Second call should hit cache.
	err = c.CheckTLSState(context.Background(), "google.com", &state)
	if err != nil {
		t.Fatalf("CheckTLSState (cached): %v", err)
	}
	t.Log("second call: cache hit")
}

// An SCT dated more than a day before the certificate's NotBefore, or in the
// future, does not count, whatever the state of its log.
func TestCheckTLSState_SCTTime(t *testing.T) {
	log := newTestLog(t)
	ll := &loglist3.LogList{Operators: []*loglist3.Operator{{
		Name: "test operator",
		Logs: []*loglist3.Log{{LogID: log.id[:], Key: log.pubDER, State: &loglist3.LogStates{
			ReadOnly: &loglist3.ReadOnlyLogState{LogState: loglist3.LogState{Timestamp: time.Now().Add(24 * time.Hour)}},
		}}},
	}}}
	cert := selfSignedCert(t) // NotBefore one hour ago
	tests := []struct {
		name    string
		ts      time.Time
		wantErr string
	}{
		{"shortly before NotBefore", cert.NotBefore.Add(-time.Hour), ""},
		{"backdated before a read-only state", cert.NotBefore.Add(-48 * time.Hour), "before the certificate's NotBefore"},
		{"in the future", time.Now().Add(2 * time.Hour), "in the future"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSCT(t, ll, cert, signedTestSCT(t, log.key, log.id, cert, tc.ts))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("SCT refused: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("err = %v, want one that names %q", err, tc.wantErr)
			}
		})
	}
}

// An SCT timestamp above the int64 range is refused as out of range. Without
// the bound it converted to a date before 1970 and failed with the NotBefore
// error.
func TestCheckTLSState_SCTTimestampRange(t *testing.T) {
	log := newTestLog(t)
	usable := &loglist3.LogStates{Usable: &loglist3.LogState{Timestamp: time.Now().Add(-time.Hour)}}
	ll := &loglist3.LogList{Operators: []*loglist3.Operator{{
		Name: "test operator",
		Logs: []*loglist3.Log{{LogID: log.id[:], Key: log.pubDER, State: usable}},
	}}}
	cert := selfSignedCert(t)
	for _, millis := range []uint64{math.MaxInt64 + 1, math.MaxUint64} {
		err := checkSCT(t, ll, cert, signedTestSCTMillis(t, log.key, log.id, cert, millis))
		if err == nil || !strings.Contains(err.Error(), "SCT timestamp is out of range") {
			t.Errorf("timestamp %d: err = %v, want out of range", millis, err)
		}
	}
}

// A log ID that the list holds twice does not count, so the state of one
// entry cannot hide the state of the other.
func TestCheckTLSState_DuplicateLogID(t *testing.T) {
	log := newTestLog(t)
	usable := &loglist3.LogStates{Usable: &loglist3.LogState{Timestamp: time.Now().Add(-time.Hour)}}
	rejected := &loglist3.LogStates{Rejected: &loglist3.LogState{Timestamp: time.Now().Add(-time.Hour)}}
	ll := &loglist3.LogList{Operators: []*loglist3.Operator{{
		Name:      "test operator",
		Logs:      []*loglist3.Log{{LogID: log.id[:], Key: log.pubDER, State: usable}},
		TiledLogs: []*loglist3.TiledLog{{LogID: log.id[:], Key: log.pubDER, State: rejected}},
	}}}
	cert := selfSignedCert(t)
	err := checkSCT(t, ll, cert, signedTestSCT(t, log.key, log.id, cert, time.Now()))
	if err == nil || !strings.Contains(err.Error(), "listed more than once") {
		t.Errorf("err = %v, want a refusal of the duplicate log ID", err)
	}
}

// A log entry whose ID is not the hash of its key, or that sets more than one
// state, does not count.
func TestCheckTLSState_MalformedLogEntry(t *testing.T) {
	log := newTestLog(t)
	other := newTestLog(t)
	cert := selfSignedCert(t)
	usable := &loglist3.LogState{Timestamp: time.Now().Add(-time.Hour)}
	tests := []struct {
		name    string
		entry   *loglist3.Log
		wantErr string
	}{
		{"ID of another key", &loglist3.Log{LogID: log.id[:], Key: other.pubDER, State: &loglist3.LogStates{Usable: usable}}, "does not match the hash of its key"},
		{"usable and rejected", &loglist3.Log{LogID: log.id[:], Key: log.pubDER, State: &loglist3.LogStates{Usable: usable, Rejected: usable}}, "more than one state"},
	}
	for _, kind := range []string{"rfc6962", "tiled"} {
		for _, tc := range tests {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				op := &loglist3.Operator{Name: "test operator"}
				if kind == "tiled" {
					op.TiledLogs = []*loglist3.TiledLog{{LogID: tc.entry.LogID, Key: tc.entry.Key, State: tc.entry.State}}
				} else {
					op.Logs = []*loglist3.Log{tc.entry}
				}
				err := checkSCT(t, &loglist3.LogList{Operators: []*loglist3.Operator{op}}, cert, signedTestSCT(t, log.key, log.id, cert, time.Now()))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want one that names %q", err, tc.wantErr)
				}
			})
		}
	}
}

// A CT log list with a null operator, log or tiled log is refused with an
// error. The JSON decoder accepts null array elements, and reading one
// panicked inside the TLS handshake.
func TestCheckTLSState_NullLogListEntry(t *testing.T) {
	log := newTestLog(t)
	cert := selfSignedCert(t)
	sct := signedTestSCT(t, log.key, log.id, cert, time.Now())
	for _, body := range []string{
		`{"operators":[null]}`,
		`{"operators":[{"logs":[null]}]}`,
		`{"operators":[{"tiled_logs":[null]}]}`,
	} {
		t.Run(body, func(t *testing.T) {
			ll, err := loglist3.NewFromJSON([]byte(body))
			if err != nil {
				t.Fatalf("NewFromJSON: %v", err)
			}
			err = checkSCT(t, ll, cert, sct)
			if err == nil || !strings.Contains(err.Error(), "null operator or log entry") {
				t.Errorf("err = %v, want a refusal of the null entry", err)
			}
		})
	}
}

// Only a production log counts. The list leaves log_type out for production
// logs and marks test and monitoring-only logs with it; a usable state does
// not make such a log count.
func TestCheckTLSState_LogType(t *testing.T) {
	usable := &loglist3.LogStates{Usable: &loglist3.LogState{Timestamp: time.Now().Add(-time.Hour)}}
	cert := selfSignedCert(t)
	for _, kind := range []string{"rfc6962", "tiled"} {
		for _, tc := range []struct{ logType, wantErr string }{
			{"", ""},
			{"prod", ""},
			{"test", `log_type "test"`},
			{"monitoring_only", `log_type "monitoring_only"`},
		} {
			t.Run(kind+"/"+tc.logType, func(t *testing.T) {
				log := newTestLog(t)
				op := &loglist3.Operator{Name: "test operator"}
				if kind == "tiled" {
					op.TiledLogs = []*loglist3.TiledLog{{LogID: log.id[:], Key: log.pubDER, Type: tc.logType, State: usable}}
				} else {
					op.Logs = []*loglist3.Log{{LogID: log.id[:], Key: log.pubDER, Type: tc.logType, State: usable}}
				}
				err := checkSCT(t, &loglist3.LogList{Operators: []*loglist3.Operator{op}}, cert, signedTestSCT(t, log.key, log.id, cert, time.Now()))
				switch {
				case tc.wantErr == "" && err != nil:
					t.Errorf("SCT refused: %v", err)
				case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
					t.Errorf("err = %v, want one that names %q", err, tc.wantErr)
				}
			})
		}
	}
}
