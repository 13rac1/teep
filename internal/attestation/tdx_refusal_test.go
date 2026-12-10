package attestation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	pb "github.com/google/go-tdx-guest/proto/tdx"
)

// authDataWithChain returns signed data whose PCK certificate chain holds
// chain. A nil chain leaves the whole certification structure at the level
// named by depth.
func authDataWithChain(depth int, chain []byte) *pb.Ecdsa256BitQuoteV4AuthData {
	ad := &pb.Ecdsa256BitQuoteV4AuthData{}
	if depth >= 1 {
		ad.CertificationData = &pb.CertificationData{}
	}
	if depth >= 2 {
		ad.CertificationData.QeReportCertificationData = &pb.QEReportCertificationData{}
	}
	if depth >= 3 {
		ad.CertificationData.QeReportCertificationData.PckCertificateChainData =
			&pb.PCKCertificateChainData{PckCertChain: chain}
	}
	return ad
}

func TestExtractPCKExtensionsRefusesIncompleteQuote(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := selfSignedCert(ecKey)
	if err != nil {
		t.Fatalf("selfSignedCert: %v", err)
	}
	plainCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})

	tests := []struct {
		name string
		ad   *pb.Ecdsa256BitQuoteV4AuthData
		want string
	}{
		{"no signed data", nil, "CertificationData is nil"},
		{"no certification data", authDataWithChain(0, nil), "CertificationData is nil"},
		{"no QE report data", authDataWithChain(1, nil), "QeReportCertificationData is nil"},
		{"no chain data", authDataWithChain(2, nil), "PckCertificateChainData is nil"},
		{"empty chain", authDataWithChain(3, nil), "PckCertChain is empty"},
		{"chain is not PEM", authDataWithChain(3, []byte("not pem")), "no PEM block found"},
		{"leaf is not a certificate", authDataWithChain(3, badCert), "parse PCK leaf cert"},
		{"leaf has no PCK extensions", authDataWithChain(3, plainCert), "extract PCK extensions"},
	}
	for _, tt := range tests {
		for _, version := range []string{"v4", "v5"} {
			t.Run(tt.name+" "+version, func(t *testing.T) {
				var quote any
				if version == "v4" {
					quote = &pb.QuoteV4{SignedData: tt.ad}
				} else {
					quote = &pb.QuoteV5{SignedData: tt.ad}
				}
				ppid, fmspc, err := extractPCKExtensions(quote)
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("err = %v, want error containing %q", err, tt.want)
				}
				if ppid != "" || fmspc != "" {
					t.Errorf("ppid = %q, fmspc = %q, want both empty on error", ppid, fmspc)
				}
			})
		}
	}
}
