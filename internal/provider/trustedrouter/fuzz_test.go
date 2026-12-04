package trustedrouter_test

import (
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/trustedrouter"
)

func FuzzParseAttestationResponse(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("a.b.c"))
	f.Add([]byte("eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.eyJpc3MiOiJodHRwczovL2NvbmZpZGVudGlhbGNvbXB1dGluZy5nb29nbGVhcGlzLmNvbSIsImVhdF9ub25jZSI6WyJhYSJdfQ.c2ln"))
	f.Add([]byte("eyJhbGciOiJSUzI1NiJ9.e30.c2ln"))
	nonce := attestation.NewNonce()
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = trustedrouter.ParseAttestationResponse(data, nonce)
	})
}
