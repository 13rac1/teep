# Public launcher index lookup

On 2026-12-24 at 07:46 UTC, a separate public lookup used
`SupplyChainMemo.CheckSigstoreDigests` and `ResolveSignedIndexes` with the
Venice policy at `2a6cf8dd`. The [manifest](manifest.json) identifies this
lookup. It contains no model attestation or client challenge.

The [exchanges](responses/) cover the empty Rekor search for the platform
manifest, Docker Hub tag listing, anonymous token request, OCI index and
Rekor search and entry for the index. The token response contains a fixture
value. The tag listing omits account and record identifiers. Response
headers are absent. The index and Rekor response bodies retain their bytes.

The [image assessment](../../../../docs/attestation_gaps/near_image_provenance.md)
describes the relation between the platform manifest and signed index.
Combining this lookup with a November attestation tests the verifier against
evidence from different dates. It does not establish registry availability
in November or change the original reports.
