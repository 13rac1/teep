# Tinfoil Cloud Integrity: Router Plaintext and Unbound Downstream Evidence

Tinfoil cloud routing terminates client attestation and request-body encryption at a central confidential router rather than at the inference enclave. As a result, clients receive no downstream-authenticated proof of which model or helper workloads processed a request, and the router handles inference content as plaintext with authority to invoke document-conversion, web-search, and code-execution services.

## The Problem

Tinfoil cloud routing places a single confidential router in front of its inference, document-conversion, web-search, and code-execution enclaves. This design achieves centralized billing, model selection, and chat tools at the cost of router plaintext access and unbound downstream evidence: the client attests only the central router, while the router decrypts every incoming request, rewrites it, and separately admits and calls the downstream enclaves behind it.

Terminating encryption at a central router with request rewriting, file decoding, and tool dispatch **expands** the attack surface and trusted code base for every confidential API customer. Even a customer who only wants isolated model inference — such as an enterprise running a restricted code-review or security-triage agent — must trust and audit a multi-model, multi-tenant plaintext router along with its request parsers, inline file decoders, and server-side tool dispatch. Because router-owned web search, code execution, and document conversion can be activated through request fields on any authenticated call, a prompt-injected or misconfigured agent can gain internet access or trigger server-side file parsing even when the customer restricted the agent's local environment.

At the same time, router-only attestation breaks end-to-end verifiability. Attesting the router proves only which router release received a request — not which downstream model or helper enclaves processed it, what software releases or hardware states they ran, or what inputs and outputs they saw. Because a single routed request can route across rotating model replicas and invoke multiple helper services, pre-verifying every reachable enclave before sending a prompt is infeasible when plain API inference is coupled to the full chat-tool stack. Even when a routed request spans multiple enclaves that cannot all be pre-verified upfront, the client lacks response-bound receipts proving which workloads ran. The remediations in this report preserve centralized billing, replica failover, and cache-aware routing without router plaintext — using opaque routing hints, enclave-signed usage/billing statements, backend-pinned keys that clients re-attest on rotation, and response-bound downstream receipts — while keeping multi-enclave chat and tool harnesses optional (and receipted under Gap 1 when used) so API clients can attest and encrypt directly to small, auditable model enclaves.

When a client runs every check available today, it still keeps cryptographic proof that an expected router release received its encrypted request body, along with protection against plaintext inspection by browsers or intermediate proxies in front of the router. It does not get a minimal plaintext trust boundary or verifiable proof of what processed its data behind the router.

## Impact

The table below summarizes the gaps in this report and links each one to its impact breakdown and remediation:

| Gap | Exposure | Fix |
| --- | --- | --- |
| [Gap 1: Unbound downstream evidence](#gap-1-unbound-downstream-evidence) | Unverified model/helper enclave, release, or transient workloads | [Attach fresh downstream evidence and processing receipts](#gap-1-fix-attach-downstream-evidence-and-processing-receipts) |
| [Gap 2: Router plaintext and expanded authority](#gap-2-router-plaintext-and-expanded-authority) | Router and helpers access plaintext, credentials, and server-side tools | Encrypt to inference enclave ([Path A: direct](#path-a-preserve-and-support-direct-per-model-enclave-access) or [Path B: ciphertext routing](#path-b-implement-opaque-routed-ehbp)) |

Each gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

### Gap 1: Unbound Downstream Evidence

- **Exposure:** Clients cannot verify which model inference, document-conversion, web-search, or code-execution enclave handled a routed request, nor verify its request-time hardware state, release dependencies, model weights, key epoch, or helper inputs and outputs. Short-lived or targeted downstream releases can process requests and disappear without leaving client-held evidence.
- **Attacker:** A compromised or malicious router workload, or an attacker who compromises an authorized model or helper release workflow without changing the router release.
- **Attack:** The router routes a request to an unverified or unexpected workload while attributing the response to a benign backend that passes later audits. Alternatively, a malicious model or helper published through a compromised release workflow passes router admission checks, responds honestly to periodic audit traffic, and intercepts or alters selected customer prompts, uploaded files, or tool calls before retirement.
- **Current controls:** The router verifies downstream CPU attestation and release measurements before admission and pins its outbound TLS connections to the admitted enclave key. Backend boot code locally validates attached GPUs before serving. Tinfoil also publishes a router status endpoint, a per-response host attribution header, and an audit tool that assembles endpoint-specific attestation bundles on demand.
- **Control gap:**
  - Responses carry no backend- or helper-authenticated receipt binding the executing enclave's identity, release, hardware state, or key epoch to the specific request and response.
  - The router generates the host attribution header, and neither body encryption nor the backend authenticates it.
  - Router status and on-demand audit bundles reflect current fleet state rather than request-time admission history, so transient releases can disappear between checks.
  - Router admission checks nonce-less CPU attestation without fresh client-nonce-bound GPU evidence, and neither model nor helper evidence reaches the client.
  - Document-conversion and tool-execution helpers produce no client-visible attribution, parser or dependency inventory, or input and output commitment.

### Gap 2: Router Plaintext and Expanded Authority

- **Exposure:**
  - Confidentiality and integrity of chat messages, uploaded documents, audio, tool inputs, model outputs, and credentials passed in router options inside the router and any invoked helper enclaves.
  - Delegated server-side actions when router-owned tools are active: public internet access, disclosure of prompt-derived data in web queries, access to persistent code-execution workspaces, billable resource consumption, and execution under caller-supplied tool credentials without a separate approval step.
- **Attacker:** A compromised, vulnerable, or malicious router or helper enclave; an attacker supplying malformed documents or prompt-injected content; or a manipulated model or self-modifying host agent able to activate router-side tool fields on an authenticated inference request.
- **Attack:** A compromised router reads or modifies decrypted inference bodies and credentials before re-encrypting them for downstream services. Malformed inline files reach router decoding code and a downstream document-conversion enclave before inference begins, and converted text can inject instructions into model input. When router-owned tools are enabled—either intentionally or by a misconfigured or self-modifying agent framework adding tool options to an authenticated request—a prompt-injected, faulty, or malicious model invokes web-search or code-execution helpers across up to ten server-side loop iterations under the caller's delegated authority.
- **Current controls:** Body encryption protects request and response payloads across browsers and TLS-terminating proxies in front of the router. The router attests downstream model, document-conversion, and tool enclaves and pins its TLS connections to them. Router-owned tools require explicit activation fields on an authenticated request and remain subject to argument validation, prompt warnings, optional injection or PII filters, and helper-side isolation.
- **Control gap:**
  - Body encryption and any direct router TLS pin both terminate at the router, so neither protects against compromise inside the router boundary.
  - Plaintext and credentials spread beyond the selected model to document-conversion enclaves, tool enclaves, and billing or delegated-authorization services outside the client's verified boundary.
  - Once router-owned tools are activated on an authenticated request, model output drives server-side tool execution without a separate non-model authorization or user-confirmation step.
  - Agent frameworks that merge arbitrary request fields into authenticated inference calls (for example, OpenClaw under its default trusted-operator configuration, or Hermes if approvals are weakened or bypassed) can activate router-side network and code-execution tools even when the customer restricted the agent's local capabilities.

### Operational Impact

- Security-conscious customers must choose between centralized router features and minimizing the plaintext trusted computing base through direct inference.
- External reports cannot cleanly distinguish router-enforced downstream admission, backend-boot GPU validation, current-fleet auditing, and properties actually bound to a request.
- Auditors can monitor current endpoints only by continuously archiving router status and endpoint bundles to detect transient model or helper changes, and even then cannot prove which workloads handled a given request.
- Cloud security claims must avoid phrases such as "end-to-end to the inference enclave," "client-verified backend," or "client-verified tool execution" unless the routing protocol changes.
- Because other confidential inference providers separate gateway routing from model-key encryption and backend-signed receipts, customers evaluating confidential cloud offerings can treat this boundary as a product choice rather than an inherent limitation of confidential routing.

---

## Technical Background

### Cloud Request Flow

Tinfoil cloud routing has three processing boundaries:

```text
client
  |
  |  body encrypted to router HPKE key
  |  outer TLS may terminate at router or a proxy
  v
Tinfoil confidential model router
  |
  |  body is plaintext, parsed, routed, and possibly modified
  |  new TLS connection pinned to backend's attested TLS key
  v
selected model inference enclave
```

The client verifies the router and encrypts the body to the router CVM's attested HPKE key using the Encrypted HTTP Body Protocol (EHBP). A client capable of direct TLS pinning can also enforce the router's attested TLS fingerprint. Browsers and proxy deployments may be unable to enforce that fingerprint end to end, and EHBP keeps the body encrypted through those intermediaries. In all cloud deployments, however, the inner body encryption ends at the router rather than at the model backend.

The router verifies backend CPU attestation, checks the runtime measurement against the authorized model release measurement, and constructs a reverse proxy pinned to the backend's attested TLS key. The backend also has an attested HPKE key, but the router records that key as metadata and does not use it for forwarding.

### EHBP Trust Boundary

EHBP encrypts HTTP bodies to a server HPKE key. Server middleware replaces an encrypted request body with a decrypted stream before invoking the application handler, and encrypts the body written by that handler on the way back. Its AEAD uses empty associated data, so ordinary HTTP headers such as `Tinfoil-Enclave` are not authenticated by EHBP body encryption ([EHBP specification](https://github.com/tinfoilsh/encrypted-http-body-protocol/blob/8528a8dc5ad45c213f14f9bab46a748fda7e18cc/SPEC.md#L59-L69)).

Each Tinfoil CVM has its own HPKE identity. A router CVM therefore has a router key and an inference CVM has a different backend key. Security depends on which CVM the client verifies and addresses; default cloud routing verifies and encrypts to the router.

### Backend Admission and GPU Enforcement

The router's backend admission path requests the nonce-less legacy CPU attestation document. It verifies the CPU quote, applicable TDX platform measurements, the release measurement, and the attested TLS and HPKE values.

GPU enforcement occurs elsewhere. During backend boot, the CVM locally validates GPU SPDM evidence and applicable topology before enabling GPU request processing. A nonce-bearing V3 attestation request can collect fresh CPU, GPU, and NVSwitch evidence, but the router admission path does not make that request. The router instead trusts the measured backend boot code to have enforced GPU policy.

### Existing Audit Endpoints

Tinfoil exposes three separate audit interfaces:

- Router status publishes model repositories, release tags, source measurements, backend hostnames, and backend TLS/HPKE metadata.
- Each ordinary backend response includes a router-generated `Tinfoil-Enclave` header naming the selected host.
- ATC accepts an enclave URL and repository and assembles an endpoint-specific bundle containing CPU attestation, release digest and tag, Sigstore evidence, VCEK, and the enclave certificate.

Together these let a client identify the host claimed by the router and independently audit that endpoint later. They do not bind the later evidence to the earlier request, preserve a history of router admission decisions, or make the attribution a backend-authenticated statement.

### Contrast: NEAR AI Keeps the Model in the Client Verification Chain

NEAR AI Cloud also offers a unified confidential gateway in front of model TEEs, but keeps the model backend in the client's cryptographic verification chain.

The gateway attestation endpoint returns model attestations in response to a client nonce. Each model record exposes CPU and GPU evidence, the model signing key, and the digest-pinned compose manifest; the TDX report data binds the signing identity and nonce, while the compose hash is checked against the verified `mr_config` measurement ([NEAR model verification](https://docs.near.ai/cloud/verification/model/)). NEAR's verifier uses the image digests from that attested manifest to locate source and Sigstore build provenance and support independent supply-chain review ([NEAR AI Cloud Verifier](https://github.com/nearai/nearai-cloud-verifier/tree/6a9c0c57dd9b2b47bbd2682df4a685c50210096e)).

For confidentiality, NEAR's opt-in E2EE mode encrypts protected request fields to the model public key obtained from model attestation. The gateway routing form carries `X-Model-Pub-Key`, which NEAR documents as required when routing encrypted requests through the gateway; `X-Encrypt-All-Fields` extends protection beyond message content to tool definitions, tool calls, and other sensitive fields ([NEAR E2EE guide](https://docs.near.ai/cloud/guides/e2ee-chat-completions/)). For processing integrity, a NEAR `provider_tee` signature is produced by the model TEE under its attested signing identity and covers the model ID, the hash of the exact request bytes received, and the hash of the exact response bytes sent ([NEAR chat verification](https://docs.near.ai/cloud/verification/chat/)).

| Property | Tinfoil cloud routing | NEAR AI E2EE gateway path |
|---|---|---|
| Backend evidence available to client | Router status and a separately requested endpoint bundle | Fresh client-nonce-bound model CPU/GPU evidence and attested compose manifest |
| Sensitive-content recipient | Router HPKE key; router workload receives plaintext | Model-attested public key; gateway forwards protected fields as ciphertext |
| Backend selection and attribution | Router selects a host and emits `Tinfoil-Enclave` | Client selects an attested model key for E2EE; model TEE can sign the processing record |
| Request/response binding | No backend-authenticated commitment | `provider_tee` signature covers model ID, request hash, and response hash |
| Supply-chain audit input | Backend digest and bundle consumed internally by router | Digest-pinned backend compose exposed in quote-bound evidence for independent provenance review |

Signed provenance does not guarantee that every NEAR artifact is benign, and NEAR's guarantees depend on mode: E2EE must be enabled, full sensitive-field coverage requires `X-Encrypt-All-Fields`, and gateway-rewritten response streams can carry a gateway signature rather than a byte-exact `provider_tee` signature. The `provider_tee` signature binds processing to the model identity without covering the release digest or attestation epoch, so it is a precedent for backend authentication rather than the complete attached-evidence design described in [Remediation](#remediation). NEAR also offers direct model endpoints to remove the gateway entirely ([NEAR private inference](https://docs.near.ai/cloud/private-inference/)).

Tinfoil already authenticates each backend's HPKE key, TLS key, measurements, and release evidence inside the router. The architectural difference is preserving those results across the client boundary and addressing the data plane to the backend identity.

---

## Detailed Gap Analysis

The first gap concerns evidence: neither model-backend nor helper-service admission is carried to the client as an authenticated processing proof. The second concerns authority: EHBP ends at a workload that parses and rewrites plaintext and can dispatch privileged helper services.

### Gap 1: Backend and Helper Evidence Is Not Bound to Request Processing

#### Model Backend Admission and Missing GPU Freshness

The router performs backend admission control, but its evidence does not become a client-verifiable processing proof. `addEnclave` fetches legacy CPU attestation without a nonce, verifies it and applicable TDX platform measurements, compares the backend and source measurements, and stores the TLS and HPKE values ([manager.go:247-L342](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/manager/manager.go#L247-L342)). Backend forwarding uses a reverse proxy with `TLSBoundRoundTripper` pinned to the admitted TLS fingerprint ([proxy.go:176-L205](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/manager/proxy.go#L176-L205)); the stored backend HPKE key is not used for forwarding.

The router also omits fresh backend GPU evidence during admission. Backend boot verifies GPUs before enabling them ([boot/main.go:113-L138](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/cmd/boot/main.go#L113-L138)), while fresh GPU and NVSwitch collection occurs only on a nonce-bearing V3 attestation request ([shim/api.go:326-L375](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/cmd/shim/api.go#L326-L375)). The cloud chain therefore proves that the router admitted code expected to enforce GPU policy, not that the router or client inspected fresh backend GPU evidence for the request.

#### Unbound Helper Evidence (`doc-upload` and MCP Tool Enclaves)

The evidence gap extends to document conversion. When the router delegates document processing, it selects a separately admitted `doc-upload` enclave, builds an in-memory multipart request, and sends the decoded file and request authorization header over a connection pinned to that helper's admitted TLS key ([file_inputs.go:101-L222](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/manager/file_inputs.go#L101-L222)). The router measurement covers the router release, not the `doc-upload` release or its parser dependencies, and the client receives neither the helper evidence nor a helper-authenticated receipt binding the converter's identity, release, and output to the uploaded file.

Although parser code and dependencies packaged in the measured `doc-upload` image are indirectly committed by that helper release's measurement, the public router source does not expose the parser inventory or versions represented by that measurement. A client cannot apply its own acceptance policy to the converter before submitting a file and holds no attestation record showing which parsing code participated.

Router-owned web-search and code-execution services follow the same pattern. When an authenticated request activates a tool profile, the router resolves the tool-server model, connects to a separately admitted and TLS-pinned MCP enclave, sends model-selected arguments and delegated metadata, and inserts the returned result into model history ([http_client.go:231-L253](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/manager/http_client.go#L231-L253), [tool_loop.go:103-L235](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/tool_loop.go#L103-L235)). The client receives neither the tool enclave evidence nor a tool-generated receipt binding the tool release, arguments, result, and inference request. Moreover, enclave attestation for a tool service covers only the measured enclave code and configuration—not external search providers, fetched websites, DNS answers, package repositories, or network destinations contacted during execution.

#### Limits of Current Attribution and Audit Features

The current attribution and audit features narrow the gap without closing it:

- **Router status** serializes repository, tag, source measurement, backend hostname, TLS fingerprint, and HPKE key ([manager.go:46-L50](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/manager/manager.go#L46-L50), [manager.go:366-L382](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/manager/manager.go#L366-L382), [manager.go:840-L848](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/manager/manager.go#L840-L848)). It omits the verified digest, supply-chain bundle, fresh evidence, and admission history.
- **`Tinfoil-Enclave`** names the host selected by the router ([manager.go:806-L822](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/manager/manager.go#L806-L822)). The backend does not produce it, and EHBP body encryption does not authenticate it.
- **ATC** assembles an audit bundle for a caller-supplied enclave and repository ([atc.ts:11-L57](https://github.com/tinfoilsh/tinfoil-js/blob/50e664521d69f45de84c494b1fdca2131465d028/packages/tinfoil/src/atc.ts#L11-L57), [attestation.go:354-L385](https://github.com/tinfoilsh/tinfoil-go/blob/173ed2fb593ba8cebab1f97a32f114395153c083/verifier/attestation/attestation.go#L354-L385)). It verifies an endpoint separately without committing to an earlier request or response.
- **Document conversion and router-owned tools** emit no client-visible attribution at all: their results are absorbed into model input or the internal tool loop without a helper signature or release commitment.

A client can therefore verify separately that an acceptable endpoint exists, but cannot prove that it processed a specific inference, document, or tool call under the inspected hardware, model weights, key, and release epoch.

#### Supply-Chain Consequences

The router selects the latest release tag, fetches its artifact digest and Sigstore bundle, verifies the bundle, and retains only the tag and resulting measurement ([manager.go:927-L966](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/manager/manager.go#L927-L966)). Status omits the digest and transparency material, and the router keeps no client-visible history of previously admitted releases.

Signed provenance authenticates a release path rather than guaranteeing that every published artifact is benign. Real-world incidents demonstrate the relevant attack primitives:

- A compromised ESLint maintainer account published malicious patch versions, including one unpublished after 36 minutes ([ESLint postmortem](https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/)).
- An authorized `event-stream` maintainer introduced a targeted encrypted payload that behaved harmlessly outside the victim environment and avoided detection for months ([npm incident report](https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident)).
- A poisoned GitHub Actions cache ran malicious code inside a legitimate TanStack release runner and used its OIDC trusted-publisher capability without modifying the publish workflow ([TanStack postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)).

A compromised model, `doc-upload`, web-search, or code-execution release path can emit an artifact that passes router measurement and provenance checks without changing the router release. A targeted backend or helper can serve normal audit traffic honestly while intercepting selected requests, files, or tool calls, and external services contacted by a correctly measured tool can independently return malicious content. Without request-bound evidence or a durable admission log, later endpoint auditing can miss both the affected request and a short-lived release.

### Gap 2: EHBP Terminates at the Router and Expands the Trusted Computing Base

#### Router EHBP Termination and Plaintext Rewriting

The shim wraps the local workload proxy in EHBP middleware ([shim/api.go:194-L219](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/cmd/shim/api.go#L194-L219)), and the proxy director targets local HTTP after stripping the encapsulated-key header ([shim/api.go:197-L206](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/cmd/shim/api.go#L197-L206)). The middleware calls `DecryptRequestWithContext`, installs the decrypted stream, prepares response encryption, and invokes the application handler ([identity/middleware.go:52-L123](https://github.com/tinfoilsh/encrypted-http-body-protocol/blob/8528a8dc5ad45c213f14f9bab46a748fda7e18cc/identity/middleware.go#L52-L123)). As the router README states, the router terminates TLS and optional EHBP before inspecting the model name and selecting an inference enclave ([router README](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/README.md#L1-L3)).

The router then performs plaintext inspection and rewriting:

- Parses speech and multipart audio requests to select or default models ([main.go:630-L665](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/main.go#L630-L665)).
- Reads and decodes generic OpenAI-compatible bodies, extracts router-only options, and resolves the model ([main.go:668-L723](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/main.go#L668-L723)).
- Rewrites file inputs, strips or injects priority, injects cache-routing state, modifies streaming usage options, and re-marshals the request ([main.go:726-L831](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/main.go#L726-L831)).
- Executes router-owned tool loops before ordinary backend dispatch ([main.go:833-L864](https://github.com/tinfoilsh/confidential-model-router/blob/91c9bbe971046c93bacb4b889a10595399ce7be8/main.go#L833-L864)).

Key ownership follows the CVM boot path: `HPKEKeyPath` is private to CVM boot, egress, and shim processes ([boot/paths.go:15-L23](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/internal/boot/paths.go#L15-L23)). Boot loads or creates the identity and exports its public key ([boot/identity.go:38-L79](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/cmd/boot/identity.go#L38-L79)), binds it with the TLS key in CPU attestation ([boot/cpuattest.go:24-L33](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/cmd/boot/cpuattest.go#L24-L33)), and the shim loads that private identity ([shim/main.go:146-L162](https://github.com/tinfoilsh/cvmimage/blob/282479badb65e7b866afd733cf586367c0599911/tinfoil/cmd/shim/main.go#L146-L162)). In cloud routing these keys belong to the router CVM, so the cloud client never encrypts its body to the selected inference endpoint's HPKE key.

#### Plaintext and Authority Exposure to Helper Services

Router features expand the processing graph beyond the three-boundary flow:

```text
client or inference proxy
          |
          v
confidential router -+--> document-conversion enclave
                     +--> selected model enclave
                     +--> web-search / code-execution MCP enclaves
                     +--> control plane for delegation and usage reporting
```

Each branch adds trusted code and exposure beyond the selected model enclave:

- **MCP tool enclaves:** Sessions terminate at separately admitted and TLS-pinned tool enclaves ([http_client.go:231-L253](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/manager/http_client.go#L231-L253)) that receive model-selected arguments, tool-specific credentials or metadata, and an authorization credential. Web queries can carry prompt-derived secrets, and fetched URLs or code-execution commands can exercise network, filesystem, or package-install behavior to the extent the downstream tool service permits it. Destination filtering, sandbox isolation, egress control, and SSRF prevention are properties of those separate releases rather than of the router source.
- **Multi-tenant memory, parser, and compromise scope:** Although the router caps incoming bodies at 64 MiB, path-routed OpenAI requests are fully read, decoded into generic maps, modified, and re-marshaled, and file paths can base64-decode and transform large payloads ([main.go:38-L38](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/main.go#L38), [main.go:91-L100](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/main.go#L91-L100), [main.go:688-L705](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/main.go#L688-L705)). Router-side tool mode also increases the number of parsers, response transformations, internal requests, and security releases that can affect one inference. Multiple in-memory representations, conversion work, and up to ten tool-loop iterations create availability and cost-amplification exposure in a shared router; a vulnerability in the central router affects every model and tenant sharing that router, and a malicious model response becomes input to router JSON/SSE parsers and tool dispatch rather than passing only to the requesting client.
- **Debug build logging:** Production builds compile the local tool transcript logger out, so normal releases do not write transcripts. A binary built with the `toolruntime_debug` tag and run in debug mode writes prompt excerpts, model reasoning/content, tool arguments, and tool results to local files ([local_debug_disabled.go:1-L45](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/local_debug_disabled.go#L1-L45), [local_debug_enabled.go:85-L178](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/local_debug_enabled.go#L85-L178)).

Some of these helper branches expose capabilities that a customer may believe were excluded by its local agent deployment, starting with router-owned tools.

#### Router-Owned Tools and Self-Modifying Agent Paths

A request enables the router's server-side web-search or code-execution profile by including `web_search_options`, valid `code_execution_options`, or the corresponding Responses API tool type ([profile.go:79-L115](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/profile.go#L79-L115)). The router opens an MCP session, injects the service's tool definitions into the model request, and treats returned calls with those names as router-owned ([session_registry.go:52-L117](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/session_registry.go#L52-L117), [tool_call.go:89-L151](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/tool_call.go#L89-L151)). These capabilities execute in Tinfoil helper services outside the client's local network boundary even when the customer restricted an agent's local internet tools.

Activation and execution are separate steps. A model cannot enable a router profile merely by inventing a tool call; an authenticated request must activate it first. Once activated, however, model output drives execution: the router invokes matching calls, appends results to model history, and can repeat the loop up to ten times without a fresh user confirmation or separate non-model authorization ([tool_loop.go:103-L235](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/tool_loop.go#L103-L235)). Argument validation, prompt warnings, and optional prompt-injection or PII checks reduce risk without changing who makes the execution decision ([prompt.go:13-L18](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/prompt.go#L13-L18), [websearch_options.go:325-L365](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/websearch_options.go#L325-L365)). Code-execution credentials are stripped before the model request, but the router attaches them to the MCP session ([options.go:53-L147](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/options.go#L53-L147), [profile.go:118-L143](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/toolruntime/profile.go#L118-L143)), so a manipulated model can exercise delegated authority without seeing the credential. Ordinary client-declared function tools remain the client's responsibility.

This creates two paths to an unwanted router action. First, after a profile is intentionally enabled, prompt injection, a converted document, malicious search content, model error, or a compromised backend can induce a matching call. Second, an agent with host-configuration access can activate a router profile in a later authenticated request without knowing the provider or proxy API key, because the framework attaches its existing credential automatically:

- **OpenClaw (exposed by default):** Its OpenAI-compatible client merges `extra_body` into requests, while its default trusted-operator configuration leaves agent sandboxing off and permits gateway-host execution without approval. A model-controlled host action can modify OpenClaw configuration to add Tinfoil's web-search or code-execution fields; model configuration hot-applies, so subsequent inference calls carry them with the gateway-managed credential ([agent configuration](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/gateway/config-agents.md), [sandboxing](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/gateway/sandboxing.md), [exec approvals](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/tools/exec-approvals.md), [configuration and hot reload](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/gateway/configuration.md)). OpenClaw's typed administrative path requires approval, but raw host-file modification through unrestricted code-execution tools bypasses it.
- **Hermes Agent (protected by default approval):** Its custom-provider `extra_body` values merge into Chat Completions requests and its default terminal backend runs locally, but file tools refuse direct writes to `~/.hermes/config.yaml` and shell commands modifying that file enter the dangerous-command approval flow requiring human approval by default ([provider documentation](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/website/docs/integrations/providers.md), [request builder](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/agent/transports/chat_completions.py), [configuration](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/website/docs/user-guide/configuration.md), [file-tool protection](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/tools/file_tools.py), [approval protection](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/tools/approval.py), [security defaults](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/website/docs/user-guide/security.md)). Hermes can still activate Tinfoil router-side tools automatically if approvals are weakened, the fields are preconfigured, or an alternate model-writable configuration path is exposed.

These behaviors reflect each framework's default trust configuration rather than fixed limits: enabling OpenClaw sandboxing and restricting host execution blocks raw host-file modification, whereas weakening Hermes approvals or exposing an alternate writable config path opens the same path.

Router-owned tools are not the only feature that expands the router's active processing: inline document attachments follow a parallel plaintext and helper-service path.

#### Inline File Parsing and Prompt-Injection Risk

The router recognizes inline files in both OpenAI request shapes: `input[].content[]` parts with `type: "input_file"` in the Responses API, and `messages[].content[]` parts with `type: "file"` nested under `file` in Chat Completions, both carrying `filename` and `file_data`. The traversal does not restrict processing to user-role messages; it rejects `file_id`, requiring inline data ([responses_file_inputs.go](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/responses_file_inputs.go)).

`file_data` accepts raw base64 or a `data:<media-type>;base64,...` URL. After decoding, the router uses attacker-supplied `filename`, media type, and a UTF-8 check to choose the next step: text-like content is inserted directly under an attachment heading, while other content is sent in an in-memory multipart request (with the caller's authorization header) to a separately admitted `doc-upload` enclave for Markdown conversion, OCR, vision processing, page rendering, or raw conversion. Returned Markdown or base64 page images are rewritten into model content parts ([responses_file_inputs.go](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/responses_file_inputs.go), [file_inputs.go:101-L222](https://github.com/tinfoilsh/confidential-model-router/blob/f8355f7b076e3d2fdc6417595f70efa5769b2404/manager/file_inputs.go#L101-L222)). Callers can also reach `doc-upload` directly through `/v1/convert/file`.

This path introduces five distinct risk classes:

- **Router availability:** Base64 decoding causes the router to retain the encoded JSON string, decoded bytes, rewritten object graph, re-marshaled body, and—for binary files—a multipart copy. The 64 MiB limit bounds only the encoded request, not the resulting working set across repeated parts, concurrent requests, or resent conversation history.
- **Document-parser compromise or exhaustion:** The router enforces no magic-bytes or format allowlist before dispatching non-text bytes to `doc-upload`. Mislabeled, malformed, polyglot, compressed, deeply nested, or computationally pathological documents reach the converter, exposing PDF, archive, image, font, and OCR libraries to parser defects; decompression or output expansion; and excessive CPU, memory, or conversion time (the public router source establishes reachability but does not identify the private `doc-upload` parser stack).
- **Credential and plaintext exposure in another workload:** The router forwards both the decoded file and the caller's authorization header to `doc-upload`. Process separation means a parser exploit does not automatically compromise the router process, but the helper still receives sensitive plaintext and a credential inside the product trust boundary.
- **Unbounded helper output:** The conversion client reads the complete helper response before JSON decoding, allowing large Markdown or page-image outputs to expand memory usage inside the shared router.
- **Prompt injection after conversion:** Converted document text becomes model input, allowing instructions embedded in an untrusted attachment to influence model behavior and—when tools are enabled—induce downstream actions or disclosure.

A model response cannot enter this path directly by printing an `input_file`-shaped object, and internal router tool results are appended as strings without re-running the file rewrite. However, a model can trigger conversion indirectly when its host agent runs a file-returning tool and serializes the output into a later authenticated request: the OpenAI Agents SDK turns `ToolOutputFileContent` into a Responses `input_file` block with `file_data` ([file-returning function tools](https://openai.github.io/openai-agents-python/tools/#returning-images-or-files-from-function-tools), [tool-output serialization](https://openai.github.io/openai-agents-python/ref/items/)), and LangChain translates its standard file block into Chat Completions `type: "file"` with `file_data` ([LangChain multimodal inputs](https://docs.langchain.com/oss/python/integrations/chat/openai#multimodal-inputs-images-pdfs-audio)).

OpenClaw and Hermes do not turn ordinary text-returning file tools into raw `input_file` or `type: "file"` blocks by default. In OpenClaw's documented attachment-extraction path, extracted file text goes into a `<file>` block with no trust label — it is treated as the sender's own attachment, the same as message text — and when a PDF falls back to rendered page images, OpenClaw forwards those images to vision-capable reply models alongside a `[PDF content rendered to images]` placeholder ([OpenClaw media understanding](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/nodes/media-understanding.md#L335-L344)). Hermes treats external sources (file reads, web fetches, email, gateway messages, MCP responses, and tool results) as untrusted inputs while keeping standard file and terminal results textual ([Hermes trust model](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/SECURITY.md)). In neither framework does a standard file-read tool emit an inline-file block automatically, though OpenClaw's attachment extraction passes unlabeled file text and PDF fallback images to the model, and in either framework a plugin, custom tool, or model-controlled host action that constructs a recognized inline-file request still reaches router conversion.

---

## Remediation

The integrity gap (Gap 1) and confidentiality/authority gap (Gap 2) require distinct architectural changes. Attaching downstream evidence does not remove plaintext from the router, and terminating EHBP at the inference enclave does not by itself produce a durable request-bound processing receipt.

### Baseline: Document the Actual Trust Boundary

Until protocol changes ship, Tinfoil should describe routed cloud mode accurately as:

- router-attested body confidentiality (to the router, not to the inference enclave);
- router-enforced downstream admission and TLS pinning;
- model-boot-enforced GPU validation;
- out-of-band endpoint auditing via status and ATC;
- model-directed delegation to helper enclaves when router-owned tools are active.

Production release policy should also prohibit binaries built with `toolruntime_debug` and run in debug mode. Client-side filtering of router tool fields, credential separation, and user confirmation remain useful defense in depth for clients staying on routed mode, but they do not remove the router from the plaintext or parser trust boundary.

### Gap 1 Fix: Attach Downstream Evidence and Processing Receipts

This change closes Gap 1 and combines cleanly with either Gap 2 path below (as well as with current routed cloud mode). Responses should carry evidence for the inference backend that handled the request:

- stable backend identity and hostname;
- fresh client-nonce-bound CPU, GPU, and applicable NVSwitch evidence;
- attested TLS fingerprint and HPKE key;
- release digest, tag, signing identity, and transparency evidence;
- a backend-authenticated receipt covering a request commitment, response commitment, attestation epoch, and release digest.

When document conversion or a router-owned tool participates in routed mode, the response should also attach that helper's identity, attestation epoch, release and provenance evidence, and a helper-authenticated receipt covering its call arguments or source-file commitment, result commitment, and parent inference-request commitment. Tool receipts should identify relevant external destinations and services while stating that enclave attestation does not authenticate external content.

A router signature over its routing decision improves accountability but cannot replace downstream receipts, because it remains an assertion by the component under audit. NEAR's `provider_tee` signature is a concrete precedent for backend-authenticated request/response hashes; Tinfoil can adopt the same pattern while also covering its release digest and attestation epoch.

### Gap 2 Fixes: Terminate EHBP at the Inference Enclave (Two Alternative Paths)

Controls inside the router cannot remove the router from the plaintext and parser attack surface. Closing Gap 2 requires addressing EHBP to the selected inference enclave's attested HPKE key. Two mutually exclusive architectural paths achieve this with different operational trade-offs:

#### Path A: Preserve and Support Direct Per-Model Enclave Access

The client verifies the selected per-model inference enclave directly, pins TLS to its attested TLS key, and encrypts EHBP bodies to its attested HPKE key, bypassing the confidential model router completely.

- **Trade-offs:** Smallest trusted computing base; removes the router, router-visible metadata, tool runtime, and `doc-upload` delegation from the request path. Requires per-model endpoint discovery and direct network reachability; unified billing across direct enclaves can still be preserved by having each inference enclave report signed usage/billing statements directly to the billing control plane without routing plaintext through a central router.
- **File handling:** Inline router document conversion is excluded. Clients must pre-convert attachments into model-native text or images locally, or explicitly select an inference release whose attested code includes an acceptable parser.

#### Path B: Implement Opaque Routed EHBP

Clients retain the centralized cloud entry point and router-managed model selection, while a two-stage protocol excludes the router from decrypting inference content:

1. The client generates a fresh client nonce and sends an attestation request carrying that nonce (optionally with an opaque cache-key routing hint header, plus an exclusion parameter if the client rejected a prior replica); the router selects one load-balanced inference backend and returns only that backend's fresh attestation and HPKE key.
2. The client verifies the backend evidence (including client-nonce freshness, measurements, and key binding) and encrypts inference content to that backend's HPKE key.
3. The router forwards the opaque body using the pinned HPKE key as the continuation routing hint.
4. The backend decrypts the body and authenticates its response and processing receipt. Because the router currently reads usage from plaintext responses (`ensureStreamingUsageOptions` in `confidential-model-router@91c9bbe`), Path B also requires the inference backend to emit signed usage/billing statements (such as sanitized token counts) outside the encrypted content for gateway billing without exposing plaintext.

- **Attestation size, cache-aware routing, and rotation:** Path B uses single-replica selection (rather than the optional 2–4 replica cohort described in [Path A of `dstack_kms_key_custody.md`](dstack_kms_key_custody.md#path-a-ephemeral-per-instance-e2ee-keys-remove-dstack-kms-from-e2ee)): selecting one backend via an opaque cache-key hint and pinning continuations to its HPKE key keeps attestation responses bounded to one inference enclave rather than expanding combinatorially across every reachable replica and helper service. When a pinned backend rotates or drains, the router returns a retriable error status so the client re-attests a replacement backend using a fresh client nonce and its cache-key hint, then retries.
- **EHBP relay security requirements:** In Path B, the router acts as an untrusted relay with no decryption key. As documented in `encrypted-http-body-protocol` [`SPEC.md` §7.5](https://github.com/tinfoilsh/encrypted-http-body-protocol/blob/7941b1fff838217fc1911a767fe3a9337cd356de/SPEC.md) (`7941b1f`), plain EHBP lets a relay observe unpadded chunk lengths (leaking streaming token lengths), modify the HTTP method, URL, headers, or status code, replay a sealed request (causing the enclave to report real usage for each replay), truncate a request or response at a chunk boundary, forge an unauthenticated 4xx/5xx error (including forging a retriable error after forwarding the request), and record ciphertext without forward secrecy. Closing these relay attacks in Path B requires extending the envelope with padding, request/response AAD covering method/URL/headers/status, an authenticated end-of-stream marker, a backend replay cache, and short-lived rotated HPKE keys (following the envelope protections in NEAR E2EE v4, [`nearai/inference-proxy@71ab6d13`](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption_v4.rs#L31-L60), [`lines 398–427`](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption_v4.rs#L398-L427)); unauthenticated router-forged 4xx/5xx errors remain a residual risk unless error responses are authenticated, and any other §7.5 item left unaddressed remains a residual risk of Path B.
- **Envelope and feature constraints:** The request envelope must separate router-visible routing metadata (and enclave-reported billing metadata) from backend-confidential inference content. Plaintext-inspecting features—including `doc-upload` file conversion, router-owned tool loops, content-derived cache routing, and body rewriting—must be separated into an explicit opt-in mode or client-selected chat/tool harness (covered by Gap 1 helper receipts when used) rather than forced onto every API request; retaining them in the default path retains the router plaintext boundary. File handling for opaque routed requests follows the same client-side or attested-backend-parser rule as Tinfoil Path A.
- **Precedent and residual risk:** NEAR's current E2EE gateway path (`nearai/cloud-api@ce159d28`) is a live precedent for `X-Model-Pub-Key` continuation routing with a model-key-encrypted payload; the single-instance attestation, affinity routing hint, and replica exclusion parameter are proposed extensions shared with [Path A of `dstack_kms_key_custody.md`](dstack_kms_key_custody.md#path-a-ephemeral-per-instance-e2ee-keys-remove-dstack-kms-from-e2ee) and [Remediation #4 of `near_gateway_integrity.md`](near_gateway_integrity.md#4-adopt-ephemeral-per-instance-e2ee-keys-with-instance-addressed-routing-gap-1) (NEAR's gateway returns attestations for all replicas today). Unlike Tinfoil Path A, router-visible routing and billing metadata remains exposed to the router, and any unaddressed EHBP §7.5 relay limits remain in scope.

### Summary of Remediation Paths

| Change | Gaps closed | Plaintext boundary | Residual gap |
|---|---|---|---|
| **Baseline documentation** | None (clarifies boundary) | Router, model, and invoked helpers | Both gaps remain in routed cloud mode |
| **Attached evidence and receipts** | Gap 1 | Unchanged (depends on routing mode) | Does not remove router plaintext on its own |
| **Path A: Direct per-model access** | Gap 2 | Selected inference enclave only | No durable request/response receipt unless combined with Gap 1 receipts; no centralized router features |
| **Path B: Opaque routed EHBP** | Gap 2 | Selected inference enclave only | Router-visible routing/billing metadata remains; plaintext router features excluded; requires Gap 1 receipts for audit proof and EHBP §7.5 protections against relay tampering/replay |

---

## References

**Tinfoil source code (pinned commits):**

- [cvmimage at `282479badb65e7b866afd733cf586367c0599911`](https://github.com/tinfoilsh/cvmimage/tree/282479badb65e7b866afd733cf586367c0599911)
- [confidential-model-router at `91c9bbe971046c93bacb4b889a10595399ce7be8`](https://github.com/tinfoilsh/confidential-model-router/tree/91c9bbe971046c93bacb4b889a10595399ce7be8)
- [confidential-model-router tool-runtime review at `f8355f7b076e3d2fdc6417595f70efa5769b2404`](https://github.com/tinfoilsh/confidential-model-router/tree/f8355f7b076e3d2fdc6417595f70efa5769b2404)
- [encrypted-http-body-protocol at `8528a8dc5ad45c213f14f9bab46a748fda7e18cc`](https://github.com/tinfoilsh/encrypted-http-body-protocol/tree/8528a8dc5ad45c213f14f9bab46a748fda7e18cc) and [`SPEC.md` §7.5 at `7941b1fff838217fc1911a767fe3a9337cd356de`](https://github.com/tinfoilsh/encrypted-http-body-protocol/blob/7941b1fff838217fc1911a767fe3a9337cd356de/SPEC.md)
- [tinfoil-js at `50e664521d69f45de84c494b1fdca2131465d028`](https://github.com/tinfoilsh/tinfoil-js/tree/50e664521d69f45de84c494b1fdca2131465d028)
- [tinfoil-go at `173ed2fb593ba8cebab1f97a32f114395153c083`](https://github.com/tinfoilsh/tinfoil-go/tree/173ed2fb593ba8cebab1f97a32f114395153c083)

**Agent framework capability controls:**

- [OpenAI Agents SDK file-returning function tools](https://openai.github.io/openai-agents-python/tools/#returning-images-or-files-from-function-tools) (accessed 2026-08-17)
- [OpenAI Agents SDK tool-output serialization](https://openai.github.io/openai-agents-python/ref/items/) (accessed 2026-08-17)
- [LangChain OpenAI multimodal file inputs](https://docs.langchain.com/oss/python/integrations/chat/openai#multimodal-inputs-images-pdfs-audio) (accessed 2026-08-17)
- [OpenClaw media and document understanding](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/nodes/media-understanding.md)
- [OpenClaw agent request parameters](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/gateway/config-agents.md)
- [OpenClaw configuration and hot reload](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/gateway/configuration.md)
- [OpenClaw sandboxing defaults](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/gateway/sandboxing.md)
- [OpenClaw exec-approval defaults](https://github.com/openclaw/openclaw/blob/36d64eb2493bd484e8646fe5e9954bbb6fb4426c/docs/tools/exec-approvals.md)
- [Hermes Agent custom-provider request bodies](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/website/docs/integrations/providers.md)
- [Hermes Agent Chat Completions request builder](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/agent/transports/chat_completions.py)
- [Hermes Agent configuration and terminal defaults](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/website/docs/user-guide/configuration.md)
- [Hermes Agent file-tool configuration protection](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/tools/file_tools.py)
- [Hermes Agent command-approval protection](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/tools/approval.py)
- [Hermes Agent security defaults](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/website/docs/user-guide/security.md)
- [Hermes Agent trust model](https://github.com/NousResearch/hermes-agent/blob/6626c16874dec069a471293e613e85d01a656d73/SECURITY.md)

**Supply-chain incidents:**

- [ESLint malicious package postmortem](https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/)
- [npm event-stream incident report](https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident)
- [TanStack npm supply-chain compromise postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)

**NEAR AI comparison:**

- [NEAR AI model verification](https://docs.near.ai/cloud/verification/model/) (accessed 2026-08-09; source pinned below)
- [NEAR AI end-to-end encrypted chat completions](https://docs.near.ai/cloud/guides/e2ee-chat-completions/) (accessed 2026-08-09; source pinned below)
- [NEAR AI chat message verification](https://docs.near.ai/cloud/verification/chat/) (accessed 2026-08-09; source pinned below)
- [NEAR AI private inference and direct completions](https://docs.near.ai/cloud/private-inference/) (accessed 2026-08-09; source pinned below)
- [nearai-cloud-verifier at `6a9c0c57dd9b2b47bbd2682df4a685c50210096e`](https://github.com/nearai/nearai-cloud-verifier/tree/6a9c0c57dd9b2b47bbd2682df4a685c50210096e)
- [NEAR AI documentation source at `e94e73f938cb4852c6d3ab274dad35c345a9e3ff`](https://github.com/nearai/docs/tree/e94e73f938cb4852c6d3ab274dad35c345a9e3ff/docs/cloud)

---

## Teep Status

Teep defines two Tinfoil provider aliases on the fail-closed V3 attestation path, but only `tinfoil_v3_cloud` is active. `tinfoil_v3_direct` has been disabled since 2026-11-12 because Tinfoil's per-model enclave hosts did not answer attestation requests, leaving Teep with no active Tinfoil route that excludes the router.

| Property | `tinfoil_v3_cloud` (active) | `tinfoil_v3_direct` (disabled design) |
|---|---|---|
| Endpoint attested | Confidential model router | Selected per-model inference enclave |
| Fresh hardware evidence | Router SEV-SNP CPU evidence (`gateway_*` factors) | Selected backend CPU evidence only (see GPU blocker below) |
| Supply-chain release | `tinfoilsh/confidential-model-router` | Per-model deployment repository from discovery |
| `measured_model_weights` | Always `Fail` (allowed by default; no backend quote) | `Pass` via transitive `Sigstore release -> measured configuration -> dm-verity root` chain (attested kernel enforces block checks; any failure or skip prevents passing) |
| Attested TLS and HPKE keys | Router keys; EHBP plaintext is visible to the router | Selected backend keys; EHBP terminates in the inference enclave |
| Data-plane authentication | AEAD-authenticated to the router boundary | AEAD-authenticated to the selected inference enclave |

- **`tinfoil_v3_cloud` factor enforcement:** Teep accepts only a SEV-SNP router report and enforces every applicable Tier 4 `gateway_*` factor except `gateway_tee_cert_chain` and `gateway_tee_quote_signature` (AMD KDS lookup, allowed to fail by default). Because the router returns no backend evidence, backend `tee_*`, `nvidia_payload_present`, `nvidia_signature`, `nvidia_claims`, `cpu_gpu_chain`, `nvswitch_binding`, and `measured_model_weights` fail or skip (allowed by default); `cpu_id_registry` also fails (allowed by default; Tinfoil does not participate in Proof of Cloud); `nvidia_nonce_client_bound` and `nvidia_nras_verified` are not applicable. The committed [`tinfoil_v3_cloud_tinfoil`](../../internal/integration/testdata/current/tinfoil_v3_cloud_tinfoil) capture (2026-11-13) matches this pattern with zero enforced failures.
- **Re-enabling `tinfoil_v3_direct`:** Besides Tinfoil enclave hosts answering attestation requests again, Teep must add GPU and NVSwitch `device_evidence` parsing for Tinfoil V3 ([#268](https://github.com/13rac1/teep/issues/268)): today Teep rejects enclaves that return device evidence, and without device evidence the enforced `nvidia_payload_present` and `cpu_gpu_chain` factors fail.
- **Boundary-selection and request-policy guardrails:** Teep's reporting guardrails (never reporting passing router factors as backend verification), router-tool pass-through behavior (see also [#145](https://github.com/13rac1/teep/issues/145)), request-policy/isolation controls, and deployment guidance are maintained in [Tinfoil provider support](../providers/tinfoil/tinfoil_support.md#router-boundary-selection-and-request-policy-guardrails).
