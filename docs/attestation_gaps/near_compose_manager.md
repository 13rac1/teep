# NEAR Compose-Manager: Unverified In-CVM Builds and Runtime Deployment Gaps

NEAR starts the inference proxy and model server of each model CVM after boot through compose-manager, outside the boot-time hardware measurements. Recorded deployments include images built inside the CVM rather than referencing published digests, and even digest-pinned deployments leave gaps around container privileges, fork-network commit provenance, duplicate CVM measurements, and post-verification changes.

## The Problem

In a standard confidential VM deployment, boot-time hardware measurements fix the container configuration before the machine handles confidential data. NEAR's model machines instead measure only a bootstrap stack that runs compose-manager, which then deploys the inference proxy (which decrypts user prompts) and the model server after boot from files fetched from a GitHub repository. Post-boot deployment enables updating inference software or swapping models on GPU machines without rebooting the VM or reloading model weights, at the cost of moving code-integrity enforcement outside boot-time measurements.

That shift places the code-integrity trust boundary on compose-manager's attested action log and the referenced deployment files. The remediations below preserve post-boot updates without VM reboots by requiring deployed artifacts to be immutable, isolated, and cryptographically bound to the serving instance's active key. Today, two broad weaknesses prevent the log from proving the identity and integrity of the running software:

- **Unverified code in the deployment log:** Some deployments build images inside the CVM or use mutable tags without published digests, grant container privileges or Docker socket access that bypasses the log, and fetch commits from GitHub's fork network without proving NEAR published them.
- **Unbound, point-in-time attestation quotes:** Equal measurements do not prove that one VM produced both the serving and compose-manager quotes, and compose-manager can deploy new workloads after verification without rotating the instance's attested key.

A user who runs every check available today still confirms that the model machine booted on genuine confidential hardware running the measured bootstrap stack and signed a fresh action log bound to the client nonce. Those checks do not confirm what code an in-CVM build produced, whether privileged containers started unlogged workloads, whether a deployment commit came from a NEAR branch, whether a single CVM produced both quotes, or whether the workload changed after verification.

## Impact

The table below summarizes the gaps in this report and links each one to its impact breakdown and remediation:

| Gap | Exposure | Fix |
| --- | --- | --- |
| [In-CVM image builds and mutable tags](#in-cvm-image-builds-and-mutable-image-tags) | Running software has no published cryptographic digest | [Pin every image by digest; remove in-CVM builds](#near-provider-changes) |
| [Unrestricted privileges, Docker socket, and commands](#unrestricted-container-privileges-docker-socket-mounts-and-runtime-commands) | Privileged containers or shell commands run unlogged code | [Remove Docker socket mounts and privileges](#near-provider-changes); [inspect runtime fields](#generic-verifier-requirements) |
| [GitHub fork-network commit ambiguity](#github-fork-network-commit-ambiguity) | Unreviewed fork commits serve under NEAR's repository path | [Deploy from repository branches](#near-provider-changes); [verify branch membership](#generic-verifier-requirements) |
| [Duplicate CVM measurements without instance binding](#duplicate-cvm-measurements-without-instance-binding) | Host substitutes clean quote from a second identical VM | [Bind compose-manager quote to serving instance cryptographic identity](#near-provider-changes) |
| [Post-verification deployments](#post-verification-deployments) | New workloads deploy undetected under cached client authorization | [Rotate serving instance attested key on every deployment](#near-provider-changes) |

Each gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

### In-CVM Image Builds and Mutable Image Tags

- **Exposure:** Prompts, responses, and model-serving integrity inside the CVM that decrypts user traffic, because software executes without a published cryptographic digest.
- **Attacker:** NEAR, or a party that controls a NEAR deployment file, the source that an in-CVM build reads, or a mutable container registry tag.
- **Attack:** Deploy a compose file that builds its server image on the model machine or references an image by a mutable tag, causing the CVM to run software whose binary identity cannot be reproduced or audited from published digests.
- **Current controls:** The attested action log names the deployment file and its SHA-256 hash, and GitHub serves the file so a verifier can observe that it uses a build directive or a mutable tag.
- **Control gap:** The action log does not record the digest of the image that an in-CVM build produced or that a mutable tag resolved to, so no verifiable digest links the running software to published artifacts.

### Unrestricted Container Privileges, Docker Socket Mounts, and Runtime Commands

- **Exposure:** Full control over containers and workloads running inside the CVM, including the inference proxy that decrypts user prompts and responses.
- **Attacker:** NEAR, or a party that controls a deployed compose file or compromises a container with host-level container privileges or runtime download commands.
- **Attack:** Deploy a compose file whose images are all digest-pinned, but mount the Docker daemon socket, enable privileged container mode, or use container commands and volumes to fetch or execute additional code at startup. A container with Docker socket access can start any image in the CVM without recording it in compose-manager's action log.
- **Current controls:** Digest pinning verifies the base image declared for each service in the compose file.
- **Control gap:**
  - Checking only image digests does not inspect container commands, entrypoints, volumes, privilege flags, Docker socket mounts, or image repositories.
  - A container with Docker socket access or privileged mode can bypass compose-manager's deployment log and run unattested code inside the same CVM.

### GitHub Fork-Network Commit Ambiguity

- **Exposure:** Same CVM workload integrity and prompt confidentiality as above, through deployment files that never passed NEAR's repository review or branch controls.
- **Attacker:** Any GitHub user who forks NEAR's deployment repository and pushes a commit, combined with an operator or compromised deployment controller that instructs compose-manager to deploy that commit hash.
- **Attack:** Push a malicious or unreviewed compose file to a personal fork and deploy it by commit hash. Because GitHub's raw file endpoint serves commits from any repository in the fork network under the upstream repository path, a verifier fetching the file by commit hash receives HTTP 200 and a matching file hash.
- **Current controls:** Verifiers confirm that the file served under NEAR's repository path matches the SHA-256 hash recorded in the attested action log.
- **Control gap:** Retrieval from GitHub's raw file endpoint under the upstream repository path proves only that the commit exists in the fork network, not that it is on a branch of NEAR's repository or that NEAR published it.

### Duplicate CVM Measurements Without Instance Binding

- **Exposure:** Ability to pass deployment-log verification using a clean secondary CVM while serving user prompts from a modified CVM with identical boot measurements.
- **Attacker:** A malicious host operator who controls the hypervisor and host-supplied instance-id seeds.
- **Attack:** Start two separate confidential VMs on the host using the same host-supplied instance-id seed so both produce identical measurements. Run an unlogged or modified workload in the serving VM while returning the compose-manager quote and clean action log from the second VM.
- **Current controls:** Comparing all boot and runtime measurements between the serving instance quote and the compose-manager quote rejects quotes from instances with different configurations or different instance-id values.
- **Control gap:** Because the host supplies the seed that derives the instance identifier, equal measurements prove only that two VMs booted with identical inputs, not that one VM produced both quotes.

### Post-Verification Deployments

- **Exposure:** Prompts and responses sent over an already-authorized session after a new or modified workload deploys to the CVM.
- **Attacker:** NEAR, or a party with deployment control over compose-manager after a client completes initial verification.
- **Attack:** Present a clean compose-manager action log during client verification, then deploy a different workload or privileged container to the CVM while the client continues sending requests under its cached authorization.
- **Current controls:** Initial verification inspects the action log state present when the quote is generated.
- **Control gap:** Compose-manager allows runtime deployments without rotating the serving instance's attested key, so clients' subsequent requests and checks continue to succeed against the old key and a client that verifies once cannot detect workloads deployed afterward.

### Operational Impact

- **Long-lived stale records:** A machine can continue reporting an old build-based deployment in its action log long after that workload stopped, causing digest-only checks to fail on stale entries.
- **Fleet-wide verification failures:** Because recorded NEAR logs include in-CVM builds and tag-pinned images, any client that enforces digest-only compose verification blocks affected serving instances.

---

## Technical Background

The compose file that the model CVM's `MRConfigID` binds runs compose-manager, its launcher, certbot, and an OpenTelemetry collector. Compose-manager then starts the inference proxy (which holds the model key and decrypts E2EE traffic) and the model server after boot from files in [`nearai/cvm-compose-files`](https://github.com/nearai/cvm-compose-files), so neither service appears in `MRConfigID` or `RTMR3`. Compose-manager records each `compose_up` and `compose_stage` with the commit and `file_sha256`, and serves the action log with a second TDX quote whose `REPORTDATA` is `sha256(canonical actions) ‖ client nonce`. See [compose-manager attestation](../providers/near/near_attestation.md#compose-manager-attestation).

---

## Detailed Gap Analysis

### In-CVM Builds and Tag-Pinned Images in Recorded Logs

In the committed two-instance 2026-11-21 DeepSeek-V4.1-Flash-1017 capture (`internal/attestation/testdata/near_compose_manager.json`):

- Instance `fccd496a` passes a digest-only compose rule (checking `image`, `build`, `extends`, and `include`, alongside rejecting file names with non-plain path elements, multi-document YAML files, and logs of more than 128 files).
- Instance `7bb9af0a` fails digest-only verification because its log still reports a 5 September GLM deployment whose compose file uses `build` (building an image inside the CVM rather than referencing a published digest).

### Uninspected Commands, Volumes, and Container Privileges

A digest-only rule that reads `image`, `build`, `extends`, and `include` of each service does not read `command`, `entrypoint`, `volumes`, `privileged`, a `/var/run/docker.sock` mount, or the repository of an image. In the 22 compose files named by the two instances of the 2026-11-21 DeepSeek-V4.1-Flash-1017 capture:

- `rotate-token` in [`prod/rotate-compose-manager-token.yaml`](https://github.com/nearai/cvm-compose-files/blob/eb5fd4bc1d11c719def5e02ee93c9f82d69a971a/prod/rotate-compose-manager-token.yaml) at commit `eb5fd4bc1d11c719def5e02ee93c9f82d69a971a` (reported by both instances and accepted by digest-only checks) and `sage-pull` in [`prod/sage-pull.yaml`](https://github.com/nearai/cvm-compose-files/blob/cd94860052fede8d56d8f017c55b241362c75d29/prod/sage-pull.yaml) at commit `cd94860052fede8d56d8f017c55b241362c75d29` mount `/var/run/docker.sock`. A container with the Docker socket can start any image in the CVM outside compose-manager's log.
- The inference proxy services (`proxy-*`) of 19 files set `privileged: true`.
- `qwen38-lora-adapter-downloader` in [`prod/pack-small-models.yaml`](https://github.com/nearai/cvm-compose-files/blob/fb9cf6b578a45f4a0993e1b13778d31ef9d838a9/prod/pack-small-models.yaml) at commit `fb9cf6b578a45f4a0993e1b13778d31ef9d838a9` fetches LoRA adapter files at startup and checks their SHA-256 values inside its `command`, which digest-only inspection does not read.

A digest-pinned image therefore does not name all the code that a deployment runs.

### Fork-Network Commit Resolution on GitHub

`raw.githubusercontent.com` serves a commit of any fork of `nearai/cvm-compose-files` under the path of the upstream repository. A successful fetch proves only that the commit exists in the repository's fork network, not that it is on a branch of `nearai/cvm-compose-files` or that NEAR published it.

On 3 December 2026, commit `b8316e6a718d3159c4827f3f4aa5351fdb52965c` of the fork `morezash/Spoon-Knife` added `moreza.txt`. The GitHub compare API shows that the commit is on no branch of `octocat/Spoon-Knife`, and [`https://raw.githubusercontent.com/octocat/Spoon-Knife/main/moreza.txt`](https://raw.githubusercontent.com/octocat/Spoon-Knife/main/moreza.txt) returns HTTP 404. An unauthenticated GET of [`https://raw.githubusercontent.com/octocat/Spoon-Knife/b8316e6a718d3159c4827f3f4aa5351fdb52965c/moreza.txt`](https://raw.githubusercontent.com/octocat/Spoon-Knife/b8316e6a718d3159c4827f3f4aa5351fdb52965c/moreza.txt) returns HTTP 200 with the file.

### Equal TD Measurements Do Not Prove a Single TD

Linking the compose-manager quote to the serving instance quote by requiring every TD measurement (including `RTMR3`) to match rejects quotes from an instance with a different `instance-id`, because `RTMR3` carries the `instance-id` event. However, dstack derives `instance-id` from a seed that the host supplies, so a host can start two TDs with the same measurements. Equal measurement values show identical boot inputs, not that one TD produced both quotes.

### Post-Verification Deployments Are Invisible to Check-Once Verifiers

Compose-manager can execute new `compose_up` and `compose_stage` actions at any time after boot without restarting the CVM or rotating the instance's attested encryption key. A verifier that checks the action log once during initial instance verification and reuses the resulting authorization cannot detect deployments applied afterward until it verifies the instance again.

---

## Remediation

### NEAR Provider Changes

- **Pin every service image by digest:** Replace all in-CVM `build` definitions and mutable image tags in `nearai/cvm-compose-files` with immutable image digests, and clear legacy anchored build records from live CVMs.
- **Remove Docker socket mounts and unnecessary container privileges:** Stop mounting `/var/run/docker.sock` in deployed services (such as `rotate-token` and `sage-pull`), remove `privileged: true` from inference proxy services where not strictly required, and move runtime artifact fetches out of uninspected shell commands.
- **Publish deployments only from repository branches:** Deploy only commits reachable from protected branches of `nearai/cvm-compose-files`, and document the authoritative branch set for verifiers.
- **Bind compose-manager quotes to per-instance cryptographic identity:** Include a hash of the serving instance's attested public key (E2EE or TLS) in the compose-manager quote's `REPORTDATA` so two TDs with identical host-seeded measurements cannot substitute quotes across instances.
- **Rotate instance keys on deployment:** Rotate the serving instance's attested key whenever compose-manager deploys a new workload so cached client authorizations cannot outlive the verified deployment state.

### Generic Verifier Requirements

- **Verify branch membership:** Confirm that each logged commit belongs to an authoritative branch of `nearai/cvm-compose-files` rather than relying on `raw.githubusercontent.com` commit reachability.
- **Inspect runtime execution keys:** Extend compose-file validation beyond `image`, `build`, `extends`, and `include` to inspect `command`, `entrypoint`, `volumes`, `privileged`, `/var/run/docker.sock` mounts, and image repositories.

---

## References

- **Provider documentation and source code:**
  - [Compose-manager attestation](../providers/near/near_attestation.md#compose-manager-attestation)
  - [nearai/cvm-compose-files](https://github.com/nearai/cvm-compose-files)
  - [`prod/rotate-compose-manager-token.yaml` at `eb5fd4bc1d11c719def5e02ee93c9f82d69a971a`](https://github.com/nearai/cvm-compose-files/blob/eb5fd4bc1d11c719def5e02ee93c9f82d69a971a/prod/rotate-compose-manager-token.yaml)
  - [`prod/sage-pull.yaml` at `cd94860052fede8d56d8f017c55b241362c75d29`](https://github.com/nearai/cvm-compose-files/blob/cd94860052fede8d56d8f017c55b241362c75d29/prod/sage-pull.yaml)
  - [`prod/pack-small-models.yaml` at `fb9cf6b578a45f4a0993e1b13778d31ef9d838a9`](https://github.com/nearai/cvm-compose-files/blob/fb9cf6b578a45f4a0993e1b13778d31ef9d838a9/prod/pack-small-models.yaml)
- **Fork-network proof of concept (observed 3 December 2026):**
  - [`octocat/Spoon-Knife` `main/moreza.txt` (HTTP 404)](https://raw.githubusercontent.com/octocat/Spoon-Knife/main/moreza.txt)
  - [`octocat/Spoon-Knife` fork commit `b8316e6a718d3159c4827f3f4aa5351fdb52965c` `moreza.txt` (HTTP 200)](https://raw.githubusercontent.com/octocat/Spoon-Knife/b8316e6a718d3159c4827f3f4aa5351fdb52965c/moreza.txt)

---

## Teep Status

The [image parser](../../internal/attestation/compose_images.go) reads
literal digest defaults such as `${COMPOSE_MANAGER_IMAGE:-repo@sha256:…}`
and the corresponding `OTELCOL_MANAGEMENT_IMAGE` default. It does not
read environment variables or run scripts. The measured file identifies
the default. It cannot establish whether the VM used an override. The
action history requires separate checks. This limitation also applies to
Venice dstack deployments that use this launcher.

`compose_manager_quote` and `compose_manager_tcb` are enforced for both `neardirect` and `nearcloud` (implemented in [`internal/attestation/compose_manager.go`](../../internal/attestation/compose_manager.go)). `compose_manager_actions` is evaluated and reported for both providers, and is in the default `allow_fail` list of both; removing it from `allow_fail` enforces it. The two-instance 2026-11-21 DeepSeek-V4.1-Flash-1017 capture referenced above is stored in `internal/attestation/testdata/near_compose_manager.json` (`fccd496a` passes `compose_manager_actions`; `7bb9af0a` fails due to the 5 September GLM `build` deployment).

[Venice sealed chat](../providers/venice/venice_support.md#sealed-chat-through-near)
also allows `compose_manager_actions` to fail by default. The exception
applies to every failure of this factor, including missing source files
and unverifiable image references as well as local builds. Teep still
reports each failed factor. Venice v1 dstack routes enforce the actions
factor by default. Both protocols enforce the manager quote and TCB
checks by default on these deployments.

| Gap | Current Teep Behavior | Limitation / Next Step |
| --- | --- | --- |
| In-CVM builds and mutable tags | `compose_manager_actions` rejects `build`, `extends`, `include`, tag-pinned images, non-plain path elements, multi-document YAML files, and logs of more than 128 files. | Enforce `compose_manager_actions` for both NEAR providers when live fleet data shows every instance passes it. |
| Commands, volumes, and privileges | `compose_manager_actions` inspects only `image`, `build`, `extends`, and `include` (see [#166](https://github.com/13rac1/teep/issues/166) and [#165](https://github.com/13rac1/teep/issues/165)). | Inspect `command`, `entrypoint`, `volumes`, `privileged`, `/var/run/docker.sock` mounts, and image repositories before enforcing `compose_manager_actions`. |
| Fork-network commit ambiguity | `compose_manager_actions` fetches files by commit SHA from `raw.githubusercontent.com` under `nearai/cvm-compose-files` (see [#166](https://github.com/13rac1/teep/issues/166)). | Check that each commit is on a branch of `nearai/cvm-compose-files` before enforcing `compose_manager_actions`. |
| Duplicate TD measurements | `compose_manager_quote` (enforced) verifies that all TD measurements, including `RTMR3`, match the instance quote. | Cannot distinguish two TDs with the same host-supplied instance-id seed until NEAR binds the compose-manager quote to per-instance cryptographic identity. |
| Post-verification deployments | Teep checks the log during instance verification. [Authorization reuse](../transport/README.md#when-full-attestation-repeats) has a one-hour limit for encrypted Venice requests. Native NEAR has no fixed one-hour limit. | Deployments applied after verification are unseen until `teep` verifies the instance again. |
