# TDX Measurement Allowlists

TEE Proof (teep) can enforce allowlists for TDX measurement registers to verify that a CVM
booted the expected software stack. This document covers how allowlists work,
how to configure them, and where to find canonical values for cross-checking.

## Background

Intel TDX measures the CVM boot chain into several registers:

| Register | Measures | Varies With |
|----------|----------|-------------|
| MRSEAM   | Intel TDX module identity | TDX module version, platform generation |
| MRTD     | Virtual firmware (OVMF) image | dstack OS image version |
| RTMR0    | Hardware and boot policy config | vCPU count, memory, GPU count |
| RTMR1    | Linux kernel binary | dstack image build |
| RTMR2    | Kernel cmdline, initrd, rootfs | rootfs config per deployment |
| RTMR3    | Runtime events (compose hash, etc.) | Already verified via event log replay |

Without measurement allowlists, teep verifies the TDX quote structure and
application-layer bindings (compose file, nonce, TLS key) but cannot confirm
that the lower stack (firmware, kernel, rootfs) matches expected values. A
malicious lower stack could preserve application-layer metadata while running
different code.

Measurement allowlists close this gap by requiring that each register contains
one of a known set of values.

## Quickstart

### 1. Bootstrap allowlists from observed values

Set the provider API keys in the environment. For a new file, use
`--config-out` first. Leave `TEEP_CONFIG` unset or point it to an existing
configuration for verification. Set it to the new file after creation.

```sh
teep verify --model e2ee-glm-5-3-flash --config-out "$HOME/.config/teep/config.toml" venice
export TEEP_CONFIG="$HOME/.config/teep/config.toml"

# Additional models append and deduplicate
teep verify --model e2ee-glm-5-3-p --update-config venice
teep verify --model qwen2.5-72b-instruct --update-config neardirect
```

Each invocation:
- Fetches attestation and runs all verification factors
- Extracts MRSEAM, MRTD, and RTMR0-2 from the TDX quote and event log
- Appends new values to `[providers.X.policy]` in the config, deduplicating
- Creates a `.bak` backup if the destination exists and contains data

Both commands check the destination file's access settings, connection
limit, factor lists, and merged measurement policies (including the new
observations) before creating a backup or writing the file. An empty or
malformed measurement list is invalid. For known providers, teep
preserves explicit settings (such as a custom `api_key_env` or explicit
`e2ee = false`) and fills omitted `base_url`, `api_key_env`, and `e2ee`
fields from startup defaults on both load and update, keeping raw key
values out of generated entries.

Both commands preserve an explicit `allow_fail = []` at the top level, in
`[policy]`, or in a provider section. The empty list enforces all factors
at that scope. Both commands preserve the configured `max_conns` value.
If the file omits it, teep continues to calculate the default at startup.

### 2. Cross-check values

Before deploying, verify that the observed values match canonical sources (see
[Canonical Value Sources](#canonical-value-sources) below). Observed values are
trustworthy only when they can be independently reproduced or verified.

### 3. Deploy

Once satisfied, ensure your proxy uses the config:

```sh
export TEEP_CONFIG=~/.config/teep/config.toml
teep serve
```

The proxy merges Go-coded defaults, global TOML policy, and per-provider TOML
policy (most specific wins) to produce the final allowlist for each provider.

## Configuration Reference

### Global policy

Applies to all providers that do not have a per-provider policy section:

```toml
[policy]
mrseam_allow = [
  "49b66faa451d19ebbdbe89371b8daf2b65aa3984ec90110343e9e2eec116af08850fa20e3b1aa9a874d77a65380ee7e6",
  "7bf063280e94fb051f5dd7b1fc59ce9aac42bb961df8d44b709c9b0ff87a7b4df648657ba6d1189589feab1d5a3c9a9d",
]
mrtd_allow = [
  "b24d3b24e9e3c16012376b52362ca09856c4adecb709d5fac33addf1c47e193da075b125b6c364115771390a5461e217",
]
```

### Per-provider policy

Overrides global policy for a specific provider:

```toml
[providers.venice.policy]
mrseam_allow = [
  "49b66faa451d19ebbdbe89371b8daf2b65aa3984ec90110343e9e2eec116af08850fa20e3b1aa9a874d77a65380ee7e6",
]
mrtd_allow = [
  "b24d3b24e9e3c16012376b52362ca09856c4adecb709d5fac33addf1c47e193da075b125b6c364115771390a5461e217",
]
rtmr0_allow = [
  "0cb94dba1a9773d741efad49370e1e909557409a904a24a4620b6305651360952cb8111f851b03fc2a35a6c3b7bb05f6",
]
rtmr1_allow = [
  "c0445b704e4c4813a1a855d6aa2504bfe2c8f4f06d2c4df70cd655c64c7b92e13cfbafe91cf45d7e6e87db5b0bfb3d61",
]
rtmr2_allow = [
  "56462c01c59a66c998fa23e18f3d78fb56e24eb0293a64c65d15a080dd24d3b9c6a1e98c01dccd70b94e98f53c2f9a35",
]
```

### Gateway policy

Use gateway overrides for NearCloud and for ACI/1 models on Venice,
Phala Cloud and NanoGPT. [Venice sealed routes](providers/venice/venice_support.md#sealed-chat-through-near)
use the NearCloud gateway defaults and the Venice gateway overrides.
A Venice override applies to both gateway formats.

```toml
[providers.nearcloud.policy]
gateway_mrseam_allow = ["..."]
gateway_mrtd_allow = ["..."]
gateway_rtmr0_allow = ["..."]
gateway_rtmr1_allow = ["..."]
gateway_rtmr2_allow = ["..."]
```

The captured ACI/1 gateway evidence matches non-dev dstack releases:
`dstack-0.5.12` for Venice in November 2026 and NanoGPT, `dstack-0.5.15` for
Phala Cloud at `tee.redpill.ai`, and `dstack-0.6.7` for Phala Cloud at
`rapid.inference.phala.com` (the [Venice ACI/1 replay fixture](../internal/integration/testdata/current/venice_aci/report.txt)
also records dstack-0.6.7 MRTD `2a674327c50218db...`).

The Go defaults (`aci.GatewayMeasurementPolicy`) check MRTD, MRSEAM, RTMR1, and
RTMR2 against reproduced release images while omitting hardware-dependent
RTMR0. `gateway_tee_measurement`, `gateway_tee_hardware_config`, and
`gateway_tee_boot_config` remain allowed to fail by default because compiled
allowlists change only with a teep release. Operators who want enforcement pin
approved values in `[providers.<name>.policy]` (or `[policy]`), omit those
factors from `allow_fail`, and refresh values on gateway redeploys (see
[ACI/1 gateway attestation gaps](attestation_gaps/aci_gateway.md)).

`gateway_compose_hash_allow` lists the sha256 of the gateway app_compose
values the gateway may run (32 bytes of hex, not 48). When it is set,
`gateway_compose_binding` fails unless the compose binds to MRConfigID and its
hash is in the list. When it is absent, the compose is not pinned. For an
SEV-SNP gateway, which has no app_compose, a set list fails the factor. Set
the list per provider in `[providers.<name>.policy]`: each gateway provider
runs a different compose, and a list in the global `[policy]` applies to
every gateway provider.

`gateway_compose_template_allow` and `gateway_launcher_digest_allow` accept a
private-ai-gateway release by rule instead of by hash, so a redeploy that
changes only what the rule allows passes with no table change. With
`gateway_compose_template_allow` set, `gateway_compose_binding` fails unless
each of these holds, checked in this order (an SEV-SNP gateway, which has no
app_compose, fails):

- the compose's template is in `gateway_compose_template_allow`. The template
  hash is the sha256 of the raw app_compose with each of these values replaced
  by `{name}`: the gateway source commit (`commit`), the
  `private-ai-gateway.config-rev` label (`config_rev`), and the image digest
  of the launcher (`launcher`). Each must occur exactly once. Everything
  else, including the dstack-verifier and privatemode-proxy images, the
  pre-launch script, `allowed_envs`, the set of services and the
  dstack-ingress image, is fixed by the template.
- the launcher digest is in `gateway_launcher_digest_allow` (32 bytes of hex).
  The three keys `gateway_compose_template_allow`,
  `gateway_launcher_digest_allow` and `gateway_min_commit` must be set
  together.
- the gateway quote parses, its certificate chain and signature verify, debug
  is off, and its MRConfigID binds the app_compose.
- the Intel TDX module measurement MRSEAM matches `gateway_mrseam_allow`.
  The effective policy can use compiled defaults. Teep checks membership
  before it looks up a cached commit or sends a GitHub request.
- the gateway MRTD, RTMR1, and RTMR2 are in `gateway_mrtd_allow`,
  `gateway_rtmr1_allow`, and `gateway_rtmr2_allow` (checked by the template
  rule itself while `gateway_tee_measurement` and `gateway_tee_boot_config`
  stay in default `allow_fail`; RTMR0 is omitted). Because the host supplies
  MRConfigID, set RTMR1 and RTMR2 only from reproduced non-dev OS builds rather
  than trusting an observed `dev` image via `--update-config`.
- the commit is on `refs/heads/main` of the GitHub repository named in the
  compose and descends from `gateway_min_commit`:
  - **Compare API checks:** Teep queries GitHub's compare API in both
    directions (`refs/heads/main...<commit>` and
    `<commit>...<gateway_min_commit>`) and requires each result to be `behind`
    or `identical` with matching distance, zero forward commits or changed
    files, and matching merge-base commits. Both commit IDs must be lowercase
    hexadecimal, and incomplete responses or bodies over 1 MiB fail.
  - **Ancestry scope:** `gateway_min_commit` is a required full commit hash
    proving publication on `main` at or after the minimum. It does not prove
    code review or that the commit is the latest on `main`; tags alone (which
    the [gateway release workflow](https://github.com/Dstack-TEE/private-ai-gateway/blob/a4b52d3838054dd913fc31648904c03d979491e0/.github/workflows/gateway-release.yml#L18-L20)
    also permits) do not establish ancestry.
  - **Request preconditions, caching, and rate limits:** Teep sends compare requests
    only after every quote, measurement, and template check above passes, and
    coalesces concurrent lookups for the same repository, minimum commit, and
    candidate commit. Confirmed commits cache for 1 hour and GitHub refusals
    cache for 1 minute. Rate-limit responses (HTTP 429, or HTTP 403 with
    `Retry-After`, `x-ratelimit-remaining: 0`, or `"rate limit"` in the
    message) pause all lookups until the header reset time (default 1 minute,
    capped at 1 hour); other HTTP 403 responses refuse only that commit.
  - **Offline and quota limits:** Unauthenticated GitHub requests share a
    60-requests-per-hour quota per IP address. In offline mode or when GitHub
    is unreachable, an unconfirmed commit fails closed.

The gateway compose keys (`gateway_compose_hash_allow`,
`gateway_compose_template_allow`, `gateway_launcher_digest_allow` and
`gateway_min_commit`) merge as one: a layer that sets any of them replaces all
of them from the layers below. When `gateway_compose_hash_allow` and
`gateway_compose_template_allow` are both set, both apply: the compose hash
must be in the list and the compose must pass the rule.

### Merge order

Each allowlist field is resolved independently using:

1. **Per-provider TOML** — if the field has values, use them
2. **Global TOML** — else if the global policy has values, use those
3. **Go-coded defaults** — else use the built-in defaults

## Measurement Enforcement Behavior

Teep's enforcement model is **strict**: for any measurement factor that is
configured with one or more allowed values and **not** listed in
`allow_fail`, a report whose value is not in that allowlist will cause
attestation to fail and the request to be blocked.

However, the built-in Go defaults (`DefaultAllowFail`) mark some
high-variability factors as *advisory* by default (for example,
`tee_hardware_config`, `tee_boot_config`, and their gateway equivalents).
When a factor is in `allow_fail`, a mismatch is recorded and surfaced as a
warning, but does not by itself block the request. Factors not listed in
`allow_fail` are strictly enforced and any mismatch is a hard failure. To
enforce RTMR-related factors, remove them from `allow_fail` in your
configuration (setting `allow_fail = []` enforces all factors).

The `--update-config` flag helps populate or refresh measurement allowlists
from observed reports. It writes the discovered values into the appropriate
configuration file(s) using the precedence described above. It does **not**
toggle any warn-only mode; enforcement behavior is controlled solely by which
factors are configured and whether they are listed under `allow_fail`.

## Canonical Value Sources

### MRSEAM — Intel TDX Module

MRSEAM identifies the Intel TDX module version running on the host platform.
Values are deterministic per TDX module release and do not depend on the guest
image or provider.

**Primary source:** Intel publishes MRSEAM hashes in "TDX Module Releases and
Hashes":
- Repository: `github.com/intel/confidential-computing.tdx.tdx-module`, the
  README of the default branch `intel_tdx_module_overview` (2.0.12, 2.0.14
  and 2.0.16: commit `859989ac`)
- Each release tag repeats the MRSEAM hash for that version

**Secondary source:** Tinfoil maintains a curated list of accepted MRSEAM values:
- Repository: `github.com/tinfoilsh/tinfoil-python`
- `ACCEPTED_MR_SEAMS` in `src/tinfoil/attestation/attestation_tdx.py` at
  commit `19f526483468946a1367548f7377e62b8ed0732e` lists four modules
  (2.0.08, 1.5.16, 1.5.25, 2.0.14) and none of 1.5.24, 1.5.28, 1.5.34 or
  2.0.18.

**Procedure:** take the full hash of the module version from Intel's table,
check its prefix against the MRSEAM of a captured quote, and add it with its
version label. Intel's signed binary is the source only when a captured
quote reports a value that the table does not give for that version: the
value must be the SHA-384 of `tdx_module_<version>.bin` in
`intel/confidential-computing.tdx.tdx-module.binaries` and equal bytes
900-947 of its `tdx_module_<version>.sigstruct`, and both methods must give
the table's value for another version. The comment of the entry and its row
in the table below name the binary as the source, and such a value goes
only to the policy of the provider whose quote reported it. Add a value
from the table to the shared list (`internal/attestation/dstack_defaults.go`)
or to the Chutes extension (`internal/provider/chutes/policy.go`). The
shared list reaches Venice, NanoGPT, NEAR Direct, NEAR Cloud (model and
gateway), Tinfoil, Chutes and the Phala Cloud session audit.

**Allowed values:**

| MRSEAM (truncated) | TDX Module | Platform | Allowed for |
|---------------------|------------|----------|-------------|
| `49b66faa451d19eb...` | 1.5.08 | Sapphire/Emerald Rapids | shared list |
| `7bf063280e94fb05...` | 1.5.16 | Sapphire/Emerald Rapids | shared list |
| `d0d80c085166ba78...` | 1.5.20 | Sapphire/Emerald Rapids | shared list |
| `489e585f1c54bc5a...` | 1.5.24 | Sapphire/Emerald Rapids | shared list |
| `476a2997c62bccc7...` | 2.0.08 | Granite Rapids | shared list |
| `685f891ea5c20e8f...` | 2.0.02 | Granite Rapids | shared list |
| `2d2de102461684f1...` | 2.0.18 | Granite Rapids / Clearwater Forest | shared list |
| `eddfa0c1750b39ba...` | 2.0.20 | Granite Rapids / Clearwater Forest | Phala Cloud model CVM only (see below) |
| `5b38e33a6487958b...` | 1.5.06 | Sapphire/Emerald Rapids | Chutes only |
| `346bc77a1846cac2...` | 1.5.28 | Sapphire/Emerald Rapids | Chutes only |
| `ab62561a173acbd1...` | 1.5.34 | Sapphire/Emerald Rapids | Chutes only |
| `87bdf50356b95e26...` | 2.0.12 | Granite Rapids | Chutes only |
| `aef4ed3e686fe6cf...` | 2.0.14 | Granite Rapids | Chutes only |
| `f40772d82608da54...` | 2.0.16 | Granite Rapids | Chutes only |

"Chutes only" is the `chutes` provider and the Chutes sessions of
`phalacloud`, which use the Chutes policy. Intel's table does not name the
platform of a module; the platform of a Chutes-only module is that of the
quotes that have it.

For 2.0.20, Intel's hash table and the release notes of `TDX_MODULE_2.0.20`
give `57a1a66f3704887a...`. The SHA-384 of the signed binary
`separate_files/2.0/2.0.20/tdx_module_2.0.20.bin` in
`intel/confidential-computing.tdx.tdx-module.binaries` (commit `73b2a66e`,
`sha256:4b21e19bff97e3f8...`), and the MRSEAM in its sigstruct at offset 900
(`sha256:f22b980590b66c7b...`), are `eddfa0c1750b39ba...`. The same two
methods give the table's value for 2.0.08. Phala Cloud's
`deepseek/deepseek-v4.1-flash-1017` and `qwen/qwen3.8-27b` model CVMs
reported `eddfa0c1...` on 2026-11-19 (sessions `1b1391ca...` and
`2fe1110a...`).

The signature of the 2.0.20 sigstruct verifies. The sigstruct is 2048
bytes: a 128-byte header, the RSA-3072 modulus (bytes 128-511), the
exponent 65537 (512-515) and the signature (516-899), all little-endian,
then the body from byte 900, which starts with the MRSEAM. The signature is
RSASSA-PKCS1-v1_5 with SHA-384 over the header and the body (bytes 0-127
and 900-2047); the whole encoded message matches. This layout was taken
from the files: at `TDX_MODULE_2.0.20` no file of the tdx-module source
has "sigstruct" in its name, and `src/common/data_structures/loader_data.h`
defines only the SEAMLDR system information table. The same modulus (`sha256` of its bytes
`c821f41f83e0dc73...`) signs the sigstructs of 1.5.24
(`sha256:fae7ed9959506398...`) and 2.0.18 (`sha256:18b9cee4314c864e...`),
whose MRSEAMs are in Intel's table. The modulus was not compared with a key
that Intel publishes. The MRSIGNERSEAM of the captured quotes is zero; per
the Intel TDX DCAP Quoting Library API (Appendix A.3.2) and Intel PCS API v4
(`tdxModule.mrsigner`), all-zero MRSIGNERSEAM is the defined value for an
Intel-signed TDX module, and `go-tdx-guest` checks it against Intel PCS TCB
Info during online verification.

Only the Phala Cloud session audit of the model CVM accepts this value
(`modelCVMMeasurementPolicy` in
`internal/provider/phalacloud/session_audit.go`). Intel's table is the
source for the other rows.

A reasonable policy is to allow the set of non-deprecated module versions for
your target platform family. This does not require provider cooperation.

### MRTD — Virtual Firmware Image

MRTD measures the TD virtual firmware image (OVMF). It is deterministic for a
given dstack OS image version and does not vary with CPU count, memory, GPU
count, or provider.

**Compute from source:**

```sh
# Clone the dstack repository
git clone https://github.com/Dstack-TEE/dstack
cd dstack

# Compute MRTD for a specific dstack release
dstack-mr measure
```

**Reproducible builds:**
- `github.com/Dstack-TEE/meta-dstack` — upstream reproducible build system
- `github.com/nearai/private-ml-sdk` — Near's dstack image builds

**Reference documentation:**
- Atlas `BOOTCHAIN-VERIFICATION.md` documents how MRTD is derived from the
  OVMF binary in the dstack image

**Known values:**

| MRTD (truncated) | dstack Version |
|-------------------|---------------|
| `b24d3b24e9e3c160...` | dstack-nvidia-0.5.4.1 |
| `f06dfda6dce1cf90...` | dstack-nvidia-0.5.5 |
| `df4d77c857de652b...` | dstack-nvidia-0.5.11 and 0.5.12 |
| `7fe60787222bd394...` | dstack-0.5.12 (`Dstack-TEE/meta-dstack` `v0.5.12`, `is_dev: false`, `os_image_hash` `8db40cb23008d621...`) |
| `20038376b1450555...` | dstack-0.5.15 (`Dstack-TEE/meta-dstack` `v0.5.15`, `is_dev: false`, `os_image_hash` `4597735f1a38ad8e...`) |
| `2a674327c50218db...` | dstack-0.6.7 with QEMU 8.2.2 (`Dstack-TEE/dstack` `mkosi-os-v0.6.7`, `is_dev: false`, `os_image_hash` `e6cd2f2dad00b908...`); gateway policy only |
| `e107136c99ae1745...` | dstack-nvidia-0.5.15 (`Dstack-TEE/meta-dstack` `v0.5.15`, `is_dev: false`, `os_image_hash` `3bb7d262416f47db...`) |
| `83baf004a06c83f6...` | dstack-0.6.3, 0.6.4 and 0.6.7 (`Dstack-TEE/dstack` `mkosi-os-v0.6.3`, `mkosi-os-v0.6.4` and `mkosi-os-v0.6.7`, `is_dev: false`, `os_image_hash` `38a6f97b60e47eb9...`, `feff3645893ad910...` and `e6cd2f2dad00b908...`); Phala Cloud session audit only |

For dstack-0.5.12, MRTD (`7fe60787222bd394...`), RTMR0 (`d090162bff4b1d1d...`),
RTMR1 (`4ae609807c765916...`), and RTMR2 (`764489f277a85401...`) were reproduced
with `dstack-mr measure` from `Dstack-TEE/dstack` `v0.6.5` on the published
`dstack-0.5.12.tar.gz` asset (`sha256:e3037d99d99ec963...`, `metadata.json`
`is_dev: false`, `ovmf_variant: pre202505`) using the NearCloud gateway
deployment parameters (`--cpu 4 --memory 8589934592 --qemu-version 8.2.2
--pci-hole64-size 1125899906842624 --num-gpus 0 --num-nvswitches 0
--hotplug-off true`). NearCloud and ACI/1 gateway policies include the
reproduced MRTD, RTMR1 and RTMR2. The NearCloud gateway policy also includes
the reproduced
RTMR0, RTMR1, and RTMR2.

For dstack-0.5.15, MRTD (`20038376b1450555...`), RTMR1 (`786417fa26b5d90d...`)
and RTMR2 (`255b32bf5ea23ac7...`) were reproduced with `dstack-mr measure` from
`Dstack-TEE/dstack` `v0.5.15` on the published `dstack-0.5.15.tar.gz` asset
(`sha256:6f74f48f6d7aaf6f...`, `metadata.json` `is_dev: false`,
`ovmf_variant: pre202505`) using the private-ai-gateway deployment parameters
(`--cpu 16 --memory 34359738368 --qemu-version 8.2.2 --pci-hole64-size 0
--num-gpus 0 --num-nvswitches 0 --hotplug-off false`). The three values match
the quote of the Phala Cloud gateway at `tee.redpill.ai` on 2026-12-10 and the
`measurements.json` of the `gateway-stable-2026-12-07` release of
`Dstack-TEE/private-ai-gateway`. The NearCloud and ACI/1 gateway policies
include the MRTD, and the ACI/1 gateway policy also includes RTMR1 and
RTMR2. The Phala Cloud session audit requires the MRTD, RTMR1
and RTMR2 together for a NEAR AI gateway session, whose gateway runs the
same image (`checkNearGatewayImage`).

For the dstack-0.6.7 gateway, MRTD (`2a674327c50218db...`), RTMR0
(`d6118f0eeb30e9d9...`), RTMR1 (`21d36d7a20650574...`) and RTMR2
(`d234c5ee806a40c0...`) were reproduced with `dstack-mr` from
`Dstack-TEE/dstack` `v0.6.7` (`cff41d01`) on the published
`dstack-0.6.7.tar.gz` asset (`sha256:f76487a9fada25d7...`, `metadata.json`
`is_dev: false`, `ovmf_variant: pre202505`):

```sh
dstack-mr measure --cpu 16 --memory 34359738368 --qemu-version 8.2.2 \
  --pci-hole64-size 0 --num-gpus 0 --num-nvswitches 0 --hotplug-off false \
  dstack-0.6.7/metadata.json
dstack-mr diagnose --vm-config vm_config.json --image-dir dstack-0.6.7
```

`measure` gives the MRTD, RTMR1 and RTMR2. `diagnose` reads the `vm_config`
of the attestation and gives all four values. The gateway runs QEMU 8.2.2,
for which `dstack-mr` adds the firmware pages in two passes, so its MRTD
differs from the single-pass value `83baf004...` of the same `ovmf.fd`
below. RTMR1 and RTMR2 are those of the dstack-0.6.7 row of the image
table below. The values match the quote of `rapid.inference.phala.com` on
2026-12-16 and the `measurements.json` of the `gateway-rapid-2026-12-14`
and `gateway-stable-2026-12-19` releases of
`Dstack-TEE/private-ai-gateway`. The ACI/1 and NearCloud gateway policies
include the MRTD, and the ACI/1 gateway policy also includes RTMR1 and
RTMR2. Like `83baf004...`, this MRTD is also that of a dev image built from
the same source; only RTMR2 distinguishes the two images. The NearCloud
gateway policy lists only the RTMR1 and RTMR2 of dstack-0.5.12, so a
NearCloud gateway on this image passes `gateway_tee_measurement` and fails
`gateway_tee_boot_config` (allowed by default).

For dstack-0.6.3, the MRTD `83baf004a06c83f6...` is reproduced from
`ovmf.fd` (`sha256:ca9f1ac2ff25096f...`) of the published
`dstack-0.6.3.tar.gz` asset (`sha256:c37744eb421bb64b...`, `metadata.json`
`is_dev: false`, `ovmf_variant: pre202505`), with the single-pass page order
of `dstack-mr`:

```sh
# Dstack-TEE/dstack c5df598f (mkosi-os-v0.6.3)
dstack-mr measure --two-pass-add-pages false dstack-0.6.3/metadata.json
```

The single-pass order is the `dstack-mr` default for QEMU 9.0 and later. The
MRTD depends only on `ovmf.fd` and this order, not on the CPU, memory or GPU
parameters. The value was computed with a port of the MRTD code of
`dstack-mr`. It is also the `tdx_mrtd` of `image-hashes.txt` of the
`mkosi-os-v0.6.3` release (`sha256:1bcec55ac0ff7a40...`, `git_revision`
`c5df598f`). For dstack-0.6.4 the value is the `tdx_mrtd` of
`image-hashes.txt` of `mkosi-os-v0.6.4` (`sha256:c7d2768aac9cc556...`,
`git_revision` `bb800914`); its firmware was not measured. For dstack-0.6.7
the `ovmf.fd` of the published `dstack-0.6.7.tar.gz` asset
(`sha256:f76487a9fada25d7...`, `metadata.json` `is_dev: false`,
`ovmf_variant: pre202505`, `git_revision` `cff41d01`) has the same SHA-256
as that of dstack-0.6.3, so it has the same MRTD. The release notes of
`mkosi-os-v0.6.7` and the `tdvf.mrtd.single_pass` value of its
`measurement.tdx.cbor` give the same value. The captured Phala model CVM
sessions run these three images. For 0.6.7 the repository holds two full
session records (`session_phala_direct.json` and
`session_phala_direct_qwen2_5.json`); for 0.6.3 and 0.6.4 it holds only the
quotes.

The MRTD does not exclude a dstack 0.6 dev image. The releases publish no
dev image to measure, but at `c5df598f` the OVMF build
(`os/mkosi/components/ovmf/ovmf-build.sh`) reads only `OVMF_REVISION` and
`OVMF_VARIANT`, and the image flavor does not change its input. A dev image
built from the same source therefore has the same `ovmf.fd` and MRTD. A dev
image has a different root file system, and the kernel command line that
RTMR2 measures holds its dm-verity hash (`dstack.rootfs_hash`,
`os/image/kernel-cmdline.sh`). The session audit therefore accepts this
MRTD only with the RTMR1 and RTMR2 of one release image
(`checkDstack06Image`):

| Image | RTMR1 (truncated) | RTMR2 (truncated) | `dstack.rootfs_hash` (truncated) |
|-------|-------------------|-------------------|----------------------------------|
| dstack-0.6.3 | `549dd5172adaa95c...` | `1fc033f6517d587d...` | `22a7b7dac173d974...` |
| dstack-0.6.4 | `0d390cdff163d981...` | `df939336955fec7a...` | `4910dee53b84eed0...` |
| dstack-0.6.7 | `21d36d7a20650574...` | `d234c5ee806a40c0...` | `0ab2ac413cf506ef...` |

The values come from the published `os_image_hash` of each release. The
`vm_config` of each captured session (0.6.3: session `1b1391ca...`, 0.6.4:
session `2fe1110a...`, 0.6.7: live session `da2e780c...` of 2026-12-09)
carries `tdx_measurement.checksum_file`, whose SHA-256 is the
`os_image_hash` of the release, and `tdx_measurement.measurement`, whose
SHA-256 is the `measurement.tdx.cbor` line of that checksum file. Its
`image` map gives the kernel command line, `kernel_authenticode` and
`initrd_sha384`. From these, `dstack-mr` (`dstack/dstack-mr/src/tdx.rs`, dstack `247c3add`; the
same at `cff41d01`) computes RTMR1 as the kernel authenticode and four
fixed boot events, and RTMR2 as the UTF-16 command line with
`" initrd=initrd"` and the initrd digest. The results are the RTMR1 and
RTMR2 of the captured quotes. For 0.6.3 and 0.6.4, `image-hashes.txt` does
not list the rootfs hash; it reaches RTMR2 through this chain.

The `mkosi-os-v0.6.7` release publishes no `image-hashes.txt`. Its
`dstack-0.6.7.tar.gz` asset holds the checksum file `sha256sum.txt`, whose
SHA-256 is the `os_image_hash` in the release notes, and the
`measurement.tdx.cbor` that it lists. dstack-0.6.7 sets
`kernel_header_normalized`, so `kernel_authenticode` is the Authenticode
SHA-384 of `bzImage` itself. The Authenticode SHA-384 of `bzImage` and the
SHA-384 of `initramfs.cpio.gz` of the asset are equal to the values in
`measurement.tdx.cbor`.

`TestDstack06ImagesFromRelease` repeats the computation from the command
line, kernel and initrd values, and `TestDstack06Quotes` checks the quote
of each session. The images do not depend on the CPU, memory or GPU
parameters; RTMR0 does, and has no allowlist here.

This MRTD is not in the shared `dstackMRTDAllow` list. It is the MRTD of a
non-GPU `dstack-*` image, and only the Phala Cloud session audit of the Phala
model CVM accepts it (`modelCVMMeasurementPolicy` in
`internal/provider/phalacloud/session_audit.go`).

For dstack-nvidia-0.5.12, RTMR1 and RTMR2 are not allowed until they are
computed with `mk-image-mr` from meta-dstack on the release files: no
published value exists for the nvidia image.

For dstack-nvidia-0.5.15, MRTD (`e107136c99ae1745...`), RTMR1
(`786417fa26b5d90d...`), and RTMR2 (`41800152afda6823...`) were reproduced
with `dstack-mr measure` from `Dstack-TEE/dstack` `v0.5.15` on the published
`dstack-nvidia-0.5.15.tar.gz` asset (`sha256:6dceb97c57cb2a87...`,
`metadata.json` `is_dev: false`, `ovmf_variant: pre202505`) using the NEAR AI
deployment parameters (`--cpu 64 --memory 2199023255552 --qemu-version 9.2.1
--pci-hole64-size 1125899906842624 --num-gpus 8 --num-nvswitches 4
--hotplug-off true`). Its MRTD is in the shared `dstackMRTDAllow` list
(`DstackBaseMeasurementPolicy`) because reproduced non-dev `dstack-nvidia-*`
releases from `Dstack-TEE/meta-dstack` apply to every dstack GPU provider,
not only NEAR. Non-GPU `dstack-*` gateway MRTDs stay in
`DstackGatewayMeasurementPolicy` so GPU model CVMs do not accept gateway-only
firmware images.

The five December Venice model samples specify the same parameters. The
release archive has SHA-256
`6dceb97c57cb2a875bc19293ab0264f01b7c98c287ab2018714a08f3bf2b7dcd`.
The image digest is
`3bb7d262416f47db06855d7b7cf7d380538747206014b3c0adcddfef9b7c4ef2`.
The Venice check used [dstack-mr at v0.5.15](https://github.com/Dstack-TEE/dstack/blob/95f2351ad6cb9419569c7f59ffac02b7e6d2cbc5/dstack-mr/src/machine.rs)
with a local entry point that ran the MRTD, RTMR1 and RTMR2 calculations
from `measure_with_logs`. It omitted the independent ACPI calculation for
RTMR0 because `dstack-acpi-tables` was unavailable. All three results match
the quoted values. Venice includes the two boot values in the model policy.
This check does not approve the hardware configuration. Teep compares each
register separately. A match does not identify a unique release.

### RTMR0 — Hardware Configuration

RTMR0 measures the virtual hardware configuration: vCPU count, memory size,
GPU count, PCI hole size, NVSwitch count, hotplug capability, and QEMU version.

**This register varies per deployment class.** A provider running models on
different hardware configurations will produce different RTMR0 values.

**Compute with known hardware params:**

```sh
dstack-mr measure --cpu N --memory SIZE --num-gpus G
```

Requires knowing the exact hardware configuration, which providers should
publish per deployment class.

**If hardware params are unknown:** Pin observed values using
`teep verify --update-config`. The pinned values will detect unexpected
changes but cannot be independently verified without hardware specs.

### RTMR1 — Kernel and Boot Loader

RTMR1 measures the Linux kernel binary loaded during boot. It is deterministic
for a given dstack image build.

**Compute from source:**

```sh
dstack-mr measure  # from github.com/Dstack-TEE/dstack
```

Multiple values may exist across a provider's fleet if different dstack image
versions are deployed simultaneously (e.g., during rolling updates).

### RTMR2 — Root Filesystem and Command Line

RTMR2 measures the kernel command line, initrd, and root filesystem state.
Like RTMR0, it varies per deployment class.

**Compute from source:**

```sh
dstack-mr measure  # from github.com/Dstack-TEE/dstack
```

**If deployment config is unknown:** Pin observed values using
`teep verify --update-config`.

### sek8s (Chutes) — MRTD and RTMR0-2

Chutes runs sek8s, not dstack, so the dstack procedures above do not apply.
The sek8s repository publishes no measurement hashes. Chutes serves its
golden values in an unsigned feed (`api.chutes.ai/servers/tee/measurements`).
NEAR mirrors that feed through reviewed pull requests in
`github.com/nearai/cloud-api`, file
`crates/services/src/attestation/chutes_golden_measurements.json`. teep's
values are from commit `8e708a64bd097905720760da40ecaf0b556be3eb` ("NEAR
mirror" below).

**Procedure:**

1. Fetch the file at a fixed commit of `nearai/cloud-api`.
2. For each accepted sek8s release, take its `mrtd`, `rtmr1` and `rtmr2`, and
   the `rtmr0` of every hardware row.
3. Add the values to `internal/provider/chutes/policy.go` with the release,
   the hardware row name, and the commit and file path in the comment.
4. Check them against a live capture (`teep verify chutes --capture`): the
   MRTD and RTMR values of the instance teep selects must be in the lists.

teep enforces only the Chutes MRTD and MRSEAM. The RTMR0-2 checks
(`tee_hardware_config`, `tee_boot_config`) are allowed to fail by default
(`ChutesDefaultAllowFail`), so a Chutes instance with an unlisted RTMR value
is served. The values rest on Chutes' unsigned feed and NEAR's review of it,
not on a reproducible build.

**Allowed values (sek8s):**

| Register | Value (truncated) | sek8s release | Source |
|----------|-------------------|---------------|--------|
| MRTD | `ddc6efcdd2309e10...` | 1.3.0 | NEAR mirror; also in the Chutes captures of 2026-05 and 2026-06 |
| MRTD | `261ce538b435e2d0...` | 1.3.1, 1.4.0, 1.4.1 | NEAR mirror |
| RTMR1 | `f858ed2aecba4ecd...` | 1.3.0 | NEAR mirror; also in the Chutes captures |
| RTMR1 | `d3a862ff47357f37...` | 1.4.0, 1.4.1 | NEAR mirror |
| RTMR2 | `7719f4fde518994a...` | 1.3.0 | NEAR mirror; also in the Chutes captures |
| RTMR2 | `8feee49b83c0f912...` | 1.4.0 | NEAR mirror |
| RTMR2 | `da23f73e0fddeb81...` | 1.4.1 | NEAR mirror |
| RTMR0 | 6 hardware rows | 1.3.0 | NEAR mirror; `2864b11878e81290...` (8xh200) is also in the Chutes captures |
| RTMR0 | 11 hardware rows | 1.4.0, 1.4.1 | NEAR mirror |

The comments in `internal/provider/chutes/policy.go` list each RTMR0 row
with its release and hardware row name.

### RTMR3 — Runtime Events

RTMR3 is computed by the dstack runtime from the compose hash, instance ID,
key provider identity, and other runtime events. Teep already verifies RTMR3
by replaying the event log (`event_log_integrity` factor). No manual pinning
is needed.

## Security Considerations

### Observed values are not proofs

Bootstrapping allowlists from observed values (`--update-config`) detects
measurement drift but does not constitute proof that the observed values are
correct. An attacker who controls the environment during initial observation
could cause teep to pin malicious values.

For maximum assurance:
1. Observe values from multiple independent vantage points
2. Cross-check MRSEAM against Intel's published release notes
3. Reproduce MRTD and RTMR1 from source using `dstack-mr measure`
4. Require providers to publish authenticated measurement manifests

### Rolling updates

When a provider updates their dstack image, firmware, or kernel version, the
corresponding measurement values change. During a rolling update, both old and
new values may appear in attestation responses.

Recommended approach:
1. Before the update, add the new expected values to your allowlists
2. After the rollout completes, remove the old values
3. If unexpected values appear and are not covered by an `allow_fail` rule,
   the allowlist enforcement will block requests; mismatches that are
   explicitly listed in `allow_fail` will be treated as warnings
   instead of hard failures.

### Fail-closed enforcement

By default, when a measurement value is not in the allowlist, the
corresponding verification factor fails and the proxy blocks the request.
This is the intended behavior for production deployments.

If all values in the fleet are unknown, you can temporarily configure
`allow_fail` for the relevant measurement checks to observe real-world
values, pin and cross-check them, and then remove those `allow_fail` entries
to switch back to strict enforcement.

## Tinfoil Providers (SEV-SNP)

Tinfoil providers (`tinfoil_v3_cloud` and `tinfoil_v3_direct`) run on AMD
SEV-SNP, not Intel TDX. The measurement model is different:

| Register | Measures |
|----------|----------|
| MEASUREMENT (48 bytes) | Launch digest of the guest firmware + kernel + initrd |
| GUEST_POLICY (8 bytes) | Guest platform policy (debug, migration, SMT, etc.) |
| TCB SVN (16 bytes) | Platform TCB version (bootloader, TEE, SNP, microcode) |

### Code Measurement Verification

Tinfoil uses Sigstore DSSE bundles to publish expected code measurements.
Teep verifies these automatically via the `sigstore_code_verified` factor:

1. Resolve the model's Sigstore repo (e.g. `tinfoilsh/confidential-llama3-3-70b`)
2. Fetch the latest release tag and `tinfoil.hash` artifact
3. Fetch the GitHub attestation for that digest
4. Verify the DSSE bundle signature and extract the code measurement
5. Compare against the live enclave's SEV-SNP MEASUREMENT register

If the Sigstore-published hash does not match the running enclave,
`tee_measurement` and `sigstore_code_verified` both fail.

Teep needs no allowlist to perform this comparison, but the Sigstore chain is
not a substitute for one. Steps 1-3 run against `github-proxy.tinfoil.sh`, so
the provider chooses which release teep compares against. Signature
verification uses Sigstore's own trust root and cannot be forged, and the
Fulcio identity check accepts any tag of the correct repo by design — so a
provider can direct teep at any release it ever published, including an old
one, and every supply chain factor passes because the enclave genuinely runs
the code teep was pointed at. Teep performs no floor, pin, or
newer-than-last-seen check.

Set `gateway_mrtd_allow` (or `mrtd_allow` for a direct provider) to pin the
launch measurements you accept. The pin is checked before the signed
reference, so a matching Sigstore predicate cannot satisfy it. Expect to
update the value whenever Tinfoil ships a new release.

### MR_SEAM Equivalent

SEV-SNP does not have an MR_SEAM register. The platform TCB version
(bootloader, TEE, SNP, and microcode SVN components) serves a similar role
and is verified by the `tee_tcb_current` factor against hardcoded minimums.

### Per-Provider Configuration

Teep ships no per-provider measurement policy for Tinfoil: the verification
factors use Sigstore for code measurements and hardcoded TCB minimums for
platform version checks. Configure `gateway_mrtd_allow` if you want the
release teep accepts pinned rather than provider-selected, as described under
Code Measurement Verification above.

## Related Documentation

- `docs/attestation_gaps/dstack_integrity.md` — analysis of the dstack
  measurement trust chain and the in-band discovery gap
- `teep help measurements` — CLI quick reference
- `teep help verify` — documentation for `--update-config` and `--config-out`
- `teep.toml.example` — example configuration file
