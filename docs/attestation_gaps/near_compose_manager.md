# NEAR Compose-Manager Deployments Run Code That No Digest Names

NEAR starts the inference proxy and the model server of each model machine
after boot, and records each start in a log that the machine's attestation
binds. Most recorded logs name a deployment whose image the machine built
itself, so no digest names the software that ran there. Where every image
is pinned, a deployment file can still run other code through a command, a
volume or the Docker socket, and GitHub serves a fork's file under NEAR's
repository path. teep reports the first case as a failed factor, records the
others here, and does not block the model.

## The Problem

The attacker is NEAR, or a party that controls what NEAR deploys to a model
machine. After boot, the machine starts the software that decrypts and
answers prompts from deployment files, and some of those files build that
software on the machine instead of naming a published image. A user who does
every check available today can confirm which deployment files a machine ran,
but not which software a build produced.

## Impact

- **Who:** NEAR, or a party that controls a NEAR deployment file or the
  source that a build in it reads.
- **What they do:** deploys a file that builds its server image on the model
  machine, or names an image by a tag that can move.
- **What they get:** software that no published digest names, running in
  the machine that decrypts the prompts.
- **What stops it today:** the bound log names the deployment file and its
  hash, and GitHub serves the file, so a reader can see that it builds an
  image. The log does not record the image that the build produced.

The log keeps entries for seven days unless they anchor a deployed record, so
a machine can report an old deployment of this kind long after it stopped.

---

## Technical Background

The compose that the model CVM's MRConfigID binds runs compose-manager. It
deploys files of `nearai/cvm-compose-files` at a commit, records each
`compose_up` and `compose_stage` with the file's `file_sha256`, and serves the
log with a second TDX quote whose REPORTDATA is
`sha256(canonical actions) ‖ client nonce`. See
[compose-manager attestation](../providers/near/near_attestation.md#compose-manager-attestation).

## Detailed Gap Analysis

Over 14 recorded logs (GLM-5.3, Qwen3.8 and DeepSeek-V4.1 instances captured
13 to 22 November 2026, with actions back to 5 September) and their 203
distinct deployments, 166 deployments and 5 logs passed the rule of
`compose_manager_actions` as first written, before it refused file names
with path elements other than plain names, files of more than one YAML
document, and logs of more than 128 files. It refuses 34 files that build an image in the CVM
and 3 that pin an image by tag, so 9 of the 14 logs fail. Of the two instances
of the 2026-11-21 DeepSeek-V4.1-Flash-1017 response in
`internal/attestation/testdata`, `fccd496a` passes and `7bb9af0a` still
reports a 5 September GLM deployment whose file uses `build`.

### The rule does not read commands, volumes or privileges

`compose_manager_actions` reads `image`, `build`, `extends` and `include` of
each service. It does not read `command`, `entrypoint`, `volumes`,
`privileged`, a `docker.sock` mount, or the repository of an image. In the
22 compose files that the two instances of the test fixture name:

- `rotate-token` in `prod/rotate-compose-manager-token.yaml` at `eb5fd4bc`,
  which both instances report and the rule accepts, and `sage-pull` in
  `prod/sage-pull.yaml` at `cd948600` mount `/var/run/docker.sock`. A
  container with the Docker socket can start any image in the CVM.
- The inference proxy services (`proxy-*`) of 19 files set `privileged: true`.
- `qwen38-lora-adapter-downloader` in `prod/pack-small-models.yaml` fetches
  LoRA adapter files at start and checks their SHA-256 values in its
  command, which the rule does not read.

So a pinned image does not name all the code that a deployment runs.

### GitHub serves a fork's commit under the repository path

raw.githubusercontent.com serves a commit of a fork of
`nearai/cvm-compose-files` under the path of the repository. A pass shows
that the commit is in the repository's fork network, not that it is on a
branch of the repository or that NEAR published it.

On 3 December 2026, commit `b8316e6a718d3159c4827f3f4aa5351fdb52965c` of the
fork `morezash/Spoon-Knife` adds `moreza.txt`. The GitHub compare API shows
that the commit is on no branch of `octocat/Spoon-Knife`, and
`https://raw.githubusercontent.com/octocat/Spoon-Knife/main/moreza.txt`
returns HTTP 404. An unauthenticated GET of
`https://raw.githubusercontent.com/octocat/Spoon-Knife/b8316e6a718d3159c4827f3f4aa5351fdb52965c/moreza.txt`
returns HTTP 200 with the file.

### Equal measurements do not prove one TD

`compose_manager_quote` requires the compose-manager quote to have every TD
measurement of the instance quote, RTMR3 included. RTMR3 carries the
instance-id event, so the quote of an instance with a different instance id
fails. dstack derives the instance id from a seed that the host supplies, so
a host can start two TDs with the same measurements. Equal values show the
same measurements, not that one TD produced both quotes.

### teep checks the log only when it verifies the instance

teep checks the log once, when it verifies the instance. An authorization
has no expiry, so a deployment after that check is not seen until teep
verifies the instance again.

## Remediation

- **NEAR:** pin every service image of a deployment file by digest.
- **NEAR:** publish deployment files only from branches of
  `nearai/cvm-compose-files`, and do not mount `docker.sock` in a deployed
  service.
- **teep:** check that a commit is on a branch of the repository, and read
  the service keys above, before enforcing `compose_manager_actions` for
  both NEAR providers when live fleet data shows that every instance passes
  it.

## References

- [Compose-manager attestation in teep](../providers/near/near_attestation.md#compose-manager-attestation)
- [The rule in teep](../../internal/attestation/compose_manager.go)
- [nearai/cvm-compose-files](https://github.com/nearai/cvm-compose-files)

## Teep Status

`compose_manager_actions` is evaluated and reported for `neardirect` and
`nearcloud`, and is in the default `allow_fail` list of both. A configured
`allow_fail` list without it enforces it. `compose_manager_quote` and
`compose_manager_tcb` are enforced.
