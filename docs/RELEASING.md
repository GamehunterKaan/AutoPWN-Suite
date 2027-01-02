# Release procedure and verification

## Maintainer procedure

1. Review source, dependencies and known advisories. Update the runtime version
   in `autopwn_suite/__init__.py` and package version in `pyproject.toml` consistently.
   Give every release a unique `vMAJOR.MINOR.PATCH` tag (optional prerelease).
   A prerelease tag such as `v2.8.0-rc.1` needs that text (`2.8.0-rc.1`) as the version
   in both files, and its PyPI files are named with the PEP 440 form (`2.8.0rc1`),
   which `publish-pypi.yml` works out itself. Use only `-alpha.N`, `-beta.N` or `-rc.N`
   suffixes: a suffix PEP 440 cannot express fails the PyPI build while the
   container release still goes ahead.
2. Run `python scripts/collect_changelog.py VERSION YYYY-MM-DD`. It moves the notes in
   `changelog.d/` and any `Unreleased` section into a `## [VERSION] - YYYY-MM-DD` changelog
   entry with `### Functional changes` and `### Security changes`; review the text. It also regenerates the README's
   Thanks section from GitHub's contributor list, for which the GitHub CLI (`gh`) has to be signed in, and refreshes the
   container image's pins in the `Dockerfile`. With no
   notes to move, as after a release candidate without further changes, write the entry by hand and run
   `python scripts/update_contributors.py` and `python scripts/update_base_image.py`.
   `container-image.yml` builds and scans the image in the release pull request. Alpine deletes replaced package versions, so
   publish the release soon after; if `publish-docker.yml` fails because one is gone, that release needs a new patch version.
   Describe security impact and link applicable advisories; do not publish uncoordinated
   exploit details.
   If no security changes were made, say so explicitly rather than inventing one.
3. Merge only after the required tests, Security policy, CodeQL checks and
   non-author human approval pass. Protect administrators too; never bypass the
   independent human review. Resolve SCA/SAST violations under
   [Security testing](SECURITY_TESTING.md) and review native dependency license
   obligations. Update [SUPPORT.md](../SUPPORT.md), the
   [threat model](THREAT_MODEL.md) and advisories for relevant changes.
4. Check that the macOS jobs of `install-smoke.yml` passed on the `main` commit to release,
   because pull requests do not run them. `retry-missing-runners.yml` reruns the ones that got no runner
   when the run ends, up to 40 attempts within a day; after that, re-run them by hand.
   Create the version tag at reviewed history on `main` and publish the GitHub
   release with its descriptive changelog. Tick **Set as a pre-release** for a version with a `-alpha`, `-beta` or `-rc`
   suffix, and only for those: GitHub's latest release is what the updater offers to everyone. Both release workflows
   stop in their first job when the box and the version disagree; correct the box and re-run the failed jobs. The publishing workflow archives the
   exact tagged source, builds the multi-platform image and the standalone
   binaries, and signs/verifies the image digest, the release manifest and the
   binary checksums using GitHub OIDC and Cosign. A second workflow publishes the
   same commit to PyPI.
   While `STABLE_RELEASES_SIGNED` is off, a stable release's Windows binary is published without an Authenticode
   signature and there is nothing to approve in SignPath. Once it is on,
   approve the Windows binary's signing request in SignPath when the run submits it: the `authenticode` job
   waits up to an hour, and nothing is pushed to Docker Hub or uploaded to the release before it succeeds. If
   it times out, re-run the failed jobs, which submits a new request.
5. Check every publishing/signing/upload step succeeds. Download the uploaded
   artifacts and independently verify signatures/hashes with the procedure below
   before claiming signed distribution. A configured workflow alone is not proof
   that an existing release is signed. Confirm the new version appears on PyPI.

One-time SignPath setup: the SignPath Foundation organization holds the project `AutoPWN-Suite` with the
repository URL, GitHub.com linked as its trusted build system, the artifact configuration `initial` (a single
PE file), the policies `release-signing` (the SignPath Foundation certificate in SignPath's HSM, approval
required, trusted build system and origin verification required) and `test-signing` (a test certificate), and the
CI user `CI builds`, which may submit to both. Its API token is stored only as the `SIGNPATH_API_TOKEN` secret of
the GitHub environment `signpath`; restrict that environment's deployment rules to `v*` tags and `main`, as for
`aur`. Everyone with access to the SignPath organization or the repository uses multi-factor authentication.

One-time PyPI setup (the project `autopwn-suite` already exists and is owned by the
maintainer account): add a trusted publisher on pypi.org with owner
`GamehunterKaan`, repository `AutoPWN-Suite`, workflow `publish-pypi.yml` and
environment `pypi`. No PyPI token or password is stored anywhere; never add one.
The publish job runs in that GitHub environment, whose deployment link is the version
page of the release (`https://pypi.org/project/autopwn-suite/VERSION/`, without the
tag's `v`). The environment's deployment rules admit only tags that match `v*`, so
only a run of the release event, whose ref is the tag, can publish: a run dispatched
from `main` runs the gates and the build and is then refused at the publish job.
Adding a `main` rule to the environment would change that, which is a repository
setting for the maintainer to decide; nothing here relies on it. The earlier jobs are
the gate. A required reviewer would add a manual approval before the immutable
upload, which is also the maintainer's decision.
Keep at least two project owners (see [continuity](CONTINUITY.md)).

Read-only jobs validate/archive the release and run source security checks, then
build each architecture without publication secrets. Syft generates a CycloneDX
SBOM from each actual image archive; OSV checks installed Alpine/Python dependencies
and Python licenses before registry publication, and a known vulnerability in either stops the release. A separate push job, which waits for
the image builds, the dynamic analysis and the standalone binaries, has no
write permission, reads only which release is the latest, and holds only the Docker Hub credentials it needs. Signing
gets `contents:read`, `id-token:write` and registry signature-push access. Upload
alone gets `contents:write` and no OIDC or Docker credentials. Workflow defaults
remain read-only. Third-party actions/tools are pinned. These checks apply to
historical rebuilds too; an old tag does not waive current security policy.

The standalone binaries (linux-amd64, linux-arm64, windows-amd64, macos-arm64)
are built by the reusable `build-binary.yml` from the exact source archive that release
validation produced (the same handoff the image build uses; pull requests run it
too, because `install-smoke.yml` archives the commit with `git archive` and passes that archive on, so the
extraction runs before a release; the macOS build and install tests run on a push to `main`, not on pull requests,
because GitHub often has no free macOS runner). `scripts/build_binary.py` builds each one with the
CPython that `packaging/build-python.json` pins by SHA-256, the hash-pinned `requirements-locked.txt` and
`packaging/requirements-build.txt`, `PYTHONHASHSEED=1` and the release commit time as `SOURCE_DATE_EPOCH`,
**twice**, and the job fails unless both builds are byte-identical. Each binary is smoke-tested on the runner that
built it (`scripts/smoke_install.py`: version check, then the dashboard serves its
sign-in page), and `scripts/binary_sbom.py` writes a CycloneDX SBOM of that
platform's bundled Python packages, PyInstaller and the interpreter. Because the inputs are pinned and no
library of the runner is bundled, anyone can rebuild a binary and compare its SHA-256 with `SHA256SUMS`
([how](BUILDING.md#rebuilding-a-standalone-binary)); the signed Windows binary is compared with
`scripts/authenticode.py` instead. The macOS binary is not notarized.

SignPath has not imported the production certificate yet. Until it has, `STABLE_RELEASES_SIGNED` is `false` in the
`authenticode` job and in `scripts/release_assets.py`: for a stable version the job hands the double-built,
smoke-tested binary on without a signature, and the release notes say so. A prerelease is still signed with the test
certificate. When the `release-signing` policy shows a valid certificate, set both to true in one pull request (a test
compares them) and update the documents that say stable releases are not signed. The decision depends only on the
version and that switch: a signing request that fails stops the release and never publishes an unsigned binary.

With the switch on, the `authenticode` job signs the Windows binary with Authenticode before anything is pushed or
published. It
uploads the double-built exe as an artifact of the run and submits it to SignPath (organization
`a4fc2ecf-2c42-43a9-9b75-fadff88b5a9b`, project `AutoPWN-Suite`, artifact configuration `initial`): a stable
version goes to the `release-signing` policy and the SignPath Foundation certificate, a prerelease to the
`test-signing` policy and its test certificate, which Windows does not trust. For `release-signing`, SignPath
checks that the artifact comes from a GitHub-hosted run of this repository and waits until an approver approves
the request; the job waits up to an hour. The job then requires, for a stable release, a valid signature
whose signer is SignPath Foundation, checks with `scripts/authenticode.py` that the signed file is the
double-built binary plus a signature and nothing else, smoke-tests the signed file and reports its SHA-256. The
`sign` job publishes that file in place of the unsigned one and checks its hash before it writes `SHA256SUMS` and
the manifest. The `authenticode` job holds only `SIGNPATH_API_TOKEN`, a secret of the `signpath` environment, and
`contents: read` and `actions: read`. The Sigstore signing job is the only job in
`publish-docker.yml` that holds `id-token:write`; keep signing there so the
certificate identity stays the `publish-docker.yml` workflow.

Right after `cosign sign`, the same step checks the image signature with `cosign verify`
against the workflow identity, the GitHub Actions issuer and the pushed digest. Docker Hub
can list a just-pushed signature (cosign v3 stores it as an OCI referrer) a moment late, and
cosign then falls back to the legacy `.sig` tag and fails with "no signatures found" (exit
code 10); the v2.7.0 release run hit this once, and re-running its failed jobs recovered it.
The step therefore asks again, up to seven times over about two minutes, and fails only if
no attempt verifies. Only `cosign verify` is retried: `cosign sign` runs once, because
every run attaches another bundle, and the identity, issuer and digest never change. The
backfill workflow does the same. The v2.8.0 release was the first real run of this retry, and its
run succeeded.

`publish-pypi.yml` runs on the same release event. It validates the tag with the
same `release_assets.py` checks, calls the same security and dynamic-analysis
workflows, extracts the validated source archive and builds the wheel and source
distribution from it twice with hash-pinned tools
(`packaging/requirements-publish.txt`, backend `poetry-core==2.5.0`) and requires
identical bytes, installs the wheel in a clean environment and starts it, and only
then lets the final job publish through PyPI trusted publishing. PyPI uploads are
immutable, so nothing is published unless every earlier job succeeded. The action
also uploads PEP 740 attestations binding each file to this repository and
workflow. This workflow does not touch GitHub release assets or notes.

If the upload stops after one of the two files (PyPI keeps what it received and
cannot replace it), re-run only the failed jobs of the release run:

```sh
gh run rerun RUN_ID --failed
```

The re-run keeps the tag ref that the `pypi` environment admits and publishes the
`pypi-dist` artifact of the first attempt. Every attempt after the first uploads with
`skip-existing`, so a file already on PyPI is left alone and only the missing one is
added; the first attempt of the release run never skips. A run dispatched from `main`
is not a recovery path, because the environment refuses its publish job (see the
setup above). A skipped file is not compared with the new build, so afterwards check
that the hashes on the PyPI release page equal those of the run's `pypi-dist` artifact.

The build/publish workflow validates tag syntax, source package version and
ancestry in `origin/main`. It refuses existing uploaded assets and never silently
overwrites them. Resolve partial uploads manually after inspecting the failed
run. Only GitHub's latest stable release updates the image's `latest` and `X.Y` aliases. The `push` job asks GitHub for it
right before it sets them, so re-running an older release after a newer one is out does not move them back.

The macOS binary needs a macOS runner, which GitHub often lacks; nothing is pushed to Docker Hub or uploaded to the
release until it is built. `retry-missing-runners.yml` reruns the newest release's run each time it ends with jobs that
never got a runner, up to 40 attempts within a day; nobody has to press anything. When GitHub's hourly request limit is
used up, the retry run waits for the reset, up to an hour, and its log says until when. It leaves a run with a real
failure, and an older release, alone.

Re-running the failed jobs of a `publish-docker.yml` release run (`gh run rerun RUN_ID --failed`)
is safe too: the image digest comes from the `push` job of the first attempt, so nothing is
rebuilt or pushed again, and the signature that an earlier attempt already attached stays on
the digest as a second valid bundle with the same identity and commit. Nothing needs cleaning up.

### Arch Linux AUR package

After PyPI publishing succeeds for a stable release (no `-alpha`, `-beta` or `-rc`
suffix), `publish-pypi.yml` calls `publish-aur.yml`. It fills
`packaging/aur/PKGBUILD` with the version and the sdist sha256 that PyPI reports,
builds the package with `makepkg` in an `archlinux` container (which checks the
downloaded sdist against that digest), installs it and runs
`scripts/smoke_install.py`. Only then does the `push` job in the `aur` environment
commit `PKGBUILD` and `.SRCINFO` to
[`python-autopwn-suite`](https://aur.archlinux.org/packages/python-autopwn-suite). A
version that is already there is left alone, so a re-run changes nothing, and a version older than the one in the AUR
is refused. To catch
the package up to an existing release, or to retry, run the workflow from `main`:

```sh
gh workflow run publish-aur.yml --ref main -f version=2.10.0
```

Change the package in `packaging/aur/PKGBUILD` through a pull request; pull requests do
not build it, so after merging run the workflow above for the current release, which
builds the change before pushing it. A commit pushed only to the AUR is overwritten by
the next release. The build container `archlinux:base-devel` is pinned by digest in the
workflow; refresh it in a pull request with
`docker buildx imagetools inspect archlinux:base-devel` when the build starts failing
on old packages.

One-time AUR setup: create an SSH key used only for this
(`ssh-keygen -t ed25519 -f aur_autopwn -C autopwn-suite-ci`), add the public key to the
maintainer's AUR account, create the GitHub environment `aur` with deployment rules for
`v*` tags and the `main` branch, and store the private key in it as
`AUR_SSH_PRIVATE_KEY`. Delete the local private key afterwards.

## Authenticity backfill for an existing release

Use **Backfill release signatures**, dispatched from main, when adding signatures
to an already published release that has no uploaded assets (v2.6.0 was signed
this way):

```sh
gh workflow run backfill-release-signatures.yml --ref main -f tag=vVERSION \
  -f image-digest=sha256:ORIGINAL_IMAGE_INDEX_DIGEST
```

Record the expected original index digest independently before dispatch; the
verified original v2.6.0 digest was
`sha256:7a241cc52d8afda6c63e5a67cceda69cee691e4570aaf674f5dae5c05c8748bb`. A tag
that has moved to a different digest is rejected rather than silently signed.

Only tags from v2.7.0 on can be dispatched, here and for `publish-docker.yml` or
`publish-pypi.yml` run by hand. Those workflows run the policy scripts from `main`
against the tag's own source, and the policy scans `packaging/requirements-build.txt`,
`packaging/requirements-publish.txt` and `.security/requirements-bandit.txt` there,
which v2.6.1 and older do not have. A dispatch for such a tag stops before anything is
signed or published. A tag before v2.6.0 fails release validation (its version files or
its changelog section do not meet it). v2.6.0 and v2.6.1 pass validation and have
uploaded assets, so they are refused in the validate job of `publish-docker.yml` and of
the backfill; only `publish-pypi.yml`, which does not look at release assets, carries on
to the source security job, where the error names the missing file. Those releases keep
the layouts they were published with.

The releases v2.7.0 to v2.13.1 have uploaded assets, so the backfill refuses them in its validate
job too. Their images also have no source-revision and version labels, so they could not be
backfilled without the assets either: `backfill_record` would refuse them with
`Existing image does not match the tagged source and platform digest`. `publish-docker.yml` sets
both labels on the images of later releases.

This path does **not rebuild or replace application source or Docker images** and
does not change version/latest image tags. It snapshots the existing official
image index and both platform digests, checks their source-revision/version
labels against the reviewed Git tag, and reads image contents without executing
them. Source SCA/SAST checks must still pass. Syft SBOMs and complete current
image SCA/policy reports accompany the signature backfill. Scanner errors or
incomplete reports stop it; completed reports with findings remain visible and
are included in signed hashes rather than suppressed.

The signed manifest explicitly records `purpose: authenticity_backfill`,
`rebuilt: false` and `security_clearance: false`, plus the original platform
digests and findings. Signing establishes the identity/integrity of existing
bytes; it does not declare dependencies safe or findings fixed. Remediate
applicable findings before a new software release or rebuild under
[Security testing](SECURITY_TESTING.md). Adding backfill metadata does not turn
those findings into VEX not-affected declarations.

This is a separately reviewed metadata-only operation. It can run only from
protected main and requires an existing non-draft release without uploaded
assets. It archives the exact original tagged source, uses descriptive trusted
changelog notes, signs the unchanged original image digest and manifest through
GitHub OIDC, and uploads verified assets. It never publishes a new software tag.

## Published artifact format

Releases from v2.7.0 publish **twelve attached files**:

| File | Contents |
| --- | --- |
| `autopwn-suite-vVERSION.tar.gz` | Exact tagged source without `images/` (`export-ignore` in `.gitattributes`), archived by `git archive` under a versioned directory. |
| `autopwn-suite-vVERSION.zip` | The same tagged source in ZIP format. |
| `autopwn-suite-vVERSION-linux-amd64`, `-linux-arm64`, `-windows-amd64.exe`, `-macos-arm64` | Standalone single-file binaries. Release downloads carry no executable bit: `chmod +x` on Linux and macOS. |
| `SHA256SUMS` | `sha256sum -c` file for the four binaries. |
| `SHA256SUMS.sigstore.json` | Cosign bundle signing `SHA256SUMS`. |
| `autopwn-suite-vVERSION-security.zip` | Release notes, both platform image SBOMs, one SBOM per binary, VEX index/declarations and any backfill reports. |
| `release-manifest.json` | Release/source identity, hashes of every downloadable file above, hashes of every supporting ZIP member, and exact Docker image digest. |
| `release-manifest.sigstore.json` | Cosign certificate/signature and transparency-log verification bundle for the manifest. |
| `autopwn-suite-vVERSION.intoto.jsonl` | Signed SLSA v1 provenance (in-toto attestation bundle) whose subject is `release-manifest.json`. |

The release before this layout (v2.6.1) published five files without binaries.

The security ZIP preserves the original report filenames and bytes at its root:
`release-notes.md`, per-platform `-linux-amd64.cdx.json` / `-linux-arm64.cdx.json`
image CycloneDX SBOMs, the per-binary `-binary-TARGET.cdx.json` SBOMs, and a
versioned `-vex-index.json` plus any listed OpenVEX files. The image SBOMs include
native and Python dependencies. A binary SBOM lists the Python packages from the
hash-pinned runtime requirements that were installed on the build platform, the
PyInstaller version and the CPython version; it is generated from that build
environment, not by scanning the executable, and does not enumerate native
libraries that PyInstaller copies from the runner. The VEX index can be empty
when no non-exploitability determination has been made. Authenticity backfills
also include the original `-image-index.json` and per-architecture `-sca.json`,
`-policy.json` and `-backfill.json` records. Findings stay available inside this
archive, with the same assessment times and limitations.

The manifest's `assets` array hashes the downloadable source archives, binaries,
`SHA256SUMS` and the security ZIP. Its
`supporting_archive` object identifies the security ZIP by `name` and lists each
member's `name` and `sha256` in `files`. The ZIP uses fixed timestamps and member
ordering; its completed contents are verified before separate staging copies
are removed. Release notes are read from the ZIP for the GitHub release body.
The notes are the version's changelog section followed by a generated
`### Contributors` section (skipped when the changelog section has its own): the
pull requests merged into `main` since the previous non-pre-release tag, by the
owner of each head branch (Dependabot for its branches), with their titles made
inert Markdown, the first-time contributors, and the compare link. It is read from
the merge commits' messages, so it needs no network access.
The container's exact `sha256:` digest also has a Cosign registry signature.

The self-updater is a second consumer of that manifest. `--apply-update` downloads
`release-manifest.json` and `release-manifest.sigstore.json` for the release tag, verifies the bundle against
`.github/workflows/publish-docker.yml` as the certificate identity, and then requires the manifest's `source_commit`
to equal the commit the tag points at. A moved tag, a manifest for another release, an absent or unverifiable
bundle, and a malformed manifest are all refusals that leave the checkout untouched. Renaming the release workflow
or signing the manifest from another ref therefore changes the identity the updater accepts, and
`RELEASE_SIGNING_WORKFLOW` in `autopwn_suite/update_checker.py` has to move in the same change.

Existing releases, including the already signed v2.6.0 release and v2.6.1, retain their
previous layouts. This change does not replace their assets or
invalidate their existing signatures. Both layouts use the same top-level
manifest hash verification below; only bundled layouts add `supporting_archive`.

The manifest and bundle form the signature envelope; they cannot include their
own hashes recursively. Prefer these attached project archives when verifying
downloaded bytes. GitHub's automatically generated Source code ZIP/tar links may
have different archive bytes and are not the files covered by this manifest.
Older releases without these artifacts must be treated as unsigned.

## Consumer verification

Install Cosign 3.x from its official distribution and GitHub CLI. Download the
release files without executing them. Choose the expected signer identity
from the trusted workflow/ref, not from an untrusted bundle:

```sh
gh release download v2.7.0 --repo GamehunterKaan/AutoPWN-Suite --dir release-files
cd release-files
cosign verify-blob --bundle release-manifest.sigstore.json \
  --certificate-identity 'https://github.com/GamehunterKaan/AutoPWN-Suite/.github/workflows/publish-docker.yml@refs/tags/v2.7.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  release-manifest.json
```

That identity is the one for an automatic published release. The signer identity
is the workflow file plus the ref the run started from (`GITHUB_WORKFLOW_REF`), not
the release tag, so it depends on how the release was signed; every identity below
is under `https://github.com/GamehunterKaan/AutoPWN-Suite/.github/workflows/`:

| How the signatures were made | Signer identity |
| --- | --- |
| The automatic run for the published release | `publish-docker.yml@refs/tags/vVERSION` |
| **Publish Docker Image** dispatched by hand from `main` to recover that release (v2.6.1 was recovered this way, with the workflow as it was then) | `publish-docker.yml@refs/heads/main` |
| Signatures added afterwards by the authenticity backfill (v2.6.0 was signed this way) | `backfill-release-signatures.yml@refs/heads/main` |

A validly signed recovered release therefore fails a command written for the tag
form. Use the row that matches how the release was published (the Actions run
history shows the trigger) and change nothing else: the manifest's source commit
must still be the commit of the release tag, and the `SHA256SUMS` signature and the
provenance attestation use the same identity as the manifest. Confirm the
expected repository, workflow, ref and source commit against the release record.
Do not disable identity or issuer checking. Missing signatures are a verification
failure, not a reason to bypass verification.

After signature verification, verify all asset hashes without trusting filenames
outside the download directory:

```python
import hashlib
import json
from pathlib import Path
import zipfile

manifest = json.loads(Path("release-manifest.json").read_text())
for asset in manifest["assets"]:
    name = asset["name"]
    if Path(name).name != name:
        raise ValueError("Invalid manifest filename")
    if hashlib.sha256(Path(name).read_bytes()).hexdigest() != asset["sha256"]:
        raise ValueError(f"Hash mismatch: {name}")
if "supporting_archive" in manifest:
    supporting = manifest["supporting_archive"]
    if Path(supporting["name"]).name != supporting["name"]:
        raise ValueError("Invalid supporting archive filename")
    with zipfile.ZipFile(supporting["name"]) as archive:
        expected = {entry["name"] for entry in supporting["files"]}
        if len(archive.namelist()) != len(expected) or set(archive.namelist()) != expected:
            raise ValueError("Unexpected or missing supporting files")
        for entry in supporting["files"]:
            if hashlib.sha256(archive.read(entry["name"])).hexdigest() != entry["sha256"]:
                raise ValueError(f"Supporting hash mismatch: {entry['name']}")
print(manifest["source_commit"], manifest["container"])
```

To verify a standalone binary, check the signature on `SHA256SUMS` and then the
binary against it. `sha256sum -c` reports a missing file for each binary you did
not download, so check only yours. The identity below is the tag form; use the
one from the table above that applies to the release:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity 'https://github.com/GamehunterKaan/AutoPWN-Suite/.github/workflows/publish-docker.yml@refs/tags/vVERSION' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x autopwn-suite-vVERSION-linux-amd64
```

On macOS use `shasum -a 256 -c` and on Windows compare `Get-FileHash` output with
the matching `SHA256SUMS` line. The Windows binary of a stable release has no
Authenticode signature yet; its release notes say whether it has one. For a signed one,
`Get-AuthenticodeSignature autopwn-suite-vVERSION-windows-amd64.exe` reports `Valid` and a
signer whose subject starts with `CN=SignPath Foundation`. SmartScreen can still warn about an unrecognized app
until the certificate builds up reputation. A prerelease's Windows binary carries a test signature that Windows
does not trust. The macOS binary is not notarized, and macOS may need
`xattr -d com.apple.quarantine <file>` after you have verified it.

The provenance attests the manifest, which in turn binds every file's hash. It records the
tag, the source commit, the workflow and the run that produced the release (identity as in
the table above):

```sh
cosign verify-blob-attestation --type slsaprovenance1 --bundle autopwn-suite-vVERSION.intoto.jsonl \
  --certificate-identity 'https://github.com/GamehunterKaan/AutoPWN-Suite/.github/workflows/publish-docker.yml@refs/tags/vVERSION' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  release-manifest.json
```

This is self-attested provenance: the workflow that builds also signs, so it shows what
built the release and from which commit, not that an isolated builder produced it
(SLSA build level 2 style, not level 3).

To verify the PyPI package, check its PEP 740 attestation against the repository
before trusting the file, for example with the `pypi-attestations` tool
(`pypi-attestations verify pypi --repository https://github.com/GamehunterKaan/AutoPWN-Suite pypi:autopwn_suite-VERSION-py3-none-any.whl`;
VERSION is the PEP 440 form of the version, for example `2.8.0rc1` for the tag
`v2.8.0-rc.1`), or install with a pinned hash (`pip install --require-hashes`) taken from the
hashes shown on the project page of the matching release.

Verify the printed image **by digest**, using the same expected signing identity:

```sh
cosign verify --certificate-identity 'EXPECTED_WORKFLOW_IDENTITY' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  docker.io/gamehunterkaan/autopwn-suite@sha256:EXACT_MANIFEST_DIGEST
```

The expected identities/issuer and exact manifest digest matter; a mutable tag
alone does not identify signed bytes. See [Sigstore blob signing](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/)
and [container verification](https://docs.sigstore.dev/cosign/verifying/verify/).
