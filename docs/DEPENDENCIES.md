# Dependency management

## Selection

The maintainer selects dependencies needed for an implemented feature, preferring
maintained packages with an established upstream, compatible Python support,
licenses compatible with distribution under Apache-2.0, and no unresolved known
vulnerability affecting the proposed use. Review a package's origin, maintenance,
transitive dependencies, release history, and security advisories before adding
or replacing it. Avoid similarly named substitute packages and unnecessary
dependencies. A proposed addition must explain its purpose in its pull request.

## Sources and installation

Python packages come from PyPI through pip or Poetry. Runtime requirements are
declared in `requirements.txt` and `[project]` in
`pyproject.toml`; developer/test requirements are in the Poetry dev group.
`poetry.lock` records resolved direct and transitive versions and package hashes.
Use Poetry **2.5.1**, the version declared in the manifest and CI, for lock updates.
Poetry installs locked versions; pip's requirements installation resolves versions
within declared constraints and is not an identical locked environment.
`tzdata` (Apache-2.0, no transitive dependencies) is declared for Windows only
(`sys_platform == "win32"`) so Python's `zoneinfo` can resolve IANA time zones
for scheduled scans where the operating system does not ship a zoneinfo database;
the Windows standalone binary bundles its data files through
`packaging/autopwn-suite.spec`.

Nmap is a separately installed executable. Obtain it from the OS package manager
or [Nmap's official distribution](https://nmap.org/download.html) and put it on
`PATH`. CI uses APT or Homebrew. The container uses the official Python Alpine image
and Alpine's Nmap package. While that package is Nmap 7.992, the `Dockerfile` adds one line to its
`nse_main.lua`, because most version detection scripts of 7.992 fail without it
([nmap/nmap#3557](https://github.com/nmap/nmap/issues/3557), fixed in 7.993). Python's standard library handles Nmap XML and process control;
there is no Python Nmap wrapper dependency. GitHub Actions dependencies are
declared in workflow `uses:` entries; review upstream action changes before
updating them. Release actions are pinned to commit SHAs.

The dashboard ships two unmodified files of the JetBrains Mono font, so that it looks the same on every computer
and contacts no font service: `JetBrainsMono-Regular.woff2` (SHA-256
`a9cb1cd82332b23a47e3a1239d25d13c86d16c4220695e34b243effa999f45f2`) and `JetBrainsMono-Bold.woff2`
(`c503cc5ec5f8b2c7666b7ecda1adf44bd45f2e6579b2eba0fc292150416588a2`) in `autopwn_suite/web_ui_static/fonts/`. They come
from `fonts/webfonts/` of `JetBrainsMono-2.304.zip` (`6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf`)
of the [official 2.304 release](https://github.com/JetBrains/JetBrainsMono/releases/tag/v2.304). The font is under the
SIL Open Font License 1.1, which allows distribution with the program; `OFL.txt` beside the files is its text. It is
data, not a package, so no scanner tracks it: to update it, replace the files from an official release and these hashes.

NVD CVE feeds are application data, not executable dependencies. Explicit database
updates fetch official HTTPS feeds, check the advertised decompressed SHA-256 and
size, validate their records, and atomically replace the local SQLite mirror.
Downloaded exploit files are untrusted reference material and are not executed
by AutoPWN. They must not be treated as package dependencies or checked into Git.

## Scope of dependency monitoring

The project's dependencies are its **Python requirements** (`pyproject.toml`, `poetry.lock`). Those are what
OSV-Scanner checks on every change, what Dependabot alerts cover, and what must be fixed or documented before
a release. The Alpine packages inside the container image come from the pinned base image and from the pinned list in the
`Dockerfile`; every release refreshes both, they are listed in the signed image SBOM and scan reports, and a known
vulnerability in one of them stops the release.

The tools that build the release artifacts are pinned separately and are not shipped: PyInstaller and its helpers
(`packaging/requirements-build.in` and the hash-pinned `.txt` generated from it), the CPython interpreter that builds
the standalone binaries (`packaging/build-python.json`: a python-build-standalone release with the SHA-256 of the
archive for each platform; its OpenSSL, zlib and the other C libraries inside it are frozen into the binaries, so
the release is tracked like any dependency) and `build` with `poetry-core`
(`packaging/requirements-publish.in`/`.txt`, the same `poetry-core` version as `[build-system]` in
`pyproject.toml`). `install.sh` installs that `poetry-core` from `packaging/requirements-install.in`/`.txt`, which
pins it alone, hash-pinned; a test keeps it equal to `[build-system]`, and the scan of the publish file covers it.
`.security/requirements-bandit.txt` pins the static-analysis tool the same way. The security policy
scans the build, publish and bandit files with OSV-Scanner on every change and release and blocks on
known vulnerabilities; their licenses are not gated because nothing from them is distributed (PyInstaller is
GPL-2.0-or-later with an exception that allows distributing the frozen program under the project's own license).
Tests check that each `.txt` is hash-pinned and agrees with its `.in`. The packages frozen into each standalone binary
are the runtime requirements for its platform, so they are covered by the same lockfile checks as the container.

## Why `sigstore` is the optional `update` extra

`sigstore` verifies the Sigstore bundle attached to a release manifest, which is what lets `--apply-update`
refuse a tag that points somewhere other than the attested build (see `docs/RELEASING.md` and the trust boundary
for the self-update path in `docs/THREAT_MODEL.md`). Only a git checkout runs that check: pip, pipx and `install.sh`
installations update from PyPI, and the container image and the standalone binaries refuse to update themselves. So
`pyproject.toml` declares it optional, as the `update` extra in `[project.optional-dependencies]`, instead of making every
install carry it, while `requirements.txt` keeps it because `pip install -r requirements.txt` is the documented
checkout install. Both declarations still list it, so they keep the same package names. Poetry keeps a package that
only an extra needs in the lock's `main` group and marks it `optional = true`; `scripts/export_locked_requirements.py`
leaves those out, so `requirements-locked.txt`, and with it the container image and the standalone binaries, carries
none of the extra's packages. A checkout without it refuses `--apply-update` with the `update_extra_missing` error,
which names the install commands, instead of skipping the check. Developers install it with
`poetry install --extras update`, as the `test` job does so that the real bundle parser stays under test.

It also brings findings the security policy reports, and how each is resolved is part of the change rather than
buried: `id`, `rfc3161-client`, `rfc8785`, `sigstore-rekor-types` and `sigstore-models` publish licence text the
scanner cannot map to an SPDX id, so their licences are recorded in `.security/license-overrides.json` with the
upstream file as evidence and its digest. `sigstore-models` publishes no licence metadata at all, which is why the
override path in `scripts/security_policy.py` now also accepts a correction for an `UNKNOWN` detection; it is MIT
(Astral), not the Apache-2.0 its siblings use. `tuf`'s dual `Apache-2.0 OR MIT` joins the accepted set.
The security policy scans the whole `poetry.lock`, the extra's packages included.

Its transitive tree is larger than the rest of the runtime set (the verification stack pulls in cryptography
interfaces, pydantic models and the TUF client). The extra keeps that tree out of the container image, the standalone
binaries and package installations, `install.sh`'s included, none of which can use it, and it is accepted in a
checkout because the alternative - trusting a tag - is the weaker position for a tool that
can update itself, and because the same upward chain is only exercised by the update command.

## Tracking and updates

1. Update both runtime dependency declarations when adding/removing a package.
   Keep their names and compatible version constraints aligned.
2. Run `poetry lock` with Poetry 2.5.1 and commit `pyproject.toml` and
   `poetry.lock` together. Use `poetry update PACKAGE` for an intentional package
   update; review the resulting transitive changes.
3. Run `poetry check --lock` and `poetry run pytest`. CI includes tests checking
   manifest agreement and undeclared runtime imports. To change a build tool, edit the
   `.in` file in `packaging/`, regenerate its `.txt` with the `uv pip compile` command
   in that file's header and keep the `poetry-core` pin in `pyproject.toml` equal to
   the ones in `packaging/requirements-publish.txt` and `packaging/requirements-install.txt`.
4. Review GitHub dependency alerts and Dependabot pull requests: security updates for the Python packages, and weekly
   version updates (`.github/dependabot.yml`) for the GitHub Actions, once a version is a week old, and the fuzzing base
   image. Dependabot does not touch the root `Dockerfile`, because its base image and Alpine packages have to move
   together (`python scripts/update_base_image.py`, run for every release), nor `packaging/build-python.json`; `pinned-inputs.yml` fails when
   either is older than 90 days.
   Check whether an advisory affects our reachable use and prioritize exploitable
   issues. Test upgrades and explain security-relevant changes in the changelog.
5. Before release, review unresolved dependency alerts, applicable mitigations,
   and the exact changes in the lockfile and container dependencies. Track
   remaining work in an issue without publishing undisclosed exploit details.

The [security testing policy](SECURITY_TESTING.md) defines mandatory OSV
vulnerability/malicious-package checks, license thresholds, VEX exceptions and
pre-release image checks. Every compiled image architecture receives a CycloneDX
SBOM generated from its actual image archive, covered by the signed release
manifest. Do not infer installed image contents from the Poetry lockfile alone.
Each standalone binary receives its own CycloneDX SBOM, generated by
`scripts/binary_sbom.py` from the build environment of that platform (installed
runtime packages, PyInstaller, CPython and the python-build-standalone release). It is not a scan of the
executable and does not list the native libraries inside the interpreter distribution or the wheels.

The maintainer owns this process. A lockfile or passing CI alone is not proof
that dependencies are safe; document assessment and mitigation decisions.
