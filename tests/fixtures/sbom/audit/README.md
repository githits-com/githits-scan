# Existing inventory audits

The two minimist files are sanitized outputs of `githits-scan sbom generate`
with `--format cyclonedx` and `--format spdx` on the [pinned npm project](../../audit/live-minimist).
They retain the generated package order, versions, package URLs, relationships,
metadata subject and composition declarations. Service build information and
properties containing record IDs were removed and references shortened.
Only the locked dependency `npm:minimist@0.0.8` belongs in the upload.
The CycloneDX root is in metadata. SPDX describes the project after the library.

The third-party examples omit Scan metadata. The CycloneDX file supplies the
version separately from its package URL and nests a second unversioned package.
The SPDX file supplies the version only in its package URL and includes a
second package without a URL. Tag-like lines inside the comment are inert.
Both must submit exactly the same inventory as the complete examples and
report one skipped package.

The authored container example combines Trivy's subject, operating system and
language-package group with a Syft-style file digest. The nested library is still audited even though its
container and parent have no package URL. Tests add unsupported Debian packages
to check grouped text and per-entry details.

Run `cargo nextest run --locked --all-features -E 'test(audit_sbom)'` for
network-free coverage. The audit responses are synthetic. The test checks
the exact multipart payload and exercises the binary without the original
project in the audit directory.

## Generator samples

These excerpts retain the original format versions and package evidence.
They exercise inventory extraction, so unrelated packages, relationships and
metadata are omitted. The Cargo inputs come from this repository at `39966872`.

- `github.spdx.json` comes from the `sbom` document in GitHub’s
  `GET /repos/githits-com/githits-scan/dependency-graph/sbom` response.
  Keep the action before serde, the root repository and the document’s
  DESCRIBES link. Only the action and serde belong in the upload.
- `github-uses.json` keeps the name, version and references of three packages
  from GitHub dependency graph exports. The checkout range and setup-go
  release come from grafana/grafana, and the reusable cargo-vet workflow
  comes from astral-sh/uv.
- `syft1.6.cdx.json` uses Syft 1.20.0 with
  `syft scan file:sample/Cargo.lock -o cyclonedx-json`.
- `syft1.7.cdx.json` uses Syft 1.57.2 with
  `syft dir:sample -o cyclonedx-json` on Cargo.toml and Cargo.lock.
  The local xtask package has no PURL.
- `trivy.cdx.json` uses Trivy 0.77.0 with
  `trivy fs --format cyclonedx sample` on the same Cargo files plus
  a conan.lock containing
  `{"version":"0.5","requires":["zlib/1.2.13"],"build_requires":[],"python_requires":[]}`.
  Keep the language groups and the Conan PURL to distinguish structural
  records from unsupported packages.

The SPDX pairs keep the scan subject, serde, and Trivy’s Cargo.lock
group from a sample directory containing just Cargo.lock. Syft 1.57.2
used `syft scan file:sample/Cargo.lock -o spdx-json` and `-o spdx-tag-value`.
Trivy 0.77.0 used `trivy fs --format spdx-json sample` and `--format spdx`.
Keep the subject relationships and the Trivy group’s annotation in JSON
and containment relationship in tag-value. Only serde belongs in the upload.

Use each tool’s default CycloneDX version. Keep the PURLs, names and
versions as emitted when trimming fresh output.
