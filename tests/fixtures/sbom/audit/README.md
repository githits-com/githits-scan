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
