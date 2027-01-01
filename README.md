<h1 align="center">githits-scan</h1>

<p align="center">
  Generate an SBOM, report licenses, audit dependencies, and enforce a license
  policy from your repository's lockfiles, using the GitHits public API.
</p>

<p align="center">
  <a href="https://github.com/githits-com/githits-scan/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/githits-com/githits-scan/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/githits-com/githits-scan/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="https://docs.githits.com/api/overview"><img alt="GitHits API" src="https://img.shields.io/badge/GitHits-public%20API-5C4EE5"></a>
</p>

<p align="center">
  <a href="https://githits.com">Website</a> ·
  <a href="https://docs.githits.com/api/overview">API documentation</a> ·
  <a href="https://github.com/githits-com/githits-scan/issues">Issues</a>
</p>

`githits-scan` discovers package files in a repository and uses the
[GitHits public API](https://docs.githits.com/api/overview) to:

- generate a CycloneDX 1.7, SPDX 2.3 tag-value, or text SBOM;
- audit vulnerabilities, native package lifecycle warnings, outdated and duplicate versions,
  and manifest/lockfile disagreements;
- report license evidence or check it against an explicit license policy.

The service parses and resolves dependencies. The Rust client selects files,
checks upload limits, and writes reports. Local discovery and saved-report replay
work without a token or network access.

> [!WARNING]
> **Alpha.** Commands and JSON can change before 1.0. Scan uses the experimental
> lockfile-jobs API, and the [v1 API contract](https://docs.githits.com/api/versioning)
> is not finalized. Pin a released version in CI and review its migration notes.

## Quick start

1. Install with Homebrew on macOS or Linux:

   ```bash
   brew install githits-com/tap/githits-scan
   ```

   Bottles cover macOS 15 ARM64 and Linux x86_64/ARM64. Intel macOS builds from
   source. See [Installation](#installation) for Cargo, prebuilt binaries, and
   a checkout.

2. Sign in or create an account at [app.githits.com](https://app.githits.com),
   then create an API token in [Settings → Tokens](https://app.githits.com/settings/tokens).
   See the official [API authentication instructions](https://docs.githits.com/api/authentication).
   In **Bash**, read the token without putting it in shell history:

   ```bash
   printf 'GitHits API token: '
   read -r -s GITHITS_API_TOKEN
   printf '\n'
   export GITHITS_API_TOKEN
   ```

   Keep shell tracing (`set -x`) off. In CI, inject the variable from a secret
   store. Scan reads tokens only from `GITHITS_API_TOKEN`.

3. Run these commands in the repository you want to scan:

   ```bash
   githits-scan detect                         # local inventory, no token needed
   githits-scan sbom generate -o bom.cdx.json  # upload selected package files
   githits-scan audit                          # findings or actionable gaps exit 1
   githits-scan license report                 # informational, no policy needed
   ```

## Privacy and uploaded data

Upload commands send the **full contents** of selected lockfiles and manifests,
with their paths relative to the scan root. Package files can contain private
package names, registry URLs, and other sensitive values; Scan does not redact
file contents. Review the selection and the files before uploading.

Audit also uploads a selected `githits-components.yml` in full. Review its
targets and usage IDs before sharing it with the service or sharing the report.

Requests carry `Authorization: Bearer …`, `User-Agent: githits-scan/<version>`,
`X-GitHits-Client-Name: githits-scan`, and
`X-GitHits-Client-Version: <version>`. Scan has no telemetry or analytics reporting.
Its HTTP requests submit jobs, receive progress, and retrieve results from the
configured API origin. It does not upload source files outside the package-file
catalog, Git history, or the Scan configuration file.

`detect` lists candidates and configured selections and reads selected
package-file contents locally to preview the upload. It uses the same preparation
path as upload commands, including eligible Cargo/npm/Bun workspace member expansion.

`detect`, `audit --from-analysis`, `license report --from-report`, and
`license check --sbom` do not contact the API. Saved reports contain dependency
evidence and paths; review them before sharing.

For how GitHits processes submitted data, read the
[Privacy Policy](https://githits.com/privacy) and
[Terms of Service](https://githits.com/legal/terms-of-service/).

`diff` can upload selected package files from historical commits as well as the
working tree. Review its explicit input revisions and exclusions before running.

## Supported package files

Recognition is by exact filename and case. Renaming an unsupported file does not
make its format supported. Owning manifests are included when present.

| Ecosystem | Lockfiles | Owning manifest / manifest-only input |
| --- | --- | --- |
| Rust | `Cargo.lock` | `Cargo.toml` |
| JavaScript (npm, pnpm, Yarn, Bun) | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, text `bun.lock` | `package.json` |
| Deno | `deno.lock` versions 3–5 | No paired manifest |
| Python (uv, Poetry, PDM, PEP 751) | `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `pylock.<name>.toml` | `pyproject.toml` |
| Python (Pipenv) | `Pipfile.lock` | No paired manifest |
| Swift | `Package.resolved` | `Package.swift` |
| Gradle | `gradle.lockfile`, `buildscript-gradle.lockfile`, `settings-gradle.lockfile`, `gradle/dependency-locks/*.lockfile` | `build.gradle` or `build.gradle.kts` only as manifest-only or explicitly configured evidence |
| Maven | None | `pom.xml`, including supplied parents, modules and imported BOMs |
| .NET / NuGet | `packages.lock.json` | The only `.csproj` in its directory; several make the lockfile ambiguous |
| Dart / Flutter | `pubspec.lock` | `pubspec.yaml` |
| PHP / Composer | `composer.lock` | `composer.json` |
| Elixir / Mix | `mix.lock` | `mix.exs` |
| Ruby / Bundler | `Gemfile.lock`, `gems.locked` | `Gemfile` pairs only with `Gemfile.lock` |
| Erlang / Rebar3 | `rebar.lock` | `rebar.config` |
| C/C++ / Conan | `conan.lock` | No paired manifest |
| Go dep (legacy) | `Gopkg.lock` | No paired manifest |
| Go modules | None | `go.mod`, same-directory `go.sum`, and matching `go.work` / `go.work.sum` |
| C/C++ / vcpkg | None | `vcpkg.json` |
| Zig | None | `build.zig.zon` |

Manifest-only projects are included by default. The service resolves declared
constraints, so the result can differ from an installed or previously locked
build. Resolution and audit coverage vary by ecosystem; incomplete evidence
remains visible. `--lockfiles-only` skips unconfigured manifest-only projects,
while retaining owning companions and eligible Cargo/npm/Bun workspace members.

Python locks such as `pylock.dev.toml` can stand alone or share a
`pyproject.toml` in the same directory. The name between the dots must be
nonempty and contain no dots. A package without a recorded registry index
can appear in the inventory without registry vulnerability or update checks.

For Maven, scan from a common root so the service receives the module POMs,
parents and imported bills of materials (BOMs) together. If you configure
`[lockfiles].manifests`, list each required `pom.xml`. Scan uploads the full
selected POMs and does not run Maven or read `settings.xml`. A missing parent
or BOM, or dependencies activated by a profile, can leave resolution incomplete.

Go checksum files supplement selected modules and workspaces. A workspace is
included when its `use` directives name a selected module. In a selected Go
module, Scan can inspect source headers locally and send an application hint
when it finds an unambiguous production `package main`. Go source stays local.
This is a repository inventory. The exact packages in a built binary depend on
its build inputs and targets. See [Go evidence](docs/implementation/discovery.md#go-module-evidence).

See the [catalog](docs/implementation/package-file-catalog.md) and
[selection rules](docs/implementation/discovery.md).

| Unsupported input | Alternative / limitation |
| --- | --- |
| Python `requirements.txt`, `constraints.txt`, `setup.py`, `setup.cfg` | Use a supported lockfile or `pyproject.toml` |
| Binary Bun `bun.lockb` | Use text `bun.lock` |
| CocoaPods `Podfile.lock`, Nix `flake.lock`, NuGet `packages.config` / `project.assets.json` | Not cataloged |

Notices identify `requirements.txt`. Other omitted
formats are listed in the [catalog](docs/implementation/package-file-catalog.md#deliberate-omissions).

Discovery honors Git ignore rules and skips hidden entries, symbolic links, and
installed-dependency directories such as `node_modules` and `vendor`. Fixture
directories are excluded by default. Ordinary test, eval, and `truth` directories
remain eligible; review the inventory for your repository. See
[discovery](docs/implementation/discovery.md) for exclusions and explicit selection.

Directory patterns ending in `/**`, such as `--exclude 'locked/**'`, prune
matching subtrees before reading their contents. Configuration inclusions preserve
needed ancestors; CLI exclusions always win. Unreadable non-excluded directories
stop the scan with exit 3 and permissions/repository-relative `--exclude` guidance,
so incomplete discovery cannot look like a complete audit.

## Commands

Run `githits-scan <command> --help` for the current flags. Commands accept
`-o/--output FILE` (`-` means stdout), `-q/--quiet`, and `--no-color`.
Quiet suppresses routine progress and success messages; reports, findings,
warnings, and errors remain. Diagnostics go to stderr; reports go to stdout or
the output file. Existing output files are overwritten.

### Discovery and SBOMs

```bash
githits-scan detect
githits-scan detect --json -o inventory.json
githits-scan sbom generate -o bom.cdx.json             # CycloneDX 1.7 JSON
githits-scan sbom generate --format spdx -o bom.spdx   # SPDX 2.3 tag-value
githits-scan sbom generate --format text              # text on stdout
```

`detect` reads selected package files locally through the same bounded preparation
as upload commands, including declared Cargo/npm/Bun workspace members. It separates
selected files from unselected candidates and counts discovered exclusions
separately. Pruned subtrees have unknown file counts and are shown as patterns.
Test-looking suggestions show at most ten paths; JSON retains the complete list.
No token or network is needed. No selected evidence exits 1.

`detect --json` uses schema 2; `upload_paths` is the exact locally prepared
selection. When preparation is blocked, the inventory remains available with
null `upload_paths` and `upload_error`, followed by the normal usage (2) or I/O (3)
exit. See [JSON contracts](docs/implementation/json-output.md).
SBOM generation submits one job and writes the complete returned document.

### Dependency audits

```bash
githits-scan audit
githits-scan audit --details
githits-scan audit --sbom bom.cdx.json
githits-scan audit --sbom bom.spdx --save-analysis checks.json
githits-scan audit --json -o audit.json
githits-scan audit --presentation-json -o audit-presentation.json
githits-scan audit --sarif -o audit.sarif
githits-scan audit . --json --save-analysis analysis.json > audit.json
githits-scan audit --from-analysis analysis.json --details -o audit.txt
githits-scan audit --from-analysis analysis.json --sarif -o audit.sarif
```

Use `audit --sbom FILE` for a fresh online vulnerability check without the
original checkout. Scan reads CycloneDX 1.4–1.7 JSON and SPDX 2.2 or 2.3
(JSON or tag-value) locally. This includes GitHub’s dependency graph SBOM
export, its REST API response and CycloneDX JSON from Syft and Trivy.
Scan omits the GitHub repository identified as the SPDX document subject.
It sends generated entry IDs, targets and versions to GitHits in one job.
For GitHub Actions it sends the repository, ref, artifact kind and any action
or workflow path. GitHub can export a tag like `v6.5.0` as `6.5.0`. Scan
checks these numeric releases at repository scope. A range like `5.*.*`
cannot identify the exact ref and is reported as skipped. The original document, its path, comments and license
data stay local. Package names may identify private projects. A successful job
costs one monthly analysis unit and requires `GITHITS_API_TOKEN`.

Each package needs a supported package URL (PURL) and a version in the URL or
entry. Scan lists skipped packages and incomplete checks. Vulnerabilities,
skipped packages and actionable gaps cause exit 1. An incomplete CycloneDX composition describes the
scope of the document and does not by itself fail the check. If no entry can be submitted, Scan exits 2 before
upload. JSON consumers should read `components.rows` and `skipped_components`.
This mode checks the recorded inventory only. It cannot reconstruct dependency
paths or check whether the SBOM describes everything installed. It does not
read repository configuration or apply its advisory ignores. Use
`license check --sbom` for offline license policy checks and `audit --from-analysis`
to re-display a previous audit without a new charge.

The default report leads with suggested updates and explains what blocks or
qualifies other fixes. Use `--details` for advisory evidence, upgrade search,
the uploaded manifest inventory, and maintenance findings. Use `--json` when
reading the report from a script.

`--save-analysis` creates a new archive and writes the report to stdout. To keep
both files, redirect stdout to a separate path. `--from-analysis` reads the saved
archive offline. When replaying, omit the repository path, `--config`,
`--no-check`, `--lockfiles-only`, `--exclude` and `--save-analysis`.

For [GitHub code scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support),
run the audit from the checkout root so alert paths match the repository.
Scan marks the resolved version or component declaration when it can match
the exact input record. File-only alerts have no region. [Actions consumers](docs/implementation/audit.md#sarif-for-github-code-scanning)
can use the same regions without uploading SARIF. Check the file digest
against the PR head before using a line in a diff.
Use a new output path for each run. Upload the report only if Scan exits 0 or 1
and creates the file. Inventory drift or an empty selection can return 1 before
writing anything, leaving a previous report untouched.
Keep the audit exit code as your gate. Maintenance findings and coverage gaps
can trigger exit 1 with no vulnerability alerts. Check the [SARIF run notices](docs/implementation/audit.md#sarif-for-github-code-scanning)
for ignored advisories, missing file evidence and incomplete checks.
Standalone SBOM audits have no repository paths. Their findings appear only
in run notices. Do not upload them as a replacement for a repository scan.
SARIF can contain private package names, file paths and ignore reasons.

Audit requests report v6 in one job. Scan flags releases that no longer
receive upstream security fixes, even when no advisories were found.
A proposed fix can also be unsupported. Check its warning before upgrading.
Use `--json` for all reported schedules. The absence of a warning does
not guarantee support.

End of life alone leaves the exit code unchanged. A verified registry warning
such as a yanked release still causes exit 1. Version 6 can find these warnings
in catalogue data that earlier reports missed.

Reports can include potentially applicable advisories
for code shipped in an exact package archive. Use `--details` to see the advisory IDs,
archive digest, member files and associated lockfiles. Scan exits 1 for an unignored match
so you can check which archive you installed. These conditional matches stay separate
from confirmed vulnerabilities and fix guidance.

To check deployed software or CI actions alongside dependencies, add
`githits-components.yml` at the scan root or in a scanned subdirectory.
Discovery skips hidden directories such as `.github/`. For example:

```yaml
schema_version: 1
components:
  - id: service-runtime
    target: 'npm:express@4.21.2'
  - id: analysis-init
    target: 'github:github/codeql-action@v3'
    kind: github_action
    path: init
```

Run `githits-scan detect` to preview the file, then `githits-scan audit` to
check it. With `githits-scan.toml`, list its relative path in
`[lockfiles].manifests` or run `detect --save`. Audit accepts one component
manifest per job and can run with that file alone. Use exact deployed
versions or repository refs to get the most complete result. Check the
component findings and coverage notes before treating the audit as complete.

For manifests and SBOMs, audit also lists up to five components with no
findings or gaps reported in direct checks. Bundled advisories and upstream
support warnings appear separately. Use `--details` to see every returned
row, including when replaying a saved analysis. An empty result for a
component does not establish that it is safe.

Findings, retained lifecycle warnings and actionable incomplete checks exit 1.
An outdated version or an actionable evidence gap can trigger exit 1 even when the
report lists no vulnerabilities.
When only expected coverage limits are present, audit exits 0. The report shows
expected Git limits and groups Deno URL-import and JSR advisory gaps when they
occur. Use `--details` or `--json` for routine Deno inline-import attribution limits.
`--details` also explains lifecycle collection limits and checks that do not apply.
Results describe the available evidence from selected inputs. JSON and saved
analyses retain findings independently of human presentation. Audit JSON keeps factual
`incomplete` separately from `actionable_incomplete`; each issue has an explicit
`actionable` boolean. Scan proposes
changes when the service supplies them; it does not edit dependencies.
Compact `audit --json` uses Scan schema 3. The `dependency_copies` map reports
each retained vulnerable copy's file, projects, scope and immediate requesters.
Missing evidence is explicit. Repeated remediation checks are summarized in
whole-report JSON. Use `--presentation-json` for report-wide evidence or save an
analysis and use `--explain PACKAGE --json` for detailed findings on one
dependency. Focused explanation JSON uses schema 2.
`--from-analysis` accepts Scan format-2 and format-3 archives with producer report 3 through 6 and raw version
4 through 6 job results. Scan uses archive format 3 for observed component evidence.
Use the recorded Scan writer for older archive formats. Unsupported service
report versions fail with exit 3 before output, and a completed job is never
resubmitted automatically.

`--presentation-json` includes the existing facts plus Scan-owned remediation
explanations for tables and reports; it also works with `--from-analysis`. Keep
qualified candidate changes, checked benefits and unresolved impact together. See
[the presentation contract](docs/implementation/json-output.md#audit-presentation-schema-1)
for structure and escaping.

See [audit design](docs/implementation/audit.md) for evidence and replay semantics.

Routine targets in the detailed Outdated versions list use a three-day release
grace period by default. Change it in `githits-scan.toml`:

```toml
[audit]
minimum_release_age_days = 7
```

Set it to `0` to disable the check. The audit identifies the files a target
applies to and explains when its release date is unavailable. Security fixes can
be suggested immediately. A positive setting requires a service that supports
the release-age check.

To record a reviewed advisory decision in `githits-scan.toml`:

```toml
[[audit.ignore]]
id = "RUSTSEC-2024-0436"
reason = "Reviewed for this deployment"
```

Use the exact reported advisory ID. For findings on
[observed components](docs/implementation/audit.md#local-advisory-policy), an
entry also matches a linked ID, so it keeps working when the reported ID changes.
If a finding names several CVEs, only its reported ID matches. For package and
bundled findings, aliases do not select an ignore. Ignored findings stay visible
with their reason. [Publisher fix limitations and release
disagreements](docs/implementation/audit.md#observed-component-manifests) uniquely
linked to an ignored component finding also remain visible without failing the
audit. Maintenance findings and independent actionable gaps still fail.
There is no category-specific failure switch. Automation can evaluate its own
policy from complete JSON, preserving exits 2/3 as errors. Saved analysis retains
its ignore policy for offline replay.

### Experimental dependency diff

```sh
githits-scan diff --base "$(git merge-base origin/main HEAD)" --head HEAD
githits-scan diff --base HEAD --format json
githits-scan diff --base HEAD~1 --head HEAD --output-json diff.json --output-markdown diff.md
```

Compare direct and transitive dependencies through one service job without changing
the checkout. Source-local transitions, recorded/effective ownership, advisory deltas
and direct upgrade evidence remain qualified. Human/Markdown output includes returned
changelog attention items and entry links; JSON preserves the exact service report.
The pair shares 256 files and an 8 MB full multipart limit. One admission is weighted
as two audits; identical/empty inputs also require a token and analysis. Partial or
unfamiliar reports exit 0 informationally. Configuration is ignored in favor of
explicit `--exclude` and `--lockfiles-only` flags.
Use `--output-json PATH` and `--output-markdown PATH` together to save both from
the same analysis, or use either alone. Named outputs emit only the requested
documents; `-` selects stdout for at most one. They cannot be combined with
`--format` or `-o/--output`. Existing single-format invocations are unchanged.
See [dependency diff](docs/implementation/dependency-diff.md) for scope, output
failure behavior and limits.

### License reports and policy checks

```bash
githits-scan license report
githits-scan license report --json -o licenses.json
githits-scan license report --from-report licenses.json  # offline replay
```

License reporting needs no policy. Exit 0 means a report was produced, even with
unknown or incomplete evidence. JSON is the compact experimental service report
(schema 2); offline replay accepts saved schemas 1 and 2 and preserves exact JSON
bytes. Reported licenses, publisher context, source
observations, and coverage gaps remain distinct.

To enforce a policy, first run `githits-scan detect --save`, then enable or edit
`[licenses]` in the generated `githits-scan.toml`:

```toml
[licenses]
allow = ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-3-Clause", "ISC"]
```

```bash
githits-scan license check
githits-scan license check --sbom bom.cdx.json         # offline, still needs policy
githits-scan license check --sbom bom.cdx.json --json  # policy verdict
```

Use explicit SPDX identifiers and `AND`/`OR`/`WITH` expressions. Missing or
unrecognized licenses, policy violations, and unresolved projects are findings.
When a release license is unresolved, check the reported observations and
reason. Use `--details` for additional source locations and limitations.
When the service supplies terms for policy, every term must pass. A rejection
names the excluded IDs even if the release expression is open. Review the
source labels beneath the finding and use `--details` for all available links.

Project-root and local-source markers exclude their own nodes, not their children;
a local path alone does not prove first-party ownership. See
[license policy](docs/implementation/license-check.md) for scope and exceptions.

For a non-registry Git package, copy the recorded source URL and full revision
from a failing `license check --json` (`--details` shows bounded previews), then add:

```toml
[[licenses.exceptions]]
name = "grammar"
git = "https://example.invalid/grammar"
rev = "0123456789abcdef0123456789abcdef01234567"
reason = "Selected source reviewed; license evidence unavailable"
```

`name` and `git` match exactly; optional `rev` constrains the exception to that
exact revision. Short hashes and `.git` URL variants do not match. This is a
visible policy exception, never license evidence. Existing PURL exceptions remain
supported. Every exception requires a nonblank reason.

Checks warn on stderr when no components were evaluated or dependency resolution
is incomplete. Offline SBOMs without `githits:completeness` also warn that inventory
completeness is unknown. Warnings remain visible with `--quiet` and `--json`;
they leave the verdict and exit code unchanged.

| Document | Produced by | Replay / use |
| --- | --- | --- |
| Experimental license evidence JSON | `license report --json` | `license report --from-report FILE` |
| CycloneDX JSON SBOM | `sbom generate` | `license check --sbom FILE` |
| Policy verdict JSON | `license check --json` | Automation; not a replay input |
| Saved audit analysis | `audit --save-analysis FILE` | `audit --from-analysis FILE` |
| Compact audit JSON | `audit --json` | Automation; not a saved analysis |

## Configuration

Without configuration, upload commands select discovered lockfiles and
manifest-only projects. Record a reviewed inventory with:

```bash
githits-scan detect --save
git add githits-scan.toml
```

Example configuration (replace the paths with your own):

```toml
version = 1

[lockfiles]
include = ["Cargo.lock", "web/package-lock.json"]
exclude = ["examples/**"]
manifests = ["services/legacy/package.json"]
```

With a configuration, new or missing projects are **drift**: commands exit 1,
and upload commands stop before any request. `--no-check` permits scanning the
configured selection despite drift. It does not disable license policy or audit
findings. Run `detect --save` after reviewing inventory changes; it preserves
license policy, comments, and existing excludes.

`--config FILE` selects a configuration; its paths stay relative to the scan root.
`detect --config FILE --save` creates a missing file from the same commented
template as plain `detect --save`, including excludes and a license-policy example.
Existing files retain comments and policy. Unknown keys, invalid versions, and
other missing explicit configurations are errors.

`--exclude GLOB` omits matching package files, including owning and workspace
manifests. With `detect --save`, the pattern is persisted; existing configured
inclusion overrides remain unless the CLI excludes them. See
[configuration](docs/implementation/configuration.md) for the schema and precedence.

## Use in CI

| Exit | Meaning | Action |
| --- | --- | --- |
| 0 | Success; checks have no unignored findings or blocking gaps; license reports are informational | Continue |
| 1 | Findings, actionable audit gaps, inventory drift, violations, unresolved license projects, or nothing selected | Review the repository or selection |
| 2 | Invalid invocation/configuration/input, upload limits, missing/rejected token, or account access | Correct the diagnostic's cause |
| 3 | Network, I/O, rate limit, service, or protocol failure | Investigate after bounded rate-limit recovery; respect `Retry-After` before a deliberate retry |

This complete GitHub Actions workflow runs on pushes and manual dispatch. It
requires a reviewed `githits-scan.toml` with a `[licenses]` policy and a repository
secret named `GITHITS_API_TOKEN`. The job installs a pinned version, `0.9.0`,
from crates.io. Save as `.github/workflows/dependencies.yml`:

```yaml
name: Dependency checks
on: [push, workflow_dispatch]
permissions:
  contents: read
jobs:
  sbom:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8 # master
        with:
          toolchain: 1.99.1
      - name: Install githits-scan
        run: cargo install githits-scan --locked --version 0.9.0
      - name: Generate the SBOM (fails on inventory drift)
        env:
          GITHITS_API_TOKEN: ${{ secrets.GITHITS_API_TOKEN }}
        run: githits-scan sbom generate --output bom.cdx.json
      - name: Enforce the license policy on the same document
        run: githits-scan license check --sbom bom.cdx.json
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: sbom
          path: bom.cdx.json
          if-no-files-found: error
```

Keep secrets out of untrusted fork jobs. Do not use `pull_request_target` to run
untrusted code with a token. A scan is remote work; do not automatically resubmit
failed jobs in a retry loop.

## Installation

**Homebrew (macOS and Linux):** the recommended install.

```bash
brew install githits-com/tap/githits-scan
```

Bottles are published for macOS 15 ARM64 and Linux x86_64/ARM64. Intel macOS
builds from source.

**Cargo (crates.io):** Rust 1.99 or newer is required. Use this to pin a
registry version, including in CI:

```bash
cargo install githits-scan --locked
```

For a pinned installation, specify the release version:

```bash
cargo install githits-scan --locked --version 0.9.0
```

**Prebuilt binaries:** the [release workflow](docs/implementation/release-process.md)
builds archives for Linux x86_64/ARM64, macOS Intel/Apple Silicon, and Windows
x86_64, with `SHA256SUMS`. Download the archive for your platform and the checksum
file from the same [GitHub release](https://github.com/githits-com/githits-scan/releases).
Verify it before extracting. In a directory containing those two downloads:

```bash
sha256sum --check --ignore-missing SHA256SUMS  # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS  # macOS
```

Verify that your downloaded archive is marked `OK`. On Windows, use `Get-FileHash -Algorithm
SHA256` on the downloaded ZIP and compare it with the matching `SHA256SUMS` entry.
Extract the verified archive and put the executable in a directory on `PATH`.
Build baselines are Ubuntu 24.04, macOS 15, and Windows Server 2025; older systems
are not tested.

**From a checkout:** Rust 1.99 or newer is required. In the repository checkout:

```bash
cargo install --path . --locked
```

### Uninstall

For a Homebrew installation:

```bash
brew uninstall githits-scan
```

For a Cargo installation:

```bash
cargo uninstall githits-scan
```

For an extracted binary, remove the executable you put on `PATH`. Scan has no
daemon or installed background service. Uninstalling does not remove generated
reports or repository configuration. Remove those separately if desired, unset
`GITHITS_API_TOKEN` in your shell/CI configuration, and revoke an unused token in
[GitHits token settings](https://app.githits.com/settings/tokens).

## Authentication and environment

| Variable | Purpose | Default |
| --- | --- | --- |
| `GITHITS_API_TOKEN` | Bearer token; required by upload commands | None |
| `GITHITS_API_URL` | API origin override (HTTPS; HTTP only for loopback) | `https://api.githits.dev` |
| `NO_COLOR` | Disable color when nonempty; also `--no-color` | Color only on a terminal |

Scan never invokes credential commands. If you use the GitHits CLI, see its
[authentication guide](https://docs.githits.com/api/authentication) for login.
A Bash helper can capture its signed-in production token, fail closed, and pass
it only to the Scan child without printing or saving it:

```bash
scan_with_cli_token() (
  set +x
  unset GITHITS_API_TOKEN
  scan_token="$(GITHITS_ENV=prod npx -y githits@latest auth token)" || return
  [ -n "$scan_token" ] || return 1
  GITHITS_API_TOKEN="$scan_token" GITHITS_API_URL=https://api.githits.dev githits-scan "$@"
)
scan_with_cli_token audit
```

The CLI login environment must match Scan's origin. `GITHITS_ENV` selects the
CLI login namespace; it does not change Scan's origin. The helper above explicitly
uses production. Keep token acquisition output out of logs, files, and arguments.
See [SECURITY.md](SECURITY.md) for credential and transport safeguards.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Missing or rejected token (exit 2) | Set `GITHITS_API_TOKEN` in the process running Scan. Create or replace it in [token settings](https://app.githits.com/settings/tokens). Verify that token and API origin match; never paste the token into an issue. |
| Access denied / terms required (exit 2) | Sign in at [app.githits.com](https://app.githits.com) and follow the diagnostic's account, feature-access, or terms action. Retrying cannot grant access. |
| Upload too large (exit 2) | Limits: 256 files, 5,242,880 bytes per file, 8,000,000 bytes including multipart framing. Scan a smaller root or explicitly exclude unrelated projects; workspace member manifests count too. See [selection rules](docs/implementation/discovery.md). |
| Unsupported file or `UNUSABLE_MANIFEST` (exit 2 for rejected input) | Check the catalog, actual format, and diagnostic's file paths. Scan does not convert formats. A selected unusable file rejects the whole upload; exclude only evidence you intend to omit. |
| Inventory drift / nothing selected (exit 1) | Review `detect`, configuration, ignore rules, and the scan root. Save a changed inventory only after reviewing it. |
| Proxy, TLS, timeout, or connection failure (exit 3) | Check connectivity to the configured origin and your proxy settings. Proxies must permit authenticated HTTPS and streaming progress responses. Redirects are refused. Do not disable TLS checks. |
| Rate limit or service failure (exit 3) | HTTP 429 is retried at most five times across the invocation, with at most five minutes of total waiting, honoring a valid `Retry-After` (seconds or HTTP date). Each retry is reported on stderr, including with `--quiet` or JSON output. Missing, invalid or over-budget delays stop immediately. Other failures are not retried. Keep the request ID; re-running submits a new job. |
| Permission denied / unreadable file or output (usually exit 3) | Ensure the scan root and selected files are readable and the output directory is writable. A missing input/configuration instead exits 2. Fix access or selection rather than running Scan as administrator. |

Connections have a 15-second establishment timeout. Submission/result headers
and individual body reads have a 210-second allowance; event reads use 60 seconds. An established progress
stream may reconnect, without resubmitting the job.

For bug reports, include `githits-scan --version`, OS, the command, exit code,
and redacted stderr. Inventory and reports can reveal private paths and package
names; review them before attaching. Report security concerns privately via
[SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
[Implementation docs](docs/implementation/README.md) describe client contracts
and design.

## License

Apache-2.0. See [LICENSE](LICENSE).
