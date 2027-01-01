# Live integration fixtures

The contributor runner checks the real Scan binary and deployed jobs with
immutable package inputs. Use it to qualify an ecosystem and investigate changes
in the CLI or service. [Fixture definitions and baselines](../../tests/fixtures/live/)
cover each cataloged ecosystem and lockfile rule, representative parser
revisions and workspace inputs, and a historical npm remediation case.

## Run the fixtures

From the repository root, run these commands. The runner builds the locked debug
binary once per invocation. Supply `--binary PATH` to check another Scan build.

```sh
python3 scripts/live_fixtures.py list
python3 scripts/live_fixtures.py check --fixture go-cobra
python3 scripts/live_fixtures.py check
```

The runner prints its fixture and submission counts before running. It uses
the production origin and privately obtains the current token from the
signed-in production GitHits CLI before each online command. This lets the
CLI refresh its session during long runs. An exported `GITHITS_API_TOKEN`
takes precedence.
For a different `GITHITS_API_URL`, supply a token for that origin. The runner
validates input hashes and Scan's offline inventory before any submission.
Each online SBOM, audit, or license report needs one job. The license policy
check uses the generated SBOM locally.

## Interpret and refresh baselines

Authored expectations live in `fixtures.json`. They tie the input pins and
selected paths to facts that can be checked independently, such as known
locked package versions, supplied license declarations, and the affected copy
and advisories for minimist. The baselines retain locked inventory, input
attribution, relationships, and coverage. Manifest-resolved SBOMs check the
resolved occurrence names and scopes. Their selected versions are observations.
Read the CycloneDX primary component and the ordinary components together so
moving a project root to `metadata.component` preserves its inventory evidence.
Mixed SBOMs preserve stable versions and relationships for their locked inputs.
The audit baseline retains required coverage and the accounted dependency count for
locked inputs. A stable difference exits 1 and prints the changed evidence.
Advisory coverage gates on the check outcome, actionability, and input paths.
The audit observations retain the distinct package groups and reasons that can
change while the same coverage gap remains. Archive coverage and any conditional matches are
observations, including checks that found no matches. Only verified groups with an unignored advisory count
toward the expected findings exit. Actionable gaps independently require exit 1.

Advisories, latest versions, qualified recommendations, and selections from
mutable resolution stay visible in observational diffs. A new minimist target
passes when a single complete proposal still addresses both expected advisories
and meets the fixture's requirement and qualification checks. The affected
version, advisory identities and allowed range are authored. The selected
target is recorded as an observation.

For a revision-only locked occurrence, an absent declaration or missing registry
coordinate stays observational when both license lists are empty. Registry and
direct repository lookup details also stay observational when the service reports
a repository-source license conclusion. The stable comparison retains the
revision, input attribution, both license lists, conclusion basis, artifact
verification status, and reported coverage.

When the only license evidence is contextual information, the fixture retains
the evidence kind and limitation codes and sources. Explanatory wording can
change independently.

A license report witness with `repository_license` requires a concluded
expression, applicable repository-source evidence and the exact license URL
on the named occurrence. It also checks the pinned version, path and
`not_checked` artifact verification.

Refresh after reviewing the reported differences. Select a single fixture or
all fixtures just as with `check`.

```sh
python3 scripts/live_fixtures.py refresh --fixture go-cobra
python3 scripts/live_fixtures.py refresh
```

Refresh writes selected baselines only after every selected command and authored
assertion succeeds. Review the resulting Git diff. Update authored expectations
as a separate decision when source inputs or a supported contract change.
Keep job output, job IDs and credentials out of commits.

The runner uses exit 0 for success, 1 for failed expectations or stable
differences, 2 for invalid invocation or fixture data, and 3 when it cannot
stage an input, authenticate, execute Scan or get a usable document.

## Check for newly unfinished audits

Run the clean-project corpus before a service change reaches users and before
each [Scan release](release-process.md#pre-merge-live-fixture-check).

```sh
python3 scripts/live_fixtures.py check --clean-projects
```

The command runs ten audits and uses one analysis unit per project. It needs
the current Scan binary and uses the same credential handling as the other
fixtures. To check a different service origin, set `GITHITS_API_URL` and
provide a matching `GITHITS_API_TOKEN`.

Exit 1 identifies new unfinished checks that Scan marks as contributing to
audit exit 1. Existing unfinished checks are part of the reviewed baseline.
The report shows cleared checks and new confirmed or archive-specific
advisories separately. New advisories, updates and deprecations pass.
Baselines and reports must include Scan's per-check actionability. When the
service identifies vendored paths only in its explanation, the runner uses
those paths to distinguish unfinished checks inside the same archive.

The release rehearsal uses the default fixture corpus. To record updated
clean-project baselines, run `refresh --clean-projects` against the reference
service and review the diffs before committing them. Use `--fixture ID` to
limit a check or refresh to one project.

### Clean-project inputs

The authored projects pin direct requirements and the committed locks pin
transitive versions and artifact evidence. npm 11.21.3 generated the npm
locks with `install --package-lock-only --ignore-scripts`. uv 0.13.15
generated the Python locks from PyPI for Python 3.12 without installing
packages. The torch lock targets Linux ARM64 to keep the project small while
selecting a Linux wheel. The Gradle project reuses the authored classpath
lock below.

| Fixture | What it exercises |
| --- | --- |
| esbuild 0.28.2 | Separate npm platform tarballs containing Go executables on a release with a history of unfinished checks |
| Rollup 4.34.8 | Separate GNU and musl Linux npm packages containing native bindings |
| is-number 7.0.0 | Plain JavaScript package |
| jiter 0.21.0 | Native Python extension in manylinux and musllinux wheels, including the musllinux release previously affected by unfinished checks |
| orjson 3.10.15 | Native Python extension with a separate set of platform wheels |
| torch 2.7.0 | Linux wheel containing PyTorch native libraries |
| pip 25.3 | Universal wheel with vendored Python and known open checks |
| setuptools 80.9.0 | Universal wheel with a separate set of vendored Python packages and known advisories |
| packaging 25.0 | Pure Python wheel |
| Commons Lang 3.12.0 | Gradle JAR selection and the known gap when Scan cannot establish its checksum |

## Add coverage

Give each fixture a unique ID, ecosystem and set of checks. Pin a public GitHub
source by full commit and list SHA-256 digests for each selected file. Downloaded
files keep their original relative paths and stage in a temporary directory.
A fixture can name a `project.subdirectory` inside the pinned checkout. The
runner uses it to fetch the files and stages their paths relative to the
fixture project. Add a release label when the pinned commit has a release.
A small committed fixture can exercise a specific historical case with checked
provenance. Pin its bytes and document the contract it exercises. Choose
assertions grounded in those inputs and qualify actual reports before
refreshing and reviewing the first baseline.

### Corpus inputs

The fixture definitions identify the exact upstream paths and commits. The
corpus covers the supported lockfile names, legacy Gradle path layout and
the distinct parser inputs for pnpm, Yarn, Poetry, Swift and Conan. The
catalog's offline test requires a definition and baseline for each lockfile
rule and each ecosystem.

The [synthetic pylock project](../../tests/fixtures/live/inputs/pylock/)
records idna in a standalone lock and six in a named lock beside a
`pyproject.toml`. Both locks supply the public PyPI index so registry
identity and source attribution can be checked independently for each.

The [synthetic Maven project](../../tests/fixtures/sbom/maven/) supplies a
parent that imports a local BOM. The child declares JUnit without a version.
The fixture checks the managed version and transitive Hamcrest attribution
in the SBOM and license report, plus audit coverage for all three POMs.
The [Maven resolution test](package-file-catalog.md#maven-resolution) also
checks the dependency edge and the effect of omitting the BOM.

The [authored inputs](../../tests/fixtures/live/inputs/) exercise shapes that
need a small, controlled project. npm 11.20 generated the workspace and
shrinkwrap cases, Bun 1.4.5 generated the text workspace lock and pnpm
8.15.9 generated its v6 lock. Yarn 1.22.22 and Yarn 4.9.2 emitted the
classic and Berry fixtures. Each declares `left-pad 1.3.0`. Cargo
generated a workspace lock for the local `fixture-member` and
`itoa 1.0.18`. The Go 1.27.4 workspace contains two small modules and
their generated workspace checksums. Bundler 1.17.2 generated the lock
for `rake 13.2.1`.
Deno 2.9.8 generated the version 5 `deno.lock` with exact imports for npm
`left-pad 1.3.0` and JSR `@std/bytes 1.0.6`. The fixture uploads the lockfile
alone and checks both packages' recorded versions and file attribution.

The buildscript and settings fixtures encode the unified Gradle classpath
lock syntax for `org.apache.commons:commons-lang3 3.12.0`. The Conan 2
fixture encodes the ConanCenter `zlib 1.2.12` recipe revision present in
the pinned Conan 1 sample using the 0.5 requires format. The vcpkg and Zig
cases reuse the existing manifest examples.

Two committed inputs correct upstream test data. The uv fixture keeps
Syft's `uv.lock` byte for byte and adds the comma between the two version
bounds in `pyproject.toml` to match the lock. The Swift v2 fixture keeps the
OSV-Scanner sample's two versions and uses the commits for the actual
upstream releases. The fixture hashes cover the corrected files. [Syft source](https://github.com/anchore/syft/tree/bbb56b7d5a55fd1cdca9a02e254b24feb92c061d/syft/pkg/cataloger/python/testdata/uv/simple-deps) · [Swift fixture source](https://github.com/google/osv-scanner/blob/925d1b4cf77c4dd26540672f6fa045a3a8327754/cmd/osv-scanner/scan/source/testdata/locks-scalibr/Package.resolved) · [SwiftNIO HTTP/2 1.19.1](https://github.com/apple/swift-nio-http2/releases/tag/1.19.1) · [ExecuTorch v0.6.0](https://github.com/pytorch/executorch/releases/tag/v0.6.0)

Set the audit manifest list to the exact uploaded manifest paths. A lock-only
fixture declares an empty list. Go dep and Conan v2 require recorded inventory
from SBOM and license reporting and an audit with zero assessed dependencies
and an actionable gap in dependency relationships. Conan v1 reports all five
recorded edges between its six packages and an audit with zero assessed
dependencies and a non-actionable package check exclusion for non-registry
sources. An unassessed audit expectation names the check and status and can
specify the files. Set `actionable` to `false` for a non-actionable exclusion.

The Python runner owns acquisition, fixture verification and comparison against
Scan's public JSON. Scan owns discovery, upload selection, authentication of
API requests, report decoding and retry behavior.
Run the runner's [offline tests](../guidelines/TESTING.md#running-tests)
when changing it. The [release-candidate rehearsal](release-process.md#rehearsal-and-release-gates)
checks the whole corpus against its verified commit before tagging.
