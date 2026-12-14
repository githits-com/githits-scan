# Package-File Catalog

## Purpose

This document explains which repository files `githits-scan` uploads, why the list is exactly this, and how to change it. The code is `src/catalog.rs`; this page is the provenance.

## Background

The client admits only cataloged filenames and validates upload limits before
sending contents. The catalog is defined in `src/catalog.rs`; service parsing
and resolution are separate from filename recognition. An unusable selected
file can reject the whole upload (`UNUSABLE_MANIFEST`).

Support changes need either a documented public API contract or reproducible
live verification against the production origin. Consult the
[public API docs](https://docs.githits.com/api/overview) and
[OpenAPI contract](https://api.githits.dev/v1/openapi.json); filename recognition
alone does not establish resolution or audit coverage.

## Catalog

Matching is exact and case-sensitive on the final path component, exactly like the service.

Each lockfile is uploaded with the manifest that owns it: the file its tool writes the lockfile from, in the lockfile's project directory.

| Ecosystem | Lockfile (uploaded when found) | Owning manifest (uploaded with it) | Other manifests of the ecosystem |
| --- | --- | --- | --- |
| Rust | `Cargo.lock` | `Cargo.toml` | |
| JavaScript | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, text `bun.lock` | `package.json` | |
| Deno | `deno.lock` versions 3–5 | none | |
| Python | `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `pylock.<name>.toml` | `pyproject.toml` | |
| Python | none | | `requirements.txt` (independent manifest) |
| Python | `Pipfile.lock` | none yet: `Pipfile` is not cataloged (see [service pairing changes](#service-pairing-changes)) | `pyproject.toml` |
| Swift | `Package.resolved` | `Package.swift` | |
| Gradle | `gradle.lockfile`, `buildscript-gradle.lockfile`, `settings-gradle.lockfile`, `gradle/dependency-locks/*.lockfile` | none yet: pairing with the build script is not qualified (see [service pairing changes](#service-pairing-changes)) | `build.gradle`, `build.gradle.kts` |
| Maven | none | | `pom.xml` (manifest-only) |
| .NET | `packages.lock.json` | the only `*.csproj` in the directory | |
| Dart | `pubspec.lock` | `pubspec.yaml` | |
| PHP | `composer.lock` | `composer.json` | |
| Elixir | `mix.lock` | `mix.exs` | |
| Ruby | `Gemfile.lock` | `Gemfile` | |
| Ruby | `gems.locked` | none yet: its owner `gems.rb` is not cataloged (see [service pairing changes](#service-pairing-changes)) | `Gemfile` |
| Erlang | `rebar.lock` | `rebar.config` | |
| Conan | `conan.lock` | none | |
| Go dep | `Gopkg.lock` | none | |
| Go | none | | `go.mod` with same-directory `go.sum` and matching workspace evidence |
| vcpkg | none | | `vcpkg.json` (manifest-only) |
| Zig | none | | `build.zig.zon` (manifest-only) |

The owner is what makes a pair: automatic pairing attaches only the owning manifest, even when other manifests belong to the same ecosystem. Explicit configuration can add those other manifests. Discovery therefore reports four outcomes for a manifest (see `discovery.md`):

- **Uploaded with its lockfile** when it owns a lockfile in its directory.
- **Uncombined** when its directory holds a lockfile of its ecosystem that it does not own or cannot be combined with, such as `pyproject.toml` beside `Pipfile.lock` or `build.gradle` beside `gradle.lockfile`. Proximity does not prove dependency coverage; an uploaded manifest without a backend-proven association can resolve separately from registries. It is reported with that explanation and uploaded only when the configuration's `manifests` list names it.
- **Nested** when an ancestor directory holds a lockfile of its ecosystem.
- **Manifest-only** otherwise, uploaded by default for the service to resolve from its declared constraints; `--lockfiles-only` leaves it out.

A `packages.lock.json` beside several `.csproj` files cannot be attributed to one project; NuGet gives each project in a shared directory its own `packages.<project_name>.lock.json`, which the scanner does not discover yet (see [service pairing changes](#service-pairing-changes)). Such a lockfile is **ambiguous**: it is not uploaded, its projects become manifest-only, and `detect` and `sbom generate` print a warning until an exclude pattern matches the lockfile.

Ecosystems never pair across each other, which encodes the service's rules that `conan.lock` does not cover `vcpkg.json` and `Gopkg.lock` does not cover `go.mod`. Go modules, Maven, vcpkg, and Zig have no cataloged lockfile, so their manifests are always manifest-only projects: reported by `detect` and uploaded for the service to resolve from registries, unless the run is `--lockfiles-only` and the configuration does not list them.
Go checksums supplement selected manifests without changing their configuration
role. See [Go module evidence](discovery.md#go-module-evidence).

The legacy Gradle rule matches `<name>.lockfile` only when the two nearest parent directories are exactly `gradle/dependency-locks`; such a lockfile belongs to the project two directories up, so that project's build script is uncombined rather than manifest-only. The `.csproj` rule requires a non-empty stem.

### Bun text qualification

Text `bun.lock` uses the existing JavaScript ecosystem and same-directory
`package.json` pairing. The scanner uploads the original UTF-8 bytes, including
JSONC comments and trailing commas; parsing belongs to the service. Binary
`bun.lockb`, differently cased names, and backup suffixes remain excluded.

The ignored `generates_a_recorded_bun_inventory_for_the_fixture` test in
`tests/live.rs` verifies the committed text fixture through the configured API.
It requires recorded-lockfile inventory, the expected locked `left-pad`
version, and one lockfile plus one manifest. With a token for the target origin
already exported:

```bash
cargo nextest run --locked --all-features --run-ignored ignored-only -E 'test(=generates_a_recorded_bun_inventory_for_the_fixture)'
```

Exactly one test must run and pass. Missing credentials or fixtures fail closed.
The default origin is production; another origin requires its matching token.
This fixture does not establish complete source identity or graph coverage for
arbitrary Bun projects.
Execution evidence belongs on the qualifying PR.

### Deno recorded dependencies

Scan selects exact-case `deno.lock` files, including with `--lockfiles-only`.
The service reads the recorded npm and JSR dependency graph and workspace
declarations from the lockfile. Scan uses that recorded evidence to report
Deno imports. Source files, `deno.json`, and `deno.jsonc` are outside the
upload catalog, so inline imports can lack project attribution. A Deno lock
leaves nearby `package.json` selection to the npm,
pnpm, Yarn, and Bun rules. When a same-directory `package.json` has no JavaScript
lockfile, the service resolves it independently. The same package version can
appear as a locked entry attributed to `deno.lock` and a resolved entry
attributed to `package.json`. Use `--lockfiles-only` to select the recorded
evidence alone in this case.

The service reports coverage gaps for JSR advisories and URL imports outside the
package graph. These expected limits and unavailable inline-import ownership
leave the audit exit status unchanged when they are the only gaps.

The [Deno live fixture](live-integration-fixtures.md#corpus-inputs) checks
discovery, recorded npm and JSR inventory, audit, and license reporting against
the deployed API.

### Python pylock evidence

Scan selects PEP 751 `pylock.toml` and `pylock.<name>.toml` as lockfiles.
The optional name is a single nonempty segment without dots. The service
parses the lock contents. Scan sends the original files, never follows
artifact references, and uploads a shared same-directory `pyproject.toml`
once, including under `--lockfiles-only`. A requirements file is never its
companion. Exclude individual locks to select a subset of environments.

The ignored `records_standalone_and_named_pylock_packages` test checks
PyPI package URLs and source paths for standalone and paired version 1.0
locks. Registry identity depends on recorded evidence. A name and version
without an index can yield a generic component excluded from registry
checks and version comparisons. Missing relationships can limit audit
coverage even when packages have registry identities.

### Pip requirements

Only the exact basename `requirements.txt` starts a pip project. Each
selected root resolves separately, including beside or below a Python lock.
A pin declares a requirement. It does not prove which version is installed.
The service interprets package names, markers and constraints. The client
never turns a requirements file into a synthetic project or lock.

The catalog admits linked `.txt` and `.in` files under a `requirements` or
`constraints` directory, or with a stem of `requirements` or `constraints`
optionally followed by a dash, underscore or dot and a suffix. Examples
include `requirements-dev.txt`, `requirements/base.txt` and `constraints.txt`.
These paths alone never trigger upload. A referenced `requirements.txt`
must itself be a selected root. A directive cannot authorize access to an
arbitrary text file. See [selection](discovery.md#pip-input-selection).

### Maven resolution

Each selected `pom.xml` travels at its repository-relative path. The service
interprets inheritance, imported BOMs and transitive dependencies. Scan never
follows XML references to add files outside selection. Alternate POM names,
`*.pom`, and Maven settings are outside the catalog. Review selected POMs for
embedded credentials before uploading.
Missing model inputs and unsupported profile activation can yield a partial
inventory even when upload succeeds. Resolution does not establish lifecycle
coverage. Check the audit limitations separately.

The ignored test below exercises a module whose JUnit version is supplied only
by a BOM imported by its parent. It requires the resolved JUnit and transitive
Hamcrest edge, then checks partial coverage without the BOM. Run exactly one
test against production using the signed-in CLI or the release test environment.

```bash
GITHITS_ENV=prod cargo nextest run --locked --all-features --run-ignored ignored-only -E 'test(=resolves_maven_parent_and_imported_bom)'
```

### Manifest-only ecosystems

`go.mod`, `vcpkg.json`, and `build.zig.zon` are cataloged independently of
`Gopkg.lock` and `conan.lock`. The ignored
`resolves_go_vcpkg_and_zig_manifest_only_projects` test in `tests/live.rs`
uploads the three committed fixtures and requires expected resolved components.
Run it against the production origin before changing support claims:

```bash
cargo nextest run --locked --all-features --run-ignored ignored-only -E 'test(=resolves_go_vcpkg_and_zig_manifest_only_projects)'
```

Exactly one test must run. Report acceptance, resolution completeness, source
identity, and audit coverage separately; one does not prove the others. Dart and
Swift manifests are also selected without locks, but Scan does not guarantee
complete manifest-only resolution for them. Returned gaps remain visible.

Go fixture modules under `testdata/` follow the overridable
[fixture policy](configuration.md#evaluation). A vcpkg checkout can contain many
cataloged port manifests; review selection and exclude unrelated projects before
uploading. An unusable selected manifest rejects the whole upload.

### Service pairing changes

Potential additions include `Pipfile`, `gems.rb`, Gradle build-script pairing,
and project-named NuGet lockfiles. These are not current catalog owners. Before
adding a pair, verify through the public API that the manifest associates with
recorded lock evidence rather than resolving independently, and identify what
it contributes. Ambiguous NuGet ownership also needs a verified admission rule.

### Excluded directories

Files under these directory names are installed copies of other projects, not evidence about the scanned repository, and are never uploaded regardless of ecosystem: `node_modules`, `vendor`, `site-packages`, `deps`, `_build`, `_checkouts`. Fixture directories are visible in discovery and excluded through [configuration evaluation](configuration.md#evaluation), so a real project there can be explicitly selected. The comparison is exact-case because package managers and toolchains use these names in exactly this spelling; a directory named `Vendor` is a project's own choice and is scanned.

Hidden directories (any component starting with `.`, such as `.tox`, `.bundle`, `.dart_tool`, `.build`, `.swiftpm`, `.yarn`) are skipped by the discovery walker rather than the catalog. That policy also skips `.git`.

## Deliberate Omissions

| File | Reason |
| --- | --- |
| `bun.lockb` | Binary Bun lockfiles are outside the text-upload contract and would fail as `invalid_utf8`; only text `bun.lock` is cataloged |
| `Cartfile.resolved`, `paket.lock`, `glide.lock`, Nebula `dependencies.lock`, Maven `lockfile.json`, clj-nix `deps-lock.json`, `zig.lock`, `zigmod.lock`, `gyro.lock` | Not cataloged; require public API documentation or production qualification before admission |
| `build.sbt`, `*.versions.toml`, `*.gemspec`, `deps.edn`, `project.clj` | Not cataloged; require a documented and qualified upload/resolution contract |
| `Pipfile`, `setup.py`, `setup.cfg` | Not cataloged; `Pipfile` needs qualified pairing (see [service pairing changes](#service-pairing-changes)) |
| `pnpm-lock.env.yaml` | Rare variant; not documented publicly |
| `*.fsproj`, `*.vbproj`, `Directory.Packages.props` | Only `*.csproj` is cataloged as a NuGet manifest; a supported lockfile without a cataloged owner is uploaded alone |
| `.package-lock.json` | Hidden npm cache file; skipped by discovery |
| `flake.lock`, `Podfile.lock`, `packages.config`, `project.assets.json` | Not cataloged |

Unsupported-format notices recognize case variants of `requirements.txt`, honoring installed-dependency and walker exclusions. These are diagnostics only, never supported evidence or upload candidates. Python notices explain the required spelling.

## Design Decisions

**Why upload the owning manifest at all?** A manifest supplies project metadata
and declared requirements that a lockfile may omit. The public API example
uploads `Cargo.toml` with `Cargo.lock`. Scan sends both as evidence and leaves
interpretation to the service.

**Why separate catalog pairing from workspace evidence?** Catalog pairing identifies a lockfile's owning manifest from filenames; it does not parse workspace membership. Shared upload preparation separately adds [Cargo](discovery.md#cargo-member-evidence) and [supported npm/Bun](discovery.md#javascript-workspace-member-evidence) member evidence from already-admitted candidates. Additional manifests without a native lock association can resolve independently from registries, so directory nesting alone never selects them. Explicit configuration can supply other intended evidence. A manifest with no cataloged lock above it remains manifest-only by default; `--lockfiles-only` skips that resolution while retaining selected lock companions and their native member evidence.

**Why group by ecosystem rather than by tool?** Ecosystems decide which lockfile covers a nested or uncombined manifest; owners decide which manifest is uploaded with a lockfile. `package.json` owns npm, pnpm, Yarn, and Bun lockfiles alike, so a per-tool enum would force an artificial choice. The service identifies the tool from the file itself. A crate-private catalog lookup separately identifies the qualified Cargo/npm/Bun families for automatic member selection; it does not change the public ecosystem classification.

**Why a data table instead of a trait per ecosystem?** There is one behavior (classify a path) and roughly forty facts. A table is reviewable in a diff, has no dispatch, and keeps the whole catalog visible at once.

## Changing the Catalog

1. Confirm the family appears in the public SBOM operation documentation, or qualify acceptance (for a manifest-only ecosystem, resolution) against the default production origin with a live `#[ignore]` fixture test. Development evidence may support a draft increment but must be labeled as such; it does not satisfy the merge/release gate.
2. Add the rule to `RULES` in `src/catalog.rs` and the corresponding case to the exhaustive tests. A lockfile rule names its owner: the manifest its tool writes it from, and only when the service combines the two; otherwise `Owner::Uncombinable`.
3. Update the table above and the README's family list.
4. Add a `changes/` fragment; new families are user-visible.

## Key Reference Files

| File | Demonstrates |
| --- | --- |
| `src/catalog.rs` | The rule table, matchers, exclusions, and exhaustive tests |
| `docs/implementation/sbom-api-contract.md` | Why one unusable file matters and where limits are enforced |
