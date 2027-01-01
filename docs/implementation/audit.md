# Audit consumer

`githits-scan audit [PATH]` submits the selected files as one combined asynchronous
analysis. The API client requests version 6, which combines upstream security support, native lifecycle and
compact remediation in one result. Scan leaves `artifact_platforms` omitted so the
service checks all supported archives represented in the selected evidence,
including universal wheels. The service owns parsing, applicability and metadata
assessment. Scan owns evidence interpretation, output and exit policy.

## Upstream security support

The service owns product mapping and release lines. Scan uses the supplied
status at audit time, including on replay. The API decoder requires
`lifecycle.upstream_support` in v6. The optional report-wide
`upstream_support_gap` distinguishes a failed read from a catalogue awaiting
its first refresh. Explain it once, keep usable lines and never infer complete
coverage from omission. A new audit can retry a read. Wait for the first
refresh if the catalogue was unavailable.

The command view matches installed packages by canonical registry, name,
exact version and file scope. Component IDs link observations to selected
versions, including proved repository tags. An npm name never identifies a
Node.js installation. Match targets only within the supplying subject and
only at an exact reported target version. Advice owns its own file scope.
A reported fix without target evidence carries no support guarantee.
A component package fix can have its own assessment even if the installed
version has none. Use the same supplier identity as bundled attribution.
Reject ambiguous assignments of one target to multiple lines of one subject.
Keep the service's single conflicting assessment visible. SARIF records
outdated target warnings as run notices. Text and SARIF omit routine
positive support assessments. A missing date alone does not weaken a
confirmed status. Preserve material gaps and conflicts. Keep source
observations in details and all support facts in JSON.
Show a verified fix's warning inline with the matching change instead of
repeating it in the same recommendation.

Show selected end-of-life lines independently of advisory counts, once per
subject and line. Keep stale observations qualified and conflicts unresolved.
If a source reports support status without a date, retain its claim and
observation time without inventing an end date. A missing security date alone
proves neither support nor end of life. Support notices do not add SARIF alerts,
affect policy or alter native counts. The service can now establish a native
yank from accepted catalogue evidence alone. Such a finding still causes exit 1.
No second package lookup or SBOM generation change is involved.

## Existing SBOMs

`audit --sbom FILE` selects one bounded local document instead of repository
discovery. It conflicts with PATH, configuration and selection flags, and
`--from-analysis`. No local advisory policy is loaded. Authentication, output,
progress, save and replay follow the ordinary audit contract.

`audit::inventory` owns the pure conversion to observations. The license policy
reader has different evidence requirements and stays offline. Scan recognizes the first non-comment
`SPDXVersion:` tag or parses JSON once and checks the top-level `bomFormat`
and `spdxVersion` markers. GitHub’s single-field `sbom` response can wrap
the SPDX document. Ambiguous markers, repeated SPDX version tags, duplicate
JSON fields and unsupported versions fail before submission. Format errors echo only
short numeric versions. When every package is skipped, the diagnostic may
include the first skipped package’s escaped name (up to 120 input characters).

- CycloneDX 1.4–1.7 JSON uses the same component identity fields. Scan visits
  `metadata.component` and then `components` recursively in document order.
  Component names label omissions, and composition aggregates describe
  completeness. GitHits properties are optional. CycloneDX 1.4 supports
  component properties but lacks the top-level properties added in 1.5.
- SPDX 2.2 and 2.3 use package sections in tag-value and `packages` in JSON.
  Only package-manager `purl` external references supply identities. Scan
  accepts both `PACKAGE_MANAGER` (2.2 JSON) and `PACKAGE-MANAGER`. In JSON
  the locator comes from `externalRefs[].referenceLocator`. Repeated identical
  references count once per package, and conflicting ones cause a skip.

An SPDX document subject is identified by `documentDescribes`, `DESCRIBES`
or the inverse `DESCRIBED_BY`. Scan excludes subjects without a PURL, such
as the scanned directory or file, and the subject repository with a
`pkg:github` PURL.
Tag-value relationships can follow package sections, so Scan resolves
subjects before assigning positions. Ordinary GitHub dependencies and
described packages with other PURLs remain eligible.

Trivy’s SPDX JSON marks language groups with a `Class: lang-pkgs`
annotation on an application. Its tag-value output omits the annotation.
For Trivy tag-value documents, Scan recognizes an unversioned application
with a contained `SPDXRef-Application-` ID as a group. An explicit PURL
always keeps a group eligible. Ordinary dependencies without a PURL still
count as skipped.

Scan skips structural manifest and lock subject records without a PURL,
identified by the CycloneDX record kind or the SPDX package comment's JSON
record kind. A PURL makes any CycloneDX record a candidate. Without one,
only locked packages, libraries, frameworks and standalone applications
count as missing identities. Document subjects and Trivy language-package
groups describe scope. All children remain eligible, including those under
files and containers. Scan also carries forward incomplete resolution from the SPDX document
scope, CycloneDX completeness and individual CycloneDX project resolutions,
including mixed inventories. Other multiline text is opaque. Each occurrence gets its own
one-based position, including duplicates. A PURL supplies the registry and
name. The version can also come from CycloneDX `version`, SPDX `PackageVersion`
or SPDX JSON `versionInfo`. Conflicts,
missing identities, unsupported types and unrepresentable versions stay local
as skipped entries. If no package can be submitted, the command explains
the first skipped package when available. Scan never guesses a registry from a bare name.

Supported identities include npm (including scopes), Cargo, PyPI, Maven, Go,
Composer, RubyGems, NuGet, Hex, Pub, vcpkg and GitHub repository versions.
An explicit `pkg:githubactions` PURL supplies the repository and ref. The
action directory may follow the repository name or appear in the PURL
subpath. A file directly under `.github/workflows/` ending in `.yml` or
`.yaml` identifies a reusable workflow. Conflicting selectors, wildcard
refs and invalid paths stay local. GitHub can strip the leading `v` from
a release tag. Send bare numeric `X.Y.Z` as a repository version so the
service can check both tag spellings. This loses artifact scope because
the service requires a literal ref to attach a kind and path.
The service owns exact version interpretation and advisory matching. These
observations do not establish lockfile ancestry, project-compatible fixes,
archive contents or completeness of the input inventory.

Explicitly incomplete CycloneDX compositions describe inventory scope. Scan
reports them under `--details` and with `incomplete: true` without failing
solely on that basis. They do not count as actionable gaps in explanations.
Default text groups unsupported package URLs by type with up to three examples.
Use `--details` or JSON for every skipped entry.
The generated assembly declaration is incomplete even when the dependency
relationships are complete. Repeated project resolutions are all evaluated.
The command checks file aliases before writing a report and rejects a requested
archive whose local omissions alone exceed the size cap before submission.
The full result size can only be checked after the service responds.

Component findings cause exit 1 independently of dependency totals. Actionable
service gaps and local package omissions set both incomplete flags and cause
exit 1. Informational service gaps set only `incomplete`. No usable
observations or an invalid document causes exit 2 without a submission.
If the service rejects Scan’s generated inventory or returns missing or
mismatched observations, Scan exits 3 before saving or writing output.
An invalid user-authored component manifest remains a usage error (exit 2). See [upload rules](sbom-api-contract.md#component-inventory)
and [component JSON](json-output.md#component-audits).

## Command contract

The inventory/configuration/exclusion rules match `sbom generate`, including
manifest-only resolution by default. `--lockfiles-only` skips it. Reports name the
unique manifest paths selected for upload in `manifests` (`Manifests:` in
`--details` text). Deliberately omitted files are not listed: results describe the selected
scope, not every file discovered in the repository.

### Observed component manifests

Audit discovers the exact filename `githits-components.yml` as standalone
manifest evidence. The regular inventory, ignore and exclusion rules apply.
Select one such file per run, on its own or with dependency inputs. Audit
uploads the full YAML using the same relative directory and multipart
basename `component.yml`. Selection, diagnostics and saved reports use
the authored filename. The name distinguishes the inventory from unrelated
component YAML. The service validates [ComponentManifestV1](https://api.githits.dev/v1/openapi.json).

Audit v6 returns component usages with their own findings, evidence and
incomplete checks. Package versions and repository commits have different
scopes. Unconfirmed action and workflow applicability remains visible.
The component renderer explains generic GitHub and OSV coverage messages in
plain language in text and SARIF. It keeps more specific service explanations
intact. JSON and saved analyses preserve the original messages and
[grouped advisory counts and samples](json-output.md#component-audits).
Samples never establish an ignore match or change whether a gap needs attention.
Publisher fix nominations stay separate from versions checked against a
specific advisory. [Local advisory policy](#local-advisory-policy) defines which
IDs select an ignore.
The service may report that a fix was never published, that it could not
verify the fix or its version boundary, or that sources disagree about a
publisher release. These diagnostics remain visible but informational when
the diagnostic identifies exactly one finding in that usage and the policy
ignores it. The link can use the primary ID or a retained evidence ID.
Aliases and related IDs alone do not establish a link. Missing or ambiguous
links, unfamiliar publisher checks and independent coverage failures still
need attention. An unignored finding or actionable gap can exit 1.
Known service coverage limits such as uncollected
GitHub advisory evidence remain visible when they are the only gap and
exit 0. Findings, gaps and usage counts remain separate from package totals.

Human audit output shows component findings (including ignored ones) and gaps
first. A finding can have positive evidence from one check while another
check remains inconclusive. The text report separates those checks from the
findings. For a component with more than five incomplete checks, default
text groups known commit, release and module limitations by explanation.
It lists affected advisory IDs together when no fixed version could be
verified. It never adds counts across checks. Other checks and scheduled
retries keep their individual messages. Focused explanations and `--details` show every check and
its next step. Repeated source links appear once per finding.

For the remaining rows it previews the first five in report
order per group, with the full count. Component-only output lets the groups
summarize the returned rows when there are no findings or gaps that need a
heading. `--details` expands each group in place. The report points to it when
it adds rows or audit evidence. The component manifest path alone does not
trigger the hint.
Repository inputs keep their usage names and targets. SBOMs use coordinates
instead of generated IDs. A differing assessed version follows the supplied
spelling. Commits for a ref and for a release are distinct evidence and use
12-character prefixes. When both point to the same commit, one prefix identifies
both roles. Blank fields supply no assessment evidence. The preview describes
direct checks only. Bundled advisories and upstream support notices remain in
their own sections, including for rows beyond the preview.

A supplied version alone does not establish which version was assessed.
Missing or inexact package versions and unproved repository commits normally
produce gaps. A report can omit both the assessed version and commit evidence
without supplying a gap. Scan labels those rows as supplied identities and
explains that the report does not identify what was assessed. These groups
describe returned rows only and have no effect on exit status, JSON or SARIF.

Saved Scan analyses with component evidence use archive format 3, which
requires a component-aware reader. Dependency-only archives continue to
use format 2. Use a component-aware Scan for direct v4, v5 or v6 result replay
when the report contains component evidence.

Human output omits empty finding totals and keeps package warnings distinct.
Default text uses Suggested updates and Needs a decision for qualified fixes.
Detailed text groups them under Fix guidance. Both modes show manifest/lock
disagreements, native lifecycle warnings and genuine evidence gaps.
Each lifecycle event has a compact package/native-kind/scope line and its distinct
publisher reasons. `--details` expands every source observation, source version,
metadata observation time, replacement advice and affected coordinate/file list;
it also expands outdated/duplicate lists and collection limits. JSON always keeps
those facts. `--quiet` changes progress/messages, not result visibility.

Human and JSON output use one command-owned view. JSON separates native
events and retained registry warnings from advisory counts. The human overview
shows nonempty finding categories and combines native events and retained registry
warnings as package warnings; the detailed rows preserve their distinct meaning.
The `lifecycle` subtree
retains findings, distinct attributed observations, retained warnings, four
coverage facets, unknown outcomes and content-safety disclosure. It has no coarse
`deprecated` list or occurrence/manifest-resolution inventory. The upload plan
remains the canonical manifest-name source. Paths locate selected evidence and
never establish package reachability.

Compact `audit --json` and the facts embedded in presentation JSON use Scan
schema 3. Saved-explanation JSON uses schema 2. Empty optional common groups are
omitted. `summary` is required. Native lifecycle evidence is present for
versions 3, 5 and 6. Version 4 carries legacy deprecation findings and coverage.
Versions 4 through 6 require compact remediation, including a disposition when no
guidance is needed. The API decoder validates the lifecycle and remediation
layouts independently.
`incomplete`
means factual coverage gaps or inconsistent consumed evidence, independently of
positive findings. Replay supports producer schemas 3 through 6. A live result in
a format other than version 6 fails with exit 3, request ID and an explanation
before writing output. Unknown additive fields
are ignored; native vocabulary remains open and retains unfamiliar values in JSON.

### Findings without a verified fix

Version 6 can supply grouped explanations for findings without a verified
edit. The service supplies the reader-facing message and optional next step.
Scan shows that wording near fix guidance and names the packages it covers.
The default shows every group with an action. When there are fewer than eight
action groups, it fills the preview with groups that cover the most unignored
findings. Ties follow producer order. An `action:` label marks the service's
next step. When every displayed action shares a final sentence, text shows it
once. JSON and SARIF retain the complete steps.

When a usable remediation report includes explanation rows, compact text puts
each package coordinate in one entry. A specific explanation and action appear
with the checked update when they apply to it. A shared explanation can cover multiple
packages and names up to four of them before pointing to details. A supported
change lists the findings it addresses in severity order. Findings that still
need a verified fix keep their advisory IDs and recorded severity. The report
shares a common lockfile and identical project checks when the scope agrees.
A missing project input explains matching root request checks. Independent
requirements and conditions remain attached to their candidates. Compact text
combines repeated edits with compatible advisory outcomes in the same scope.
The exact target's check and individual advisory remedy distinguish a fix from
unresolved applicability or an affected release. A separate affected release
can block the update without changing what the target fixes. The default omits
candidates without a reported benefit and alternatives whose scoped edits and
finding coverage are included in a suggested update. Entries link to related
updates by package. Within each section packages are ordered by severity.
Long lists show malware findings first, then order by severity. They show three
advisories, an omitted count and links to details or JSON. Section notes point
to unresolved transitive requirements and unchecked project effects. Details retain individual checks
and candidates. Unchecked requests retain the individual owners and ranges.
An entry without a candidate keeps available support notes and shows up to four fix versions
named in advisories in report order, with a count and a details pointer for
any more. The compact and detailed layouts use the same finding references to
distinguish a retained reason, an outcome without a reason, and no recorded
result. An outcome without a reason gives no details link. A recorded outcome
can link to a retained explanation or check outside the preview.
Candidate advisory lines use the exact checks for the displayed action and
its added releases. Each checked affected target supplies its advisory list
once. An unchanged installed copy is attributed to its own route, and saved
analyses preserve undetermined advisory IDs on exact release checks. Other
rejected releases are available in details. An action names its own target when
the service supplies one. Whole-project checks that were not run share one
note per section. A candidate marked as needing a project file has scoped
evidence for the same missing-input check. Details keep the individual
search attempts, release-specific advisory checks and their limitations.
Individual candidate attempts,
advisory lists, and the complete explanations remain available in `--details`.
Reports with an empty, missing or unusable explanation section use the existing
text layout.

Saved analyses retain the producer’s groups and remember when the optional
section was malformed. The pure audit layer validates references against the
full vulnerability list. Scan withholds a malformed section or one with invalid
references and adds an informational limitation. The findings, remediation and
exit status retain their existing semantics. The command view preserves finding
order, including ignored rows,
so both whole-report JSON formats can link explanations directly to their
`vulnerabilities` array.

Vulnerability JSON has the `severity` display string and independently optional
numeric `severity_score` and source `severity_type`. Missing values are omitted
rather than inferred. Advisory/remediation identities and exact-ID ignores keep
their meaning; lifecycle events never become vulnerability counts or verified
upgrade advice.

For compact JSON, the pure `audit::dependency_context` module reads the retained
audit trace and selects occurrences by exact coordinate and input path. It
shares relation endpoint validation with offline explanation. The JSON
renderer attaches the same projection for live and replayed reports. The
projection does not open lockfiles or make API calls. See the [per-copy JSON
contract](json-output.md#dependency-copies).

The audit decoder retains Python relation context membership and the request
section that identifies pip constraints. Archive replay uses those same facts.
Python paths join only within one retained context. Older Scan archives can
lack that evidence and leave ancestry undetermined while preserving immediate
requests. The JSON renderer writes copy rows once per vulnerable coordinate
under `dependency_copies`. A shared path tree expands one path at a time
during serialization.

The service owns root attribution, request kinds, outgoing coverage and trace
retention. The trace can cover copies even when remediation search has stopped
or has no recommendation for them. Remediation path explanations report
specific candidate checks and do not enumerate dependency copies or paths.
No ecosystem is treated as having complete root or dependency evidence solely
because the service recognizes its files. The trace does not guarantee
enumeration for every finding and has no documented native installation key.
When the required evidence is absent, the projection retains the source path
and any applicable service reasons.

### Bundled advisory evidence

An optional `bundled` section records matches for components shipped inside exact
package archives. Each group identifies the supplying package release, platform,
archive path and digest, shipped component and version, member paths and exact
advisory IDs. A lockfile group reports the input paths and any recorded libc
variants. An imported selected-component group supplies observation IDs. Scan
checks observation IDs against the supplying coordinate when component rows
are present, verifies exact ID counts and retains the supplied facts when it
cannot verify the attribution. Archive matching uses the assessed version when
available, case-insensitive NuGet names and normalized PyPI names. Display
and explanation selectors keep the submitted spelling. Group matches are conditional on installation of the
identified archive and contribute no confirmed package vulnerability, severity or
verified remediation count.

Default text groups conditional advisories by archive and shipped component.
`--details` shows every advisory ID and its archive and input evidence. `--json`
and the `audit` facts in `--presentation-json` expose the typed groups and coverage,
including observation IDs and the complete list of inspected archives. Human
output identifies the source of a match and avoids repeating successful checks.
Scan applies the same exact-ID ignore policy to bundled and confirmed advisory
findings. A credible unignored bundle match invokes the existing exit 1 policy.
An ignored match stays visible with its reason and leaves coverage assessment
independent.

Absent evidence gives no information about archive coverage. Details and JSON
show when a completed set of archive checks yielded zero matches. Compact text
summarizes unsupported archives and unchecked formats. Details name the individual
archives. These are informational coverage limits.
Partial or unconfirmed checks and specific unanswered checks are actionable gaps.
The report retains the service's gap explanation, suggested step and retry time
when supplied. Rendering uses the completed job's evidence for both live and offline
output. Adjacent gaps with identical checks, archive evidence and instructions
share one explanation. When a missing Gradle JAR checksum calls for verification
metadata, the upload instruction applies to the Audit API. Scan does not collect
that file. Advisory lookups and archive inspection are outside Scan's command flow.

Lockfile audits retain the message and next step from each optional
`unknowns.vulnerabilities[].coverage_gaps` entry in saved analyses. The audit
view matches registry, package name and version before presenting these notes.
Text reports show each distinct line once per affected package alongside its
advisories, including in fix guidance and offline explanations. When a malicious
npm pin is no longer listed, Scan expands the generic cache check to explain
why the pin still matters and how to replace it. Specific service guidance
takes precedence. A gap alone
does not create a finding. Coverage status, exit codes and compact JSON remain
independent of this prose.

Human reports use one severity formatter across vulnerability lists, mitigation
cards, explanations and SARIF messages. Known CVSS sources show `CVSS 7.4`.
Scores derived from publisher labels show `estimated severity 8`. An unspecified
source shows `severity 6`, and an unfamiliar source retains its escaped identifier
alongside the score. A score of zero is retained. A missing score adds no annotation.
Scores use their existing numeric display (`7.0` becomes `7`),
without ranking, rescaling or assuming that a label-origin score is CVSS.

`-o/--output FILE` saves the selected representation; `-` means stdout. Human files are
plain text. Progress goes to stderr; JSON suppresses live progress. Writing to stdout
has no completion message. Saving a file confirms its path after a successful write.
`-q/--quiet` suppresses progress and file-save messages; report content, failures,
actionable warnings and blocked-scan diagnostics are unchanged.
When audit progress reports zero completed packages, the phase line describes
what is starting and includes any positive known total. Later counts describe
the current phase.
Admission/transport/structural decoding failures leave an existing output file
untouched; output I/O failures can leave partial writes. Strings are escaped for
terminal output; color never carries meaning.

| Exit | Audit meaning |
| --- | --- |
| 0 | No unignored finding or actionable gap. Expected Git, Deno, Composer and lifecycle collection limits can remain. |
| 1 | Any unignored vulnerability or credible conditional bundled advisory, native lifecycle event, retained registry warning, outdated version, duplicate group, manifest/lock disagreement, actionable evidence gap or unverified accounting. Preflight drift and empty selection also return 1. |
| 2 | Usage/configuration/credentials/access/upload-limit or caller-action API error; missing/invalid saved input or explanation selector |
| 3 | Transport, rate limit, service/problem execution, malformed/unsupported returned report or output error |

Outdated, duplicate or manifest/lock disagreement findings alone cause exit 1.
This is an attention gate across unignored findings and evidence gaps. When
attention is needed and the service reported zero vulnerabilities, the text report
says so and keeps any reported coverage limits visible. For an unclassified or
unrecognized version change, text explains the limitation and keeps the package,
versions and source. JSON preserves the original classification.

## Grace period for routine updates

`[audit]` in `githits-scan.toml` accepts `minimum_release_age_days` as an
integer from 0 through 65,535. Scan defaults to three elapsed 24-hour days and
omits the request parameter when configured to zero. The service uses the job's
creation time and checks publication age during routine candidate selection.
Security remediation, including changes required to apply it, can use a release
inside the grace window.

The compact report previews the first three outdated packages. It shows
each installed version, the latest registry release, the first affected file
and the number of additional files. The latest release alone says nothing
about project compatibility. Use `--details` for every package and file.
An optional routine target or hold is scoped to the files the service verified. When a qualified newer version is held, the report can show the date
when it becomes eligible and suggest an older eligible target. If a target lacks
a reliable publication date, the report says its grace period could not be
applied. The presence and count of outdated findings apply to the observed
releases independently of routine guidance.

The executing worker records the effective release age in the native report.
Scan checks it before output or save. An older endpoint can reject a positive
setting at submission. A completed report with an unconfirmed setting fails
with exit 3 and request context, without resubmitting. To run against a service
that lacks this feature, explicitly set `minimum_release_age_days = 0`.
Saved analysis retains the report's guidance and confirmation for offline replay.

## Local advisory policy

`[[audit.ignore]]` in `githits-scan.toml` accepts `id` and mandatory nonblank
`reason`. Matching is exact and case-sensitive. Package and bundled findings match
only the reported advisory ID, not an alias. Duplicate IDs, whitespace in IDs,
unknown keys and blank reasons are configuration errors (exit 2). Expiry is not supported.

The service can report the same component finding under another ID, for example
its CVE instead of a GHSA. A component finding therefore matches an entry equal to:

- `advisory_id`, always. This entry takes precedence.
- an ID in `aliases` or `related_advisory_ids`, when `advisory_id` and both lists
  together name at most one CVE.

A finding that names several CVEs can cover more than the entry's author reviewed,
so only its `advisory_id` matches. `audit::ignored_component` owns this rule for
every output and the exit code. `ignore.id` in JSON is the ID from the
configuration, next to the reported `advisory_id`. Text and SARIF notices say
`ignored through <id>` when the two differ. Evidence IDs never select an ignore.

Raw producer evidence is assessed before local policy. Ignored vulnerabilities
remain in the same JSON `vulnerabilities` array with `ignored: true` and
`ignore: {id, reason}`; unmatched findings omit those fields. Summary
`vulnerabilities` keeps the raw total and optional `ignored_vulnerabilities`
counts ignored rows when nonzero. Human output always includes an
`Ignored vulnerabilities` section with reasons, even when mitigation groups
also cover the finding. Producer mitigation evidence remains visible and may
include ignored advisories; it is not a local enforcement verdict. Saved human
explanations also mark ignored problems with the reason.

When all vulnerabilities are ignored, all other finding categories are empty,
and no actionable evidence gaps remain, exit is 0 and the headline is
`No unignored audit findings in available evidence`. The human summary retains
the total and ignored count. When only actionable gaps require attention,
Scan prints `Incomplete audit checks need attention` and exits 1.
[Publisher fix limitations and release disagreements](#observed-component-manifests)
uniquely linked to an ignored component finding remain informational.
Independent coverage failures and accounting errors still trigger exit 1.

There is no category-specific `--fail-on` or configuration equivalent. Audit is
an attention gate across vulnerabilities, maintenance, input disagreements and
evidence gaps. Consumers requiring a different gate can compute it from full
JSON, including `actionable_incomplete`, `issues[].actionable` and ignored annotations; handle exits 2/3
as errors rather than policy findings. No additional flag is needed for that
workflow.

## SARIF for GitHub code scanning

`audit --sarif` writes one SARIF 2.1.0 run to stdout or `--output`. It conflicts
with `--json`, `--presentation-json` and `--explain`. The same renderer consumes
the assessed audit view online and with `--from-analysis`. Neither `--details`
nor color settings change SARIF. Exit policy is unchanged. Omit the flag to
return to text. Run notices include registry warnings, separate upgrade blockers and planning limits,
collapse identical messages at the same level, and summarize unsupported
archives while retaining actionable gaps. Candidate guidance attaches only
to addressed findings whose file scope matches the alert.

GitHub displays only the first location. Scan emits a separate alert for
each proven occurrence of an unignored advisory in an input file. Concurrent
affected versions with separate locations keep their own messages. When only
a file is known, unlocated versions share a file-only alert with guidance
for each version. Conditional bundled
matches also distinguish platform, archive path and digest, component and
component version. A verified lockfile binding locates an archive alert.
For selected components, Scan can instead link the archive to the authored
manifest when each referenced usage resolves uniquely.

Observed component rules use the usage ID, advisory and assessment scope.
The selected `githits-components.yml` locates these alerts. An upstream action
path belongs to the source repository and cannot locate a file in the checkout.
Without a unique recorded manifest, findings remain in run notices. Component
gaps retain their usage and any advisory restriction.
Archive members and observation IDs are never treated as repository files.
Paths are relative to the original scan root, which should be the checkout
root. Scan validates and percent-encodes paths. Without a proven token,
the artifact URI remains and the region is absent, including for reports
and older analyses with no saved locations. A saved analysis cannot
establish that a path still exists.

The audit layer joins service coordinates and input paths to structured
records in the exact validated upload. It keeps a bounded copy during the
request only for repository SARIF or analysis saves. No additional files
are read or sent. Discovery selects files and the catalog identifies formats.
SARIF only projects recorded evidence. Supported records include

- npm and shrinkwrap `packages` installations, Bun package tuples, pnpm
  project `packages` keys with `name@version` after any environment document,
  Yarn classic version stanzas and
  Yarn Berry npm resolutions
- crates.io Cargo entries and Python TOML package tables in uv, Poetry and
  PDM lockfiles, Go module requirements, Composer runtime and development
  packages, NuGet framework resolutions and single-line Mix package tuples
  from the public Hex registry
- declared component targets or explicit versions matched by usage ID,
  target, kind and upstream subpath in the selected component manifest.

Other formats and indirect resolutions without a matching record remain
file-only. The service supplies no token ranges. A name match, dependency
edge, upstream path or repeated version string cannot establish a position.
Optional archive `locations` map original paths to file digests and subjects
with one-based line, column, width and a hashed occurrence identifier.
Scan does not store source text or read the checkout on replay.

**Using SARIF for ordinary Actions annotations**

An Action can read the SARIF file directly without uploading it. Decode
`locations[0].physicalLocation.artifactLocation.uri` once as a repository
path. Use `region.startLine` and `endLine` (inclusive) only with a matching
`result.properties.sourceSha256`, the lowercase SHA-256 of the original
file bytes. Columns count UTF-16 code units starting at one, with an exclusive
end. For line annotations omit columns.

For PRs, compare that digest to the file at the PR head and the annotation
commit. The default checkout can be a merge commit. Intersect the range with
added lines on the **new** side of the merge-base to head diff for that path.
If a digest differs, rescan the intended snapshot before attaching a line
or keep the finding in the summary. Skip inline placement if evidence or
the diff is unavailable. Use an annotation API that escapes file paths
and messages. Never execute strings from the report.

Standalone SBOM audits and their saved analyses record no repository paths.
Scan reports their package coordinates, archive matches and skipped entries
in run notices only. Archive metadata cannot establish a checkout location.

Package rules pair the advisory with the registry and package name. GitHub
assigns severity to the rule, so Scan uses the highest valid score across
its affected files and versions. Each file retains its own alert level and
each version retains its reported severity in the message. Bundled rules use
a separate advisory namespace. Each supplying release and archive retains
its own alert with all matching member paths and match bases. Component
alerts group evidence by usage, advisory and scope.
A stable `primaryLocationLineHash` uses length-prefixed identity fields and FNV-1a
over the rule and file plus archive identity where applicable. A single result
retains its prior fingerprint across version bumps. Concurrent results add
a hash of the native installation path, selector set, framework or resolution
identity to distinguish occurrences. Splitting or coalescing alerts can change
triage identity. Changes to line numbers, ordering, severity, prose
and recommendations leave it unchanged. Malicious findings and scores of at
least 7 through 10 use `error`. Other results use `warning`. Only reported
scores in (0, 10] supply GitHub security severity. These rules also apply to
publisher-label estimates. Severity does not determine the Scan exit code.
Advisory links use GitHub
for GHSA, NVD for CVE and OSV for other simple identifiers.

Advisory fix lists and versions checked against known advisories carry no
project compatibility guarantee. A shared compact plan accompanies only
explicitly addressed findings, restricted to the change paths when supplied.
Ignored findings and reasons, unusable bindings, unlocated matches
and coverage gaps appear in `invocations[].toolExecutionNotifications`.
These notices also retain manifest disagreements, competing Go fixes,
upgrade decisions and search limits that apply
beyond a single alert, including plans with no matching active location.
GitHub may omit these notices from its alert view. Inspect the document and
`run.properties` for completeness and the full audit summary. Execution
success describes report generation even when the audit exits 1.

Scan retains all alerts. Check [GitHub upload limits](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
before uploading large reports. GitHub accepts up to 25,000 results and
25,000 rules per run and 10 MB per compressed file, displaying up to 5,000
results.

## Saved analysis and component investigation

`audit --save-analysis FILE` adds an explicit, new analysis file to the ordinary
one-job audit. The report goes to stdout. To keep both outputs, redirect stdout
to a separate file. `-o/--output` conflicts with this mode, which keeps the
create-only archive and report destination from aliasing within Scan. Known existing
files, directories and symlinks fail with usage exit 2 before discovery/upload;
a missing parent fails before upload with exit 3. Replay rejects report destinations
that alias the saved input. Write-time `create_new` also prevents overwriting a path created during the job.
Live token/client setup is unchanged. The archive is encoded and written before
the report; save errors return 3 without a report or false saved message. I/O
failure can leave a newly created partial archive. Successful saves announce the
path on stderr unless `--quiet`.

`audit --from-analysis FILE` re-renders the saved facts. It bypasses credentials,
HTTP client construction, discovery and configuration. Neither file mode accepts
`-`. Replay accepts `-o/--output FILE`, including explanations. Offline mode rejects PATH and scan-selection flags rather than
silently ignoring them. Human output identifies the recorded timestamp; offline
compact JSON adds `analysis` provenance. Replay uses the current Scan assessment
of stored facts, not a stored verdict or a fresh check. The archive also stores
its explicit local `audit_policy` when nonempty, separate from unchanged producer
facts. Replay validates and reapplies that policy without reading configuration.
Archive format 3 requires producer `components` evidence. SBOM audits add
`skipped_components`, including an empty list when nothing was skipped.
Repository audits omit the list and preserve authored component names. Older readers reject format 3, preventing
them from discarding component findings and reporting a clean dependency audit.
The same offline command accepts raw version 4 through 6 job results and format 2
archives containing version 3 through 6. A raw result carries producer provenance.
Scan archive metadata and local advisory policy are available in the archive
envelope. Historical reports with bundled facts receive the same assessment as
live reports. Version 4 replay retains that version's deprecation warnings and
coverage.
When the current archive omits policy, no advisory ignores apply. Old archive
formats are rejected rather than migrated or reinterpreted.

`--explain REGISTRY:NAME@VERSION` requires offline mode and exactly matches a
vulnerability coordinate. Human output shows the problem, its immediate recorded
requesters, then whole fix alternatives using the same guidance/check renderer as
the compact report. Further recorded requests follow the fixes. Joint changes are
not split and alternatives are not combined. An
unmatched selector is usage exit 2. Inspection preserves the entire saved audit's
0/1 outcome, including unrelated findings/gaps. Explanation JSON has its own
`schema_version: 2`, `kind: audit_explanation`, provenance, selected problems,
source-grouped nodes/relations, remediation, explicit detail/audit issues and
`audit_lifecycle` for the whole saved audit. Native warnings remain visible in
human explanations without changing advisory reference or requester algorithms.

Detailed recommendations also expose `occurrence_scope`: subject references,
per-change references in the same order as the complete change list, and
remaining references. Each set links consumer-local `{source, node}` labels to
`source.id` and `source.nodes[].id`. A null remaining/per-change set means not
supplied; it is distinct from an explicitly empty set. References outside the
selected trace are counted, not silently presented as an empty scope. Unknown
recommendation detail status leaves copy scope unavailable. Partial/multiple-copy
human explanations identify the affected and remaining labeled copies. Ordinary
compact reports omit this inspection-only field.

The pure audit layer owns the archive format and evidence selection; command
handlers own explicit file I/O and presentation. The API DTOs retain the service
facts. The command's change serializer excludes archive-only occurrence references.
Compact whole-report JSON is projected only when writing that output.

Human guidance groups blocker explanations within each alternative, with sorted
unique owner/requirement/path details. Unscoped other-target versions stay in fact
JSON, which preserves every original blocker and its opaque context. Inspection omits a request path
only when it exactly equals the section's source path. Manifest paths that differ
from that source remain visible. Missing requirement values remain explicit;
unrecognized requirement-status values are described as unfamiliar without
interpreting them as planner check states; their raw values stay in fact JSON.

Human inspection groups requests within one source and target occurrence by exact
requirement/status, path/basis, owner role, request kind and relation kind/basis.
The vulnerable dependency is named once above its request section; each line
shows a requested range followed by comma-separated requesters. A single source
already shown by `Found in` uses a plain `Requested by:` heading; multiple sources
keep explicit source paths on their request sections. Further requests
name each target once as a heading above its range rows. Recorded lockfile ranges
from the section source use the bare range; manifest declarations, other paths,
unknown bases and missing requirements retain their explicit context. Every
request item is preserved, including identical repeats. Multiple selected copies
use `Copy nX` headings; other repeated coordinates retain source-local copy
labels. Exact coordinate/path selection, carried internally by the pure audit
layer, identifies immediate targets; the renderer never infers identity from a
formatted package label. Independent request-owner facts remain visible unless
name and version exactly equal the requester occurrence.

Parenthesized qualifiers distinguish otherwise identical visible evidence variants. Further
requests are ordered by shortest recorded distance from the selected copies,
then the target's first relation and the group's first relation/request. This is
finite ordering over the recorded graph, not root-to-leaf path expansion or
native activation. Cycle notes precede guidance. Non-ancestry observations remain
separate after further requests, retaining unknown endpoints and request owners.
Each selected copy without immediate requests is named explicitly before fixes,
even when other copies have requesters. Absence refers to recorded ancestry;
non-ancestry observations may still contain request evidence. Unavailable detail
stays explicit too.

Requester lists wrap between complete items at a soft 100 Unicode scalar values
of escaped text, with continuation indentation two spaces beyond the range row.
A long prefix or item stays intact; no evidence is truncated.
Whole-audit evidence gaps become one reported-count sentence pointing to replay
without `--explain`. The count includes actionable text issue groups,
component gaps and skipped components. Explanation JSON and full replay
retain every gap. Shared fix search limits explicitly apply to the whole
audit. These layout rules preserve ordinary reports, archive and JSON
schemas, flags and exit status.

The repository archive is a JSON object with `format: githits-scan-analysis`, archive
`schema_version: 2`, `writer_version`, `producer_report` and `selected_manifests`.
Its producer report is the consumed typed audit data, including native
observations/coverage, generation timestamp and optional mitigation/trace detail.
It is not the original service JSON. Producer, archive and writing Scan versions
are independent. Required nullable facts stay null; optional fields stay absent.
Native reports without remediation remain saveable.

Reads and bounded encoding are capped at 16,777,216 bytes. Archive overhead can
make a near-cap service result unsaveable; the encoder errors rather than
truncating. Malformed/oversized archives or unsupported archive/producer versions
return usage exit 2, with no network request or conversion. Other open/read I/O
errors return 3. Use the recorded older writer to inspect an old analysis offline;
a new audit is a separate intentional paid operation, never an automatic fallback.
Across supported Scan releases, interpretation may evolve but stored evidence is
not refreshed.

Only consumed fields are saved, except opaque evidence for unknown change-reason
codes retained for forward replay (see checked reasons below). Other unknown
properties, native IDs, endpoint subject
strings and opaque relation/request contexts are ignored. Missing-target requests
retain only typed condition fields used by the command view. Existing blocker
`context` remains an opaque open JSON object for established compact replay
parity; its nested keys are not filtered or printed as human context. Credentials,
API/job URLs, uploaded contents and local absolute scan roots are not added.
Source paths inside the document are display-only and never opened or executed.
The explicit artifact can still contain sensitive package names and relative
project paths.

When trace status is retained, a selected finding/path seeds every matching
coordinate/path occurrence, independently of whether a recommendation exists.
The reverse closure follows only relations with `disposition: standard_dependency`
within one source. Distinct copies retain identity. Known incoming observations
and `kind: feature_activation` observations originating in that closure are shown
separately, with their endpoints retained but marked outside ancestry when
appropriate. Shared nodes and cycles are represented once rather than expanding
all possible paths. Explanation IDs are consumer-local labels; internal archive
refs address retained occurrence arrays and are never user selectors.

Null endpoints, invalid refs/source associations, incomplete/unknown coverage and
unfamiliar statuses stay explicit. A retained trace with no matching occurrence
is distinct from an absent/not-retained trace. Omitted detail cannot be recovered
from the archive. Native feature/platform conditions inside opaque context are
not expanded or inferred as activation, and original parent requests do not
constrain a proposed replacement parent. Existing findings, checks and omission
limits remain authoritative; the client does not perform new upgrade reasoning.

## Fix guidance

Optional native `remediation` is consumed as proposals about the existing findings,
not a change to installed dependencies. The service owns release/advisory/request
checks and joint action reasoning; Scan never matches ranges or solves a graph.
One record's changes stay together. JSON and archives preserve producer order.
Human output groups records by exact subject coordinate. When a partial
proposal addresses other packages but leaves its subject unaddressed, the first
explicitly addressed package owns the group. All other addressed and remaining
packages are named alongside the joint action. A proposal with no reported
benefit stays with its original subject. The JSON subject and finding references
retain the service’s meaning. Compact text and SARIF share a single action
across searches only when the addressed findings, edit, checks, qualification
and material constraints agree. They combine the outstanding findings and
keep conflicting alternatives separate. When an advisory lists the affected
version as a fix, explain the contradiction and exclude that version from
upgrade hints. JSON keeps the supplied fix lists intact.

Detailed text keeps
first-appearance group order and producer order within each group. Records
remain independent without inferred exclusivity or compatibility. Conflict
and coordination warnings remain attached to their records and exact targets.

Default text without a usable explanation section puts uncovered findings,
conditional archive matches and package warnings before suggested updates.
When every proposed update has the same routine absence of whole-project
verification, one caveat covers them all. A subject with a supported action
appears in that section, with supported actions first and
qualified alternatives below them. Other subjects with proposals appear under
Needs a decision. Alternatives are unnumbered. Producer order is retained among
groups and alternatives of the same class. A grouped action keeps all of its
changes together. The terminal presents meaningful constraints and risk beside
the candidate, including named requesters, required edits with recorded ranges,
remaining findings, target warnings, and coordination between recommendations.
It shows primary advisory IDs, supplied severity, and malicious-package
warnings by affected package and path. Uncovered findings and actionable input
or checking gaps stay visible.

The compact candidate preview accounts for each checked advisory once. If a
finding under Still open already represents an advisory for the displayed
target, it also accounts for that ID in the release check. Other IDs can link to
the bundled components section when a checked archive for the exact locked
package and input lists them. The compact line still names what the target's
release check found. The release check does not identify which target
archives contain those components. The detailed candidate retains the complete
list of checked advisory IDs for each release.

Identical request exclusions can share a sentence in the compact candidate.
It shows the target, requirement, source and example requesters, with the full
request list in details. Unchecked requests preserve the exact compared releases,
recorded owners, ranges, input paths and applicability conditions. Shared project
edit procedure and long peer conflict notices appear once per recorded scope.
Each candidate retains the exact edits it requires.

A checked assignment fails when a selected requester version has a required
constraint that excludes another selected release in the same input. Scan keeps
the failed check with the package and shows the full checked assignment in
details. The compact layout puts a proposed action before its scoped exclusions
and remaining advisories. An explanation shared by several findings appears
with the matching checked action when the report identifies one. Other affected
packages link back to that explanation. The preview keeps an explanation when
it would otherwise leave an open package without candidate guidance. An entry
without a candidate or attached explanation uses the first applicable reason
from the recorded checks. A bare recommendation outcome does not establish a
reason. Related-package advisory notes can group their IDs when the recorded
package names, source checks and actions agree.

`--details` restores the uploaded manifest inventory, full fix guidance,
advisory fix hints, search explanations, and maintenance findings. Detailed
guidance inserts a problem-then-guidance section between vulnerabilities and
maintenance findings. Each exact vulnerable component's problem appears once,
with advisory IDs and aliases, supplied severity/summary and source files,
followed by all of its independent alternatives numbered within the group.
The subject appears before related components within its problem block.
Joint findings refer to other components explicitly; a component without its
own subject group is described before the first alternative involving it. Advisory context comes directly from the exact referenced
finding during view projection, with render-only fields skipped by JSON; there is
no second package-name join. One view helper formats human severity for ordinary reports and
recommendation context. Covered vulnerabilities appear in these cards rather than also in the earlier
inventory. Membership uses validated original finding
indices, not coordinate matching; uncovered findings and reports without usable
remediation keep the original vulnerability section. Supplied advisory fix hints
stay attached to their advisory in the card as `advisory-reported fix versions`;
this is advisory evidence, distinct from an applicable recommendation. JSON retains the complete
vulnerability inventory and advisory hints.

Remediation wording and semantic selection live in the audit command presentation
model; native rendering owns grouping, file wrapping and styling. The model also
produces the separate [audit presentation JSON contract](json-output.md#audit-presentation-schema-1).
Its compact summary leads with one alternative's proposed versions, highlights
the main issue and keeps material target warnings with their versions. Supported
upgrades name their advisory benefit and the supplied lockfile scope. A single
recorded project constraint edit with otherwise supported evidence names the
dependency, manifest and current range directly. The details flag gives the
consumer a signal to link to the full blocks for qualified or unclear guidance.
Detailed guidance retains any potential benefit reported for a candidate.

The same model qualifies concise upgrades and detailed guidance. Checked
effects, supporting requests and search evidence remain in the full blocks.
The default layout assigns related finding context to the first displayed
group that refers to it when the related component has no group of its own.
Detailed audit and focused saved-analysis explanation retain producer order
and exact displayed context. Both text modes use the same facts through online
and saved replay. Existing presentation JSON keeps its independent compact
summary and full explanation blocks.
Project requirement/preference edits are described as necessary when applying the
change, distinct from actual third-party requirement exclusions. A supplied
project-owned edit names the recorded dependency requirement, current range and
file as a condition for applying the candidate. Ordinary native output and the
exported compact summary omit repeated owner context when that explanation
already names the requirement and file. Detailed presentation retains it.

The guidance names exact from/target versions, requesting blockers and material
warnings. `Suggested fix` and imperative upgrade wording require observed target
availability, non-affecting advisory checks, matched requirements, an addressed
vulnerability and recognized planning/check evidence. Both use one predicate that
also requires every change to be a recognized upgrade and no reported issue
with a newly required dependency. A partial outcome or a
nonempty remaining-finding list stays candidate-qualified when either the record
checks or any change marks a prerelease target; an unresolved prerelease migration
is never a confirmed fix. Complete proposed prereleases with no remaining findings
retain supported wording and their explicit warning. Weaker facts, missing
addressed evidence, overrides and future strategies retain neutral
candidate wording; partial candidates keep their partial qualifier in the single-change
summary or joint heading. A single change has one qualified summary. For joint
changes, the heading supplies the qualification for each change in the group.
Override strategies use neutral change wording and
retain actual requirement conflicts; Scan does not prescribe an override. Joint action sets stay together; partial results distinguish addressed
and remaining findings. A supported complete proposed fix avoids repeating advisory IDs only when the
record's own findings equal the displayed finding context (coordinate, advisory
and full file set). Candidates retain their supplied `would address` impact even
when a required project edit is their only constraint or they cover the full
displayed set. Partial and cross-package impact remains explicit. Human
`still unresolved` lines keep remaining advisory/package identities visible, including scoped
no-upgrade results with no candidate. A package/advisory present in both impact
lists gets an item-level `(partly)` suffix in both; other advisories are unmarked.
This describes the supplied overlap without inventing copy counts. A partial
record with no addressed references says `would address: none reported`. Subset and joint scopes keep explicit addressed/remaining references.
The shared guidance renderer derives file sets from that borrowed context and
from the record itself. Common change paths are omitted only when they equal
both file sets; otherwise change paths stay explicit. Ordinary audit and focused
explanation use this same comparison, so grouping never broadens a fix's scope. Blockers use
owner, supplied dependency name, requirement, path and readable reasons; role/kind/basis/recorded-status
bookkeeping stays in JSON. Exclusion groups state that dependency requirements conflict with the candidate;
other and unknown groups retain the supplied readable explanation. Each group
keeps its requesting packages, requirements and files beside the explanation.
This does not turn an unevaluated
selector or a deliberate override into a blocked verdict. An override signals
departure from a represented requirement, not proof of a valid package-manager
override or build. Unknown
outcomes, strategies and check values keep a neutral candidate qualification and
an explanation of what could not be determined; raw unfamiliar values stay in JSON.

Constraint groups state each distinct displayed explanation once, in first
appearance order, with sorted unique owner/requirement/path details. Required
project edits, unchecked applicability, actual requirement conflicts and
coordination warnings remain distinct. A conflict can be inbound (an existing
parent excludes a proposed version) or outbound (a proposed version's requirement
excludes a dependency retained in the lockfile). Group wording does not assume
which package must change. Unscoped other-target versions remain in fact JSON;
Scan does not invent their package referent. Matching per-plan limitations need
not repeat a displayed constraint explanation; audit-wide limits remain intact.

The literal change strategy `unknown` says how to apply the candidate was not
determined, while unfamiliar future strategies retain the separate unsupported
vocabulary qualification. `native_applicability_not_checked` explains that the
dependency requirements' applicability to this project was not checked. Neither
promotes a candidate or claims that the project's package manager/build was run.
Route-removal language stays limited to dependency routes recorded in the report.

Blockers may supply an optional `dependency_name`, the dependency identity requested
by the owner. Request details render `express@5.1.0 requires cookie ^0.7.1` when
that name and range are supplied. With a name but no range, it keeps the name and
explicit requirement status, such as `express@5.1.0 requires cookie (requirement
not recorded)`. The name is escaped like other untrusted text. When the optional field is absent,
human blockers show the owner and supplied requirement without an inferred dependency name. Scan never infers this
identity from the owner, recommendation target or opaque context. Compact JSON,
explanation JSON and saved analyses retain `dependency_name` when supplied and
omit it when absent. A supplied value must be a string; null and other types are
protocol errors, matching other optional non-null service facts.
The known `provider_requirement` status reads as “bound to a provider package”;
the raw status stays in JSON. This readable label also applies to unnamed blockers.
The limitation `new_dependency_not_checked` is rendered as “a new dependency was
not checked”; JSON retains the code and the original coverage facts.

Routine unknown catalog freshness, unchecked native resolution, unknown release
withdrawal and unassessed parent search are JSON evidence, not a human checklist.
Candidates remain qualified by their heading and concrete conflicts. Routine
package-manager/build checks in the supplied `not_checked` state stay in JSON;
human output does not repeat a generic verification disclaimer. Unknown future
check values retain their own neutral display.
When requests differ in version preference, guidance explains the difference
and the audit facts retain the count.
Trace retention and omitted graph/detail counts also remain in JSON. Human output
keeps omitted recommendation counts, actionable planning limits and warnings about
the target or requirements. Target-check warnings require an actual proposed
change; a scoped no-upgrade result does not print checks for an absent target.
It adds no generic follow-up instructions.
A scoped negative is separated from source metadata by a blank line and reads
`No upgrade path found among releases known to the service, under the dependency requirements considered.` The
search scope stays explicit; it does not establish that no fix exists.

Joint actions can show `recorded request for TARGET: REQUIREMENT; owner OWNER
[request path]` immediately after changes and their file locations, unless the
checked reasons described below supersede this context. The pure audit trace
selector owns this context and reuses explanation source/reference
validation. Both trace and recommendation detail must be retained; both relation
endpoints must be exact occurrence references of changes whose typed coordinates
match their from versions. Only standard dependency relations with a recorded,
non-null request are selected. The explicitly supplied request owner remains
separate from graph endpoints, since they can differ. Identical display facts
deduplicate in producer order; distinct request paths retain separate lines.
Missing/unknown detail or unverifiable identity supplies no optional context;
normal findings and actions keep their existing behavior. This is neither a
package-name join nor range evaluation, target inference, or a causal explanation
for a selected parent upgrade. The same context appears in ordinary and focused
saved explanations; it does not add JSON or saved-report fields. Availability of the optional context depends on supplied retained evidence.

The default terminal report can also show one recorded requester beside a
suggested single upgrade that has no displayed constraint. It selects the first
recorded third-party request for the exact changed occurrence in producer order.
The relationship and both endpoints must share a recorded source, and the
associated change must identify one occurrence with a matching coordinate and
a source consistent with any supplied change paths. The requester line shows
the supplied owner, requirement and authored path. It gives one example when
several packages request that copy.

### Project verification

The service's `project_verification` describes replay of the exact changes
on one action under the reported project inputs. It can report a solution, a
conflict, partial or interrupted checking, or that replay was never reached.
Scan uses the same descriptions for all ecosystems. An exact action can include
a requirement edit, a project setting such as a Go directive, or both. Each
scope names the changes it covers, the source paths, and any supplied authored
edits, checked contexts, policy conditions, and reason or next step. A
recommendation with a proven project conflict or an unfamiliar verdict is
shown as a candidate.

Scan identifies routine unchecked scopes by their outcome, reason code, and
next action. Text describes the missing project check in Scan's own words and
shows any additional caveat supplied by the service. Saved reports and factual
JSON keep the original message.

V3 can attach project verification to rejected actions in search details.
V4 can attach it directly to the rejected path in `path_explanations`.
Scan shows each rejected action with its own releases and scopes, including when
another candidate was selected. Both forms survive saving and replay. Older or
trimmed reports can omit the field. Guidance describes the missing evidence and
continues to show recorded request checks and blockers.

When an authored Go directive edit matches the independent Go reason on the
same scoped change, the action shows the edit once and names the requiring
release from the reason. Both facts remain available in saved reports.

Project verification records the result for one action. Advisory selection,
added-dependency checks and remaining findings keep their own evidence. For
example, Cargo project-resolution branches keep exact selected workspace releases
and their advisory checks. Its search diagnostics can still explain an affected
release retained by another requester or a missing input that interrupted
checking. The shared project verification record supplies the outcome and exact
member edit when available.

### Checked reasons beside changes

Optional `changes[].reasons` carries service-owned checked effects. Human output
attaches each effect directly to its change: acceptance of a dependency target
that the current requested range excludes, removal of a represented route, or
addressed advisories. These are not proofs of unique necessity, global range widening,
removal of every installed copy, or native resolver/build success. Strategy,
blockers, advisory coverage and verification checks retain their own meanings.

Ordinary output shows a concise `why` line. A single-change advisory explanation
is omitted when its finding identities equal the record's addressed findings,
which are already explained by the problem and impact lines. Joint changes keep
per-change attribution. The displayed source path is omitted only when the same
single path belongs to that change and is already displayed by `Found in`,
`Change in` or its `files` line. Identical reason text
within a change is shown once; distinct paths remain separate.

`--explain` also shows original and replacement requests, keeping their explicit
owners, authored dependency names or capabilities, requirements, statuses and
source paths. Request owners need not equal changed packages or graph endpoints.
Empty original-request lists on route removal add no fabricated request. A
reason's canonical dependency target never replaces an authored alias.

Absent reasons retain earlier output. `unavailable` and unfamiliar codes add no
ordinary explanation; inspection explains that the report includes no checked
explanation, or that Scan cannot interpret an unfamiliar reason. Raw codes stay
in JSON. Trace omission does not erase the service's inline
boundary evidence: it still describes a represented route at its source, never
all matching copies. Existing record-wide request context is suppressed only
when every change has a substantive known reason and at least one reason describes
a checked dependency boundary (target acceptance or route removal). Advisory-only,
mixed or unavailable reason coverage keeps that factual context without attempting
identity joins: advisory effects do not explain requests between changed packages.

The API decodes consumed known reason fields strictly and ignores unused known
occurrence references, declaration references and request context. Existing
type-only array handling remains: empty arrays are tolerated, although current
producer schemas require some arrays to be nonempty. An invalid consumed advisory
finding reference follows the existing unverified-remediation rule. Compact and
explanation JSON resolve finding references to package/advisory/files identities
and expose no raw reason indices; see [JSON contracts](json-output.md).

Saved analyses retain the consumed known subset. Unknown reason codes are the
explicit open-evidence exception: their opaque evidence is retained in the saved
wire projection so a future reader can recognize it. That evidence is neither
interpreted nor emitted in compact/explanation JSON or human output. Unknown
fields on known reasons remain ignored. The optional reasons field may be absent.

The service's `change_reason_deadline` and `change_reason_membership_limit` limits
read as time or requirement-check limits reached while checking change reasons.
Some explanations can be unavailable while selected recommendations and their
independent checks remain intact; Scan does not turn a proof limit into a failed
recommendation or a new exit condition.

`withdrawal` describes release yanking/retraction, not advisory
withdrawal. The service excludes withdrawn advisories and known withdrawn release
targets before mitigation planning; Scan does not reclassify advisory eligibility.

Audit JSON includes optional `remediation` with status, recommendations,
trace status, omission limits, and candidate and scope explanations. Records
retain subjects, outcomes, changes, independent check verdicts, resolved,
addressed and remaining findings, limitations and the supplied search domain.
Finding references become package/advisory/files identities. The standalone
JSON projection groups known recurring causes within a decision and filters
routine passing request clauses. It preserves specific project edits and
selected blockers. The audit command owns this projection so live and offline
whole reports use the same grouping. See the [JSON contract](json-output.md#remediation-causes-in-whole-report-json).

The open cause witness can include report-local declaration references, search
counters, and fields that Scan does not interpret. Compact JSON strips
redundant declaration references on known direct request causes. Legacy blocker
context and other retained open witnesses can carry future keys. Human output
uses the owner, authored dependency, requirement, path and reason supplied for
the check. Scan treats context and returned paths as evidence and never opens
or executes them. Optional change flags preserve absence separately from false.

Consumed structures/types are strict, with open string vocabularies. A malformed
consumed type is a protocol error (exit 3) and leaves an existing output file
unchanged. Pure interpretation checks only consumed finding-index bounds and the
required search-domain prerequisite for a negative; it does not impose a disjoint
or exhaustive partition on the producer's finding lists. A contradiction suppresses
the whole optional action section and adds one report-unverified issue, setting
incomplete true and exit 1 while preserving original findings. JSON remediation
is omitted and the issue alone explains why; no unavailable-planning note prints.

Producer absence means planning was not assessed/retained; JSON omits remediation
and vulnerable human reports say so once. Finding-free reports gain no banner.
Optional planning failure/limits alone do not change base completeness or exits.
Proposed actions never clear original findings. A no-upgrade-path conclusion is
restricted to its supplied represented-request and observed-release domain;
unfamiliar scope values produce no negative human conclusion. Missing/omitted
recommendations are never evidence that no mitigation exists. Native resolution,
build success, API compatibility and runtime applicability remain unproved.

Human compact presentation uses trace status and omission facts without graph
details. Saved analysis retains the consumed graph for offline inspection and
the compact JSON projection. Replay and inspection make no API call.

## Wire and interpretation boundaries

`api::AuditApi` is injectable independently of `SbomApi`. `HttpSbomApi` implements
both using one internal operation selector and one submit/events/result path.
Audit requests `kind=audit&format=json&report_version=6` in the query, leaving multipart files and
canonical upload-size estimation unchanged. Result media is `application/json`.
One accepted job is never resubmitted for an events/result failure. Current full
snapshots replace progress even when revisions are equal; reconnect starts with
latest state, not replay history. Known terminal states close consumption.

`assessing` displays measured assessment counters after work completes for any
package. A zero-completed snapshot uses the audit phase-start wording described
in the command contract. A `remediating` snapshot displays
`checking remediation options...`. Completed assessment and enrichment counts
from earlier phases are omitted during this stage. Short-lived stages can pass
between snapshots.
Unfamiliar phases display a generic stage, and unfamiliar failure codes use a static
safe diagnostic. Unfamiliar job states stop with a protocol error because their
terminal semantics are unknown. Each read has the established timeout; there is no
global reconnect count or new polling fallback. Explicit HTTP 429 refusals at any
request share the [bounded rate-limit policy](sbom-api-contract.md#rate-limit-recovery).

`api::audit::Report` decodes version 3 native lifecycle evidence, version 4 legacy
deprecation with compact decisions, version 5 native lifecycle with compact
decisions and version 6 with upstream support. Structural validation checks required fields, including required
nullable fields. Live Scan requires service support for version 6. Unsupported
live versions fail with the result request ID. If the service rolls back its
version 6 support, share that request ID with support. A newer returned format may
need a newer Scan release for future audits. Keep a v6-capable Scan for replay of v6 results when rolling back to a reader that only supports v5.

Pure interpretation checks common advisory/outdated coverage, summary/group/gap
counts, duplicate origins, and the reported native lifecycle or deprecation evidence. The compact report has
no full input/occurrence inventory to reconstruct: reported exact coordinates
provide only a lower bound on `summary.dependencies`. Unattributed requirements
select no target and can name a separate manifest path. Qualified advisory rows
can remain meaningful gaps even when they are not counted as unknown advisories.

Native event identity is registry/name/category/kind/scope/source/affected-version.
Each event retains all distinct source-version/time/reason/reason-code/replacement
observations and their exact affected coordinates with nonempty unique selected
paths. Known package scope has a null affected version; release/file scope has a
version. Source authority and accepted selected-version spellings can differ, so
Scan does not equate them or canonicalize package identities locally. A source
observation time is acquisition evidence, not a status-change time or freshness
promise. Replacement advice is labelled as the publisher's, never a verified fix.

Each of deprecation, withdrawal, registry archival and repository archival
partitions eligible candidates into checked, unknown, not-collected and NA.
Candidate totals, overflow-safe partitions, per-facet unknown rows, event and
retained-warning totals, reference coherence and the combined incomplete-check
count are reconciled. Incomplete checks sum advisory unknown/unsupported counts,
outdated metadata-gap rows and native unknown rows. No local registry capability
rules override those outcomes. A positive may coexist with an unknown, notably
partial PyPI file withdrawal; findings are not required to be checked negatives.

An ambiguous retained NuGet warning appears once with its supplied reason and
native uncertainty. Hex retirement, yanking, retraction, unlisting, package
abandonment/discontinuation and Go module deprecation keep their native meaning.
A package-wide finding is not relabelled a deprecated selected release. Native
counts do not alter advisory counts or the service's upgrade-selection authority.
Remediation's current `deprecated_target` flag remains producer-supplied evidence,
independent of the removed coarse audit list.

Lifecycle not-collected and NA outcomes are collection limits, not findings or
incomplete checks. JSON carries all four facets; `--details` shows supplied
counts/registries. Help/docs describe routine capability limits instead of
repeating archival/NA notices on every ordinary audit. Both archival facets are
currently not collected; Scan acquires no registry/repository status. PyPI
native deprecation NA does not assert a negative withdrawal check. Genuine unknown
and failed observations stay visible and incomplete. Outdated not-collected and
advisory unsupported outcomes retain their separate gap behavior. Only native
lifecycle facets define not-applicable coverage; outdated metadata has checked,
unknown and not-collected outcomes.

A package advisory result can coexist with incomplete checks of the release's
source. Scan retains the advisory finding and the coverage gap independently.

Empty findings and zero candidates
never establish health. Headlines describe available evidence, not universally
checked safety. Coverage reflects the service's accepted observations, not global
freshness or an observed installation. Scan neither assesses advisories nor
solves dependency constraints.

Semantic discrepancies are rendered as a **report unverified** issue, return 1 and
retain the findings with a focused consistency issue. Structural decoding alone
cannot establish a clean scan. Parser completeness is open source applicability, not
a universal `complete` token: package inventory and relationship detail are
different facts. Scan consumes backend source coverage instead of duplicating
parser-family rules. When only actionable gaps require attention,
the headline reads `Incomplete audit checks need attention`.
Actionable exclusions appear once under **Packages not checked**,
with their reason and files, separately from **Incomplete checks**. A non-registry
source is ineligible for registry matching, not a failed package lookup. The wire
reason does not distinguish local workspace packages from every other non-registry
source, so Scan does not label them all local. Exclusions retain JSON `incomplete` as a factual qualification. Pure
assessment owns `actionable_incomplete` separately from findings, and the shared
view retains both decisions in human output, JSON and saved explanations.

Only the exact producer reasons `git_registry_checks_not_supported`,
`git_dependency_graph_unavailable` and `git_source_binding_unavailable` identify
expected Git limits. These appear as concise **Coverage notes**, including in
quiet reports, and do not independently cause attention or exit 1. Each compact
issue has `actionable: false` for these reasons. Explicit `non_registry_source`
rows in `unknowns.excluded_dependencies` are also informational; that same
reason in source, resolution, vulnerability or metadata gaps remains actionable.
For Deno, the service uses the lockfile without inspecting implementation files.
Unattributed inline imports are routine and appear in detailed and JSON audit
output. URL imports outside the graph and explicitly excluded JSR advisory
checks are informational. The default report shows one note per affected check,
and `--details` shows its file and package attribution. The compact report retains
these gaps with `actionable: false`. Other file and package-check failures still
require attention.

Composer reports can supply platform evidence for the selected install view of a
lockfile. The default report groups available incompatibilities and unverified
outcomes by lockfile and capability. It also counts proved incompatibilities
that exceed the service's example limit. For a missing target it points to
`composer check-platform-reqs --lock` in the deployment environment. The
runtime-only view adds `--no-dev`. A direct
comparison can fail while incomplete supplier evidence leaves the overall result
unverified. Scan suggests including the same-directory manifest when it was
absent from the upload. For a proved conflict with the declared target, Scan
points to `config.platform` and compatible dependencies. `--details` shows the
bounded clauses, requesters and recorded targets. Compact JSON and saved
analysis retain the typed evidence. A matched
declared target describes the recorded settings. To record an intentional
target, configure the capability in `config.platform`. When the locked versions
meet the new target, `composer update --lock --no-install` refreshes the lock
without changing package versions. If they conflict, resolve compatible
versions with Composer. Use the platform check on the host to verify its
actual runtime and extensions.

Older Audit v3 reports can omit the typed section. Their generic unverified
platform and resolver-policy issues retain their details-only human wording.
Unverified platform issues remain informational and proved incompatibilities
remain actionable. The service checks advisories against the recorded packages
independently of platform evidence.

Other causes have `actionable: true`. Mixed source
reason lists split into informational and actionable subsets before grouping;
resolution diagnostics cannot borrow the other class's message. Missing/empty or
unfamiliar causes, actual source contradictions (`recorded_git_source_differs`),
unsupported generic sources, missing files and lookup failures remain actionable.
All rows still participate in count and attribution validation; an inconsistent
report is actionable even when its named causes are expected limits.
Non-registry exclusions appear in **Coverage notes** with package/version and
files, without a manual-review instruction. Their compact JSON `issues[].reason`
now contains that explanatory sentence rather than the earlier short label
`non-registry dependency`; consumers classify attention using `actionable`, not
this display text. These exclusions mean registry checks do not apply, not that
the package is local, safe, or fully assessed. The producer
reason does not establish license eligibility or license policy compliance.

`incomplete: true, actionable_incomplete: false` does not imply exit 0: independent
advisory, native lifecycle, maintenance or disagreement findings still cause exit
1. Expected-only limits with no independent findings exit 0 while retaining their
factual incomplete status. Unavailable Git bindings remain unknown; no Git source
is treated as a checked registry release or an empty dependency graph. Standard
producer caveats stay in help/docs; these result-specific coverage notes are always
visible. Producer notice inventories are ignored. Saved analyses retain
the consumed producer fields. Replay applies the same interpretation.

Composer advisory selection groups observed candidate blocks and resolver coverage by
manifest. For a blocked release, Scan names the package, exact candidate and reported
advisory count. A failed selection explains that the remaining releases could not
satisfy the project requirements. Scan identifies an exact pin only when the report
records a matching requirement for that candidate and path. Before changing
the pin, it asks users to check whether their project can use a release
outside the ranges flagged by Packagist.
When Audit proposes an upgrade for that exact release and manifest, Scan
shows the proposed version and the recorded constraint in the mitigation
section. Project verification describes the proposed edit and its replay when
supplied. A proposal with a proved project conflict leaves the Packagist
guidance visible.
Blocked candidates alone can be part of a successful selection.

A missing policy, unreachable advisory source, unusable advisory record, unverified
alias or service check failure has its own explanation and verification step. For
Packagist source failures, Scan distinguishes a stopped selection from selection
that continued with incomplete coverage. The default report summarizes findings
at a failed manifest selection by candidate. Findings at recorded lockfile
occurrences remain independent. JSON and `--details` retain the individual findings.

Compact JSON retains issue attribution and adds `composer_advisory_selection`
keyed by manifest path for candidate evidence and limitations. Saved analyses
retain the consumed declaration contexts and replay the same section.
Explanation JSON exposes whole-audit evidence as `audit_composer_advisory_selection`.

Duplicate version rows name their files and requesting origins with
literal recorded version/tag requirements. JSON adds compact `origins` rows under
each version (`file`, optional requester/requirement/attribution basis, open
status). Requesters are names with a version suffix only when recorded. Missing parent, not-recorded,
withheld and ambiguous requirements retain their explicit status; unfamiliar
statuses remain visible. Human output recognizes `parent_release_declared` as
published parent-package metadata. Its requesting package and range are useful;
the source alone is normal enrichment, so no generic provenance banner is printed.
Specific missing or uncertain information remains visible. The internal token is
retained in JSON and omitted from each human row.
Metadata supplements requirements absent from uploaded evidence; this does not
prove activation or historical selection. `parent_release_compatible` renders as
`possible requester: requests@2.32.3 (requires <4,>=2)`: the published requirement
fits this source-local version, but no incoming edge is observed. Several versions
may match, and explicit `parent_not_recorded` evidence remains beside possibilities.
`recorded` and exact-edge `parent_release_declared` keep ordinary requester wording.

Compact JSON origins retain the producer's optional open `attribution_basis`.
Known values are `lockfile_recorded` (native target), `manifest_lock_agreement`
(current uploaded declaration agreement), and `published_requirement_compatibility`
(a static published-version possibility). These values may appear on observed as
well as possible origins; they do not promise historical solver choices. Missing
or null basis is omitted, and unfamiliar basis text is retained. This useful field
is included in compact audit JSON. Declaration-context inventories stay in the producer's report.

A file shared by every version, origin and unattributed requirement is named once
on the group; mixed and inconsistent paths retain precise per-version/request
attribution. Repeated identical useful origins are deduplicated.

Group-level `unattributed_requirements` retain requester, file, optional requirement,
requirement status and target status. They select no version and are never joined
by name. Human output labels these 'Declarations without a recorded dependency
link'; it does not repeat an untargeted status on every row. Explicit absence and
unfamiliar target states remain separately labelled. The coverage reason for an
untargeted request uses 'dependency requirement without a recorded link' in both
representations. No candidate is filtered or assigned locally. The producer omits release-only unlinked declarations. Uploaded/native gaps remain visible. No requesting origin or requirement is inferred when the service did not record it.
Multiple versions and overlapping ranges do not establish conflicts, satisfaction
or reachability. Native missing-input diagnostics and automatic Cargo/npm/Bun member
evidence follow the [workspace evidence boundary](#workspace-evidence-boundary).

Source fixed-version proposals and verified remedies are labelled separately.
Verified remedies describe selected advisory evidence for one exact coordinate;
neither field guarantees global safety/freshness, installed-build coverage or
compatibility with caller constraints. Latest versions are metadata evidence.

## Validation and limits

Deterministic trait, pure, loopback and real-binary tests use authored synthetic
fixtures, including `tests/fixtures/audit/native-findings.json`. They verify each finding category, clean
and gap-only outcomes, semantic discrepancies, native and unsupported versions, compact JSON
allow-listing, duplicate origins and unattributed requirements, streams/files,
progress/reconnect/terminal behavior, failures and result limits. Existing
SBOM/license regression cases protect shared preparation and transport.

Live checks require an environment-matched `GITHITS_API_TOKEN`. Scan never
acquires credentials itself. A test launcher may capture
`npx -y githits@latest auth token` privately and provide its stdout only through
the Scan child process environment; no token goes in arguments, logs or files.
The token must come from the CLI login environment that matches the origin in
`GITHITS_API_URL` (production by default); the CLI's `GITHITS_ENV` selects its login
namespace and does not configure Scan's origin. Disable shell tracing and fail
closed on unsuccessful/empty token acquisition. See [README authentication](../../README.md#authentication-and-environment)
for shell examples. The ignored audit live test fails if selected without a token.
Loopback tests verify consumer interpretation, not deployed service behavior.
Live qualification must be scoped to the exact inputs and claims being checked;
a small fixture does not establish large-workspace capacity or complete coverage
for an ecosystem. See [audit qualification](audit-qualification.md).

Limits stay in the API boundary: 256 files, 5,242,880 bytes per file,
8,000,000 encoded upload bytes, 1,024-byte paths and 16,777,216 result bytes.
Upload selection/read/normalization and authenticated transport remain single paths;
no cache, queue, lock, execution mode or dependency is added.

## Actionable input gaps and file lists

Native resolution diagnostics may supply `required_path`, a safe request-relative
required manifest path. The API decoder accepts an optional string and rejects
wrong types. Compact issues retain sorted unique `required_files` only when
present. Neither interpretation nor rendering opens those paths or resubmits a
job. Missing/null fields remain absent; unknown reasons stay visible.

A file-level (name-null) resolution diagnostic whose exact reason already appears
in that path's source gap joins the same source issue, retaining the source's full
reason set and every required path. Package-specific and unmatched diagnostics
stay separate. This removes repeated descriptions without weakening completeness
assessment or discarding mixed source gaps. Known input/requirement/capability
reasons get plain wording; no unknown package or installed-state inference is made.

Both output formats describe incomplete dependency groups, unsupported manifest/lock
comparisons, unavailable advisory affected-version ranges, unavailable dependency
lists and unresolved dependencies in plain language. Missing advisory ranges keep
their package, advisory and source-file context. Equivalent unresolved-dependency
reasons appear once; unknown future reasons remain visible. These translations
do not change summary counts, coverage assessment or exit status.

Unresolved activation is described as dependency activation that could not be
determined; incomplete dependency lists stay explicit. A version the service
cannot evaluate is not labelled an invalid lockfile: branch versions can be
valid package-manager input while remaining outside an assessment's support.

The supported-input remedy is to check discovery/ignore/exclude rules and list
available manifests in `[lockfiles].manifests` in `githits-scan.toml`. Human output
prints this shared remedy once per issue section. Per-path selection-state explanations require actual selection evidence; Cargo
member selection follows the shared upload boundary described below.
If a producer omits the optional required path, Scan keeps the generic incomplete
reason and never fabricates a filename.

Human manifest and required-file lists stay inline when the
whole escaped line, including label and indentation, has at most 100 characters.
Longer lists show a count and each full path on its own line. JSON retains all
paths. `UNUSABLE_MANIFEST` advises `--exclude <glob>` for unrelated projects or
fixing relevant inputs; paired manifests follow selection of their lockfile.
See [qualification procedures](audit-qualification.md) for the evidence needed
before claiming ecosystem or runtime support.


`unmet_dependency` identifies a missing non-optional native target;
`unresolved_dependency` identifies incomplete requirement resolution. Both use
neutral unresolved-dependency wording, and equivalent visible text is combined
without changing the underlying coverage facts.

## Workspace evidence boundary

The service owns native membership, activation, lock ownership and applicability
proof. Scan's selection layer owns bounded discovery and explicit configuration;
it must not infer membership from a package name, `publish = false`, or missing
registry source. An unproved Git/path dependency remains an explicit gap. Shared
workspace locks must not be replaced by fictional member-local locks.

Automatic Cargo evidence follows [discovery's member selection contract](discovery.md#cargo-member-evidence).
Supported npm/Bun evidence follows [its bounded declaration contract](discovery.md#javascript-workspace-member-evidence).
Other native families still require a qualified admission contract that associates
members with their owning locks without independently resolving unrelated projects.
Missing-input diagnostics name only producer-supplied paths; ignored/missing/excluded
causality requires actual selection-state evidence. Explicit `[lockfiles].manifests`
remains available for additional intended inputs.

### Native input diagnostics

Optional `unknowns.resolution` request fields retain the missing target (`name`),
`requester` name/version, `requested_requirement`, `requirement_status`, native
`kind` and `requester_scope`. Only `unmet_dependency` proves a missing required
native target; absence is not inferred from a peer/optional kind. Requirement
status is `recorded`, `not_recorded` or `withheld`; unknown future values stay
neutral. No range is inferred when unavailable. A requester-bearing unmet row
attaches to a source gap on the same raw path and matching raw reason, preserving
distinct requester/range/condition rows without repeating the file-level issue.

The command view and archive consume only known native condition fields:
`marker`, `requires_python`, `marker_unavailable`, `requested_extras`,
`dependency_group`, `bundler_source_pinned`, `bun_bundled`, and
`paket_restriction` (`syntax`, `expression`). Coverage/target-status telemetry and
unknown context keys are not persisted. Conditions remain facts, not proof that
a dependency is active on the current machine.

### Declaration and lock disagreements

Optional `findings.manifest_lock_mismatches` retain source `path`,
`declaration_path`, dependency `name`, declared requirement/status, locked versions,
recorded requirements, declared/recorded scopes and reason. The reasons
`locked_version_does_not_satisfy_request`, `recorded_requirement_differs` and
`recorded_dependency_scope_differs` are distinct; unknown reasons stay explicit.
The renderer supplies purpose-specific reconciliation guidance, not a local range
comparison or an unconditional upgrade instruction. Opaque producer remediation
text is not consumed.

These findings alone produce attention exit 1, consistent with other findings.
The optional `summary.manifest_lock_mismatches` count is checked against the list;
a disagreement marks the report unverified/incomplete, not a decoding failure.
Empty attribution paths or a recorded null/empty requirement also mark consumed
new rows unverified. These optional evidence fields may be absent in native v3 reports.
Compact audit JSON uses schema 3 and explanation JSON uses schema 2. Saved analyses use format 2 or 3 with
producer report 3 through 6. Replay retains the findings, and vulnerability explanation still selects a component from the full
analysis without hiding its overall outcome.

Scan does not yet request native dependency groups. Group defaults and reconciled
coverage remain separate product work; there is no universal production group.

## Extension boundaries

New output formats and CI integrations must consume the same curated result,
escape untrusted text, preserve gaps and exit semantics, and avoid invented file
line numbers. An HTML report should work without a server or remote assets.
The attention gate covers unignored findings and actionable gaps. Advisory ignores
have exact-ID, repository-wide scope with mandatory reasons and no expiry.
Linked IDs select component findings only; package/path constraints are not
selectors. Any future category or severity policy must define missing severity, malicious evidence and incomplete
checks explicitly, and cannot erase unrelated gaps. Saved-report comparisons require stable finding identities,
source scope and coverage comparison: absence from incomplete evidence cannot
prove resolution or attribute a change to a pull request. Migration explanations
need qualified release/source evidence and a bounded cost model; an advisory fix
version alone does not prove API compatibility.

Scan's useful distinction is joint security and maintenance guidance with
inspectable evidence limits. No comparative accuracy, coverage or speed claim is
established by the presence of license checks, offline replay or remediation.

## Public schema publication

The public OpenAPI publishes audit v3 through v6 and the native lifecycle and
bundled evidence schemas.
Some recommendation, blocker and qualified mismatch fields remain partially
described.
Do not infer generated-client discovery from an outer type's presence. Before a
contract-dependent change, verify the actual emitted fields and public schema at
their owning boundaries; keep this qualification distinct from runtime support.

An unmatched saved-analysis `--explain` selector reports up to five unique
vulnerable coordinates from that report, ranking exact names and substrings
before spelling distance with deterministic coordinate ties. Suggestions never
select a component automatically; matching still requires the exact coordinate.

### Checked requests in joint upgrades

When the service checks a requirement from one proposed release against
another proposed release, audit can show the checked range beside the changes.
For example, `Checked together: parent@2.1.0 requires alias ^1.1.0, which
npm:demo@1.1.1 satisfies [package-lock.json].` The authored alias comes from the
request and the checked version names the canonical dependency.

Scan requires a matched check, a recorded third-party requirement from the
exact replacement requester release (`exact_parent`), complete declarations,
an established binding, required participation and a matched effective
required range. The requester release and target
must be distinct proposed changes covering the recorded file. If the requester
name and version match changes from multiple registries in that file, Scan
cannot attribute the check to a single release. The line applies
to that requirement and file. Other blockers or search limits can still qualify
the option. Details name material limitations where the service could not
establish a check. A checked effect that already names the same replacement
request can share the new line while retaining the distinct original request
evidence. The [JSON contract](json-output.md#checked-requests-in-recommendations)
describes the retained facts and replay behavior.

### Explaining incomplete upgrade searches

The command presentation layer also explains the optional whole-search evidence
in recommendation `search_details`. Its [JSON contract](json-output.md#whole-search-evidence)
defines retention, association and the consumed witness subset. These obstacles
include losing alternatives and stay separate from selected-action checks.
Neither a failed lookup for another candidate nor an empty retained collection
changes the selected fix verdict or exit status.

Detailed and focused text group search explanations under one `Upgrade search`
heading. When the default card shows exactly one advisory with a title, it puts
the advisory first if an alternative lists the finding as remaining and no
suggested alternative addresses it. With no candidate, that row already identifies
the sole remaining finding. The card keeps a candidate's own requirement conflicts
beside it, including the named dependency and requested version when supplied.

Default text keeps material search limits for unresolved decisions and can
show one retained example per decision. Search examples carry a label even when
they appear beside several alternatives. A requirement comparison with a known
cause takes priority when its target matches a displayed release and its request
matches a recorded blocker by owner and version, file, dependency name and
range, declaration kind and evidence basis. The example identifies the release
it compared and keeps conditional participation explicit. In other cases the
example prefers a named check with a translated cause. A search detail can
describe work on another alternative.
It does not establish why the whole search was limited or change the candidate's
verdict.
For decisions with no candidate, the presentation JSON's compact summary also
keeps the aggregate limits and a separately scoped example.

If a recorded requirement could not be linked to a locked copy, the report names the supplied dependency,
range and file. It names a requester only when the source supplies one.
When missing dependency information also limited the search for updates to
requesting packages, the default combines that qualification and the declaration
in one explanation. The declaration is one example of the missing information.
Distinct recorded search limits each appear once per group, including when the
report omits the declaration evidence.
Report-wide limits such as a planning deadline or omitted recommendations
appear once in the default report.
Each shared explanation names the operation, affected package/version, request or
source, and supplied cause in a short statement. Do not repeat a search prefix or
add a generic reassurance about the selected fix. Known local/shared budget scope
remains in JSON; unfamiliar scope stays explicit.

Name the affected package, version, request or source and the operation that
failed or stopped. Translate known reasons using the evidence carried by the
check. If there is no translation for a reason, show a readable form of the
reported value and identify it as a service reason. Keep the exact code in JSON.
Do not derive a specific failed lookup or request from flattened
limitation strings. Legacy limitations identify
the operation and explicitly state when that limitation does not identify a
specific check. A report lacking detailed search evidence says so. Text names
the size limit when the report records both omission and the size limit. Evidence
absence in older reports supplies no inference that details were cut for size.
The service retains each recommendation's search explanations as a collection.
When one collection exceeds the remaining report budget, another recommendation
can still retain its complete collection.
Do not remove selected-plan qualifications merely because another search detail
has the same reason code.

Requests retain authored names, aliases and capabilities separately from owners
and canonical candidate targets. Conditional participation stays conditional;
unestablished participation is described only when supplied. Recorded condition
expressions do not establish active features, markers or platforms. Witness
counters and occurrence references are not explanations, and package-manager or
build success is never inferred. Online and saved replay render the same shared
blocks without additional analysis or token use.

### Checked Go upgrades

For a Go recommendation, a `go_directive_required` reason binds the module
upgrade and exact directive to the named manifest. The action shows the
existing directive and the released module that requires the new minimum.
The module that imposes the minimum may be a dependency of the upgrade
target. Inline edit evidence remains usable when the producer omits trace
detail. The saved analysis retains the directive and its occurrence references.

The backend sends a fix that keeps the current directive before a fix that
raises it when both are verified. Scan keeps that order and tells the reader to
choose one when two Go targets conflict on a shared change occurrence. An
individual recommendation owns its selected modules and advisory results.
Go `project_resolution` evidence represents new or changed module versions in
the checked build list. The human report shows those exact releases and the
results of their advisory checks with the corresponding action.

A stopped or failed candidate check can coexist with a checked Go upgrade.
The renderer shows the recorded check and its input or dependency without
weakening the verified action. All evidence comes from the decoded report.
Older reports may omit these optional fields.

Version 4 records decision causes on selected recommendations, candidate paths,
and finding or report scopes. Scan uses the supplied scope and check witness to
name the release, input or requirement and describe the observed result.
Default text and SARIF group repeated blockers by cause, naming the packages
whose upgrade searches encountered them. Each package list identifies the searches
that encountered the obstacle. Keep report-wide limits separate from package
limits, and retain distinct releases and advisory IDs for advisory blockers.
A rejected candidate shown individually keeps its own blockers, even if its
project check succeeded. A successful project check alone does not warrant
repeating a rejected candidate whose blockers are already grouped.
Individual recommendations keep their own project edits and an example of repeated
conflicts. A failed advisory range check means the service could not evaluate
which versions an advisory affects. It says nothing about the syntax of a
project requirement.

Specific actions, including retry and input guidance, stay with their checks.
Generic prompts to review a requirement or consider another release appear only
in the full explanations. `--details`, focused replay and presentation JSON keep
the individual candidate paths, requirements and scoped checks. Report-size omissions remain
visible even when the report retained the verified upgrade.

When a single uv project matching check affects a majority of recommendations,
native text shows the file pair and the number of affected recommendations
once. Affected recommendations and candidates refer to the shared note.
Distinct checks that each affect a majority stay with their own scopes.
A named lockfile identifies its expected manifest in the same directory.
The failed match alone does not establish whether a project file was uploaded.
An override check describes the package combination examined and includes the
recorded requirement when supplied. Focused replay, presentation JSON and
SARIF keep the relevant note with individual candidates. Factual JSON retains
the original reasons and evidence.

### Checked additions

When a recommended change introduces a dependency request, Scan shows the
authored name and requirement beside that change. It names the canonical
selection and gives the advisory result for each supplied exact root or
transitive version in detailed or focused output. The default shows material
issues on branches checked for the selected candidate. A recorded peer scope
is described as a peer requirement. A project-resolved branch names the
release the project check used. It is not called new, because the report does not
say whether the project already has that package. The first registry-resolved branch in a recommendation
explains that the project installer may select different copies or apply
different policy. The explanation applies to all such branches in that
recommendation, including upgrade search results.

An added-dependency search detail names the candidate release and project file
where the request surfaced. It keeps completed checks visible alongside the
specific issue, including an unavailable catalog or release, an unresolved
request, an advisory that affects an exact version, or a conflict with the
versions retained for the project. Cargo feature settings and Python extras and
markers describe the inputs to the check. Gaps in activation evidence qualify
the branch without erasing completed advisory checks or changing the guidance
for an independently checked alternative.

When the time limit stops an exact-release check, both added-dependency and
dependency inventory explanations name the package version and distinguish a
registry lookup that timed out from one that never started. They name earlier
stops before metadata checking started, while checking access, or while reading
stored metadata. JSON retains the original reason.

Scan uses the branch supplied by the audit report in each output format and saved
replay. It performs no registry resolution or installer checks for this display.
