# Command JSON contracts

`--json` selects report data on stdout or `-o/--output FILE`; `-` means stdout.
Reports are emitted for exit 0/1. Detect also preserves its inventory report when
local upload preparation fails (exit 2/3, null `upload_paths` and `upload_error`).
Errors are text on stderr. `--quiet` and
`--details` do not remove JSON evidence. Files overwrite an existing destination,
including when it is also a replay input: choose a separate output to retain it.
Additive fields normally keep a schema version. A version bump lets a consumer
require a new capability such as per-copy audit context. Removing or renaming
released fields increments the version.
Consumers should ignore unfamiliar additive fields. Human text is presentation.

## Detect (schema 2)

- `schema_version`: 2; `root`: the supplied scan root string.
- `lockfiles_only`: true when `--lockfiles-only` was selected. Schema 1 used
  the inverse boolean `include_manifests`; that field is removed in schema 2.
- `lockfiles`: `{path, ecosystem, bytes, manifests: [{path, bytes, status?}]}` entries.
- `nested`, `uncombined`: `{path, ecosystem, bytes, lockfile}` entries;
  path proximity does not establish workspace membership or actual upload.
- `ambiguous`: `{path, ecosystem, bytes, manifests: [path]}` entries.
- `manifest_only`: `{path, ecosystem, bytes}` entries.
- `unsupported`: `{path, hint}` entries, sorted by path, filtered by exclusions;
  these files are not read or uploaded. Diagnostic paths replace non-UTF-8 characters for display and never select uploads. Hints are explanatory text.
- `upload_paths`: sorted exact locally prepared upload paths, including admitted workspace members and generated Go application hints whose paths may not exist on disk; null when preparation fails, with an additive `upload_error` description. Preparation is offline and bounded by the same API limits as uploads; drift can still block submission.
- `excluded_directory_patterns`: configured/invocation patterns ending in `/**`; matching subtrees are not inspected except to preserve explicit file inclusions. These are patterns, not measured omitted file counts.
- `test_paths`: sorted, deduplicated selected package paths (non-excluded candidates when preparation is blocked) under fixture or
  test-looking directories, for selection review; annotations do not select uploads.
- Optional `audit_only_manifests` has `files` with paths, sizes and inventory
  status. `upload_path` names the successfully prepared component file.
  `upload_error` explains a failed audit preview, and `selected_path` names
  the component file if selection succeeded before the failure. The shared
  dependency `upload_paths` retains its original scope.
- `status` is present on evidence entries when configuration, invocation or default
  fixture exclusions require an evaluation: `included`, `excluded`, `unlisted` (see configuration).
- Optional `config` names the configuration file; `drift` contains `unlisted`
  and `missing` path arrays when a configuration was loaded.
- Optional `saved` for `--save`: `{created, changed, added: [path], removed: [path]}`.

Evidence paths use forward slashes relative to the root. Ecosystem identifiers
come from the catalog. Arrays retain discovery's deterministic path order.

## License check (schema 1)

`schema_version`, numeric `components` and `local_packages`, optional
`completeness` (service inventory code, independent of license coverage), plus:

- `violations`: `{bom_ref, name, version, purl, expression, reason, source?, license_policy_evidence?, unresolved_license_evidence?}`.
  Optional `source: {git, rev?}` retains safe, unambiguous recorded Git identity. Version,
  PURL and expression may be null. Reasons are the policy evaluator's identifiers
  (`no_license`, `non_spdx_name`, `unparsable_expression`, `not_allowed`).
  A denial based on qualified terms includes `license_policy_evidence` with a
  descriptive `basis`, `terms`, `rejected_ids` and `references: [{label, url?}]`.
  Optional `explanation` in that object describes the service's assessment.
  Optional `limitations: [{code, source, message}]` gives additional reasons
  without repeating the explanation.
  For these denials `expression` is null. Consumers that previously read a
  generated conjunction should use `terms` and `rejected_ids` instead.
  Standard license choices retain their existing expression semantics.
  An unresolved finding can include `unresolved_license_evidence` with
  `observed_licenses: [string]`, optional `explanation`,
  `limitations: [{code, source, message}]` and
  `locations: [{kind, path?, commit_sha?, url?, detected_license?, declared_expression?}]`.
  When the explanation repeats a limitation message, only the attributed
  limitation carries that text. This applies to unresolved findings only.
  For either kind of evidence, `explanation_too_long: true` indicates
  the supplied overview exceeded the accepted length. Location kinds are `repository_file`, `repository_declaration`,
  `repository_source_header`, `repository_attribution`, `repository_inspection`,
  `publisher_reference` (unread) and `license_reference`. A declaration or header's
  `declared_expression` applies only to its file. Observations and locations
  cannot establish a release expression or qualify terms for policy.
- `exceptions_applied`: `{purl, reason, components: [package label]}` or
  `{name, git, rev?, reason, components: [package label]}`. These are exceptions,
  never fabricated license declarations.
- `unresolved_projects`: `{path, status, reasons: [code]}`.

These are policy results, not a replay input or a license inventory. See
[license check](license-check.md) for evaluator semantics.

## Audit (schema 3) and saved explanations (schema 2)

Optional `components` contains independent `summary` counts and per-usage
`rows`. Rows retain the observed target/version, scoped findings and
provenance, and `incomplete_checks`. A gap's `actionable` value indicates
whether it contributes to exit 1. Ignored findings carry `ignored: true`
and the local `ignore` reason. The same fields appear in the facts section
of `--presentation-json`.

`audit --json` optionally includes `composer_platform` with one entry per
selected Composer lockfile and install view. Counts cover the selected view and
`examples` retains the producer's bounded clauses. Each example includes its
capability, declaration path, requester, constraint, recorded target, direct
comparison, overall status and reason. An example's optional `next_step` is a
zero-based index into that lockfile view's `next_steps` array of Scan guidance.
`truncated` indicates that the producer retained only some examples. The legacy
`issues` entries still describe audit attention and preserve their exit behavior.
Older Audit v3 reports and their saved analyses can omit `composer_platform`.

### Component audits

Each entry in a usage's `incomplete_checks` represents one gap. A grouped
gap can carry `advisory_count` (distinct advisories covered by that gap)
and `sample_advisory_ids` (examples in service order). An individual gap
can identify its advisory with `advisory_id`. Scan preserves supplied counts
and samples in audit JSON and saved analyses. Missing or null advisory IDs,
counts and samples are omitted.
Samples can be partial and advisories can overlap across gaps, so neither
sample lengths nor sums of counts give a distinct advisory total.
`components.summary.gaps` counts entries across usages.

When a recorded fix is on a different Git path, the optional
`diverged_fix_boundary` object preserves the observed commit in `subject`
and the recorded fix commits in `fixes`, in service order. These comparisons
do not establish that the observed commit contains a fix.

For `audit --sbom`, read `components.summary` (observations, findings and gaps)
and `components.rows` in inventory order. Each row includes the generated usage
ID, target, supplied version, findings with advisory evidence and verified
remedies, and incomplete checks with messages and next steps. Dependency
summary counts and `vulnerabilities` remain scoped to dependency evidence.
Local omissions appear in `skipped_components` with position, name preview,
package type when available and reason. Incomplete project resolution uses the project path when available
and omits position. Resolution causes are retained in `reasons`. A composition
limitation also omits position and sets only `incomplete`. A skipped package,
unresolved project or actionable service gap sets `incomplete` and `actionable_incomplete`.
Informational service gaps set only `incomplete`.
Presentation JSON includes these fields under `audit`. A focused offline
explanation includes matching vulnerable rows in `components`, all rows with
service gaps in `audit_component_gaps`, and the same local `skipped_components`.

### Dependency facts

Whole-report `audit --json` writes one JSON line, including on offline replay.
It has `schema_version: 3`, `incomplete`, `actionable_incomplete`, optional saved `analysis`
provenance, required `summary`, and useful common groups:
`vulnerabilities`, `dependency_copies`, `outdated`, `duplicates`, `manifest_lock_mismatches`, `issues`,
`manifests`, `limitations` and optional `remediation`. Empty optional groups are
omitted. Version 3, 5 and 6 producer reports include `lifecycle`. Version 4 reports
carry their original `deprecated` findings and `deprecation_coverage` in place
of native lifecycle events.
Summary separates `lifecycle` events and `retained_lifecycle_warnings` from
vulnerabilities. Source manifests and common issue paths are sorted and unique.

Optional v6 `fix_explanations` contains `finding_refs`, `message`, nullable
`next_step`, open `reason` and open `facts`. The zero-based `finding_refs`
index this object's `vulnerabilities` array, which retains producer order and
ignored findings. These compact group links avoid repeating finding objects.
Existing remediation entries retain their resolved finding identities.
Presentation JSON includes the same array under `audit`. JSON retains the
producer's group order.
A supplied empty array is preserved to distinguish a completed calculation
from an absent section. A malformed section or one with invalid links is withheld
and the audit's `limitations` array describes the problem.

For `issues` with `check: "vulnerabilities"`, `advisories` contains the sorted,
deduplicated IDs the service supplied for open checks. This includes IDs on the
unknown row, individual coverage gaps and grouped gap samples. Confirmed findings
remain in `vulnerabilities`. An issue omits `advisories` when the service named
none. For each grouped gap, Scan subtracts the number of distinct IDs supplied
in that gap from its advisory count, with a minimum of zero. When there are
unnamed IDs, the issue has one package coordinate and
`unnamed_advisory_count` applies only to that package. The service supplies
too few IDs to determine overlap between packages. Issues with a zero
remainder omit the field and still group across packages with matching
coverage details. Text and SARIF group coverage messages using the original
issue-level IDs.

Newly saved analyses retain the structured gap evidence for replay. Older
analyses without it still report the IDs originally retained on unknown rows.
The compact JSON and saved analysis schema versions stay the same.

For v6 the required `lifecycle.upstream_support` array groups selected
versions, paths, component IDs and target versions by package or repository
and release line. It retains security claims, dates, source attribution and
gaps. Preserve `status_evidence` when supplied for undated claims. The optional
`lifecycle.upstream_support_gap` retains the catalogue source and reason once
per report. Empty or absent evidence makes no support guarantee. These
informational facts are independent of advisory and native coverage counts.

The canonical `lifecycle` subtree contains native events, distinct source
observations with exact affected coordinates/paths, retained registry warnings,
all four coverage facets, unknown rows and content-safety disclosure. Required
nullable source/affected facts stay null; native strings stay open. Empty findings
or collection limits do not establish a checked-safe result. Unknown/unverified
outcomes set `incomplete`; ordinary collection limits alone do not. Expected Git
and Deno coverage limits retain `incomplete: true` with
`actionable_incomplete: false` when they are the only gaps.
Each issue has an `actionable` boolean; original status, explanation and
attribution remain present. Mixed causes produce separate attention classes.
Independent findings can still require exit 1 with `actionable_incomplete: false`.
Older readers can ignore additive fields; consumers lacking them
must not guess that a partial report is informational. See
[audit interpretation](audit.md#wire-and-interpretation-boundaries).

Advisory ignores compare exact IDs. For a component finding, `ignore.id` can be a
linked ID that differs from `advisory_id`; see
[local advisory policy](audit.md#local-advisory-policy). Findings retain
`ignored: true` and their reason;
summary vulnerability totals stay raw, with optional ignored counts. The archive
stores an explicit nonempty policy when supplied and replay applies it without
reading repository configuration.

### Dependency copies

Schema 3 keeps `vulnerabilities[].files` and adds the top-level
`dependency_copies` map when there are dependency findings. Use the finding's
`package` as the map key and its `files` to select the relevant rows. The map
lists the union of copies across advisories for that coordinate. Within a
report, the package, `file` and `occurrence` identify a retained copy.
`coordinate` with `registry`, `name` and `version` appears on findings and
copy rows whose package label is shared by distinct coordinates. Match the
exact coordinate as well as the file when joining those rows.
`occurrence` is the one-based order of matching occurrences within a source.
It is local to the report. An entry with `occurrence: null` records a source
whose copy count could not be established. One row with `file: null` records
that at least one finding for the coordinate supplied no paths.

An absent `scope_qualifiers`, `limitations` or `service_reasons` key means an
empty list. An absent `requested_by[].file` means the request was recorded in
the copy's `file`.

```json
{
  "dependency_copies": {
    "npm:flatted@3.3.1": [
      {
        "file": "bun.lock",
        "occurrence": 1,
        "projects": [{"name": "web", "version": "1.0.0", "file": "package.json"}],
        "relationship": "transitive",
        "scope": "development",
        "requested_by": [
          {"name": "flat-cache", "version": "4.0.1", "requirement": "^3.3.1", "kind": "runtime", "role": "third_party"}
        ],
        "shortest_path": [
          {"name": "web", "version": "1.0.0"},
          {"name": "flat-cache", "version": "4.0.1"},
          {"name": "flatted", "version": "3.3.1"}
        ]
      }
    ]
  }
}
```

- `projects` lists the observed roots that reach the copy through recorded
  edges. A project's `file` is its recorded manifest path when the requesting
  root can be attributed to one manifest. Nullable versions retain missing
  source values.
- `relationship` is `direct` when a project root requests the copy, or
  `transitive` when a recorded project path exists and root evidence excludes
  a direct request. `undetermined` preserves missing or inconclusive evidence.
- `scope` is `production` when at least one path starts with a runtime,
  optional or peer request. A path entering through a development request
  stays development through further requests. `development` requires a
  development path and enough evidence to exclude any production path.
  `undetermined` preserves unresolved scope. `scope_qualifiers` records
  `optional` and `peer` on observed paths for the reported scope. A qualifier
  does not establish that all paths have that qualifier.
- `requested_by` lists retained immediate request owners. It preserves
  recorded request kinds and roles, nullable requirements and versions, and
  each request's file. The request `kind` uses lowercase producer spelling,
  such as `runtime` or `optional_peer`. It can include a requester whose graph
  endpoint was not exported. Go `// indirect` requirements are included as
  project-authored version selectors and do not establish directness. A pip pin
  that limits an existing dependency request does not create another requester.
  `shortest_path` is one shortest
  retained path from project to copy, including both endpoints. The path can
  start with a development request even when a longer path establishes
  production scope. It is null when no path was established.
- `limitations` provides a Scan `reason` and any stated `service_reasons`.
  Known routes and requesters remain visible alongside trace or
  source omissions. A source-wide gap does not identify which dependency's
  relationships are missing. Trace limitations include the remediation's
  report-level reasons. The service does not attribute those reasons to copies.

| `limitations[].reason` | Meaning |
|---|---|
| `source_unavailable` | The vulnerability finding has no input path. |
| `trace_unavailable` | The report did not retain the relationship trace. |
| `occurrence_unavailable` | The retained trace has no matching copy at this input path. |
| `trace_incomplete` | The trace reports omitted occurrences or relations. |
| `project_path_unavailable` | Recorded evidence could not establish a path from any project. |
| `request_context_unavailable` | Missing Python context prevents composing recorded edges into paths. |
| `root_request_kind_unclassified` | A project path starts with an absent or unclassifiable request kind. For example, Go's module request kind does not distinguish development from production. |
| `request_details_unavailable` | An incoming relation did not retain a dependency request. |
| `dependency_coverage_incomplete` | At least one retained occurrence or the whole source has incomplete dependency evidence. |
| `relation_refs_unverified` | A relation in this input file points outside the retained occurrence list. |
| `relation_source_unverified` | A relation involving this input file and one of its endpoints identify different source files. |
| `relation_endpoint_unavailable` | A relation in this input file lacks a retained endpoint for ancestry. |

Consumers that only use existing fields can accept schema 3 alongside schema
2. Consumers that require per-copy context should require schema 3 and handle
`undetermined` and null occurrences. Existing saved analyses can be replayed
with either binary version that supported their archive format. Presentation
JSON schema 1 embeds the schema-3 facts under `audit`, with remediation in the
full shape rather than the compact one described under "Remediation causes in
whole-report JSON". Focused explanation
JSON remains schema 2.

The optional `bundled` object in whole-report JSON and presentation JSON's `audit`
contains the archive-bound `groups` and their `coverage`. Each group preserves the
exact advisory IDs, archive digest and paths, and its distinct `inputs` or
`component_observation_ids` binding. The producer's `advisory_count` stays intact.
`ignored_advisories` records matching exact IDs and local reasons when present.
`attribution_unverified` is true when Scan cannot verify a group's count or
binding. Coverage preserves status, requested and supported platforms, unchecked
formats and specific gaps, including their supplied messages, suggested steps and
retry times. Each row in `coverage.checked_artifacts` and `coverage.gaps`
has an `actionable` boolean. A true value contributes to
`actionable_incomplete` and can cause audit exit 1. Completed and unsupported
archive results have a false value. Explicit gaps have a true value.
The enclosing report's vulnerability total and remediation findings
contain confirmed package advisories. Conditional bundled matches remain in
`bundled.groups`.

Saved explanation JSON has `schema_version: 2`, `kind: audit_explanation`,
`analysis`, selected `problems`, `sources`, `issues`, `audit_incomplete`,
`audit_actionable_incomplete`, `audit_issues` and optional `remediation`.
Focused output includes `audit_lifecycle` from versions 3, 5 and 6 or
`audit_deprecated` and `audit_deprecation_coverage` from version 4. Focused advisory
algorithms remain source-local; native audit evidence and the whole-audit outcome
are preserved. A saved analysis is a separate format with
`format: githits-scan-analysis`, archive schema 2 or 3, and producer report version 3 through 6. Raw version 4 through 6 results
can also be replayed. Their provenance includes the producer schema and
timestamp. Only a Scan archive supplies an archive version and writer.
Producer version 3 recommendations carry `blockers`. Producer versions 4
through 6 recommendations carry `causes`. An individual cause carries
`kind`, `operation`, `reason`, `next_action` and a `witness`. Each
`path_explanations` row carries `findings`, candidate `changes` with
coordinates, target versions and paths, its `state`, and `causes`. A
`scope_causes` row carries `scope` (`findings`, `vulnerabilities` or
`report`), `findings` when scoped to a subset, and `cause`. Finding
references resolve to the recommendation finding shape. Producer version 4
summaries omit native lifecycle counts.

### Remediation causes in whole-report JSON

In `audit --json`, `path_explanations` and `scope_causes` name each finding
set once. A `path_explanations` row carries `findings` and up to three
`candidates`, each with `changes`, `state`, `causes` and optional
`project_verification` but no `findings`. Candidates whose causes name a next
action other than `none_available` come first, then candidates that are not
blocked; otherwise the producer's order holds, which lists the nearest
candidates first. A finding set is the same whatever order its references
arrive in. `omitted_candidates`, present when positive, counts the candidates left
out of the row. A `scope_causes` row carries `scope`, `findings` when scoped to
a subset, and `causes` for every retained cause with that scope. `limits`
still reports only what the producer omitted.

A cause under a candidate or under `recommendations`
can carry `count` in place of `witness`. The count is the number of retained
producer records summarized within this candidate or recommendation. Native
applicability gaps without a supplied witness and specific search limits with
no next action can use this form. A recorded applicability witness retains the
request and its conditions using the same clause fields as recommendation checks. Known upstream requirements that exclude a rejected target are
summarized per candidate, input path, next action and any non-routine request
context. The summary carries one `example` request with that context and, when
the requests constrain more than one dependency, the sorted
`dependency_names`. Each candidate keeps its exact changes, disposition and project
verification. Project edits, material qualifications, and individual request
conflicts on a selected recommendation stay attached to their decision. For
known direct request causes, Scan omits routine context and redundant
declaration indices. Unfamiliar evidence and conditions can still carry their
supplied witness, including declaration references.

Keep `scope_causes` and `limits` together when interpreting incomplete
searches. A report-wide reason does not replace a candidate- or finding-scoped
record. Counts describe retained records and do not count unseen checks.
To read full retained witnesses and passing request clauses, use the `audit`
member of `--presentation-json`, the saved `producer_report` written by
`--save-analysis`, or focused `--from-analysis FILE --explain PACKAGE --json`.
Presentation and focused JSON retain the individual cause shape above.

Presentation JSON adds readable `decision_causes` with `summary` and `details`
to recommendations. Remediation-level `decision_explanations` each provide a
`summary`, candidate `changes`, and readable `checks` with summary and details.

### Routine update guidance

Audit JSON exposes the optional `minimum_release_age_days` recorded by the
service. This field is also part of `audit` in presentation JSON. Archived
producer reports keep this value and the routine update facts for replay.

An `outdated` entry keeps `latest` and `change` as registry observations.
Its optional `routine_update` uses the service's checked `paths`, a nonempty
subset of the outdated finding's `files`. `status: recommended` supplies
`target_version` and `age_status`. `eligible` includes `published_at`,
`publication_time_unavailable` means the grace period could not be applied to
that target, and `disabled` means the request disabled the check. `status: held`
supplies `held_release` with `version`, `published_at`, and `eligible_at`.
A recommendation may also carry one such `held_release` for those paths.
When `routine_update` is absent, the row provides the outdated fact alone.
Unfamiliar `status` and `age_status` values and their evidence stay in JSON and
saved analysis. The text report explains when its Scan version cannot interpret
the guidance.

### Reasons for remediation changes

Both audit JSON and `audit_explanation` use the same optional
`remediation.recommendations[].changes[].reasons` array. Absence stays omitted;
order and multiple effects are preserved. Known entries are:

```json
[
  {"code":"advisory_remediation","findings":[{"package":"npm:demo@1.0.0","advisory":"GHSA-example","files":["package-lock.json"]}]},
  {"code":"enables_dependency_target","dependency":{"registry":"npm","name":"demo","version":"1.1.1"},"path":"package-lock.json","original_requests":[{"owner":{"name":"parent","version":"2.0.0"},"owner_role":"third_party","dependency_name":"alias","path":"package-lock.json","kind":"dependency","requested_requirement":"<1.1","requirement_status":"recorded","basis":"lockfile"}],"replacement_requests":[{"owner":{"name":"parent","version":"2.1.0"},"owner_role":"third_party","dependency_name":"alias","path":"package-lock.json","kind":"dependency","requested_requirement":"^1.1.0","requirement_status":"recorded","basis":"exact_parent"}]},
  {"code":"removes_dependency_route","dependency":{"registry":"npm","name":"demo","version":"1.0.0"},"path":"package-lock.json","original_requests":[]},
  {"code":"go_directive_required"},
  {"code":"unavailable"},
  {"code":"future_code"}
]
```

The dependency is a canonical coordinate; request `dependency_name` preserves
an authored alias/capability and is omitted when absent. Owner version and
requested requirement retain their nullable slots. Advisory findings use the
existing package/advisory/files shape. No report-local finding, occurrence or
declaration indices, or opaque request context, appear here. Unknown codes retain
the code only; their opaque evidence is preserved solely in saved analyses for
future replay. Causes describe checked effects with represented scope, not
unique necessity or successful native installation. Examples are synthetic.

The compact `go_directive_required` reason contains only its code. The saved
producer report retains the manifest, current and required Go versions,
requesting release, and occurrence references. Presentation JSON puts the
directive edit in the action summary.

### Checked requests in recommendations

`remediation.recommendations[].request_checks` is optional. Whole-report
`audit --json` retains non-matched checks, qualified clauses within a matched
check, and matched clauses proving a requirement between two proposed releases
in the same action and file. A passing clause stays when it carries conditional
evidence or an older archive does not establish whether there were conditions.
Routine passing clauses on unchanged requirements are available in focused `audit_explanation`, presentation JSON's `audit` and
the saved producer report. In whole-report JSON a present empty array means
there are no retained clauses relevant to the action. An absent array means
no checks were supplied.

Each check carries `owner`, `path`, nullable `dependency_name`, the canonical
`target`, open `result` and its `clauses`. The consumed clause contains `request`,
`participation.status`, `effective_membership` and optional `binding`,
`declaration_capture` and `conditions`. An explicit empty `conditions` array
records that no conditions were supplied for the clause. Older archives can
omit `conditions` and can omit `binding` and `declaration_capture` on
search-witness clauses. Open values stay in facts. Recommendation checks and
search-witness checks keep their separate scope and original order.

Presentation schema 1 adds an optional `checked_together` array of scoped lines
under each recommendation. The same verified lines can appear in the inline
summary, detailed output and saved explanations. A line represents the checked
requirement in one file, with any separate blockers or limits still visible.

## License report and SBOM documents

`license report --json` emits the exact experimental public API report, preserving
unknown additive evidence and source ordering. Online reports use API-owned
schema version 2; saved reports accept versions 1 and 2 without migration or reconstruction. Schema 2 retains every occurrence and
original identity, typed input paths, licenses versus observed licenses, substantive
publisher/source evidence, coverage and resolution gaps. Generic adjacency, digests
and duplicate property bookkeeping are omitted;
see [license report](license-report.md). It is the input to `--from-report`.

`sbom generate` returns the requested document unchanged: CycloneDX 1.7 JSON,
SPDX 2.3 tag-value, or service text. It has no Scan JSON wrapper or `--json` flag.
`license check --sbom` accepts CycloneDX JSON, not the other report formats.

## Experimental diff service report

`diff --format json` or `diff --output-json PATH` writes the exact service result
bytes. `--output-json diff.json --output-markdown diff.md` writes both exact JSON
and Scan-rendered Markdown from one paired analysis. Named destinations imply the
format, conflict with explicit `--format`/`--output`, and emit only requested
documents. Either named destination can be `-` for stdout, but not both. JSON is
written first; a later Markdown write failure exits 3 and retains completed JSON.
See [diff output destinations](dependency-diff.md#output-destinations) for preflight,
partial-write and path-alias rules.

The JSON result has no Scan
wrapper or reconstruction. The versioned report uses `kind: diff` and includes
`accepted_request`, generated time, snapshots, source-local `changes`,
`declaration_changes`, `advisories`, `direct_reviews`, coverage, summary and notices.
Git revision labels and local selection notices are not added to JSON; the latter
are stderr diagnostics.

Snapshots preserve accepted-file digests, canonical declarations/bindings, occurrence
multiplicity and recorded/effective ownership. Changes retain source-local versions,
directness and versions retained elsewhere. Null targets mean absent or unqualified
evidence, not an invented old version. Advisory coordinate and exposure scopes remain
separate, as do review security and changelog qualifications.

Producer explanation fields remain unchanged in JSON: occurrence
`directness_reasons`/`directness_proof_ids`, root proof `id`/`reasons`, binding
`reasons`, coverage `reachability_id` and review `failure`. Human/Markdown follow
these explicit same-side references and explain supplied causes in plain language,
keeping codes, IDs and diagnostic counts in JSON; they do not add
derived explanations to JSON. Older schema-v1 reports may omit these additive
fields. Present fields still validate against the supported display structure,
and malformed known fields produce a protocol error before any output.

`outcome` and independent section statuses describe evidence. Partial, unavailable,
unrequested and unfamiliar statuses never mean pass/safe or zero findings. Additive
fields and positive future schemas remain byte-preserved for pipelines; this binary's
human/Markdown renderer explicitly declines unsupported structures. This replaces the
earlier experimental Scan-owned schema; see [dependency diff](dependency-diff.md).

## Audit presentation (schema 1)

`audit --presentation-json` emits `kind: "audit_presentation"`,
`schema_version: 1`, `audit` and `remediation`. It supports online audit and
`--from-analysis` offline replay, stdout or `--output FILE`. It conflicts with
`--json` and `--explain`; focused explanations keep their existing interface.
`--quiet` and `--details` do not change the exported content. Progress follows
JSON output rules. This is an additive output choice; existing audit fact JSON,
saved analyses and byte-exact diff exports retain their contracts. Online export
and `--save-analysis` use the same completed job; replay requires no credentials,
repository discovery, token acquisition or network.

`audit` is the complete schema-3 fact report, including incompleteness,
actionability, ignores, lifecycle evidence, full retained remediation witnesses
and request checks, and optional saved provenance. These
facts and the process exit code remain authoritative for policy. Presentation
strings must never be parsed for gating, safety or machine classification.

`remediation` contains `messages`, `recommendations` and `limits` arrays. Scan's
audit command presentation layer computes the explanations once for native text,
focused human explanations and this export. It has the curated facts and displayed
problem context; API types remain service evidence, and consumers own their layout.
The first version exports **audit remediation explanations**, not prose for every
audit section or any diff presentation. Other findings remain available in `audit`.

Each recommendation is one independent alternative, in the same order as the fact
report. It contains:

| Field | Meaning |
| --- | --- |
| `recommendation_index` | Zero-based position in this document's `audit.remediation.recommendations` |
| `subject` | Existing subject coordinate; never a new opaque plan ID |
| `findings`, `addressed_findings`, `remaining_findings` | Existing `{package, advisory, files}` fact identities, unchanged |
| `compact_summary` | Nonempty single-line plain text for this alternative. Added after Scan 0.6.0 within schema 1 |
| `details_recommended` | Boolean presentation cue to link to this alternative's full blocks when a reader needs more context |
| `heading` | Shared qualified heading for joint changes; null for a single change whose summary carries its qualification, or when no changes were supplied |
| `outcome` | Plain-language separate outcome, or null when the heading suffices |
| `project_verification` | For a selected action, an object with a plain-text `summary` and scope `details`, including a missing-evidence explanation when applicable |
| `changes` | Ordered changes that belong together within this alternative |
| `files` | Shared change paths that need display beyond the finding context |
| `context` | Recorded-request explanations when checked effects do not already explain them |
| `impact` | Addressed and unresolved impact, including explicit absence of reported benefit for partial candidates |
| `constraints` | Objects grouped by explanation, with a `summary` and sorted unique request contexts in `details`; required project edits stay distinct from actual requirement conflicts |
| `checks`, `limitations` | Material check qualifications, per-plan limitations and search-retention gaps |
| `search_explanations` | Whole-search obstacle objects with `search_detail_index`, `summary`, and `details`; each index addresses the matching fact record’s `search_details` array |

Each change has `change_index` (zero-based within the matching fact record),
`summary`, `details`, `files` and `reasons`. Each reason has `summary` and
`evidence` (supporting request explanations). Detailed reason evidence is always
exported when available. Ordinary native output can suppress redundant advisory
reasons and supporting request inventories. Use the full blocks alongside
compact text for change reasons and their supporting evidence. Missing or
unfamiliar reason detail is qualified explicitly in the detailed export.

Indices are document-local links, stable only within this complete report. They
are not backend identifiers or identities across analyses. Coordinates, advisory
IDs and full file sets retain their existing meaning; no synthetic globally
stable plan ID is inferred. Keep the enclosing `audit` with its presentation.
Display a recommendation's findings with its blocks: “listed advisory” refers to
its referenced finding context. Native grouping/focused selection can display a
different advisory context; the same builder adjusts redundant impact and file
wording to that context. A consumer may use the fact identities to link to advisory
metadata in `audit.vulnerabilities`.

Use `compact_summary` directly beside the finding identities that associate the
alternative with the row. It names the exact changes and the advisories a
supported upgrade addresses, even when the row covers more advisories than this
alternative. Joint changes share one summary. Keep independent alternatives
separate. The summary leads with the version changes and target warnings,
then highlights the main issue affecting the proposed change. Concrete
dependency conflicts take priority. A release or requirement check gap can
explain why a proposed change is uncertain. If the report only lacks an
application method, the summary states that gap directly.
`Bump` requires the same evidence as a supported native upgrade. If the
report also shows a problem with an added dependency, the summary states the
proposed versions and the problem without an instruction to upgrade.
When that upgrade supplies a shared path that Scan recognizes as a lockfile,
the summary names it even if the detailed blocks omit it as repeated context.
This describes the recorded scope of the upgrade.
Proposals with remaining advisories name them so readers can see the limits of
applying the change. The detailed impact block retains any reported potential
benefit for a candidate. Target warnings stay with their respective versions.
A record without a change explains the outcome and includes a reported obstacle
when available.
The summary keeps confirmed target advisories and concrete requirement
conflicts visible alongside any reported problem with a new dependency. For
that dependency, it names the affected version and supplied advisory IDs or
explains the specific failed or incomplete check. Confirmed warnings and
recorded blockers take priority over general check gaps. The full checks show
confirmed target warnings first, then explain what remains unverified and
say when a check supplies no reason. Related limitations and search
explanations keep the scope reported by the service.
A candidate with no applicable change can also name a specific problem with a
new dependency request. The `details_recommended` cue points to the full checks.

Use `details_recommended` to decide whether to show a link such as **Details**
beside the summary. Scan sets it for unclear candidates, no-change outcomes
and upgrades with qualifications such as open advisories, target warnings or
coordination issues. A change with checked additions also recommends Details,
including when those checks report no problem. Without these qualifications,
a routine supported upgrade or a single named project constraint edit with a
recorded current range has it set to false. A clear edit names the advisories
the upgrade addresses after the edit. The flag is presentation guidance.
Limits confined to searching for other alternatives stay in the full blocks
and leave a supported upgrade's flag false.
Continue to use audit facts and the exit code for policy. The consumer owns
the link and its target.

Use the full blocks for supporting requests, checked-effect evidence and detailed
upgrade searches. Display report-wide `messages` and `limits` once with the
guidance. Scan provides a single line without a fixed byte budget. Consumers own
layout, escaping and links, including where to put longer qualified alternatives
when space is limited. Keep the qualifications with the proposed changes.
For schema-1 output from Scan 0.6.0, feature-detect the absent fields and use the
full explanation blocks if supporting that release. Existing saved analyses
produce the field when replayed with a binary that supports it.

When planning is absent with vulnerabilities, `messages` says guidance is
unavailable; absent planning without vulnerabilities has empty arrays. Unverified
recommendations export an explicit verification message, no recommendations or
limits, with the authoritative reason retained among audit issues. Present but
empty planning qualifies the absence of recommendations unless completed with no
vulnerabilities. Shared supplied limits remain in `limits`, even when a clean
native report omits its empty guidance section. No recommendations never means no
fix exists. Unknown statuses do not imply completed checks. Empty explanation
arrays mean no additional blocks to display, not an all-clear determination.

### Plain text and consumer responsibilities

Scan produces plain text without adding ANSI styling, HTML or Markdown. It escapes
control characters for display (for example a newline becomes the literal `\n`)
and preserves ordinary punctuation such as `<`, `&`, pipes and backticks. JSON
encoding remains normal JSON escaping; decode it once. Fact values and path arrays
retain fact identity rather than display escaping. Consumers must escape all
values for their own output context: Markdown tables, GitHub HTML, URLs, shell
commands or terminal output. Do not parse terminal output, split prose into
meaning, or turn these strings into executable commands.

After adoption, a consumer can remove its duplicate candidate
qualification, blocker/reason phrase mapping, compact plan semantic selection,
partial-impact wording and explanation-meaning tests. Scan owns those cases.
Retain consumer tests for schema support, associations, missing evidence, inclusion
of the complete qualified block, independent alternatives, GitHub layout/links,
escaping/truncation, configured policy, authoritative facts and exit behavior.
Release availability and downstream adoption are separate steps.

The Rust command API selects `audit::Request.format: audit::Format` instead of
`json: bool`. Offline callers select `ReplayRequest.mode` as
`ReplayMode::Report(Format)` or `ReplayMode::Explain { package, json }`; focused
presentation export is unrepresentable. Archives and configuration need no
migration. Omit the new CLI flag or use the previous binary to return to previous
output behavior without losing saved evidence.

Constraint explanations appear once per plan, with the affected package owners,
requirements and paths beneath them. Conflicts are direction-neutral: an existing
package can exclude a proposed version, or a proposed version can require a
different locked dependency. Unattributed `other_target_versions` stay in the fact
report rather than becoming ambiguous version advice. A per-plan limitation is
omitted from presentation when its exact explanation already appears in that
plan's constraints; audit-wide planning limits retain their broader scope.
Repeated displayed limitation sentences appear once within each scope, in first
appearance order, while all original reason codes remain in the fact report.

Advisory lists show the subject's IDs first, followed by external package groups
(`package — IDs`) in package order. Each `(partly)` qualifier stays attached to its
advisory, and repeated file occurrences do not repeat the same label. Every public
advisory ID remains available. Native guidance wraps at spaces to 100 Unicode
scalar characters including indentation, with four extra spaces on continuation
lines; indivisible identifiers remain whole even when longer. JSON strings retain
unwrapped plain text for the consumer's own layout.


### Whole-search evidence

The added fact fields have these JSON types. Optional means omitted for older
reports, not explicit null.

| Field | JSON type |
| --- | --- |
| `remediation.recommendations[].search_detail_status` | Optional non-null string |
| `remediation.recommendations[].search_details` | Optional non-null array of detail objects, selected by string `kind` |
| `remediation.limits.omitted_search_details` | Optional nonnegative integer (`u64`) |
| `remediation.recommendations[].search_explanations` in presentation schema 1 | Array of objects with nonnegative integer `search_detail_index`, string `summary`, and array of strings `details` |

The optional fact fields `remediation.recommendations[].search_detail_status` and
`search_details` are preserved together. Both remain absent for older immutable
reports. `retained` with an empty array means no recorded obstacle under the
producer's selection policy; it certifies neither exhaustive search, applicability,
native resolution nor safety. `not_retained` requires an empty array: the entire
collection was omitted. An unfamiliar retention status remains explicit.
Optional `remediation.limits.omitted_search_details` counts omitted entries across
recommendations, including omitted recommendations and losing alternatives.

Known detail kinds are `unavailable` (operation, nonempty reasons, witness),
`stopped` (stage, reason, witness), `added_dependency` (candidate and source
witness, branch evidence), and `project_verification` (a rejected action and
its replay evidence). Stopped details require a nullable coordinate
slot and budget scope; `used` and positive `allowed` occur together when supplied.
Known local/shared budget scope stays in fact JSON without a routine human note.
Counts retain producer units in fact JSON; human explanations do not guess units
or invent deadline counts. A known kind with malformed consumed fields is a
protocol error. Unfamiliar operation/stage/reason vocabulary stays informational.
An unfamiliar kind retains only its kind in curated facts and saved analyses;
Scan does not interpret or export its arbitrary payload.

Scan retains a typed witness subset needed for explanations: package and candidate
coordinates; source paths and dependency endpoints; authored requests; request
participation, capture and recorded conditions; effective requirement comparisons;
coverage and acquisition causes; declaration/observation requirements; and Maven
requirement policy diagnostics. Unused occurrence references, scope internals,
markers, policy origins, exclusions and arbitrary additive fields are ignored.
The adopted service schema is `AuditRemediationSearchDetail`. The
[public OpenAPI contract](https://api.githits.dev/v1/openapi.json) documents promoted
API schemas. Availability in development does not establish production promotion.

Search details can describe losing alternatives. They never alter selected-action
checks, candidate qualification, policy, incompleteness or exit codes. Equal reason
codes do not establish equal scope: a search detail cannot suppress a selected-plan
limitation. Captured conditions are literal evidence, never inferred activation.

### Project verification

In compact Audit and focused explanation JSON, a selected action can supply
`remediation.recommendations[].project_verification`. A `search_details` entry
with `kind: "project_verification"` carries `changes` and `project_verification`
for a rejected action. Its changes retain the original coordinate, target
version and paths. Saved analyses also keep the rejected action's producer
finding references. Compact output omits these inventory references.

V4 can also supply `project_verification` directly on a `path_explanations` row.
Presentation JSON keeps the readable verification with that candidate in
`decision_explanations`. All forms use the same object with the service's `outcome` and nonempty
`scopes`. Each scope carries its own `outcome`, `paths`, and zero-based
`change_refs` into that action's ordered `changes`, independent of trace
retention. Optional `edits` retain the kind, path, selector, previous and proposed
literals, and declaration index when available. `contexts` and `conditions`
record the coverage of the check. A `reason` retains its code, message and any
`next_action`. The current verdicts are `resolved`, `conflict`, `incomplete`,
and `not_checked`. Omission means the report provides no project verification
for that action.

### Added-dependency branch evidence

When supplied, `remediation.recommendations[].changes[].added_dependencies`
is an array of checked branches attached to the change that introduced the
requests. A whole-search detail of kind `added_dependency` carries the same
branch object in `added_dependency` and retains the candidate coordinate and
source in its `witness`. Older reports can omit both forms.

Each branch keeps the registry and canonical name, authored name and requirement
with its capture status, dependency scope, selection basis and nullable selected
version. The `coordinates` array retains advisory status and IDs for each exact
selected version. The `issues` array retains the operation, reason and supplied
evidence, including failed coordinates or requests, HTTP status, conflicting
requirements and versions, and Cargo feature or Python extra activation inputs.
Scan preserves these facts in audit JSON and saved analysis. Presentation
JSON supplies the same readable explanations as native audit output in the owning
change's `details` and the matching `search_explanations` entry.
`registry_resolution` describes the supplied registry branch. The first such
branch in the recommendation's full blocks explains that the project installer
may select different copies or apply different policy. Display those blocks
together or use each branch's `selection_basis` to qualify independently
displayed evidence.
Authored dependency names remain separate from requesting owners and canonical targets.
Search explanations are computed by the shared presentation owner, without another
backend job. A missing/uninterpretable reason is stated explicitly rather than
invented. Search-retention and legacy-absence notes without a detail index live in
`limitations`; global omission notes live in `limits`.

These fields are also present in the schema-3 facts embedded in presentation
schema 1. Scan continues to support saved analysis format 2 and producer
report version 3. Replay can use archives without the fields and preserves
the limits of their retained evidence.
