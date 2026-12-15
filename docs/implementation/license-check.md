# `license check`

`githits-scan license check` applies the explicit `[licenses]` policy in
`githits-scan.toml` to a CycloneDX JSON component inventory. Policy construction
and evaluation belong to `src/license.rs`; the command chooses the document and
renders the result.

## Inputs and scope

Generate a document through the same upload selection as `sbom generate`, or
read one with `--sbom FILE` without a token or network. Configuration is required;
missing files and missing `[licenses]` tables produce distinct exit-2 setup
instructions. `--sbom` conflicts with generation-selection flags.
Offline document readability and byte limits are checked before policy setup; policy evaluation follows policy validation. Policy errors stop before submitting an analysis. Generated mode still constructs its authenticated client
before loading policy.

The check evaluates every type in `components` and nested component assemblies,
including files. It does not interpret metadata/tool/formulation objects as
additional dependency inventory. Service properties are optional: foreign and
older CycloneDX JSON documents with a usable shape are supported. This is a
policy evaluator, not a full CycloneDX schema validator.

Offline input without a string-valued `githits:completeness` property emits a
warning that the check can only cover entries in the supplied inventory. This does not establish the
document's provenance or reject foreign documents. The marker alone does not
prove that an inventory is complete or authentic.

Nodes marked `githits:record_kind=manifest` are excluded project roots. Nodes
marked `githits:source_kind=LOCKED_PACKAGE_SOURCE_KIND_LOCAL` are excluded local
sources and counted separately. A local source may be a workspace member or a
path dependency; location does not prove authorship. Excluding a parent never
excludes its descendants automatically.

Normal Cargo workspace members can be project roots after the service joins
native manifest and lock identities. The live
`generates_recorded_npm_and_cargo_workspace_inventory` test qualifies that joined
representation, retained local lock facts, an unjoined out-of-tree path dependency
and offline policy exclusion alongside an evaluated registry package. These
service properties are not enumerated by the published schema. Unadopted
local-source exclusions still depend on the optional source marker; it must not
be inferred from package names or publication flags. If neither project nor local-source evidence is present, a
package without license evidence is a `no_license` finding.

A file component without license evidence is a finding, even if its parent has a
license. Without a PURL it cannot use a package exception. No license or
first-party classification is inherited or invented.

## Policy and evidence

`allow` contains individual explicit SPDX requirements, including
`Apache-2.0 WITH LLVM-exception` and custom `LicenseRef-*` references. Unknown
names and compound allow-list entries are configuration errors. An empty list
is a deliberate deny-all policy.

The shared parser accepts explicit identifiers, formal GNU postfix-plus notation
(`GPL-2.0+` canonicalizes to `GPL-2.0-or-later`), deprecated formal identifiers,
and exact upper- or lower-case operators (`AND`/`and`, `OR`/`or`, `WITH`/`with`).
It does not guess names such as `apache`, `gpl` or `gnu gpl v2`, change identifier
case, or interpret `/` as an operator. Additional qualified aliases or native
metadata normalization belong to the service. The informational report retains
source text regardless of whether a policy check can interpret it.

| Evidence | Result |
| --- | --- |
| Missing or empty license choices with qualified license terms | Every reported SPDX ID must be allowed |
| Missing or empty license choices without usable qualified terms | `no_license` finding with any available observations and explanation |
| Explicit expression or `license.id` | Evaluate `OR` using any permitted operand, `AND` using all operands, `WITH` using the complete requirement |
| `license.name` | Try explicit SPDX syntax; otherwise `non_spdx_name` |
| Unknown/malformed expression or slash-separated text | `unparsable_expression` for expression/id, `non_spdx_name` for a name |
| Several license entries | Every entry must pass; conservative policy conjunction |
| Well-formed but disallowed expression | `not_allowed` |

When all entries repeat the same choice (for example a declaration and a
conclusion), the report keeps its original spelling once. For distinct
entries, the derived check report parenthesizes each original entry
before joining with `AND`. `(MIT OR Apache-2.0) AND (GPL-3.0-only)` describes the
check's all-entries rule, not a publisher-supplied expression. Single-entry text
stays verbatim. `license report` instead preserves separate choices without
inventing a relationship.

### Qualified license terms

When a component has no standard license choices, Scan checks for a single
`githits:license_policy_evidence` property on that component. Scan uses the same
property shape and allowlist matcher for every ecosystem that supplies this
evidence. The service owns qualification of the exact release and its evidence.
Terms may come from one primary file or from distinct files with different
declarations. Scan checks every supplied term without inferring how the terms
apply across the release. Standard CycloneDX license choices carry declarations
and conclusions and take precedence whenever present.

The property value is a JSON object encoded as a string, bounded to 64 KiB.
It requires at least two distinct current SPDX IDs in `terms` and a descriptive
`basis` of 1–64 ASCII bytes matching `[a-z][a-z0-9_]*`. Every well-formed basis,
including `provider_detection`, uses the same allowlist rule.

`references` carries 1–64 locations for the whole term set. Each location has
a nonblank `label` of up to 2,048 UTF-8 bytes without control characters and
an optional safe HTTP(S) `url`. Links exclude credentials, fragments,
whitespace and controls. A query may contain only `id=` followed by exactly
40 lowercase hexadecimal digits. Labels can identify repository files, archive
members or other sources. Scan renders these locations for review and uses
the separately recorded Git source to match Git exceptions.

Scan evaluates the supplied terms locally and does not fetch the references.
An absent, repeated, malformed, oversized or unsupported property leaves the
missing-license finding in place. This includes the earlier flat shape and
IDs outside this Scan version's SPDX catalog.

If the policy excludes any reported ID, Scan reports `not_allowed` and applies
the existing exception rules. The policy row names the IDs outside the
allowlist. Long rejected lists wrap between IDs so every rejection remains
visible. Detailed output wraps long reported ID lists in full as well.
With one source, Scan shows its label and available link. With
several, it previews the first two labels in document order and shows the
total if more remain. Use `--details` for every label and available link.
The expansion notice belongs to the verdict, including saved text, so a reader
can tell which evidence the summary omits. The preview order does not associate
a particular ID with a file. Schema-1 JSON preserves the basis, terms in
document order, rejected IDs and full references under
`license_policy_evidence`. A rejection based on these terms always has a null
`expression`. Requiring every ID to pass the allowlist does not establish an
SPDX conjunction. Use `rejected_ids` to identify what failed and retain the
references together, since one location can support several terms.

For these rejections Scan also displays the service's explanation and includes
it as `license_policy_evidence.explanation` when available. Scan reads it from a
single `githits:license_information` JSON object encoded as a string of at most
64 KiB. Missing, malformed or repeated information, or a blank explanation or
one over 4,096 UTF-8 bytes, leaves the explanation absent. For an overlong
explanation, Scan points to the original SBOM and sets `explanation_too_long` in
JSON. This display context never changes the policy result. Additional supplied
limitations appear in `--details` and JSON. A limitation repeating the denial
explanation is omitted to avoid duplicating that text.

### Evidence for unresolved findings

When Scan cannot resolve a component's license for policy, it shows the evidence
that the document supplies for that occurrence. Observed license names and IDs
from CycloneDX `evidence.licenses` appear separately from evaluated choices.
`githits:license_information` supplies the explanation and its limitations.
Scan labels publisher, repository, provider, contextual and stored-label
limitations, and displays the supplied messages. License applicability and
interpretation remain with the producer.

The default view shows the observed terms, a supplied reason, and one location.
It prioritizes the repository reason, followed by publisher, provider and other
limitations. A pinned declaration reference takes priority for a repository
reason, and a publisher reference takes priority for a publisher reason. When
a repository selection found no files, the default also shows the provider's
separate response when supplied, even without a usable revision. Use `--details` to see every retained limitation
and location. A compact link can stand in for the recorded file and revision.
When that happens the report points to `--details`. A limitation that repeats the explanation appears once with
its source. If no reason is available for a missing release license, the
report says so. JSON retains the attributed limitation and omits the optional
explanation when the texts match after trimming surrounding whitespace.

License external references carry readable locations. Scan also retains recorded
repository files without links and the selected repository revision when the
capture contains no files. The structured path and commit identify a shared
location across the two carriers. A matching repository file can supply a
missing link or detected term. A README or source header's declared expression stays
with its file, including compound expressions. Publisher references marked unread retain that
label. Displayed links use safe HTTP(S) URLs with an optional pinned `id` query.
Repository attributions can also carry a source line anchor.

Optional details cannot affect a policy decision or supply a Git exception
identity. Unusable details are omitted independently. Scan reads the first 64
license references, excluding unrelated external references from this limit. It
also reads the first 64 rows of each observed license, limitation and repository
file array. Scan limits string-encoded detail objects to 64 KiB and individual
text fields to 4,096 UTF-8 bytes. Human previews retain the existing
abbreviation notice. If the overview exceeds the text limit, the unresolved
finding points to the original SBOM. Historical checkout failures for a missing
revision are explained in plain language, with the original message in JSON.
Schema-1 JSON preserves the retained facts under
`unresolved_license_evidence` whenever there is usable detail. The finding's
existing `reason` and `expression` still describe the policy decision.

### Exceptions

Exceptions require a nonblank reason and exactly one selector:

- `purl`: an unscoped package URL. Configured versions, qualifiers and subpaths
  are rejected rather than silently discarded. A valid `pkg:npm/%40scope/name`
  exception applies to every release; component versions/qualifiers/subpaths are
  removed for this comparison. No PURL means no PURL exception.
- `name` and `git`, with optional `rev`: exact component name and recorded Git
  source repository URL, optionally constrained to the full recorded revision.
  No URL normalization, `.git` rewriting, or short-commit resolution occurs.
  Without `rev`, all revisions of that named source match.

Git identity requires a component marked
`githits:source_kind=LOCKED_PACKAGE_SOURCE_KIND_GIT`, one unambiguous source-owned
repository URL, and the exact `githits:source_revision` when the exception
specifies a revision. If the component has `githits:source_locations`, that JSON
array is authoritative. Its `vcs_repository` rows with `owner.type=source`
determine the URL, and an unusable legacy value prevents a Git match.

When `githits:source_locations` is absent, the URL comes from a CycloneDX
`externalReferences` entry with `type=vcs` whose JSON `comment` identifies
`kind=vcs_repository` and `owner.type=source`. Only references with that source
attribution qualify. The optional `githits:source_location_omissions` property is
a JSON array of rows carrying `kind`, `owner`, and `omission_reason` without a URL.
A withheld source-owned VCS location makes a single available URL ambiguous.
An unreadable or conflicting omission property prevents a Git match.

Identical URL values count once. Ambiguity is judged before URL validation, so
an unsafe or malformed source-owned alternative prevents a match. URLs must
use `http`, `https`, `ssh`, or `git` with a host and without a password, query,
fragment or whitespace. A username is permitted only for SSH. The same
validator protects matching and source diagnostics. Failing JSON includes an
optional `source` with `git` and, when available, `rev`. `--details` previews
these values with the existing abbreviation notice. Use JSON for full copyable
selector values.

Every applied exception remains in `exceptions_applied` and human
`Exceptions applied`, including its selector, reason and covered components.
An exception suppresses a policy violation; it neither supplies a license nor
changes the input SBOM or informational license report.
`Policy::new` returns `Result<Policy, PolicyError>` with indexed semantic errors
for library callers. `Exception` is a package/Git selector enum; `Applied` retains
that configured exception, and `Violation` optionally retains a safe `GitSource`.

## Output and exits

Human output gives evaluated/skipped counts, violations and reasons, unresolved
projects and applied exceptions. Zero evaluated components explicitly establishes
no license coverage; it does not introduce a new failure rule. An unresolved
`githits:resolutions` project is a finding even without a license violation. Its
path/status/reasons explain what was not evaluated; add the required lockfile or
make an explicit selection decision.

Both generated and offline checks warn on stderr when zero components were
evaluated or `githits:completeness` is `partial_manifest_inventory`. These warnings
and the offline missing-completeness warning remain visible with `--quiet`,
`--json` and output files. They do not change the policy verdict, exit status or
schema-1 JSON; empty input still exits 0 unless it has unresolved projects.
Zero evaluated components includes input containing only excluded project/local
nodes. Known partial completeness warns independently of resolution entries.

Human previews escape controls and bound pathological values. Package identities
have a 160-character budget with up to 64 reserved for supplied qualifiers;
short columns align with a 48-character padding cap. License previews use 80
characters and at most 32 characters of padding. Longer evidence/identity
previews use at most 240 rendered Unicode scalars with explicit abbreviation and
a `--json` pointer. These are scalar budgets, not Unicode terminal-cell widths.
The full reason and policy verdict are never replaced by shortened evidence.

Within repeated name/version coordinates, human violation rows use the shared
[group presentation rules](license-report.md#repeated-group-occurrences).
Equivalent default/develop occurrences occupy one row; differing source,
platform, input, marker or license evidence remains separate. Repeated rows with
native group context show supplied input paths where they still need
attribution. The headline says “occurrence violations” when rows combine, so its
count remains the number of policy findings rather than displayed rows.
`--details` retains every violation's component reference, package URL and own
group context/input paths. Exception summaries show repeated identical labels
once with their occurrence count. Evaluation, exception applicability, counts,
exit status and schema-1 JSON remain per occurrence; presentation never changes
the policy result or the source SBOM.

`--json` keeps schema version 1 and full values: `components`, `local_packages`,
optional `completeness`, `violations` (identity, evidence, reason),
`exceptions_applied` and `unresolved_projects`. Grouping parentheses correct the
existing derived multi-entry expression string; no field is renamed or removed.
This verdict format differs from an SBOM and the experimental license report.

| Exit | Meaning |
| --- | --- |
| 0 | No policy findings or unresolved projects, including a document with zero evaluated components |
| 1 | Violations, unresolved projects, inventory drift or empty upload selection |
| 2 | Invalid/missing policy or selected input, malformed/oversized document, arguments/configuration/credentials/access or caller-action API failure |
| 3 | Other read failures, transport/service/rate-limit/protocol or output failure |

Documents are limited to 16,777,216 bytes. Wrong component/license shapes,
including nested shapes, fail before output rather than silently skipping data.
Progress goes to stderr; JSON suppresses progress while generated runs retain the
final upload summary on stderr. Offline mode still announces
“checking licenses...” for human output and never constructs an HTTP client.

`-o/--output FILE` writes the human or JSON verdict (`-` means stdout). `-q/--quiet` suppresses generation/checking progress and upload summaries, retaining the verdict and warnings. `--details` includes component identities, all license sources and supplied limitations. JSON always retains these fields.

## Verification

Pure tests cover policy validation, explicit syntax, nested traversal, exceptions
and evidence grouping. Binary tests cover token-free input, typed exits,
configuration failures, bounded human output, exact JSON facts and stream
separation. Generation uses the injectable API boundary. CI owns the full lint,
platform and packaging matrix.

## Ownership and references

| Concept | Owner |
| --- | --- |
| Policy validation, SPDX evaluation, exceptions and traversal | `src/license.rs` |
| Source selection and human/JSON check rendering | `src/commands/license.rs` |
| Shared human license previews | `src/commands/license/display.rs` |
| Policy configuration schema | `src/config.rs` |
| Generation and inventory gate | `src/commands/sbom.rs` |

Pure regressions live in `src/license/tests.rs`; binary compatibility coverage
lives in `tests/cli.rs` and its license modules. See [configuration](configuration.md)
for selection rules and [SBOM API contract](sbom-api-contract.md) for upload behavior.

Human `--details` omits empty component references and package URLs and indents
them beneath each component. Resolution statuses/reasons use plain language from the shared command-layer evidence table; repeated translated labels are shown once;
unfamiliar codes are labelled as unrecognized evidence retained in JSON. JSON
retains original status and reason codes.
