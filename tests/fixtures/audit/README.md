# Audit fixtures

`native-findings.json` is authored synthetic audit v3 evidence. It covers native
lifecycle observations, source authority, exact affected coordinates and paths,
common findings, duplicate origins and genuine evidence gaps. Shared builders add
clean, unsupported and collection-limit cases. Lifecycle vocabulary remains open;
tests inject future values and ignored fields. No captured report, token, real
account request ID or proprietary input belongs here.

`bundled.json` contains two synthetic archive variants with exact advisory IDs
and different binding shapes. Tests pair the groups with native or combined audit
fixtures and vary the checks to exercise count, ignore and coverage behavior.

`remediation.json` is an authored optional envelope using the verified service
contract (2026-10-23), with invented coordinates/advisories. It deliberately carries
unused trace/additional data to prove it never enters compact output. Binary cases
mutate it for joint/partial/conflicting records, future values and invalid types
or references. It contains no live account data.

`blocker.json` is an authored named blocker following the service's optional
`dependency_name` string contract. Binary tests remove the optional field and vary names, requirement status and types. The coordinates are
illustrative; this fixture makes no claim about current advisory applicability.

`live-minimist/` is a 665-byte npm v3 input with one direct `minimist@0.0.8`
dependency and a declared `>=0.0.8 <0.3.0` range. npm registry source/integrity
metadata was verified on 2026-10-23. The fixture is never installed or executed.
Its public advisories allow the ignored live audit test to check an available
`0.2.4` candidate under represented requirements; this is not a native resolver
test.

`graph.json` is an authored v3 example with a direct project request, a parent
request and a joint change set. It contains invented packages/advisory text, not
a captured service report. `analysis.json` wraps the same facts in saved format
2 with producer report 3. Neither fixture contains captured service data.

`change-reasons.json` contains small authored examples of the four known optional
per-change reason variants. Request names deliberately differ from canonical
targets to protect alias/owner distinctions. Tests mutate this data for unknown
codes, malformed consumed fields, omitted trace and partial reason coverage;
these examples make no claim about live advisory applicability.

`project-verification.json` contains small v3 projections based on produced
Composer, Cargo, Go and Python evidence. They retain exact requirements,
scope paths, checked contexts, the combined Go directive, and a rejected
Composer platform check. The CLI tests place these fields in synthetic
reports and saved analyses. They contain no job metadata.

`go-remediation.json` is a minimized Scan archive of the Go upgrade and
candidate-search evidence from producer v3. The example
uses the checked x/net target, required Go directive, and selected module
versions from the service's Go replay. The project path and advisory label are
fixture values. CLI tests vary the recommendations and witnesses to cover
competing edits, incomplete evidence, and older archives.

`go-remediation-v4.json` contains the same checked Go upgrade as a raw version 4
producer result. Its stopped search is a scoped decision with the exact input
and measured budget. Tests exercise direct replay and a Scan archive containing
this producer version, plus candidate paths, next actions and deprecation.

`upstream-support.json` supplies synthetic audit v6 security support lines for
`combined_decisions()`. The selected 1.0.0, verified remedy and proposed change
1.1.1 share an unsupported line. The unverified advisory suggestion 1.1.0 has
no target evidence. Latest 2.0.0 is also selected in a different lockfile.

`upstream-components.json` pairs component observations with support lines for
an audit without advisories. Two component IDs share one stale end-of-life
line. A separate line lacks a security date. The repository tag has conflicting
claims, while the similarly named npm package has no evidence. All mappings,
dates and claims are invented to test attribution, independent of real product
coverage. Neither fixture represents a captured job.

The `upstream_report` builder in `tests/cli/audit_upstream.rs` adds an optional
report-wide catalogue gap alongside the support lines. A failed read leaves
catalogue-only packages without rows. A dedicated schedule can still identify
a release line. `upstream-failed.json` pairs that line’s missing evidence with
the report-wide failure to exercise the risk of duplicate explanations at
adoption. Two cases with no rows distinguish a failed read from an initial
catalogue that is not yet available. The package and component examples
omit the report-wide gap. These cases currently test only rejection
of an unrequested report version while Scan requests v5.
