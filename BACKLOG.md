# Backlog

## Service-provided dependency locations

For indirect resolutions and formats outside the [local source readers](docs/implementation/audit.md#sarif-for-github-code-scanning),
consume per-occurrence input paths, stable native identities and token ranges
when the service exposes them. The service owns resolution across manifests,
constraints and lockfiles. Reconstructing those decisions in Scan would require
a second resolver. Verify the ranges against the submitted snapshot and reuse
the saved location and SARIF projection for online and offline results.

The public audit contract also needs to document trace endpoints, relationship
disposition, Python context membership and authored request sections. The
service already returns these facts for per-copy context and offline
explanations. Document how consumers can distinguish complete coverage from
omitted occurrences and relationships.

## Action adoption of native lifecycle and coverage attention

Before Action advances its pinned Scan version, a separately authorized handoff
must adopt compact audit JSON schema 3, explanation JSON schema 2 and native lifecycle evidence,
plus the Git coverage/attention distinction from the Scan coverage-note contract. Action owns its renderer and independent diff qualifications.

The Scan replacement removes legacy report and archive readers; the Action
renderer must consume native findings and retained warnings once, preserve
package/release/file scope and collection limits, and retain the explicit
attention contract. Verify representative native warnings, genuine unknowns,
Git-only informational limits and mixed actionable cases with deterministic
fixtures before advancing the pin.

The current consumer contract is in [audit.md](docs/implementation/audit.md) and
[JSON output](docs/implementation/json-output.md). Action changes are outside
this Scan increment.

## Action rendering of license findings

Before advancing the Scan pin, update the Action's compact and expanded
findings and license table to read [qualified license evidence](docs/implementation/license-check.md#qualified-license-terms).
Grouping by a null expression can combine distinct rejections and hide which
terms failed. Preserve the rejected IDs, supplied explanation and source
locations for each finding. Verify both single-term denials, the all-allowed
case and a standard SPDX expression through the Action renderer.

For unresolved findings, show the reported observations, reason and a matching
source from `unresolved_license_evidence`. Preserve file-level terms and
additional limitations in the full report. Verify the default warning and
configured blocking behavior alongside qualified denials.

## Release checkout explanations

The service's historical checkout message embeds diagnostic codes for a
missing revision. Scan translates the known pair in text while keeping the
first-recorded timestamp and original JSON. Ask the service to supply plain
language directly so other clients and future wording changes do not expose
codes. Verify both a new report and a saved report explain what happened,
when it was recorded and why current availability remains unverified.
Retire the translation only when supported saved reports no longer need it.

## Repeated upgrade attempts in audit reports

Default and focused text can repeat the same failed project check across
many combinations of candidate changes. The compact search view currently
groups identical edits and checks. Different edits can share a blocker while
requiring different actions. Group those attempts by the affected dependency
and decision, retaining the versions, blockers and next steps that change the
choice. Keep candidate-only advisories separate from installed findings.
Preserve each attempted combination in `--details` and presentation JSON.

Verify a Cargo workspace with several concurrent changes, a candidate with
distinct project edits and a search containing both applicable and rejected
upgrades. Check that the summary never implies a combination was verified
when only individual versions were checked.
