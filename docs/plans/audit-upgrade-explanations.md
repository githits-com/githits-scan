# Explain gaps in audit upgrade guidance

## Outcome

The default audit names the cause of an incomplete upgrade check and the package,
requirement or source involved. If the service found a candidate, the report puts
that candidate's constraint beside it. Examples from the wider search keep their
own scope.

## Scan presentation

Scan uses the existing report contract to show an unresolved advisory's title,
a selected action's requirements, distinct search limits, and a representative
labeled example. Saved analyses replay through the same presentation paths.
[Audit presentation contract](../implementation/audit.md#explaining-incomplete-upgrade-searches)

## Checked requests in joint upgrades

When a proposed requester release accepts a proposed dependency release, show
whose requirement matched and where the service checked it. Retain the check
in facts and saved analysis so replay can show the same scoped explanation.

The public report v3 contract supplies source-local `request_checks` on each
recommendation. Scan currently consumes the same shape only on search witnesses.
It also has a separate checked-effect reason and current requester evidence.
The recommendation owns the new checks. Share their typed decode and membership
validation with witnesses. Preserve an omitted array and an explicitly empty
array distinctly, including in archives and curated report and explanation
JSON. Keep unfamiliar values in consumed fields and ignore unrelated fields.
New clause fields are optional when reading the older saved subset. Reject
malformed supplied checks through the existing protocol error path.

The shared remediation presentation owns the qualification and wording. Show
the replacement request beside the joint action when its path and owner agree
with the check, the check is `matched`, and the third-party request supplies a
recorded range on the `exact_parent` basis. Follow the service's exact match
criteria. Require `bound` binding, `complete` declaration capture, `required`
participation, and `matched` effective membership of `required` strength.
The effective result already reflects membership policy. Participation is
supplied by the service, independent of Scan interpreting conditions. Both
distinct releases must be changed in that path in the same recommendation.
Match the target by its full coordinate. Match the requester name and non-null
version to a single distinct release among the changes at that path. The check
owner lacks a registry, so ambiguity prevents attributing the proof. Repeated
copies of the same release do not establish occurrence identity. Retain the
authored alias if supplied. Different ranges and paths stay distinct. The
check qualifies its clause and leaves the option's qualification and limits
to the rest of the supplied evidence.

Use the same qualified line in compact text and the shared presentation JSON
and detailed or saved explanations. Explain checks that qualify the conclusion
with their scope and supplied reasons in detailed views. Routine matched
checks against unchanged releases stay in the facts. Keep distinct installed-request
facts. Where an existing checked effect has the same target, path and decoded
replacement request, show the matching range once and retain the effect's
other facts about the installed release. Deduplicate display within a
recommendation only. Keep search witnesses in their search context even when
some details overlap a selected check. Preserve all facts in JSON and archives.

| Case | Expected result |
| --- | --- |
| Matched, exact and required replacement check for two proposed changes | Show the requester release, authored range, matching target release and file |
| Partial option with an independently matched clause | Show the clause alongside the option's blocker and search limit |
| Missing checks, unknown result, conditional or uncertain scope, incomplete or unbound evidence, or matching only an unchanged release | Preserve supplied facts and show any applicable detail, with no checked-together line |
| Duplicate evidence, an alias, multiple copies or different paths/ranges | Show each distinct visible proof with its correct scope and preserve the supplied facts |
| An older archive without recommendation checks, including old witness clauses without binding or capture fields | Replay its original context without inferring replacement evidence |

Dependencies are the merged Scan renderer and existing v3 contract. Open product
decisions are none. Use a minimal synthetic variant of the existing joint
action fixture for online CLI, saved replay, details, explanation and JSON.
Use pure cases to test the proof boundaries and verify representative renderings.
There are no new uploads, requests, credential handling, response limits, CLI
flags, exits, public Rust signatures, or schema versions. Decode only within
the existing response bound. The existing client reads credentials from
`GITHITS_API_TOKEN` through its environment boundary. Only recognized, validated
package evidence is uploaded. Tests use synthetic inputs and a local fake API.
An older reader can replay the archive and ignore the additive field. Record
the additive facts and display rule in the audit and JSON implementation docs
and a minor changelog fragment for the default output change. Once this change
is reviewed, retain only the outcome and durable documentation link here.

## Service evidence and release qualification

The service owns the facts that explain which check could not be completed.
Report allocation must preserve full later collections that fit after an
oversized collection and retain the correct omission facts within the same
size limit.

**Open evidence.** Qualify representative current-service reports for an
unresolved request, an incomplete parent search, a partial candidate and a scoped
negative. Inspect the producer's decision and encoded response together. Use a
retained report or an authorized narrow reproduction. The original terminal
paste lacks its structured reasons. Preserve any private captures outside this
repository.

One retained Cargo report identifies an unchecked conditional requirement on
the displayed release. Recheck that case after the ongoing service changes.
Follow up with the service if the report still cannot explain why the check was
incomplete or what prevented a compatible upgrade through the recorded requesters.

**Contract boundary.** The current report can retain a recommendation's whole
search collection or omit it. A recommendation whose own collection exceeds
the available space can still lack its underlying explanation. If this affects
a representative case, verify whether the service can retain the decisive
evidence with its current contract before proposing an additive field. Establish
whether explicit advisory classification or fix availability is needed for the
maintenance cases. A rendered title or an empty fix list does not classify the
finding or prove that a patch cannot exist.

**Release gate.** If a representative current-service case still lacks its
cause, the release waits for the service fix and a rendered report that
demonstrates the recovered explanation. Publish execution evidence in the
corresponding PR. After final review, transfer any durable contract to the
implementation documentation and retire this plan under the final-push rule.
