# Explain gaps in audit upgrade guidance

## Outcome

The default audit tells the reader what can be done about a finding, what prevents
a verified fix, and which dependency, requirement, or file is involved. It leads
with the advisory or a concrete action. A relevant search obstacle gets one short
explanation. The full report preserves the remaining evidence.

The release increment improves reports using the current API. The service
increment supplies concrete reasons wherever the current report leaves Scan
without enough evidence to explain a material outcome. Success means a reader
can understand why the service reached its conclusion. It does not require the
service to find an upgrade for every finding.

## Verified state

- The service supplies advisory summaries and fixes, selected-action blockers,
  search scope, and optional whole-search explanations. Scan already retains
  these facts. Default advisory labels omit titles. The no-candidate card takes
  the first search explanation. A candidate card generally shows aggregate limits
  even when detailed explanations are retained. The API can omit an entire
  explanation collection when it cannot fit in the report.
- The service uses its general incomplete-parent-search reason for several
  different conditions, including missing candidate inventories and unresolved
  requirement checks. That reason alone cannot identify a package or establish
  that a registry lookup failed. A concrete witness can identify the operation,
  subject, and cause. A stopped search can record a separate combination limit.
- The service can emit an unestablished request binding or a source selector as
  the reason a requirement could not be checked. Scan's search renderer lacks
  wording for both. The pasted report confirms a reason was supplied. The exact
  reason from that run, and its other retained witnesses, are unavailable in the
  pasted text. This plan uses the verified producer cases without assigning either
  reason to that run.
- The motivating audit included an ordinary supported update, blocked candidates,
  a partial route removal, and an exhausted search. Some advisory summaries
  identify unmaintained packages with no patched release in the advisory source.
  The current audit response has no typed maintenance classification or explicit
  assertion that a fix does not exist. An empty fix list alone cannot support
  that assertion.

## Ownership and scope

- The service owns advisory classification, dependency identity and applicability,
  candidate verdicts, the cause of an incomplete check, and retention. Use its
  existing recommendation, blocker, and search evidence contract. Fix meaning
  where the service makes the decision so every consumer can use it.
- Scan's audit presentation owns selecting and wording facts. Reuse
  `src/commands/audit/presentation/search.rs` for shared reason translation and
  compact obstacle selection from structured evidence. The terminal layout and
  the presentation JSON's compact summary place that explanation beside their
  current decision context. The compact advisory row in
  `render/remediation/problems.rs` already owns advisory identity and file
  grouping, and is the smallest place to add a supplied title. Duplicating the
  translation in each renderer would let the same cause drift between outputs.
- Improvements apply to the audit's upgrade guidance. Advisory counts, exit
  policy, candidate ranking, ecosystem support, and search budgets are outside
  the scope. Exposing a typed advisory classification or a definitive
  no-patched-release conclusion to Scan requires verified producer evidence.
  Reclassification of headline totals would need its own CLI contract decision.

## Delivery order

1. **Scan explains retained evidence in the default audit.** One Scan PR
   consumes the existing contract and works with older saved analyses. Release
   qualification also requires the service fix if a representative case lacks its cause.
2. **The service supplies the cause for material gaps that lack one.** Trace
   confirmed cases to the operation that made the decision, then make that cause
   available within the existing report bounds. Follow with Scan consumption only
   for new typed evidence needed to satisfy the output contract.

## 1. Scan explains retained evidence in the default audit

**Dependency and assumptions.** The current producer and saved reports can
already supply search explanations and advisory titles. Scope and cause are
available for the relevant verified witness variants. Some reports omit or predate
this evidence. A meaningful explanation of the absence is possible when the
report records omission. **Open product decisions.** None for this increment.

### Behavior

1. Keep a verified upgrade and its actionable recorded constraints concise.
   Keep any selected-action blocker next to its candidate. For an ordinary third-party
   mismatch, name the requester, dependency, required range and recorded file.
   For an exact requirement of an upgraded package, make clear what the candidate
   requires. State a companion's current or proposed version only when it is
   explicitly tied to that selected action. State the verified effect of partial
   changes and keep unresolved findings visible.
2. Move the existing advisory row above the recommendation lines when the group
   displays a single finding with a supplied title, a displayed alternative lists
   that finding as remaining, and no suggested alternative in the group addresses
   it. Include the title on that row and print it once. Keep brief ID lists in
   their current position for other groups. Reuse exact finding identity and path
   grouping. Keep the service's scoped negative conclusion when present. Avoid
   deriving maintenance classification or an absent fix from a title, an unrated
   severity, or an empty fix list.
3. Use retained structured search details for an indeterminate decision or a
   material gap remaining beside a candidate. Select one representative concrete
   obstacle per displayed decision using the supplied scope. Among search details,
   prefer a named requirement, package or release with a translated cause over
   a detail with less context or unfamiliar vocabulary. Keep selection stable
   on ties. The service can retain obstacles from losing alternatives. Describe a witness
   with wider-search wording, for example “During the search, the registry lookup
   for … timed out.” Keep every distinct material aggregate reason visible. For
   a no-candidate decision this means both the default terminal card and the
   presentation JSON's compact summary state the reason the service gave for
   limiting the overall search, then give at most one separately scoped example.
   Use the existing exception for `parent_evidence_incomplete` only when the same
   record reports `unbound_request` and supplies the matching source observation
   and reason. That combined explanation calls the declaration an example of
   the broader gap. The contract does not link other aggregate reasons to a
   particular search witness. Deduplicate identical group limits and examples.
   Explain a combination limit as a limit on checking possible sets of upgrades.
4. Translate the service's `request_binding_not_established` and
   `source_selector` values in `search_details[].reasons` for an unavailable
   `request` operation. The former means the service could not establish which
   dependency the requirement applied to. The latter includes requests without a
   comparable selector and source pins for which a matching version is insufficient.
   Say the service could not verify the requirement from package versions alone.
   Name a particular source restriction only when the associated evidence
   establishes it. Reuse the same translations wherever the renderer consumes
   these reasons. State the operation
   and affected dependency, requirement or file from the associated evidence. If
   details were omitted, say why when the evidence identifies report size as the
   cause. For a legacy or incomplete report, explain which check lacks an
   underlying reason. For future vocabulary, explain what the version of Scan
   could not interpret and retain the original value in JSON. Give a next step
   only when the supplied evidence supports it. An omitted or unfamiliar reason
   warrants neither a dependency edit nor a paid rerun.

### Acceptance and verification

| Case | What the reader sees | Proof |
|---|---|---|
| Supported upgrade with unrelated losing search alternatives | One suggested action with existing requester context. The losing alternatives do not qualify the action. | Extend the existing search and compact CLI tests. |
| No candidate, one titled advisory, and an unresolved declared alias | The advisory title appears once above the search explanation. The report names the requester, authored alias and requirement, file, and why the service could not establish its dependency link. An earlier unrecognized detail cannot mask that reason. No dependency edit is proposed. | Authored service-shaped inputs with both exact request reason values in the existing search tests. Verify the default CLI and presentation JSON's compact summary use the same cause when this is their leading issue. |
| No candidate, a combination cap and one timeout from a losing alternative | The report says the service stopped checking upgrade combinations at its limit. A separate example names the other release and its lookup timeout. Both messages appear in the terminal card and in the presentation JSON's compact summary. | Extend the existing search selection cases with this pair and assert both clauses and their order. |
| Blocked candidate with a parent requirement, a lookup timeout for a different version and a combination cap | The parent constraint is clear. One search example identifies the other release and the timeout. The independent combination cap and any separately reported aggregate gap stay visible once. The timeout is attributed only to that release. | Extend the existing generic metadata and distinct-limit CLI cases. |
| Partial parent update with an exact companion requirement | The report says which route the change would remove and why the displayed change is incomplete. It names the companion and exact requirement. Remaining advisory impact stays explicit. | Extend an existing partial-candidate CLI case. |
| Scoped negative with a maintenance advisory title and empty fixes | The title and scoped no-path result are visible. An empty list produces no claim that a patch cannot exist. A control with an alternative that addresses the finding keeps the existing concise advisory row. | Extend the scoped-outcome and grouping CLI cases. |
| Legacy, deliberately omitted, or unfamiliar evidence | The text names the affected check and explains the specific limit on explaining it. Neither a cause nor an affected package is inferred. Available stronger evidence takes priority. | Extend existing search-retention and unfamiliar-evidence tests. |

Use the existing synthetic builders in `tests/cli/audit_search.rs`,
`tests/cli/audit_remediation.rs`, and the search presentation tests. Review
rendered examples of the unresolved alias, blocked candidate, partial update,
and omitted evidence in the real CLI. Use the existing save-and-replay test
to compare live fake-service and offline output and assert raw audit JSON,
advisory accounting, exit status, and streams agree. Include controls for escaped
titles and the absence of service reason codes, witness counters, and invented
actions in human prose. Run exact nextest filters with a nonzero test count. CI
owns the broader matrix. Update the search-explanation and default grouping
contracts in `docs/implementation/audit.md`.

## 2. The service supplies the cause for material gaps that lack one

**Outcome.** An incomplete search or scoped negative can be explained from the
service's recorded facts. In particular, a meaningful reason can survive bounded
report output, and a client can distinguish an advisory with no reported patched
release from a search that failed to verify a compatible release. Selected-action
blockers and wider search failures retain their separate scopes.

**Dependency and assumptions.** The current public report contract distinguishes
unavailable answers, observed stops, and omitted evidence. The first increment
can already consume retained reasons through it. The service makes the decisions
and controls the report size. Compare preserving a representative existing witness
in the existing envelope with adding a field only if the existing form cannot
carry the decisive reason.

**Unknowns.** Which missing causes require a change at the originating check,
which were generated but omitted, and which explain an ordinary incomplete search
even with the first increment. Resolve these before detailing the service
increment, using a retained report or an authorized narrow reproduction and
checking the producer decision against its encoded report. Use a public or
authored fixture and keep private production captures out of this repository.
Check independently whether a typed advisory category and fix-availability
evidence are needed to communicate the maintenance cases accurately. Specify
the smallest compatible service and Scan changes after that check.

## Compatibility, security, and completion

- Increment 1 changes human copy and related prose in presentation JSON. No flags,
  default mode, exit codes, library signatures, raw audit JSON fields, or saved
  analysis format change. Add a patch changelog fragment. Scripts can use raw
  JSON; rolling back to the prior binary restores the earlier text and can still
  replay the same saved reports.
- Scan still reads the bearer token from `GITHITS_API_TOKEN` through the injected
  environment. Tokens never appear in output. Only selected recognized lockfiles
  and manifests leave the machine with validated request-relative paths. The
  presentation reads no additional files, makes no additional requests, and
  buffers only the bounded returned data. The API boundary retains the 256-file,
  5,242,880-byte per-file, 8,000,000-byte request, and 16,777,216-byte result caps.
  Redirect and retry handling stays in the transport. Saved replay requires
  no token or network. No new infrastructure or performance claim is involved.
- The Scan increment can be reviewed on the existing wire contract. The release
  evidence must include rendered versions of the motivating case shapes. If a
  representative current-service case still lacks its cause, the release waits
  for the corresponding service fix and a rendering that demonstrates the
  recovered explanation. The overall effort is complete after the
  service delivers the remaining causal evidence, Scan renders the covered cases
  in both live and replay paths, and representative reports pass the acceptance
  criteria. Move any remaining durable contract to the implementation docs and
  retire this plan after final review, following the final-push rule.
