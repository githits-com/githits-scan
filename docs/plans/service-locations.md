# Service-provided dependency locations

## Outcome and boundaries

An alert should highlight the smallest authored requirement or resolved version
that the service can attribute to that exact dependency occurrence. A changed
lockfile pin and a changed manifest requirement must each be usable in a PR
diff, even when the selected release appears nowhere in the manifest. Preserve
the same evidence on offline replay. Never point at an unrelated direct
dependency just because a vulnerable package is reachable through it.

[Scan's existing readers](../implementation/audit.md#sarif-for-github-code-scanning)
can match selected lock formats to reported coordinates. They cannot establish
which requirement selected a release. For example, discovery accepts
`Pipfile.lock` but the Python location reader consumes TOML, and a manifest
range need not equal the installed version. Adding another local reader would
solve the first example alone. Duplicating resolution in Scan risks disagreeing
with the service on workspace membership, aliases and constraints.

The [public contract](https://api.githits.dev/v1/openapi.json) exposes paths on
`AuditVulnerabilityFindingV2`, without token ranges. Parser records already
distinguish native entries and the service associates requests with occurrences.
Neither an internal record number nor a compatible candidate proves a stable
source location. The following extension is proposed, not available today.
The service work needs a separate handoff. No release or Action change depends
on this plan.

## 1. Prove the contract from parse to audit result

The parser owns offsets because it sees the original bytes and the grammar.
Carry the token range on the native declaration or locked record through the
parser response. Preserve original offsets across decoding and normalization.
The resolver owns attribution. Join by native record identity through actual
selection, before grouping by coordinate. Keep the existing paths, finding
counts, advisory identities and policy decisions unchanged.

Start with two synthetic producer fixtures. Select a transitive `demo` pin in
`Pipfile.lock` from its `==1.2.3` value, highlighting only `1.2.3`. Resolve a
manifest-only `package.json` dependency `"demo": "^1.2.0"` to `1.2.3` in a
fixed test registry and highlight `^1.2.0` without quotes. Neither fixture
requires a live upload. Include the same name elsewhere as a decoy.

Propose one optional report-level collection in live audit schema 6. Group
once by submitted file path and SHA-256 of its exact bytes. Within the file,
key records by full reported coordinate and return a complete set of sites
for each covered coordinate. Each site carries

- a zero-based, half-open UTF-8 byte interval in the original file
- a token kind (resolved version or declared requirement) and SHA-256 of
  the literal interval, so escaped or normalized values need no source echo
- a stable opaque SHA-256 slot derived from native identity, such as workspace,
  dependency section and alias. Exclude line numbers, traversal order and
  mutable version text where the native slot survives an upgrade.

Only cover an existing reported path and coordinate pair. If both files are
reported, keep each file's own evidence. Never attach a manifest offset to a
lockfile path. If a distinct source file is absent from finding paths, require
an explicit finding-to-source relation in the service design before expanding
to that case. Do not silently add paths to policy inputs. A package graph edge,
a compatible range or a parent path alone earns no site. Omit unproven groups.
Do not truncate a group to satisfy the response budget.

**Acceptance.** Update parser record definitions, service mapping, audit
serializer, published OpenAPI schema and shared synthetic response examples.
Require exact byte slices in both fixtures, distinct slots for simultaneous
native entries, stable slots after reordering and no binding to a decoy.
Compare old and extended responses with the optional field removed. They must
be identical. Verify that an unchanged schema 6 client accepts the extension
and that an oversized optional collection can be omitted without turning a
previously valid audit into a failed job.

## 2. Consume verified sites in Scan

Use the agreed synthetic responses in `tests/cli/audit_sarif.rs` and
`tests/cli/audit_saved.rs` before changing the reader. Decode the optional
collection at `src/api/audit.rs` and `src/api/audit/report.rs` without
serializing it into the saved producer report or presentation JSON.
`src/commands/audit.rs` already retains the validated repository upload for
SARIF and saves in any output mode. Pass evidence through that same path.

In `src/audit/locations.rs`, validate file identity, subject membership and
byte slices against the retained snapshot. Reuse the existing sorted offset
conversion, SHA-256 and site representation. Require nonempty single-line
tokens, checked bounds, UTF-8 boundaries and matching digests. Reject conflicting
slots or overlapping contradictory ranges within a group. Deduplicate identical
sites. A digest establishes byte agreement, while producer tests establish
semantic attribution.

Build the wanted subjects from the report once. Validate service groups
independently of local parser success. A format mismatch currently exits
the per-file closure early, which would otherwise drop both proof cases.
For the first two formats, consume only groups the local readers cannot
already locate. Keep existing proven local groups intact. Never concatenate
competing sets of sites or mix an incomplete service group with local sites.
Keep one lookup per path and subject for all advisories. Reuse
`src/audit/saved.rs` and `src/commands/audit/sarif.rs` without a second
archive format or rendering path. Before replacing any supported reader,
prove equivalent spans, occurrence counts and fingerprints on that format's
fixtures, including the case where a file contains several versions.

| Case | Expected result and proof |
|---|---|
| Two producer fixtures | Mock `AuditApi` and assert exact token, file digest and new-side added line in a zero-context Git diff below line 1. |
| Two releases, duplicate keys in separate workspaces, repeated names and aliases | Match each expected path, coordinate and native slot once per advisory. Reverse records and shift lines. Fingerprints stay with the same occurrences. |
| CRLF, emoji, escaped value, minified input | Compare byte slices to independently calculated one-based UTF-16 columns with exclusive ends. |
| Missing field, unbound transitive dependency, ambiguous request or unsupported format | Keep local evidence where available, otherwise retain file-only results. No invented region. |
| Wrong path, coordinate, hash, split code point, empty or oversized range, conflicting slot | Discard the invalid optional group as a unit. Valid sibling groups and findings survive. Malformed optional collection shape drops that collection. Invalid required reports still fail as before. |
| Save from text, JSON or SARIF, modify or delete checkout, replay offline | Byte-identical SARIF for the same analysis. Inspect the archive for only the existing normalized locations, no raw source, service attachment or extra secrets. Old archives and raw reports without evidence still work. |
| Bundled supplier, declared component, standalone SBOM | Only a verified supplying input can locate a bundle. Preserve component usage matching and wire-to-original path mapping. SBOM results remain notices. |
| PR head differs from checkout | Compare file hashes at both snapshots. A mismatch disqualifies inline use even when the line number intersects the diff. Test locally without GitHub ingestion. |

## Constraints and completion

- **Security and I/O.** Use only the existing catalog-selected uploads and
  validated relative paths. Match exact submitted paths without opening any
  response-supplied path. No new file reads, credentials or requests. Only
  the HTTP client sends the injected `GITHITS_API_TOKEN` in authorization,
  never in output. No redirects. Keep the [existing retry and error policy](../implementation/sbom-api-contract.md#client-rules),
  including valid 429 delays within five retries and 300 seconds, and no
  resubmission after acceptance. No new API problem codes.
- **Bounds.** Keep API upload checks at 256 files, 5,242,880 bytes per file
  and 8,000,000 bytes per body. The API caps success responses at 16,777,216
  bytes. Reuse the existing bounded snapshot, hash each covered file once
  and process sites in offset order. Measure response and archive size with
  repeated advisories and dense single-line fixtures. Test exact and one-byte
  over limits, including the 16 MiB save cap and failure before output. Avoid
  copying source per occurrence or multiplying sites by advisory count.
- **Compatibility.** No new flags, defaults, public Rust signatures or
  presentation JSON fields. Test exits 0 for success, 1 for findings, 2 for
  bad archives and 3 for execution errors. A new region can split a grouped
  alert and change triage identity. Document this in README, the audit and
  API implementation docs and a `changes/service-locations.fixed.md` patch
  fragment with the code. Roll back by omitting the optional field or using
  the prior compatible binary. Existing saved sites remain replayable.
- **Verification.** Use pure range tests and isolated temporary repositories
  with mocked jobs. Run focused Nextest filters for SARIF, saved analyses,
  bundled findings and components. Record executed counts and before/after
  synthetic diffs on the implementation PR. CI owns the platform matrix.

**Open before implementation.** Confirm the service can add the field to
schema 6 without a version bump, preserve exact offsets for both examples and
supply complete native slots within the response budget. If the contract
requires a new version, coordinate live decoder compatibility before producer
rollout. Review the proposed field names and examples together before coding
Scan. Do not infer this contract from current paths.

**Remaining coverage.** Inventory the catalog against producer capabilities
after the first two cases. Prioritize unlocated formats and workspace bindings
with synthetic reproductions. For a finding reported only on a root lockfile, have the service bind
the original coordinate and reported path to each proven member declaration.
Keep this relation separate from policy paths. The current SARIF projection
iterates finding paths, so that case needs a saved association and projection
change. Verify two members with conflicting ranges, an unrelated sibling and
a moved checkout. Show only the bound member and the proven lock occurrence.
Never duplicate the same site when both paths were already reported. Track
any remaining unprovable cases explicitly. Transfer the settled contract to the owning docs
and remove this plan and its backlog link after final implementation review.
