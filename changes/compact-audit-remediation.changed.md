---
"githits-scan": minor
---

- **Breaking: compact audit JSON** - Whole-report `audit --json` emits one line. Recurring rejected-candidate and recommendation causes can carry counts and a request example in place of full witnesses. Recommendation `request_checks` retains action qualifications and checks that establish a joint upgrade. `path_explanations` rows group rejected candidates by finding set: each row names its `findings` once and keeps up to three `candidates`, preferring those with a next action and those not blocked, otherwise in producer order, with `omitted_candidates` counting the rest. `scope_causes` rows group causes by scope: each row names its `findings` once with its `causes`.

  #### Migration

  Read the `audit` member of `--presentation-json` for full report-wide evidence. Use `--save-analysis` to retain the producer evidence and replay it with `--from-analysis FILE --explain PACKAGE --json` for an individual vulnerability.
