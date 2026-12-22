---
"githits-scan": minor
---

- **Breaking: compact audit JSON** - Whole-report `audit --json` emits one line. Recurring rejected-candidate and recommendation causes can carry counts and a request example in place of full witnesses. Recommendation `request_checks` retains action qualifications and checks that establish a joint upgrade.

  #### Migration

  Read the `audit` member of `--presentation-json` for full report-wide evidence. Use `--save-analysis` to retain the producer evidence and replay it with `--from-analysis FILE --explain PACKAGE --json` for an individual vulnerability.
