---
"githits-scan": minor
---

- **Dependency copies in audit JSON** - Compact audit JSON moves from schema 2 to
  3 and reports each retained vulnerable copy's file, projects, directness, scope,
  requesters and evidence limits in `dependency_copies`. Consumers that require
  schema 2 must accept schema 3 to read these reports.
