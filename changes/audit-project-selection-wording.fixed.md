---
"githits-scan": patch
---

- **Clearer project dependency checks** - Audit details say which release a
  project check used instead of saying that Scan cannot explain the selection,
  and no longer call a package new when the project may already have it. A
  version conflict names the package whose kept version causes it.
