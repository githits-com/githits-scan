---
"githits-scan": minor
---

- **Component advisory ignores** - An `[[audit.ignore]]` entry keeps matching a component finding when the service reports it under another ID, such as its CVE instead of a GHSA. The report shows both IDs. If a finding names several CVEs, only its reported ID matches. Package and bundled findings still need the reported ID. In versions up to 0.9.0, put the reported CVE in the entry as a workaround.
