---
"githits-scan": minor
---

- **Audit remediation progress** - Audit shows when the service is checking
  remediation options. Rust clients that match `api::jobs::Phase`
  exhaustively need to handle `Phase::Remediating`.
