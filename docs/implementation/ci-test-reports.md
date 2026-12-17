# CI test reports

The CI workflow owns report production and retention. Nextest's `ci` profile
owns Rust JUnit settings; local runs keep the default profile. No application
code, credentials, test filters, retries, or failure policies are changed.

Quality runs on Avrea's Ubuntu 24.04 runner and writes
`target/nextest/ci/junit-nextest.xml`. The report includes intentionally ignored
live tests as skipped entries, without running them. Workflow policy runs the
same Python unittest discovery through `unittest-xml-reporting` 4.0.0, installed
in a temporary virtual environment, and writes `junit-unittest.xml`.

Both reports use Avrea's built-in report names. They remain in the workspace
for collection and are retained with the existing pinned GitHub artifact action,
including after test failure. Artifact names include the job and run attempt so
comparisons cannot silently mix attempts. Missing reports fail artifact upload;
this never turns a failed test command into success.

Collection requires both the organization's test collection setting and the
repository's capture switch. In CLI versions that omit the repository switch
from `avr settings`, the documented API's
`GET /orgs/{org_id}/repos/{repo_id}/tests/control` exposes `capture_enabled`.
Read it with `avr api`, using IDs rather than organization slugs.

Use the exact GitHub job URL with `avr tests list <job-url> --summary`. Compare
per-outcome counts and report inventory against that attempt's retained XML.
`Reporting: complete` describes collected reports, not every command in a job.
Keep credentials out of test names and assertion output; ordinary PR tests need
no service credentials.

The separate Cargo doctest command remains a gate. Nextest does not report
doctests, and stable Rust 1.99.1's libtest JUnit output requires nightly-only
options. The macOS 15 and Windows 2025 Cargo test gates remain unchanged and
are outside these reports. Avrea's published runner catalog has no macOS 15
image, so replacing that required platform with a different OS is a separate
coverage decision. Do not treat Linux collection as proof of platform collection.

Avrea scans at most 100,000 workspace entries, including Rust build directories.
If discovery is incomplete, count entries and move the native report to the
workspace root before collection; do not retain a second discoverable copy.
See [Avrea report setup](https://docs.avrea.com/test-intelligence/setup/).
