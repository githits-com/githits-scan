# CI test reports

The CI workflow owns report production and retention. Nextest's `ci` profile
owns Rust JUnit settings; local runs keep the default profile. No application
code, credentials, test filters, retries, or failure policies are changed.

Quality and platform tests use the same pinned nextest runner and write
`target/nextest/ci/junit-nextest.xml` in their separate workspaces. Quality uses
Avrea Ubuntu 24.04; Windows uses Avrea Windows 2025. The macOS 15 gate stays on
GitHub's macOS 15 runner. The report includes intentionally ignored live tests
as skipped entries, without running them. Workflow policy uses Avrea Ubuntu
24.04 and runs the same Python unittest cases through pytest 9.2.0, installed
in a temporary virtual environment, and writes `junit-pytest.xml`. It keeps the
`test_*.py` filename selection and uses pytest's supported xunit2 reporter with
suite name `pytest`; generic unittest XML is not recognized by Avrea.

All reports use Avrea's built-in report names. Rust jobs move their report to
`junit-nextest.xml` at the workspace root after the other gates, avoiding a
second discoverable copy and keeping the report out of source packaging.
Native reports under `target/` were not discovered in the pilot. Jobs print
the workspace entry count to distinguish that failure from the scan limit.
Reports remain in the workspace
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
options. Platform tests therefore reuse nextest with the same workspace,
all-targets and all-features selection, rather than enabling unstable compiler
options. Avrea's published runner catalog has no macOS 15 image, so that job
retains JUnit as a GitHub artifact but has no direct Avrea collection. Replacing
that required platform with a different OS is a separate coverage decision.
Do not treat collection from another OS as proof of macOS collection.

Avrea scans at most 100,000 workspace entries, including Rust build directories.
If discovery is incomplete, compare the entry count, report paths, freshness,
and capture drop counters before changing the workflow.
See [Avrea report setup](https://docs.avrea.com/test-intelligence/setup/).
