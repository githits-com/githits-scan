//! Select the material evidence for the default audit report.
use super::{
    AdvisoryIdentities, Finding, Plan, Qualification, Record, Remediation, added_branches,
    advisory_identities, capitalize, check_line, compact_limitation, limitations, location, owner,
    qualified_advisory, safe, search_only_limit, sentence, target_checks,
};
use crate::commands::audit::presentation::{added, search};
use crate::commands::audit::view::remediation::reasons::Reason;
use std::collections::{BTreeMap, BTreeSet};

/// Report-wide limits that qualify the completeness of the displayed guidance.
pub(in crate::commands::audit) fn report_limit(
    data: &Remediation,
    search_summary: &BTreeSet<&str>,
    compact: bool,
) -> Option<String> {
    let mut seen = BTreeSet::new();
    let reasons = &data.limits.reasons;
    let omitted = data.limits.omitted_recommendations != 0
        || reasons.iter().any(|reason| reason == "output_limit");
    let mut lines: Vec<_> = reasons
        .iter()
        .filter(|reason| {
            let label = reason.as_str();
            let shown_elsewhere =
                search_summary.contains(label) || compact && label == CHECKED_DEPENDENCY_CHANGED;
            !(label == "output_limit" || search_only_limit(reason) || shown_elsewhere)
        })
        .map(|reason| sentence(capitalize(super::explanation(reason))))
        .filter(|message| seen.insert(message.clone()))
        .collect();
    if data.decisions_omitted() {
        lines.push(super::OMITTED_DECISIONS.into());
    }
    if omitted {
        lines.push(super::OMITTED_GUIDANCE.into());
    }
    if lines.is_empty() {
        return None;
    }
    if data.status == "limited"
        && search_summary.is_empty()
        && !(compact && data.recommendations.is_empty())
    {
        lines.insert(0, "Fix guidance is incomplete.".into());
    }
    Some(lines.join(" "))
}

/// Link a recommendation to the project input explanation already shown.
pub(in crate::commands::audit) const SHARED_UV_CHECK: &str =
    "See the shared uv project check above.";

/// Link an unselected candidate to the project input explanation already shown.
pub(in crate::commands::audit) const SHARED_UV_CANDIDATE: &str =
    "The uv project check described above also applies to this candidate.";

const CHECKED_DEPENDENCY_CHANGED: &str = "checked_occurrence_changed_by_other_recommendation";

/// Project verification wording shared by a native report's recommendations.
#[derive(Default)]
pub(in crate::commands::audit) struct SharedVerification {
    /// Every proposal had the routine unchecked outcome.
    pub routine: bool,
    /// Full uv notes and the number of recommendations each note covers.
    pub uv_notes: BTreeMap<String, usize>,
}

impl SharedVerification {
    /// Count each identical uv note at most once per displayed recommendation.
    pub(in crate::commands::audit) fn new(data: &Remediation, details: bool) -> Self {
        let mut uv_notes = BTreeMap::new();
        let notes = data.recommendations.iter().flat_map(|record| {
            super::project_verification::selected_uv_notes(record)
                .chain(
                    record
                        .causes
                        .iter()
                        .flatten()
                        .filter_map(super::project_verification::uv_cause_note),
                )
                .collect::<BTreeSet<_>>()
        });
        for note in notes {
            *uv_notes.entry(note).or_default() += 1;
        }
        uv_notes.retain(|_, count| *count > 1 && *count > data.recommendations.len() / 2);
        // A shared reference identifies one check. Keep distinct majority
        // checks with their individual scopes when no one note can do that.
        if uv_notes.len() > 1 {
            uv_notes.clear();
        }
        Self {
            routine: !details && unchecked_proposals(data),
            uv_notes,
        }
    }

    /// Keep scoped evidence with any shared note reference in its original position.
    pub(in crate::commands::audit) fn details<'a>(
        &'a self,
        lines: &'a [String],
        reference: &'a str,
        shown: &'a mut bool,
    ) -> impl Iterator<Item = &'a str> {
        lines
            .iter()
            .filter_map(move |line| self.detail(line.as_str(), reference, shown))
    }

    fn detail<'a, T: AsRef<str> + From<&'a str>>(
        &self,
        line: T,
        reference: &'a str,
        shown: &mut bool,
    ) -> Option<T> {
        if self.uv_notes.contains_key(line.as_ref().trim()) {
            return (!std::mem::replace(shown, true)).then(|| reference.into());
        }
        Some(line)
    }
}

/// Only share the caveat if every proposal has the same routine verification outcome.
fn unchecked_proposals(data: &Remediation) -> bool {
    let mut proposals = data
        .recommendations
        .iter()
        .filter(|r| !r.changes.is_empty());
    proposals.clone().nth(1).is_some()
        && proposals.all(|r| {
            r.project_verification
                .as_ref()
                .is_some_and(|v| !super::project_verification::has_details(v))
        })
}

impl Plan {
    /// Show the action and return any additional search limits for its group.
    pub(in crate::commands::audit) fn terminal(
        &self,
        record: &Record,
        shared: &SharedVerification,
        report_limits: &[String],
        leading_advisory: Option<&Finding>,
        checks_in_details: bool,
    ) -> (Vec<String>, Vec<String>) {
        let unbound = record
            .limitations
            .iter()
            .any(|reason| reason == "unbound_request");
        let (search_notes, candidate_declaration, explains_unbound) =
            self.compact_search_notes(record, report_limits);

        let causes = record.causes.as_deref().unwrap_or_default();
        let checks_in_details =
            checks_in_details && !search::has_action(causes, record.project_verification.as_ref());
        let mut shared_check = false;
        let mut lines: Vec<_> = self
            .terminal_action(record, self.qualification)
            .into_iter()
            .filter_map(|line| shared.detail(line, SHARED_UV_CHECK, &mut shared_check))
            .collect();
        if !shared.routine
            && let Some(verification) = &self.project_verification
        {
            lines.push(verification.summary.into());
            lines.extend(
                shared
                    .details(&verification.details, SHARED_UV_CHECK, &mut shared_check)
                    .filter(|_| !checks_in_details)
                    .map(|line| format!("  {line}")),
            );
        }
        lines.extend(self.terminal_impact(record, leading_advisory));
        for constraint in &self.constraints {
            lines.push(sentence(capitalize(constraint.summary.clone())));
            lines.extend(constraint.details.iter().cloned());
        }
        lines.extend(candidate_declaration);
        lines.extend(self.terminal_checks(record, report_limits, unbound, explains_unbound));
        for (rejected, _) in self.rejected_project_verifications(record) {
            let mut shown = false;
            lines.push(rejected.summary.clone());
            lines.extend(
                shared
                    .details(&rejected.details, SHARED_UV_CANDIDATE, &mut shown)
                    .map(|line| format!("  {line}")),
            );
        }
        for cause in search::recommendation_checks(causes, true)
            .into_iter()
            .filter(|_| !checks_in_details)
        {
            lines.push(cause.summary);
            lines.extend(
                cause
                    .details
                    .into_iter()
                    .filter_map(|line| shared.detail(line, SHARED_UV_CHECK, &mut shared_check)),
            );
        }
        (lines, search_notes)
    }

    pub(super) fn compact_search_notes(
        &self,
        record: &Record,
        report_limits: &[String],
    ) -> (Vec<String>, Option<String>, bool) {
        if record.causes.is_some() {
            return (Vec::new(), None, false);
        }
        let no_candidate = record.changes.is_empty();
        let limited = record.checks.parent_search == "limited";
        let unbound = record
            .limitations
            .iter()
            .any(|reason| reason == "unbound_request");
        let show_wider_search =
            !self.qualification.suggested() || !record.remaining_findings.is_empty();
        let show_aggregate = show_wider_search && (no_candidate || limited);
        let combine = show_aggregate
            && unbound
            && record
                .limitations
                .iter()
                .any(|reason| reason == "parent_evidence_incomplete");
        let declaration = (unbound || no_candidate)
            .then(|| search::unbound_request(record, combine))
            .flatten();
        let explains_unbound = declaration.is_some();
        let go_examples = search::go_obstacles(record, &self.search_explanations);
        if !go_examples.is_empty() {
            return (go_examples, declaration, explains_unbound);
        }
        if !show_wider_search || !(show_aggregate || unbound) {
            return (
                self.cargo_diagnostic.iter().cloned().collect(),
                declaration,
                explains_unbound,
            );
        }
        let mut lines: Vec<_> = record
            .limitations
            .iter()
            .filter(|reason| {
                show_aggregate
                    && search_only_limit(reason)
                    && !(combine
                        && declaration.is_some()
                        && *reason == "parent_evidence_incomplete")
            })
            .map(|reason| sentence(compact_limitation((reason, super::explanation(reason)))))
            .collect();
        let mut candidate_declaration = None;
        match declaration {
            Some(declaration) if !no_candidate => candidate_declaration = Some(declaration),
            Some(declaration) if combine => lines.push(declaration),
            Some(declaration) => {
                lines.push(format!("Upgrade search example — {declaration}"));
            }
            None if self.cargo_diagnostic.is_none() => {
                lines.extend(self.wider_search_example(record, report_limits));
            }
            None => {}
        }
        lines.extend(self.cargo_diagnostic.iter().cloned());
        if limited && lines.is_empty() && !explains_unbound {
            lines.push("The service could not finish checking upgrades to requesting packages and supplied no reason for the stop.".into());
        }
        let mut seen = BTreeSet::new();
        lines.retain(|line| seen.insert(line.clone()));
        (lines, candidate_declaration, explains_unbound)
    }

    fn wider_search_example(&self, record: &Record, report_limits: &[String]) -> Option<String> {
        if let Some(obstacle) = search::compact_obstacle(record, &self.search_explanations) {
            return Some(format!("Upgrade search example — {obstacle}"));
        }
        if record.search_detail_status.as_deref() == Some("not_retained")
            && report_limits.iter().any(|reason| reason == "output_limit")
        {
            return Some(
                "The report size limit left out detailed explanations for this search.".into(),
            );
        }
        search::retention(record)
    }

    fn terminal_impact(&self, r: &Record, leading_advisory: Option<&Finding>) -> Vec<String> {
        if r.changes.is_empty()
            && r.addressed_findings.is_empty()
            && leading_advisory.is_some_and(|finding| {
                r.remaining_findings.as_slice() == std::slice::from_ref(finding)
            })
        {
            return Vec::new();
        }
        let scoped = r
            .addressed_findings
            .iter()
            .chain(&r.remaining_findings)
            .map(|finding| &finding.files)
            .collect::<BTreeSet<_>>();
        if r.remaining_findings.is_empty() || scoped.len() <= 1 {
            return self
                .impact
                .iter()
                .cloned()
                .map(capitalize)
                .map(sentence)
                .collect();
        }
        let addressed = advisory_identities(&r.addressed_findings);
        let remaining = advisory_identities(&r.remaining_findings);
        [
            ("Would address", &r.addressed_findings, &remaining),
            ("Still unresolved", &r.remaining_findings, &addressed),
        ]
        .into_iter()
        .flat_map(|(label, findings, other)| {
            findings
                .iter()
                .map(move |f| scoped_finding(label, f, other))
        })
        .collect()
    }

    fn terminal_action(&self, r: &Record, qualification: Qualification) -> Vec<String> {
        let mut lines: Vec<_> = self.outcome.iter().cloned().collect();
        if self.changes.is_empty() {
            return lines;
        }
        let label = if qualification.suggested() {
            "Upgrade"
        } else {
            "Candidate"
        };
        let partial = if r.outcome == "partial" {
            " (partial)"
        } else {
            ""
        };
        let location = location(&self.files);
        let joint = self.changes.len() > 1;
        if joint {
            lines.push(format!("{label} together{partial}{location}:"));
        }
        let (prefix, suffix, evidence_indent) = if joint {
            ("  ".into(), "", "    ")
        } else {
            (format!("{label}{partial}: "), location.as_str(), "")
        };
        let show_method = r.checks.requirements == "matched" && self.constraints.is_empty();
        for (change, supplied) in self.changes.iter().zip(&r.changes) {
            lines.push(format!("{prefix}{}{suffix}", change.compact));
            let evidence = change
                .application_issue
                .iter()
                .filter(|_| show_method)
                .cloned()
                .map(sentence)
                .chain(
                    change
                        .reasons
                        .iter()
                        .map(|reason| sentence(capitalize(reason.summary.clone()))),
                )
                .chain(change.project.iter().cloned())
                .chain(
                    added_branches(supplied)
                        .iter()
                        .filter(|branch| !added::project_replay_branch(branch))
                        .flat_map(added::problem_lines),
                );
            lines.extend(evidence.map(|line| format!("{evidence_indent}{line}")));
        }
        lines.extend(self.checked_together.iter().cloned());
        if !qualification.suggested() || !self.constraints.is_empty() {
            return lines;
        }
        match (&r.requester, self.files.is_empty()) {
            (Some(request), _) => lines.push(format!(
                "One recorded requester is {} ({}) [{}].",
                owner(&request.owner_name, request.owner_version.as_deref()),
                safe(&request.requirement),
                safe(&request.path),
            )),
            (None, true) => {
                lines.extend(self.context.first().cloned().map(capitalize).map(sentence));
            }
            (None, false) => {}
        }
        lines
    }

    fn terminal_checks(
        &self,
        r: &Record,
        report_limits: &[String],
        unbound: bool,
        explains_unbound: bool,
    ) -> Vec<String> {
        let mut lines: Vec<_> = target_checks(r)
            .filter(|(label, value)| {
                !(*label == "requirements"
                    && unbound
                    && matches!(
                        *value,
                        "not_checked" | "unchecked" | "not_assessed" | "unknown"
                    ))
            })
            .map(|(label, value)| sentence(check_line(label, value, true)))
            .collect();
        lines.extend(super::other_checks(r, false, false));
        let route_removal = has_route_removal(r);
        for limit in limitations(r, &self.constraints).filter(|(code, _)| {
            !(report_limits.iter().any(|reason| reason == code)
                || search_only_limit(code)
                || matches!(*code, "no_checked_parent_upgrade" | "no_checked_leaf")
                || (explains_unbound && *code == "unbound_request")
                || (route_removal && *code == "represented_routes_cut"))
        }) {
            lines.push(sentence(compact_limitation(limit)));
        }
        lines
    }
}

fn scoped_finding(label: &str, f: &Finding, other: &AdvisoryIdentities<'_>) -> String {
    format!(
        "{label}: {} — {}{}.",
        safe(&f.package),
        qualified_advisory(f, other),
        location(&f.files)
    )
}

fn has_route_removal(r: &Record) -> bool {
    r.changes
        .iter()
        .flat_map(|c| c.reasons.iter().flatten())
        .any(|reason| matches!(reason, Reason::Removes { .. }))
}

/// Native report scope shared by adjacent package entries.
pub(in crate::commands::audit) struct CompactChecks<'a> {
    /// Existing project-wide scope and shared uv reason.
    pub shared: &'a SharedVerification,
    /// Common lockfile, when the report only refers to one.
    file: Option<String>,
    /// The report flags recommendations that could conflict if combined.
    conflicts: bool,
    recheck: bool,
    /// More than one direct npm edit shares the same install steps.
    npm: bool,
}

impl<'a> CompactChecks<'a> {
    /// Derive the repeated input, installation and conflict guidance once.
    pub(in crate::commands::audit) fn new(
        data: &Remediation,
        shared: &'a SharedVerification,
    ) -> Self {
        let mut files = data
            .recommendations
            .iter()
            .flat_map(|record| &record.changes)
            .flat_map(|change| &change.data.paths);
        let file = files
            .next()
            .filter(|first| files.all(|file| file == *first));
        Self {
            shared,
            file: file.cloned(),
            conflicts: data.recommendations.iter().any(|r| {
                r.limitations
                    .iter()
                    .any(|l| l == "incompatible_recommendations")
            }),
            recheck: data
                .limits
                .reasons
                .iter()
                .any(|r| r == CHECKED_DEPENDENCY_CHANGED),
            npm: data
                .recommendations
                .iter()
                .filter(|r| npm_notes(r).next().is_some())
                .nth(1)
                .is_some(),
        }
    }

    /// Common instructions shown once above the native package entries.
    pub(in crate::commands::audit) fn scope_lines(&self) -> impl Iterator<Item = String> {
        self.file.iter().map(|file| format!("Lockfile: {}.", safe(file)))
            .chain(self.conflicts.then(|| "Do not combine changes marked as conflicting.".into()))
            .chain(self.recheck.then(|| "Recheck combined changes when one update changes a dependency used by another.".into()))
            .chain(self.npm.then(|| "For checked npm requirement edits, align any override with the new requirement. Run npm install and confirm the target version in the lockfile. Audit again if npm selects a different version.".into()))
    }

    /// Avoid repeating the common lockfile beside a package entry.
    pub(in crate::commands::audit) fn without_common_file(&self, line: String) -> String {
        let Some(file) = &self.file else {
            return line;
        };
        line.replace(&format!(" [{}]", safe(file)), "")
    }

    /// The section already names this exact source.
    pub(in crate::commands::audit) fn covers(&self, files: &BTreeSet<String>) -> bool {
        files.len() == 1 && files.first() == self.file.as_ref()
    }

    /// The candidate passed the advisory check, but shares an unchecked uv project scope.
    pub(in crate::commands::audit) fn needs_project_file(&self, record: &Record) -> bool {
        record.checks.requirements == "unchecked"
            && record.checks.advisories == "non_affecting"
            && self.shared_uv(record)
    }

    /// The report did not run a whole-project check for this candidate.
    pub(in crate::commands::audit) fn unchecked(record: &Record) -> bool {
        record
            .project_verification
            .as_ref()
            .is_some_and(|v| matches!(v.outcome, super::Outcome::NotChecked))
    }

    fn shared_uv(&self, record: &Record) -> bool {
        plain_scopes(record, |scope| {
            super::project_verification::uv_scope_note(scope)
                .is_some_and(|note| self.shared.uv_notes.contains_key(&note))
        })
    }

    fn project_details(
        &self,
        verification: &super::project_verification::Explanation,
        record: &Record,
    ) -> Vec<String> {
        let input = self
            .file
            .as_ref()
            .map(|file| format!("Project inputs include {}.", safe(file)));
        if plain_scopes(record, super::project_verification::routine_override)
            && record
                .causes
                .iter()
                .flatten()
                .any(|cause| cause.reason == super::project_verification::PYTHON_OVERRIDE)
        {
            return Vec::new();
        }
        let mut lines = Vec::new();
        if record
            .project_verification
            .as_ref()
            .is_none_or(super::project_verification::has_details)
        {
            lines.push(verification.summary.into());
        }
        lines.extend(
            verification
                .details
                .iter()
                .filter(|line| {
                    Some(*line) != input.as_ref() && !self.shared.uv_notes.contains_key(line.trim())
                })
                .filter(|line| !self.npm || !npm_notes(record).any(|note| note == line.as_str()))
                .map(|line| format!("  {}", second_copies(line).unwrap_or_else(|| line.clone()))),
        );
        lines
    }
}

fn plain_scopes(
    record: &Record,
    matches: impl Fn(&crate::api::audit::remediation::project_verification::Scope) -> bool,
) -> bool {
    record
        .project_verification
        .as_ref()
        .is_some_and(|verification| {
            !verification.scopes.is_empty()
                && verification.scopes.iter().all(|scope| {
                    scope.edits.is_none()
                        && scope.contexts.is_none()
                        && scope.conditions.is_none()
                        && matches(scope)
                })
        })
}

impl Plan {
    /// Select per-candidate evidence for the compact package entry.
    pub(in crate::commands::audit) fn compact_terminal(
        &self,
        record: &Record,
        scope: &CompactChecks<'_>,
        report_limits: &[String],
        shown: &mut BTreeSet<search::Requirement>,
    ) -> (Vec<String>, Vec<String>, usize) {
        let unbound = record
            .limitations
            .iter()
            .any(|reason| reason == "unbound_request");
        let (search_notes, declaration, explains_unbound) =
            self.compact_search_notes(record, report_limits);
        let mut lines = self.compact_edits(record, scope);
        let edits = lines.len();
        if self.qualification.suggested() && self.constraints.is_empty() {
            lines.extend(
                record
                    .requester
                    .as_ref()
                    .or_else(|| record.recorded_requests.first())
                    .map(requester_line),
            );
        }
        let shared = scope.shared;
        let shared_uv = scope.shared_uv(record);
        if !shared.routine
            && !shared_uv
            && let Some(verification) = &self.project_verification
        {
            lines.extend(scope.project_details(verification, record));
        }
        for change in &self.changes {
            lines.extend(change.project.iter().cloned());
            lines.extend(
                change
                    .reasons
                    .iter()
                    .filter(|reason| reason.summary.starts_with("why: removes a route"))
                    .map(|reason| sentence(capitalize(reason.summary.clone()))),
            );
        }
        for constraint in &self.constraints {
            lines.push(sentence(capitalize(constraint.summary.clone())));
            lines.extend(constraint.details.iter().cloned());
        }
        lines.extend(declaration);
        let (checks, known_advisories) = search::native_checks(record, &shared.uv_notes, shown);
        if record.checks.advisories == "affected" && !known_advisories {
            lines.push(self.unidentified_advisory());
        }
        lines.extend(self.terminal_checks(record, report_limits, unbound, explains_unbound).into_iter()
            .filter(|text| !matches!(text.as_str(), "The upgrade conflicts with dependency requirements." | "Do not combine conflicting recommendations." | "Recheck before combining recommendations."))
            .filter(|text| !shared_uv || text != "The report does not establish whether the project's dependency requirements allow this change.")
            .filter(|text| text != "A proposed version is still affected by known advisories."));
        for cause in checks {
            lines.push(cause.summary);
            lines.extend(cause.details);
        }
        (
            lines
                .into_iter()
                .map(|line| scope.without_common_file(line))
                .collect(),
            search_notes,
            edits,
        )
    }

    fn unidentified_advisory(&self) -> String {
        if let [change] = self.changes.as_slice() {
            return format!(
                "An advisory affects the candidate {}. The report did not supply the advisory ID.",
                change.compact
            );
        }
        "The advisory check found an affected candidate. The report did not identify which release or advisory.".into()
    }

    fn compact_edits(&self, record: &Record, scope: &CompactChecks<'_>) -> Vec<String> {
        let label = if self.qualification.suggested() {
            "Upgrade"
        } else if scope.needs_project_file(record) {
            "Candidate (project file needed)"
        } else {
            "Candidate"
        };
        let location = if scope.covers(&self.files) {
            String::new()
        } else {
            location(&self.files)
        };
        let [first, remaining @ ..] = self.changes.as_slice() else {
            return self
                .outcome
                .iter()
                .filter(|_| record.outcome != "indeterminate")
                .cloned()
                .collect();
        };
        if remaining.is_empty() {
            return vec![format!("{label}: {}{location}", first.compact)];
        }
        let mut lines = vec![format!("{label} together{location}:")];
        if self.changes.len() > 5
            && let Some(primary) = primary_change(record)
        {
            lines.push(format!(
                "  {} with {} other dependency changes (see --details)",
                self.changes[primary].compact,
                remaining.len()
            ));
        } else {
            lines.extend(
                self.changes
                    .iter()
                    .map(|change| format!("  {}", change.compact)),
            );
        }
        lines
    }
}

fn requester_line(request: &crate::audit::explain::RecordedRequest) -> String {
    format!(
        "{} requires {} {} [{}].",
        owner(&request.owner_name, request.owner_version.as_deref()),
        safe(&request.target.name),
        safe(&request.requirement),
        safe(&request.path)
    )
}
fn primary_change(record: &Record) -> Option<usize> {
    record.changes.iter().position(|change| {
        let c = &change.data;
        record.subject == format!("{}:{}@{}", c.registry, c.name, c.from_version)
    })
}

fn npm_notes(record: &Record) -> impl Iterator<Item = &str> {
    record
        .project_verification
        .iter()
        .flat_map(|v| &v.scopes)
        .flat_map(|scope| {
            let reason = scope.reason.as_ref().filter(|r| {
                r.code == "npm_recorded_requirements_checked"
                    && scope
                        .edits
                        .iter()
                        .flatten()
                        .any(|e| e.kind == "requirement")
            });
            scope
                .conditions
                .iter()
                .flatten()
                .filter(move |c| reason.is_some() && c.code == "npm_direct_override")
                .map(|c| c.message.as_str())
                .chain(reason.map(|r| r.message.as_str()))
                .chain(reason.map(|_| "Review the recorded requirement."))
        })
}

fn second_copies(message: &str) -> Option<String> {
    const END: &str = ". This placement was not checked.";
    let names = message
        .strip_suffix(END)?
        .split(". This placement was not checked. ")
        .map(|part| {
            part.strip_prefix("The package manager may install a second copy of ")
                .and_then(|part| part.split_once(" for "))
                .map(|(name, _)| name)
        })
        .collect::<Option<BTreeSet<_>>>()?;
    (names.len() > 1).then(|| {
        format!(
            "The package manager may install separate copies of {}. Placement was not checked.",
            names.into_iter().collect::<Vec<_>>().join(", ")
        )
    })
}
