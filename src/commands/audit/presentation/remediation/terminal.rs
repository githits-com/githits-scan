//! Select the material evidence for the default audit report.
use super::{
    AdvisoryIdentities, Finding, Plan, Qualification, Record, Remediation, added_branches,
    advisory_identities, capitalize, check_line, compact_limitation, limitations, location, owner,
    qualified_advisory, safe, search_only_limit, sentence, target_checks,
};
use crate::commands::audit::presentation::{added, search};
use crate::commands::audit::view::remediation::reasons::Reason;
use std::collections::BTreeSet;

/// Report-wide limits that qualify the completeness of the displayed guidance.
pub(in crate::commands::audit) fn report_limit(data: &Remediation) -> Option<String> {
    let mut seen = BTreeSet::new();
    let reasons = &data.limits.reasons;
    let omitted = data.limits.omitted_recommendations != 0
        || reasons.iter().any(|reason| reason == "output_limit");
    let mut lines: Vec<_> = reasons
        .iter()
        .filter(|reason| reason.as_str() != "output_limit" && !search_only_limit(reason))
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
    if data.status == "limited" {
        lines.insert(0, "Fix guidance is incomplete.".into());
    }
    Some(lines.join(" "))
}

/// Only share the caveat if every proposal has the same routine verification outcome.
pub(in crate::commands::audit) fn unchecked_proposals(data: &Remediation) -> bool {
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
        shared_verification: bool,
        report_limits: &[String],
        leading_advisory: Option<&Finding>,
        checks_in_details: bool,
    ) -> (Vec<String>, Vec<String>, bool) {
        let unbound = record
            .limitations
            .iter()
            .any(|reason| reason == "unbound_request");
        let (search_notes, candidate_declaration, explains_unbound) =
            self.compact_search_notes(record, report_limits);

        let mut lines = self.terminal_action(record, self.qualification);
        let omitted_verification =
            if !shared_verification && let Some(verification) = &self.project_verification {
                lines.push(verification.summary.into());
                lines.extend(
                    verification
                        .details
                        .iter()
                        .filter(|_| !checks_in_details)
                        .map(|line| format!("  {line}")),
                );
                checks_in_details && !verification.details.is_empty()
            } else {
                false
            };
        lines.extend(self.terminal_impact(record, leading_advisory));
        for constraint in &self.constraints {
            lines.push(sentence(capitalize(constraint.summary.clone())));
            lines.extend(constraint.details.iter().cloned());
        }
        lines.extend(candidate_declaration);
        lines.extend(self.terminal_checks(record, report_limits, unbound, explains_unbound));
        for rejected in self.rejected_project_verifications(record) {
            lines.push(rejected.summary.clone());
            lines.extend(rejected.details.iter().map(|line| format!("  {line}")));
        }
        let causes = record.causes.as_deref().unwrap_or_default();
        if !checks_in_details {
            lines.extend(
                search::selected(causes)
                    .into_iter()
                    .flat_map(|cause| std::iter::once(cause.summary).chain(cause.details)),
            );
        }
        let omitted_checks = omitted_verification || checks_in_details && !causes.is_empty();
        (lines, search_notes, omitted_checks)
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
