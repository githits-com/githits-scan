//! Shared attention policy for producer-authored coverage causes.
use serde::{Serialize, Serializer};

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Attention {
    Informational,
    #[default]
    Actionable,
}

pub(crate) const DENO_INLINE_IMPORT_OWNERSHIP: &str = "deno_inline_import_ownership_unavailable";
pub(crate) const DENO_URL_MODULES: &str = "deno_url_modules_not_projected";
pub(crate) const JSR_ADVISORIES: &str = "jsr_advisories_unavailable";

/// Only explicit producer causes identify ordinary Git coverage limits.
pub(crate) fn expected_git(reason: &str) -> bool {
    git_note(reason).is_some()
}

/// An absent or empty explanation cannot establish informational-only coverage.
pub(crate) fn git_only(reasons: &[String]) -> bool {
    !reasons.is_empty() && reasons.iter().all(|r| expected_git(r))
}

/// File coverage omitted by the producer contract for supported sources.
pub(crate) fn expected_source(reason: &str) -> bool {
    matches!(reason, DENO_INLINE_IMPORT_OWNERSHIP | DENO_URL_MODULES) || expected_git(reason)
}

pub(crate) fn source_limits_only(reasons: &[String]) -> bool {
    !reasons.is_empty() && reasons.iter().all(|r| expected_source(r))
}

/// Shared wording for explicitly excluded non-registry package checks.
pub(crate) const NON_REGISTRY_NOTE: &str = "Dependencies from outside public package registries are excluded from registry vulnerability and update checks.";

/// Registry ineligibility is neutral only for explicitly excluded packages.
pub(crate) fn expected_exclusion(reason: &str) -> bool {
    matches!(reason, "non_registry_source" | JSR_ADVISORIES) || expected_git(reason)
}

/// Exhaustive causes for registry assessment; this does not prove graph completeness.
pub(crate) fn exclusions_only(reasons: &[String]) -> bool {
    !reasons.is_empty() && reasons.iter().all(|r| expected_exclusion(r))
}

/// Attention for an explicitly excluded package, independent of report consistency.
pub(crate) fn exclusion_attention(reason: &str) -> Attention {
    if expected_exclusion(reason) {
        Attention::Informational
    } else {
        Attention::Actionable
    }
}

/// Human wording for an expected public-registry exclusion.
pub(crate) fn exclusion_note(reason: &str) -> Option<&'static str> {
    match reason {
        "non_registry_source" => Some(NON_REGISTRY_NOTE),
        JSR_ADVISORIES => note(reason),
        _ => git_note(reason),
    }
}

pub(crate) fn source_attention(reason: &str) -> Attention {
    if expected_source(reason) {
        Attention::Informational
    } else {
        Attention::Actionable
    }
}

/// Component checks outside the service's reported scope stay visible.
pub(crate) fn component_attention(check: &str, reason: &str) -> Attention {
    match (check, reason) {
        ("repository_advisories", "github_advisories_unavailable")
        | ("publisher_cve", "publisher_version_ranges_unavailable")
        | ("artifact_applicability", "artifact_scope_unproved") => Attention::Informational,
        _ => Attention::Actionable,
    }
}

/// Routine Composer limits identify resolution checks outside the available evidence.
pub(crate) fn composer_resolution_limit(reason: &str) -> bool {
    matches!(
        reason,
        "composer_platform_unverified" | "composer_security_policy_unverified"
    )
}

/// Resolution limits are separate from source, registry and advisory eligibility.
pub(crate) fn resolution_attention(reason: &str) -> Attention {
    if composer_resolution_limit(reason) || expected_git(reason) {
        Attention::Informational
    } else {
        Attention::Actionable
    }
}

pub(crate) fn note(reason: &str) -> Option<&'static str> {
    match reason {
        DENO_INLINE_IMPORT_OWNERSHIP => {
            Some("The Deno lockfile does not identify which projects use inline imports.")
        }
        DENO_URL_MODULES => Some("Deno URL imports are outside the recorded package graph."),
        JSR_ADVISORIES => Some("The service does not check JSR packages for advisories."),
        _ => git_note(reason),
    }
}

fn git_note(reason: &str) -> Option<&'static str> {
    match reason {
        "git_registry_checks_not_supported" => Some(
            "Git-sourced dependencies are not checked for vulnerabilities or available updates.",
        ),
        "git_dependency_graph_unavailable" => Some(
            "Dependencies used by Git-sourced packages cannot be fully traced; change-impact results may be incomplete.",
        ),
        "git_source_binding_unavailable" => Some(
            "Some Git dependencies could not be matched between manifest and lockfile; source and revision agreement remains unverified.",
        ),
        _ => None,
    }
}

impl Serialize for Attention {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bool(*self == Self::Actionable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_registry_exclusion_policy_is_contextual_and_exhaustive() {
        assert!(expected_exclusion("non_registry_source"));
        assert!(exclusions_only(&["non_registry_source".into()]));
        assert!(source_attention("non_registry_source") == Attention::Actionable);
        assert!(exclusion_attention("non_registry_source") == Attention::Informational);
        assert!(!exclusions_only(&[]));
        assert!(!exclusions_only(&[
            "non_registry_source".into(),
            "future_reason".into()
        ]));
    }

    #[test]
    fn expected_deno_limits_require_their_source_or_exclusion_context() {
        assert!(source_limits_only(&[
            DENO_INLINE_IMPORT_OWNERSHIP.into(),
            DENO_URL_MODULES.into()
        ]));
        assert!(!source_limits_only(&[
            DENO_INLINE_IMPORT_OWNERSHIP.into(),
            "future_reason".into()
        ]));
        assert!(!source_limits_only(&[]));
        assert!(!expected_source(JSR_ADVISORIES));
        assert!(!expected_exclusion(DENO_URL_MODULES));
        assert!(expected_exclusion(JSR_ADVISORIES));
        assert!(resolution_attention(DENO_INLINE_IMPORT_OWNERSHIP) == Attention::Actionable);
    }

    #[test]
    fn exact_git_causes_do_not_classify_unexplained_or_mixed_evidence() {
        assert!(!git_only(&[]));
        for reason in [
            "git_registry_checks_not_supported",
            "git_dependency_graph_unavailable",
            "git_source_binding_unavailable",
        ] {
            assert!(git_only(&[reason.into()]));
            assert!(!git_only(&[
                reason.into(),
                "recorded_git_source_differs".into()
            ]));
        }
        for reason in [
            "",
            "missing_coordinate",
            "future_reason",
            "non_registry_source",
        ] {
            assert!(!expected_git(reason));
        }
    }
}
