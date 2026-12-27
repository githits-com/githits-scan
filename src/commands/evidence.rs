//! Shared human wording for service evidence diagnostics.

/// Known evidence reasons shared by audit and license presentation. Unknown
/// values remain a caller decision: audit retains them, license points to JSON.
pub(super) fn reason(value: &str) -> Option<&'static str> {
    if let Some(note) = crate::coverage::note(value) {
        return Some(note);
    }
    Some(match value {
        "recorded_git_source_differs" => {
            "the Git source recorded in the lockfile differs from the declaration"
        }
        "invalid_version" => "package version could not be evaluated",
        "invalid_range" => "advisory range could not be evaluated",
        "metadata_unavailable" => "package metadata missing",
        "comparison_unknown" => "version comparison could not be determined",
        "related_applicability_unproved" => {
            "the service could not verify whether the package release includes the component affected by the upstream advisory"
        }
        "composer_assignment_unverified" => {
            "a set of Composer package versions satisfying all requirements could not be verified"
        }
        "composer_declared_platform_unsatisfied" => {
            "the declared Composer platform does not satisfy the requirements"
        }
        "composer_development_metadata_unavailable" => {
            "metadata for the Composer development version could not be obtained"
        }
        "composer_metadata_unavailable" => "Composer package metadata could not be obtained",
        "composer_numbered_pool_unsatisfied" => {
            "the Composer versions considered did not satisfy the requirements"
        }
        "composer_platform_unverified" => "PHP platform requirements could not be verified",
        "composer_security_policy_unverified" => {
            "Composer's advisory policy was not applied during dependency resolution"
        }
        "composer_source_pin_unverified" => {
            "the pinned Composer source revision could not be verified"
        }
        "skipped_requirement" => "dependency requirement skipped",
        "not_expanded" => "transitive dependencies were not included",
        "untargeted_requirement" => "dependency requirement without a recorded link",
        "inventory_only" => "dependency relationships not recorded",
        "unknown_relationship" => "dependency relationships could not be determined",
        "non_registry_source" => "non-registry dependency",
        "missing_coordinate" => "package registry or version not identified",
        "required_input_not_supplied" => "required project files were not uploaded",
        "incomplete_native_declarations" => "dependency declarations are incomplete",
        "incomplete_dependency_list" => "dependency list is incomplete",
        "unresolved_manifest_activation" => "dependency activation could not be determined",
        "unresolved_requirement" => "no version could be resolved for the dependency requirement",
        "missing_requirement" => "dependency requirement could not be determined",
        "unsupported_dependency" => "dependency not supported by this check",
        "unsupported_dependency_facets" => "dependency attributes not supported by this check",
        "unsupported_ecosystem" => "ecosystem not supported by this check",
        "unmet_dependency" | "unresolved_dependency" => "unresolved dependency",
        "unsupported_registry_context" => "package registry configuration not supported",
        "manifest_lock_target_ambiguous" => "manifest requirement matches multiple locked packages",
        "manifest_lock_target_not_recorded" => {
            "manifest requirement has no recorded locked package"
        }
        "incomplete_dependency_groups" => "dependency groups are incomplete",
        "unsupported_manifest_lock_requirement" => {
            "manifest requirement cannot be compared with the lockfile"
        }
        "missing_ranges" => "advisory affected-version ranges unavailable",
        "source_unavailable" => "a source needed for this check was unavailable",
        "source_incomplete" => "a source provided incomplete information for this check",
        "source_not_assessed" => {
            "the service did not assess the release's source for related advisories"
        }
        "unsupported_native_corpus" => {
            "the service has no package-version advisory data for this registry"
        }
        "dependency_list_unavailable" => "dependency list unavailable",
        _ => return None,
    })
}

pub(super) fn completeness(value: &str) -> &'static str {
    match value {
        "partial_manifest_inventory" => "incomplete dependency resolution",
        "resolved_manifest_inventory" => "resolved from manifests",
        "recorded_lockfile_inventory" => "recorded lockfile inventory",
        "mixed_dependency_inventory" => "recorded and resolved dependencies",
        "not reported" => "not reported",
        _ => "unrecognized inventory evidence (retained in JSON)",
    }
}

/// Explain a CVE coverage reason in human-facing output.
pub(super) fn cve_reason(value: &str) -> Option<&'static str> {
    match value {
        "cve_status_unknown" => {
            Some("a CVE record does not clearly say whether the version is affected")
        }
        "cve_outside_custom_rules" => Some("a CVE record's version rules do not cover the release"),
        _ => None,
    }
}
