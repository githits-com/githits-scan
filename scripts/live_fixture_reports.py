"""Reviewable evidence from Scan's public JSON outputs."""

import json
import re
import sys


class BadReport(ValueError):
    """Scan did not produce a usable document."""

    exit_code = 3


class Regression(ValueError):
    """The report lost required evidence."""

    exit_code = 1


def expect(condition, message):
    if not condition:
        raise Regression(message)


def typed(value, key, kind, default=None):
    field = value.get(key, default)
    if type(field) is not kind:
        raise BadReport(f"Expected {key} as {kind.__name__} in the report")
    return field


def rows(value, key, optional=False):
    items = typed(value, key, list, [] if optional else None)
    if any(not isinstance(row, dict) for row in items):
        raise BadReport(f"Expected objects in {key}")
    return items


def strings(value, key, optional=False):
    items = typed(value, key, list, [] if optional else None)
    if any(not isinstance(item, str) for item in items):
        raise BadReport(f"Expected text in {key}")
    return sorted(items)


def count(value, key):
    result = typed(value, key, int)
    if result < 0:
        raise BadReport(f"Expected a nonnegative count for {key}")
    return result


def fields(value, *keys):
    return {key: value[key] for key in keys if key in value}


def sorted_rows(items):
    return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, ensure_ascii=True))


def version(value):
    if isinstance(value, str) and re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", value, re.ASCII):
        return tuple(int(part) for part in value.split("."))
    return None


def fixture_strings(value):
    return isinstance(value, list) and bool(value) and all(isinstance(item, str) and item for item in value)


def validate_expectations(checks):
    for name, expected in checks.items():
        if not isinstance(expected, dict):
            raise ValueError(f"{name} expectations must be an object")
        if name in ("sbom", "license_report"):
            witnesses = expected.get("witnesses")
            if (
                not isinstance(expected.get("completeness"), str)
                or not isinstance(witnesses, list)
                or not witnesses
                or any(
                    not isinstance(witness, dict)
                    or not isinstance(witness.get("name"), str)
                    or not fixture_strings(witness.get("paths"))
                    or any(not isinstance(witness[key], str) for key in ("version", "expression") if key in witness)
                    or (name == "sbom" and ("expression" in witness or "repository_license" in witness))
                    or ("repository_license" in witness and (
                        not witness.get("version") or not witness.get("expression")
                        or not isinstance(witness["repository_license"], str)
                        or not witness["repository_license"].startswith("https://")
                    ))
                    or ("versioned" in witness and witness["versioned"] is not True)
                    for witness in witnesses
                )
            ):
                raise ValueError(f"{name} needs completeness and named, attributed witnesses")
            if "declarations" in expected:
                declarations = expected["declarations"]
                if (
                    not isinstance(declarations, list)
                    or not declarations
                    or any(not isinstance(row, dict) or not all(
                        isinstance(row.get(key), str) and row[key] for key in ("name", "manifest_path")
                    ) for row in declarations)
                ):
                    raise ValueError(f"{name} declaration witnesses need a name and manifest path")
        elif name == "license_policy":
            if any(not isinstance(expected.get(key), str) for key in ("name", "version")):
                raise ValueError("license policy needs a named, versioned denial witness")
        else:
            manifests = expected.get("manifests")
            if not isinstance(manifests, list) or (manifests and not fixture_strings(manifests)):
                raise ValueError("audit needs an explicit manifest path list")
            if "unassessed_gap" in expected:
                gap = expected["unassessed_gap"]
                if (
                    not isinstance(gap, dict)
                    or not all(isinstance(gap.get(key), str) and gap[key] for key in ("check", "status"))
                    or ("files" in gap and not fixture_strings(gap["files"]))
                    or ("actionable" in gap and not isinstance(gap["actionable"], bool))
                ):
                    raise ValueError("an unassessed audit needs a valid coverage gap")
            if "remediation" in expected:
                fixed = expected["remediation"]
                if (
                    not isinstance(fixed, dict)
                    or any(not isinstance(fixed.get(key), str)
                           for key in ("registry", "name", "installed", "path", "minimum", "exclusive_maximum",
                                       "native_resolution"))
                    or version(fixed["minimum"]) is None
                    or version(fixed["exclusive_maximum"]) is None
                    or version(fixed["minimum"]) >= version(fixed["exclusive_maximum"])
                    or not fixture_strings(fixed.get("advisories"))
                ):
                    raise ValueError("audit remediation needs a subject, affected path, stable range and advisories")


def result(stable, observations=None):
    return {"stable": stable, "observations": observations}


def assertions(witnesses, components):
    for witness in witnesses:
        def matches(component):
            return (
                component["name"] == witness["name"]
                and ("version" not in witness or component.get("version") == witness["version"])
                and (not witness.get("versioned") or bool(component.get("version")))
                and set(witness["paths"]) <= set(component["paths"])
                and (
                    "expression" not in witness
                    or any(choice.get("expression") == witness["expression"]
                           for choice in component["licenses"])
                )
                and ("repository_license" not in witness or repository_license(witness, component))
            )

        if not any(matches(component) for component in components):
            label = witness["name"] + (" " + witness["version"] if "version" in witness else "")
            raise Regression(f"Missing expected evidence for {label} in {', '.join(witness['paths'])}")


def repository_license(witness, component):
    evidence = component.get("license_evidence") or {}
    return (
        evidence.get("source") == "repository_detected"
        and evidence.get("applicability_reason") == "repository_source_license"
        and evidence.get("artifact_verification") == "not_checked"
        and {"expression": witness["expression"], "acknowledgement": "concluded"} in component["licenses"]
        and any(link.get("type") == "license" and link.get("url") == witness["repository_license"]
                for link in component["external_references"])
    )


def cdx_properties(value):
    return {
        typed(row, "name", str): typed(row, "value", str)
        for row in rows(value, "properties", optional=True)
    }


def cdx_json(properties, name, kind, default):
    if name not in properties:
        return default
    try:
        value = json.loads(properties[name])
    except ValueError as error:
        raise BadReport(f"Invalid JSON in {name}") from error
    if not isinstance(value, kind):
        raise BadReport(f"Invalid value in {name}")
    return value


def cdx_component(component):
    typed(component, "name", str)
    props = cdx_properties(component)
    identity = fields(component, "name", "version", "purl", "type", "scope")
    paths = []
    for role in ("manifest", "lockfile"):
        key = f"githits:{role}_path"
        paths += strings({"paths": cdx_json(props, key + "s", list, [])}, "paths")
        if key in props:
            paths.append(props[key])
    identity["paths"] = sorted(set(paths))
    for key in ("record_kind", "source_kind", "source_revision"):
        if f"githits:{key}" in props:
            identity[key] = props[f"githits:{key}"]
    if "githits:context" in props:
        identity["context"] = occurrence_context(cdx_json(props, "githits:context", dict, {}))
    return identity


def occurrence_context(context):
    result = dict(context)
    if isinstance(result.get("group_conditions"), list):
        result["group_conditions"] = sorted_rows(result["group_conditions"])
    return result


def component_tree(components, references, entries, relationships, parent=None):
    for component in components:
        identity = cdx_component(component)
        entries.append(identity)
        if "bom-ref" in component:
            ref = typed(component, "bom-ref", str)
            if ref in references and references[ref] != identity:
                raise BadReport("A CycloneDX reference names different occurrences")
            references[ref] = identity
        if parent is not None:
            relationships.append({"contains": [parent, identity]})
        component_tree(rows(component, "components", optional=True),
                       references, entries, relationships, identity)


def sbom(document, _code, expected):
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.7":
        raise BadReport("Expected CycloneDX 1.7")
    props = cdx_properties(document)
    completeness = props.get("githits:completeness")
    expect(completeness == expected["completeness"],
           f"Expected {expected['completeness']} inventory, got {completeness}")
    locked = completeness == "recorded_lockfile_inventory"

    entries, relationships, references = [], [], {}
    component_tree(rows(document, "components"), references, entries, relationships)
    metadata = typed(document, "metadata", dict, {})
    if "component" in metadata:
        component_tree([typed(metadata, "component", dict)], references, entries, relationships)
    assertions(expected["witnesses"], entries)

    for dependency in rows(document, "dependencies", optional=True):
        ref = typed(dependency, "ref", str)
        for key in ("dependsOn", "provides"):
            if key in dependency:
                for target in strings(dependency, key):
                    try:
                        relationships.append({key: [references[ref], references[target]]})
                    except KeyError as error:
                        raise BadReport("CycloneDX relationship points to an absent reference") from error

    stable = {"completeness": completeness}
    for name in ("lockfiles", "resolutions"):
        items = cdx_json(props, f"githits:{name}", list, None)
        if items is not None:
            stable[name] = resolution_rows({name: items}, name)
    inventory = {"components": sorted_rows(entries), "relationships": sorted_rows(relationships)}
    if locked:
        stable.update(inventory)
        if "declarations" in expected:
            stable["declarations"] = cdx_declarations(props, expected)
        return result(stable)
    stable["declarations"] = cdx_declarations(props, expected)
    locked_paths = {typed(row, "path", str) for row in stable.get("lockfiles", []) if "path" in row}

    def locked_occurrence(identity):
        return identity.get("record_kind") == "locked_package" or bool(locked_paths.intersection(identity["paths"]))

    def stable_subject(identity):
        return occurrence_subject(identity, locked_occurrence(identity) or identity.get("record_kind") == "manifest")

    stable["occurrences"] = sorted_rows(
        stable_subject(identity) for identity in entries
    )
    if completeness == "mixed_dependency_inventory":
        stable["locked_relationships"] = sorted_rows(
            {relation: [stable_subject(identity) for identity in endpoints]}
            for edge in relationships for relation, endpoints in edge.items()
            if any(locked_occurrence(identity) for identity in endpoints)
        )
    return result(stable, inventory)


def cdx_declarations(properties, expected):
    rows = cdx_json(properties, "githits:declarations", list, [])
    return dependency_declarations({"declarations": rows}, expected)


def dependency_declarations(inventory, expected):
    declared = sorted_rows(
        fields(row, "manifest_path", "name", "declared_requirement", "declared_scope")
        for row in rows(inventory, "declarations", optional=True)
    )
    for witness in expected.get("declarations", ()):
        expect(
            any(all(row.get(key) == value for key, value in witness.items()) for row in declared),
            f"Missing declaration for {witness['name']} in {witness['manifest_path']}",
        )
    return declared


def resolution_rows(document, key):
    projected = []
    for row in rows(document, key, optional=True):
        facts = fields(row, "path", "status", "format", "native_format_version", "completeness",
                       "association_status", "manifest_lock_consistency")
        if "manifest_paths" in row:
            facts["manifest_paths"] = strings(row, "manifest_paths")
        for name in ("diagnostics", "association_diagnostics"):
            if name in row:
                facts[name] = sorted_rows(fields(item, "name", "reason") for item in rows(row, name))
        projected.append(facts)
    return sorted_rows(projected)


def license_choices(component, key):
    return sorted_rows(
        fields(choice, "expression", "license", "acknowledgement")
        for choice in rows(component, key)
    )


def license_component(component):
    typed(component, "name", str)
    identity = fields(component, "name", "version", "type", "purl", "scope", "record_kind",
                      "source_kind", "source_revision", "metadata_status", "metadata_reason",
                      "resolution_basis", "resolution_limitation")
    inputs = typed(component, "inputs", dict)
    for key in ("manifest_paths", "lockfile_paths"):
        identity[key] = strings(inputs, key)
    identity["paths"] = sorted(set(identity["manifest_paths"] + identity["lockfile_paths"]))
    for key in ("licenses", "observed_licenses"):
        identity[key] = license_choices(component, key)
    if "context" in component:
        context = component["context"]
        identity["context"] = occurrence_context(context) if isinstance(context, dict) else context
    if "license_evidence" in component:
        evidence = component["license_evidence"]
        identity["license_evidence"] = evidence if evidence is None else fields(
            typed(component, "license_evidence", dict), "source", "lookup_basis",
            "applicability_reason", "status", "artifact_verification", "origin_scope",
        )
        # Context can be the only evidence when a lookup could not establish a license.
        if identity["license_evidence"] == {} and "information" in evidence:
            info = typed(evidence, "information", dict)
            identity["license_evidence"]["information"] = {
                **fields(info, "kind"),
                "limitations": sorted_rows(fields(row, "code", "source")
                                           for row in rows(info, "limitations", optional=True)),
            }
    return identity


def occurrence_subject(identity, pinned):
    subject = fields(identity, "name", "paths", "type", "record_kind", "scope", "context", "source_kind")
    if pinned:
        subject.update(fields(identity, "version", "purl", "source_revision"))
    return subject


def coverage_subjects(components, identities):
    subjects = {}
    for component, identity in zip(components, identities):
        if component.get("bom_ref") is None:
            continue
        reference = typed(component, "bom_ref", str)
        pinned = bool(identity["lockfile_paths"]) or identity.get("record_kind") == "manifest"
        subject = occurrence_subject(identity, pinned)
        if reference in subjects and subjects[reference] != subject:
            raise BadReport("A license report reference names different occurrences")
        subjects[reference] = subject
    return subjects


def license_coverage(inventory, subjects):
    def subject_for(reference):
        if reference not in subjects:
            raise BadReport("License coverage points to an absent occurrence")
        return subjects[reference]

    coverage = sorted_rows({
        **fields(row, "aggregate"),
        **{
            key: sorted_rows(subject_for(ref) for ref in strings(row, key))
            for key in ("assemblies", "dependencies", "services") if key in row
        },
    } for row in rows(inventory, "coverage"))
    scoped = typed(inventory, "dependency_coverage", dict, {})
    dependency_coverage = sorted_rows({
        "subject": subject_for(ref),
        **fields(typed(scoped, ref, dict), "state"),
        "reasons": strings(scoped[ref], "reasons", optional=True),
    } for ref in scoped)
    return coverage, dependency_coverage


def revision_only_license_metadata(identities):
    observed = []
    for identity in identities:
        if not (
            identity.get("record_kind") == "locked_package"
            and identity.get("source_kind") == "LOCKED_PACKAGE_SOURCE_KIND_OTHER"
            and identity.get("source_revision")
            and identity.get("version") == identity["source_revision"]
        ):
            continue
        evidence = identity.get("license_evidence")
        # Either lookup can qualify the same source-license conclusion for the locked revision.
        repository_conclusion = (
            isinstance(evidence, dict)
            and evidence.get("applicability_reason") == "repository_source_license"
            and evidence.get("source") in ("registry_declared", "repository_detected")
        )
        lookup_only = (
            identity.get("metadata_reason") == "missing_coordinate" and evidence is None
        ) or (
            isinstance(evidence, dict)
            and evidence.get("applicability_reason") == "absent_declaration"
            and evidence.get("artifact_verification") == "not_checked"
        )
        empty_lookup = lookup_only and not identity["licenses"] and not identity["observed_licenses"]
        if not (repository_conclusion or empty_lookup):
            continue
        metadata = {
            key: identity.pop(key) for key in ("metadata_status", "metadata_reason", "license_evidence")
            if key in identity
        }
        if repository_conclusion:
            identity["license_evidence"] = fields(evidence, "applicability_reason", "artifact_verification")
        observed.append({"subject": occurrence_subject(identity, True), **metadata})
    return sorted_rows(observed)


def license_report(document, _code, expected):
    if document.get("schema_version") != 2:
        raise BadReport("Expected license report schema 2")
    inventory = typed(document, "inventory", dict)
    completeness = inventory.get("completeness")
    expect(completeness == expected["completeness"],
           f"Expected {expected['completeness']} license inventory, got {completeness}")
    components = rows(document, "components")
    identities = [license_component(component) for component in components]
    references = [rows(component, "external_references") for component in components]
    assertions(expected["witnesses"], [
        {**identity, "external_references": links}
        for identity, links in zip(identities, references)
    ])
    coverage, dependency_coverage = license_coverage(inventory, coverage_subjects(components, identities))
    revision_metadata = revision_only_license_metadata(identities)

    stable = {
        "completeness": completeness,
        "resolutions": resolution_rows(inventory, "resolutions"),
        "lockfiles": resolution_rows(inventory, "lockfiles"),
        "declarations": dependency_declarations(inventory, expected),
        "components": sorted_rows(identity for identity in identities
                                  if identity["lockfile_paths"] or identity.get("record_kind") == "manifest"),
        "coverage": coverage,
        "dependency_coverage": dependency_coverage,
    }
    observations = {
        "resolved": sorted_rows(identity for identity in identities
                                if not identity["lockfile_paths"] and identity.get("record_kind") != "manifest"),
        "links": sorted_rows(
            {"name": identity["name"], **fields(link, "type", "url")}
            for identity, links in zip(identities, references)
            for link in links
        ),
    }
    if revision_metadata:
        observations["revision_only_license_metadata"] = revision_metadata
    return result(stable, observations)


def audit_findings(document, field):
    return sorted_rows(
        {**fields(row, "package", "advisory", "severity", "latest", "ignored", "malicious"),
         "files": strings(row, "files")}
        for row in rows(document, field, optional=True)
    )


def audit_duplicates(duplicates):
    projected = []
    for duplicate in duplicates:
        versions = []
        for row in rows(duplicate, "versions"):
            version_row = dict(row)
            if "origins" in row:
                version_row["origins"] = sorted_rows(rows(row, "origins"))
            if "files" in row:
                version_row["files"] = strings(row, "files")
            versions.append(version_row)
        value = {**duplicate, "versions": sorted_rows(versions)}
        if "unattributed_requirements" in duplicate:
            value["unattributed_requirements"] = sorted_rows(rows(duplicate, "unattributed_requirements"))
        projected.append(value)
    return sorted_rows(projected)


def audit_mismatches(mismatches):
    return sorted_rows({
        **row,
        **{key: strings(row, key) for key in ("locked_versions", "recorded_requirements", "recorded_scopes")
           if key in row},
    } for row in mismatches)


def check_remediation(document, findings, code, expected):
    package = f"{expected['registry']}:{expected['name']}@{expected['installed']}"
    path = expected["path"]
    advisories = set(expected["advisories"])

    def ids(records):
        return {
            row.get("advisory") for row in records
            if row.get("package") == package and path in strings(row, "files") and not row.get("ignored")
        }

    expect(code == 1 and advisories <= ids(findings),
           f"Expected advisory findings at exit 1 for {package} in {path}")
    remediation = typed(document, "remediation", dict, {})
    expect(remediation.get("status") == "completed", f"Remediation did not complete for {package}")
    lower = version(expected["minimum"])
    upper = version(expected["exclusive_maximum"])
    for record in rows(remediation, "recommendations"):
        if record.get("subject") != package or record.get("outcome") != "proposed":
            continue
        if not advisories <= ids(rows(record, "addressed_findings")):
            continue
        checks = typed(record, "checks", dict)
        if any(checks.get(key) != value for key, value in {
            "release_availability": "observed", "advisories": "non_affecting", "requirements": "matched",
            "native_resolution": expected["native_resolution"],
        }.items()):
            continue
        for change in rows(record, "changes"):
            target = version(change.get("target_version"))
            if (
                change.get("registry") == expected["registry"]
                and change.get("name") == expected["name"]
                and change.get("from_version") == expected["installed"]
                and change.get("strategy") == "upgrade"
                and path in strings(change, "paths", optional=True)
                and target is not None
                and lower <= target < upper
            ):
                return
    raise Regression(f"No qualified upgrade for {package} in {path} addresses {', '.join(sorted(advisories))}")


def audit_gaps(issues):
    stable = []
    advisory_details = []
    seen_advisory_gaps = set()
    for issue in issues:
        gap = {
            **fields(issue, "check", "status", "actionable"),
            "files": strings(issue, "files", optional=True),
            "required_files": strings(issue, "required_files", optional=True),
        }
        if issue.get("check") == "vulnerabilities":
            advisory_details.append({
                **gap, **fields(issue, "reason"),
                "packages": strings(issue, "packages", optional=True),
            })
            # Scan groups these issues by reason. Several groups can describe the same coverage gap.
            key = json.dumps(gap, sort_keys=True)
            if key in seen_advisory_gaps:
                continue
            seen_advisory_gaps.add(key)
        stable.append(gap)
    return sorted_rows(stable), sorted_rows(advisory_details)


def audit_dependencies(document, expected):
    if document.get("schema_version") not in (2, 3):
        raise BadReport("Expected audit report schema 2 or 3")
    expect(strings(document, "manifests", optional=True) == sorted(expected["manifests"]),
           "Audit manifest attribution changed")
    return count(typed(document, "summary", dict), "dependencies")


def audit(document, code, expected):
    dependencies = audit_dependencies(document, expected)
    issues = rows(document, "issues", optional=True)
    expect(all(issue.get("check") != "report" for issue in issues),
           "Audit could not verify service report accounting")
    findings = audit_findings(document, "vulnerabilities")
    outdated = audit_findings(document, "outdated")
    duplicates = rows(document, "duplicates", optional=True)
    mismatches = rows(document, "manifest_lock_mismatches", optional=True)
    lifecycle = typed(document, "lifecycle", dict)
    native_findings = rows(lifecycle, "findings")
    warnings = rows(lifecycle, "retained_warnings")
    coverage = typed(lifecycle, "coverage", dict)
    incomplete = typed(document, "incomplete", bool)
    actionable = typed(document, "actionable_incomplete", bool)
    if "unassessed_gap" in expected:
        gap = expected["unassessed_gap"]
        gap_actionable = gap.get("actionable", True)
        expect(
            dependencies == 0 and incomplete and actionable == gap_actionable and any(
                row.get("actionable") is gap_actionable
                and row.get("check") == gap["check"] and row.get("status") == gap["status"]
                and ("files" not in gap or strings(row, "files", optional=True) == sorted(gap["files"]))
                for row in issues
            ),
            f"Expected an unassessed audit with the configured {gap['check']} gap",
        )
    else:
        expect(dependencies > 0, "Audit did not account for any dependencies")
    bundled = typed(document, "bundled", dict, {})
    groups = rows(bundled, "groups") if "bundled" in document else []
    unignored_bundle = any(
        set(strings(group, "advisory_ids")) - {
            typed(ignore, "id", str) for ignore in rows(group, "ignored_advisories", optional=True)
        }
        for group in groups if not group.get("attribution_unverified")
    )
    has_findings = (
        any(not row.get("ignored") for row in findings) or outdated or native_findings or warnings
        or duplicates or mismatches or unignored_bundle
    )
    expect(code == int(bool(has_findings or actionable)), "Audit exit disagrees with the report")
    if "remediation" in expected:
        check_remediation(document, findings, code, expected["remediation"])

    gaps, advisory_details = audit_gaps(issues)
    stable = {
        "incomplete": incomplete,
        "actionable_incomplete": actionable,
        "coverage": {
            key: {
                "unknown": count(typed(coverage, key, dict), "unknown_count") > 0,
                "not_collected": strings(coverage[key], "not_collected_registries"),
                "not_applicable": strings(coverage[key], "not_applicable_registries"),
            }
            for key in ("deprecation", "withdrawal", "registry_archival", "repository_archival")
        },
        "gaps": gaps,
        "native_gaps": sorted_rows({
            **fields(row, "check", "status", "reason"),
            "paths": strings(row, "paths"),
        } for row in rows(lifecycle, "unknowns")),
    }
    observations = {
        "exit": code,
        "dependencies": dependencies,
        "vulnerabilities": findings,
        "outdated": outdated,
        "duplicates": audit_duplicates(duplicates),
        "manifest_lock_mismatches": audit_mismatches(mismatches),
        "lifecycle": sorted_rows(
            {**fields(row, "registry", "name", "version", "category", "kind", "scope", "source"),
             "observations": sorted_rows(fields(observation, "reason", "replacement", "source_version", "affected")
                                         for observation in rows(row, "observations"))}
            for row in native_findings
        ),
        "retained_warnings": sorted_rows(warnings),
        "recommendations": sorted_rows({
            **fields(row, "subject", "outcome", "checks"),
            "changes": sorted_rows(
                {**fields(change, "registry", "name", "from_version", "target_version", "strategy"),
                 "paths": strings(change, "paths", optional=True)}
                for change in rows(row, "changes")
            ),
            "addressed_findings": audit_findings(row, "addressed_findings"),
            "remaining_findings": audit_findings(row, "remaining_findings"),
        } for row in rows(typed(document, "remediation", dict, {}), "recommendations", optional=True)),
    }
    if "bundled" in document:
        observations["bundled"] = bundled
    if advisory_details:
        observations["advisory_coverage_gaps"] = advisory_details
    if expected.get("locked"):
        stable["dependencies"] = observations.pop("dependencies")
    platform = rows(document, "composer_platform", optional=True)
    if platform:
        stable["composer_platform"] = sorted_rows(platform)
    return result(stable, observations)


def archive_package(row):
    coordinate = typed(row, "coordinate", dict)
    return "{}:{}@{}".format(*(typed(coordinate, key, str) for key in ("registry", "name", "version")))


COMPLETED_PACKAGE_CHECKS = re.compile(r"the service completed (\d+) of (\d+) package checks")
VENDORED_PATH = re.compile(r'\bunder "([^"]+)"')


def clean_project_audit(_command, document, _code, expected):
    expect(audit_dependencies(document, expected) > 0, "Audit did not account for any dependencies")
    gaps = []
    for issue in rows(document, "issues", optional=True):
        if typed(issue, "actionable", bool):
            reason = typed(issue, "reason", str, "")
            packages = strings(issue, "packages", optional=True)
            packages += [typed(row, "name", str) for row in rows(issue, "missing_requests", optional=True)]
            for package in packages or [""]:
                gaps.append({
                    "actionable": True, "check": typed(issue, "check", str), "package": package,
                    "files": strings(issue, "files", optional=True), "reason": reason, "message": reason,
                    "advisories": strings(issue, "advisories", optional=True),
                    **fields(issue, "package_count"),
                })

    bundled = typed(document, "bundled", dict, {})
    coverage = typed(bundled, "coverage", dict) if "bundled" in document else {}
    if "bundled" in document:
        gaps.extend(archive_gaps(coverage))
    if bool(gaps) != typed(document, "actionable_incomplete", bool):
        raise BadReport("Scan's actionable gaps do not account for its audit coverage verdict")

    advisories = [
        {"package": typed(row, "package", str), "advisory": typed(row, "advisory", str),
         "files": row["files"]}
        for row in audit_findings(document, "vulnerabilities")
    ]
    for group in rows(bundled, "groups") if "bundled" in document else ():
        if group.get("attribution_unverified"):
            continue
        advisories.extend({
            "package": archive_package(group), "advisory": advisory,
            "files": [typed(group, "artifact_path", str)],
            "bundled_component": f"{typed(group, 'component', str)} {typed(group, 'component_version', str)}",
            "member_paths": strings(group, "member_paths"),
        } for advisory in strings(group, "advisory_ids"))
    return result({"actionable_gaps": sorted_rows(gaps)}, {"vulnerabilities": sorted_rows(advisories)})


def archive_identity(evidence):
    return (evidence["package"], tuple(evidence["files"]), evidence["platform"], evidence["digest"])


def archive_gaps(coverage):
    def evidence(row):
        path = typed(row, "artifact_path", str, "")
        return {
            "actionable": True, "package": archive_package(row), "files": [path] if path else [],
            "platform": typed(row, "platform", str, ""), "digest": typed(row, "artifact_digest", str, ""),
        }

    gaps = [
        {**evidence(row), "check": typed(row, "check", str),
         "reason": typed(row, "reason", str), "message": typed(row, "message", str)}
        for row in rows(coverage, "gaps") if typed(row, "actionable", bool)
    ]
    # A specific explanation accounts for a partial result on the same archive.
    # Other actionable statuses can describe an independent failure.
    explained = {archive_identity(gap) for gap in gaps if gap["files"] and gap["platform"] and gap["digest"]}
    for row in rows(coverage, "checked_artifacts"):
        if not typed(row, "actionable", bool):
            continue
        archive = evidence(row)
        status = typed(row, "status", str)
        if status == "partial" and archive_identity(archive) in explained:
            continue
        message = ("The service did not explain what remained unchecked." if status == "partial"
                   else "Scan could not confirm what the service checked for this archive.")
        gaps.append({**archive, "check": "archive coverage", "reason": status, "message": message})
    return gaps


def clean_project_evidence(snapshot):
    gaps = {}
    stable = typed(snapshot, "stable", dict)
    for gap in rows(stable, "actionable_gaps"):
        if not typed(gap, "actionable", bool):
            raise BadReport("Expected an actionable gap in the clean-project baseline")
        check, package, reason, message = (
            typed(gap, field, str) for field in ("check", "package", "reason", "message")
        )
        files = tuple(strings(gap, "files"))
        platform = typed(gap, "platform", str, "")
        # A summary can count several package gaps. Treat a lower count as
        # an improvement even when the report still has unfinished checks.
        completed = COMPLETED_PACKAGE_CHECKS.fullmatch(reason) if not package and not files else None
        remaining = count(gap, "package_count") if "package_count" in gap else 0
        if completed:
            remaining = int(completed[2]) - int(completed[1])
        # Bundled scope gaps can share a reason on one wheel. The service
        # identifies the distinct vendored paths in the explanation. The list
        # of advisory mentions can change while the scope remains unfinished.
        member = VENDORED_PATH.search(message) if reason == "bundled_nested_scope_unresolved" else None
        digest = typed(gap, "digest", str) if "platform" in gap else ""
        key = (check, package, files, platform, digest, "" if completed else reason, member[1] if member else "")
        for advisory in strings(gap, "advisories", optional=True) or [""]:
            gaps[(*key, advisory)] = (remaining, message)
    advisories = {
        (typed(row, "advisory", str), typed(row, "package", str), tuple(strings(row, "files")),
         typed(row, "bundled_component", str, ""), tuple(strings(row, "member_paths", optional=True)))
        for row in rows(typed(snapshot, "observations", dict), "vulnerabilities")
    }
    return gaps, advisories


def evidence_location(package, files):
    subject = package or "the project"
    return f"{subject} in {', '.join(files)}" if files else subject


def print_evidence(line):
    line = "".join(character if character.isprintable() else " " for character in line)
    encoding = sys.stdout.encoding or "utf-8"
    print(line.encode(encoding, errors="backslashreplace").decode(encoding))


def compare_clean_project(fixture_id, before, after):
    old_gaps, old_advisories = clean_project_evidence(before) if before else ({}, set())
    new_gaps, new_advisories = clean_project_evidence(after)
    new = print_clean_project_gaps(fixture_id, new_gaps, old_gaps,
                                   "New unfinished check" if before else "Recorded unfinished check")
    print_clean_project_gaps(fixture_id, old_gaps, new_gaps, "Unfinished check cleared", improvements=True)
    for advisory, package, files, component, members in sorted(new_advisories - old_advisories):
        label = f"{'New' if before else 'Recorded'} advisory {advisory}"
        if component:
            label += f" in bundled {component}"
            files = tuple(path.rsplit("/", 1)[-1] for path in files)
        location = evidence_location(package, files)
        if members:
            location += f" at {', '.join(members)}"
        print_evidence(f"{fixture_id}. {label} for {location}.")
    return new


def print_clean_project_gaps(fixture_id, gaps, other, label, improvements=False):
    changed = False
    for key, (remaining, message) in sorted(gaps.items()):
        _, package, files, platform, _, _, _, advisory = key
        if key in other and remaining <= other[key][0]:
            continue
        if improvements and key in other:
            print_evidence(f"{fixture_id}. The service reported fewer unfinished checks for "
                           f"{evidence_location(package, files)}.")
            changed = True
            continue
        if platform:
            files = tuple(path.rsplit("/", 1)[-1] for path in files)
        message = message.strip()
        summary = COMPLETED_PACKAGE_CHECKS.fullmatch(message)
        if summary:
            message = ("The service completed fewer package checks than in the baseline." if key in other
                       else "The service did not complete all package checks.")
        elif not message or re.fullmatch(r"[a-z0-9_]+", message):
            message = "The service did not explain what remained unchecked."
        if not message.endswith((".", "!", "?")):
            message += "."
        check_label = f"{label} for {advisory} on" if advisory else f"{label} for"
        headline = f"{check_label} {evidence_location(package, files)}"
        if key in other and not summary:
            headline = f"More packages have an unfinished check in {', '.join(files) or 'the project'}"
        print_evidence(f"{fixture_id}. {headline}. {message[0].upper()}{message[1:]}")
        changed = True
    return changed


def license_policy(document, code, expected):
    if document.get("schema_version") != 1:
        raise BadReport("Expected license policy report schema 1")
    violations = rows(document, "violations")
    expect(code == 1 and any(
        row.get("name") == expected["name"] and row.get("version") == expected["version"]
        and row.get("reason") == "not_allowed" and bool(row.get("expression"))
        for row in violations
    ), f"Deny-all policy did not report a license violation for {expected['name']} {expected['version']}")
    return result(None, sorted_rows(fields(row, "name", "version", "purl", "reason", "expression")
                                    for row in violations))


def project(command, document, code, expected):
    return {
        "sbom": sbom,
        "audit": audit,
        "license_report": license_report,
        "license_policy": license_policy,
    }[command](document, code, expected)
