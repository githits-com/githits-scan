"""Network-free tests of contributor fixture verification."""

import argparse
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from http.client import IncompleteRead
from io import BytesIO, StringIO, TextIOWrapper
import json
from pathlib import Path
from subprocess import CompletedProcess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import live_fixture_reports as reports
import live_fixtures as runner


COVERAGE = {
    key: {
        "unknown_count": 0,
        "not_collected_registries": [],
        "not_applicable_registries": [],
    }
    for key in ("deprecation", "withdrawal", "registry_archival", "repository_archival")
}


def audit_document(manifest="Cargo.toml", dependencies=2):
    return {
        "schema_version": 3,
        "summary": {"dependencies": dependencies},
        "manifests": [manifest],
        "incomplete": False,
        "actionable_incomplete": False,
        "lifecycle": {"findings": [], "retained_warnings": [], "coverage": COVERAGE, "unknowns": []},
    }


def constructed_archive_gap(name, reason="archive_read_failed"):
    """Constructed report row for a dependency archive with an unfinished check."""
    return {
        "actionable": True, "coordinate": {"registry": "pypi", "name": name, "version": "1.0"},
        "artifact_path": f"{name}-1.0-py3-none-any.whl", "platform": "any", "artifact_digest": "fixture",
        "check": "shipped_components", "reason": reason,
        "message": "The service could not read all the code shipped in this archive.",
    }


def constructed_clean_project_report(*gaps):
    """Constructed Scan JSON for regression comparison tests."""
    document = audit_document()
    document["incomplete"] = document["actionable_incomplete"] = bool(gaps)
    document["bundled"] = {"groups": [], "coverage": {"checked_artifacts": [], "gaps": list(gaps)}}
    return document


def observed_remediation(target):
    expected = next(fixture for fixture in runner.select_fixtures(runner.FIXTURES / "fixtures.json", None)
                    if fixture["id"] == "npm-minimist-remediation")["checks"]["audit"]
    subject = "npm:minimist@0.0.8"
    affected = [{"package": subject, "advisory": item, "files": ["package-lock.json"]}
                for item in expected["remediation"]["advisories"]]
    document = audit_document("package.json", 1)
    document["vulnerabilities"] = affected
    document["remediation"] = {
        "status": "completed",
        "recommendations": [{
            "subject": subject,
            "outcome": "proposed",
            "checks": {
                "release_availability": "observed",
                "advisories": "non_affecting",
                "requirements": "matched",
                "native_resolution": "not_checked",
            },
            "changes": [{
                "registry": "npm",
                "name": "minimist",
                "from_version": "0.0.8",
                "target_version": target,
                "strategy": "upgrade",
                "paths": ["package-lock.json"],
            }],
            "addressed_findings": affected,
        }],
    }
    return document, expected


class ProjectionTests(unittest.TestCase):
    def test_clean_project_output_survives_ascii_stdout(self):
        output = TextIOWrapper(BytesIO(), encoding="ascii", write_through=True)
        with redirect_stdout(output):
            reports.print_evidence("fixture. An archive contains café.\u001b[0m")
        rendered = output.buffer.getvalue().decode("ascii")
        self.assertIn("caf\\xe9", rendered)
        self.assertNotIn("\u001b", rendered)

    def test_license_context_records_the_limitation_without_pinning_prose(self):
        component = {
            "name": "boost", "inputs": {"manifest_paths": [], "lockfile_paths": ["conan.lock"]},
            "licenses": [], "observed_licenses": [],
            "license_evidence": {"information": {
                "kind": "context", "explanation": "Search limit reached",
                "limitations": [{"code": "analysis_limit", "source": "repository", "message": "Search limit reached"}],
            }},
        }
        self.assertEqual(reports.license_component(component)["license_evidence"], {
            "information": {"kind": "context", "limitations": [{"code": "analysis_limit", "source": "repository"}]},
        })

    def test_zig_license_witnesses_require_both_exact_repository_conclusions(self):
        fixture, = runner.select_fixtures(runner.FIXTURES / "fixtures.json", "zig")
        expected = fixture["checks"]["license_report"]["witnesses"]
        rows = runner.read_object(runner.FIXTURES / "baselines/zig.json")["license_report"]["observations"]
        components = [
            {**row, "external_references": [link for link in rows["links"] if link["name"] == row["name"]]}
            for row in rows["resolved"]
        ]
        self.assertEqual(len(expected), 2)
        reports.assertions(expected, components)
        for component in components:
            for key, wrong in [
                ("version", "another-revision"),
                ("paths", ["other/build.zig.zon"]),
                ("licenses", [{"expression": "MIT", "acknowledgement": "declared"}]),
                ("external_references", [
                    {"type": "license", "url": "https://github.com/ziglibs/diffz/blob/main/LICENSE"},
                ]),
                ("license_evidence", {**component["license_evidence"], "artifact_verification": "verified"}),
            ]:
                damaged = [{**row, key: wrong} if row is component else row for row in components]
                with self.subTest(package=component["name"], field=key):
                    with self.assertRaisesRegex(reports.Regression, component["name"]):
                        reports.assertions(expected, damaged)

    def test_qualified_target_drift_passes_and_prints_changed_versions(self):
        snapshots = []
        for target in ("0.2.4", "0.2.5"):
            document, expected = observed_remediation(target)
            snapshots.append({"audit": reports.audit(document, 1, expected)})
        with redirect_stdout(StringIO()) as output:
            stable_changed = runner.compare("npm-minimist-remediation", *snapshots, False)
        self.assertFalse(stable_changed)
        self.assertRegex(output.getvalue(), r'(?m)^- +"target_version": "0\.2\.4"')
        self.assertRegex(output.getvalue(), r'(?m)^\+ +"target_version": "0\.2\.5"')

    def test_minimist_requires_the_same_affected_copy_and_qualified_alternative(self):
        document, expected = observed_remediation("0.2.5")
        proposal = document["remediation"]["recommendations"][0]
        for mutation in ("unpatched", "prerelease", "range", "wrong_lock", "advisories", "requirements", "native"):
            with self.subTest(mutation):
                alternative = deepcopy(proposal)
                change = alternative["changes"][0]
                if mutation in ("unpatched", "prerelease", "range"):
                    change["target_version"] = {"unpatched": "0.2.3", "prerelease": "0.2.5-rc.1",
                                                "range": "0.3.0"}[mutation]
                elif mutation == "wrong_lock":
                    change["paths"] = ["other/package-lock.json"]
                elif mutation == "advisories":
                    alternative["addressed_findings"].pop()
                elif mutation == "requirements":
                    alternative["checks"]["requirements"] = "blocked"
                else:
                    alternative["checks"]["native_resolution"] = "failed"
                document["remediation"]["recommendations"] = [alternative]
                with self.assertRaisesRegex(reports.Regression, "No qualified upgrade"):
                    reports.audit(document, 1, expected)
                document["remediation"]["recommendations"].append(proposal)
                reports.audit(document, 1, expected)

    def test_archive_matches_count_only_unignored_advisories_and_remain_visible(self):
        document = audit_document()
        expected = {"manifests": ["Cargo.toml"]}
        group = {"artifact_path": "runtime.tgz", "advisory_ids": ["A", "B"],
                 "ignored_advisories": [{"id": "A", "reason": "exception"}]}
        document["bundled"] = {"groups": [group], "coverage": {"checked_artifacts": []}}
        snapshot = reports.audit(document, 1, expected)
        self.assertEqual(snapshot["observations"]["bundled"], document["bundled"])
        with self.assertRaises(reports.Regression):
            reports.audit(document, 0, expected)
        group["ignored_advisories"].append({"id": "B", "reason": "exception"})
        reports.audit(document, 0, expected)
        with self.assertRaises(reports.Regression):
            reports.audit(document, 1, expected)

    def test_archive_coverage_is_visible_even_without_matches(self):
        document = audit_document()
        document["bundled"] = {"groups": [], "coverage": {"unchecked_formats": ["npm"]}}
        document["incomplete"] = True
        snapshot = reports.audit(document, 0, {"manifests": ["Cargo.toml"]})
        self.assertEqual(snapshot["observations"]["bundled"], document["bundled"])

    def test_new_native_coverage_gap_is_stable_drift(self):
        complete = audit_document()
        partial = deepcopy(complete)
        partial["lifecycle"]["coverage"]["deprecation"]["unknown_count"] = 1
        partial["incomplete"] = True
        partial["actionable_incomplete"] = True
        expected = {"manifests": ["Cargo.toml"]}
        old = {"audit": reports.audit(complete, 0, expected)}
        new = {"audit": reports.audit(partial, 1, expected)}
        with redirect_stdout(StringIO()) as output:
            changed = runner.compare("fd", old, new, False)
        self.assertTrue(changed)
        self.assertIn("fd audit stable changed", output.getvalue())

    def test_advisory_gap_groups_preserve_coverage_and_keep_reasons_visible(self):
        document = audit_document()
        document["incomplete"] = True
        document["actionable_incomplete"] = True
        group = {"check": "vulnerabilities", "status": "non_affecting", "actionable": True,
                 "files": ["Cargo.lock"], "reason": "source not assessed", "packages": ["crates:one@1.0.0"]}
        document["issues"] = [group]
        expected = {"manifests": ["Cargo.toml"]}
        before = reports.audit(document, 1, expected)
        document["issues"].append({**group, "reason": "applicability unproved", "packages": ["crates:two@1.0.0"]})
        split = reports.audit(document, 1, expected)
        self.assertEqual(before["stable"], split["stable"])
        self.assertEqual(len(split["stable"]["gaps"]), 1)
        self.assertCountEqual(
            [(row["packages"], row["reason"]) for row in split["observations"]["advisory_coverage_gaps"]],
            [(["crates:one@1.0.0"], "source not assessed"), (["crates:two@1.0.0"], "applicability unproved")],
        )
        document["issues"][1]["files"] = ["other/Cargo.lock"]
        self.assertNotEqual(before["stable"], reports.audit(document, 1, expected)["stable"])

    def test_lock_only_audit_and_explicit_unassessed_gap(self):
        document = audit_document(dependencies=2)
        del document["manifests"]
        reports.validate_expectations({"audit": {"manifests": []}})
        self.assertEqual(reports.audit(document, 0, {"manifests": []})["observations"]["dependencies"], 2)

        gap = {"check": "dependency information", "status": "incomplete", "files": ["Gopkg.lock"]}
        expected = {"manifests": [], "unassessed_gap": gap}
        reports.validate_expectations({"audit": expected})
        document["summary"]["dependencies"] = 0
        document["incomplete"] = True
        document["actionable_incomplete"] = True
        document["issues"] = [{**gap, "actionable": True}]
        self.assertEqual(reports.audit(document, 1, expected)["stable"]["gaps"][0]["files"], ["Gopkg.lock"])
        document["issues"][0]["files"] = ["other/Gopkg.lock"]
        with self.assertRaisesRegex(reports.Regression, "unassessed audit"):
            reports.audit(document, 1, expected)
        document["issues"] = []
        with self.assertRaisesRegex(reports.Regression, "unassessed audit"):
            reports.audit(document, 1, expected)
        with self.assertRaisesRegex(reports.Regression, "any dependencies"):
            reports.audit(document, 1, {"manifests": []})

    def test_unassessed_audit_can_have_only_a_non_actionable_exclusion(self):
        gap = {"check": "package checks", "status": "excluded", "files": ["conan.lock"], "actionable": False}
        expected = {"manifests": [], "unassessed_gap": gap}
        reports.validate_expectations({"audit": expected})
        document = audit_document(dependencies=0)
        del document["manifests"]
        document["incomplete"] = True
        document["issues"] = [dict(gap)]
        result = reports.audit(document, 0, expected)
        self.assertEqual(result["stable"]["gaps"], [{**gap, "required_files": []}])
        self.assertEqual(result["observations"]["dependencies"], 0)

        for values in (
            {"incomplete": False},
            {"actionable_incomplete": True},
            {"issues": []},
            {"issues": [{**gap, "files": ["other/conan.lock"]}]},
            {"issues": [{**gap, "actionable": True}]},
            {"summary": {"dependencies": 1}},
        ):
            with self.subTest(values=values), self.assertRaisesRegex(reports.Regression, "unassessed audit"):
                reports.audit({**document, **values}, 0, expected)
        with self.assertRaisesRegex(reports.Regression, "exit disagrees"):
            reports.audit(document, 1, expected)
        with self.assertRaisesRegex(ValueError, "valid coverage gap"):
            reports.validate_expectations({"audit": {**expected, "unassessed_gap": {**gap, "actionable": 0}}})

    def test_audit_duplicate_and_manifest_mismatch_drift_are_visible_at_the_same_exit(self):
        document = audit_document()
        document["outdated"] = [{"package": "cargo:example@1.0.0", "files": ["Cargo.lock"]}]
        expected = {"manifests": ["Cargo.toml"]}
        first = reports.audit(document, 1, expected)
        document["duplicates"] = [{
            "package": "cargo:example",
            "versions": [{"version": "1.0.0", "origins": [{"file": "a.lock"}, {"file": "b.lock"}]},
                         {"version": "2.0.0", "files": ["a.lock", "b.lock"]}],
        }]
        document["manifest_lock_mismatches"] = [{
            "name": "example", "path": "Cargo.lock", "locked_versions": ["1.0.0", "2.0.0"],
        }]
        second = reports.audit(document, 1, expected)
        self.assertEqual(first["stable"], second["stable"])
        duplicate = second["observations"]["duplicates"][0]
        self.assertEqual(duplicate["package"], document["duplicates"][0]["package"])
        self.assertCountEqual(duplicate["versions"], document["duplicates"][0]["versions"])
        self.assertEqual(second["observations"]["manifest_lock_mismatches"], document["manifest_lock_mismatches"])
        versions = document["duplicates"][0]["versions"]
        versions[0]["origins"].reverse()
        versions[1]["files"].reverse()
        versions.reverse()
        document["manifest_lock_mismatches"][0]["locked_versions"].reverse()
        self.assertEqual(second, reports.audit(document, 1, expected))

    def test_manifest_resolved_sbom_gates_occurrence_loss_but_allows_version_changes(self):
        completeness = "resolved_manifest_inventory"
        document = {
            "bomFormat": "CycloneDX", "specVersion": "1.7",
            "properties": [{"name": "githits:completeness", "value": completeness}],
            "components": [
                {"name": name, "version": "v1.0.0", "type": "library", "bom-ref": name,
                 "properties": [{"name": "githits:manifest_path", "value": "go.mod"}]}
                for name in ("pflag", "secondary")
            ],
        }
        expected = {"completeness": completeness, "witnesses": [{"name": "pflag", "paths": ["go.mod"]}]}
        before = reports.sbom(document, 0, expected)
        document["components"][1]["version"] = "v1.1.0"
        after = reports.sbom(document, 0, expected)
        self.assertEqual(before["stable"], after["stable"])
        self.assertNotEqual(before["observations"], after["observations"])
        document["components"].pop()
        missing = reports.sbom(document, 0, expected)
        self.assertNotEqual(after["stable"]["occurrences"], missing["stable"]["occurrences"])

    def test_manifest_declaration_witness_requires_its_owning_path(self):
        declaration = {
            "name": "github.com/spf13/pflag",
            "manifest_path": "go.mod",
            "declared_requirement": "v1.0.9",
        }
        expected = {"declarations": [declaration]}
        projected = reports.dependency_declarations({"declarations": [declaration]}, expected)
        self.assertEqual(projected, [declaration])
        other = {**declaration, "manifest_path": "other/go.mod"}
        with self.assertRaisesRegex(reports.Regression, "declaration.*in go.mod"):
            reports.dependency_declarations({"declarations": [other]}, expected)

    def test_mixed_sbom_gates_locked_versions_and_relationships(self):
        completeness = "mixed_dependency_inventory"
        document = {
            "bomFormat": "CycloneDX", "specVersion": "1.7",
            "properties": [
                {"name": "githits:completeness", "value": completeness},
                {"name": "githits:lockfiles", "value": '[{"path":"Cargo.lock"}]'},
            ],
            "components": [
                {"name": name, "version": "1.0.0", "type": "library", "bom-ref": name,
                 "properties": [{"name": f"githits:{role}_path", "value": path}]}
                for name, role, path in (("locked", "lockfile", "Cargo.lock"), ("resolved", "manifest", "go.mod"))
            ],
            "dependencies": [{"ref": "locked", "dependsOn": ["resolved"]}],
        }
        expected = {"completeness": completeness, "witnesses": [{"name": "resolved", "paths": ["go.mod"]}]}
        before = reports.sbom(document, 0, expected)
        document["components"][1]["version"] = "1.1.0"
        changed_resolved = reports.sbom(document, 0, expected)
        self.assertEqual(before["stable"], changed_resolved["stable"])
        self.assertNotEqual(before["observations"], changed_resolved["observations"])
        document["components"][0]["version"] = "1.1.0"
        changed_locked = reports.sbom(document, 0, expected)
        self.assertNotEqual(before["stable"]["occurrences"], changed_locked["stable"]["occurrences"])
        document["dependencies"].clear()
        changed_edge = reports.sbom(document, 0, expected)
        self.assertNotEqual(changed_locked["stable"]["locked_relationships"], changed_edge["stable"]["locked_relationships"])

    def test_sbom_preserves_repeated_occurrences_and_resolves_ephemeral_references(self):
        def component(ref):
            return {"name": "example", "version": "1.0.0", "type": "library", "bom-ref": ref,
                    "properties": [{"name": "githits:lockfile_path", "value": "Cargo.lock"}]}

        expected = {"completeness": "recorded_lockfile_inventory", "witnesses": [
            {"name": "example", "version": "1.0.0", "paths": ["Cargo.lock"]}
        ]}
        document = {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [],
                    "properties": [{"name": "githits:completeness", "value": expected["completeness"]}]}
        with self.assertRaisesRegex(reports.Regression, "Missing expected evidence"):
            reports.sbom(document, 0, expected)
        document["components"] = [component("a"), component("b")]
        document["dependencies"] = [{"ref": "b", "dependsOn": ["a"]}]
        first = reports.sbom(document, 0, expected)
        document["components"] = [component("beta"), component("alpha")]
        document["dependencies"] = [{"ref": "beta", "dependsOn": ["alpha"]}]
        second = reports.sbom(document, 0, expected)
        self.assertEqual(first, second)
        self.assertEqual(len(first["stable"]["components"]), 2)
        self.assertEqual(len(first["stable"]["relationships"]), 1)

        document["metadata"] = {"component": document["components"].pop()}
        self.assertEqual(reports.sbom(document, 0, expected), second)
        document["components"].append(document.pop("metadata")["component"])

        for node, group in zip(document["components"], ["default", "develop"]):
            node["properties"].append({
                "name": "githits:context",
                "value": json.dumps({"group_conditions": [{"group": group, "marker": ""}]}),
            })
        document["components"].append({"name": "parent", "type": "library", "bom-ref": "parent"})
        document["dependencies"] = [{"ref": "parent", "dependsOn": ["beta"]}]
        default = reports.sbom(document, 0, expected)
        document["dependencies"][0]["dependsOn"] = ["alpha"]
        develop = reports.sbom(document, 0, expected)
        self.assertEqual(default["stable"]["components"], develop["stable"]["components"])
        self.assertNotEqual(default["stable"]["relationships"], develop["stable"]["relationships"])

    def test_license_report_requires_declared_evidence_and_retains_observations(self):
        document = json.loads((runner.ROOT / "tests/fixtures/licenses/report-v2.json").read_bytes())
        expected = {"completeness": "mixed_dependency_inventory", "witnesses": [
            {"name": "license-example", "version": "1.0.0", "paths": ["app/package.json"],
             "expression": "GPL-2.0+"}
        ]}
        projected = reports.license_report(document, 0, expected)
        go = next(item for item in projected["observations"]["resolved"]
                  if item["purl"] == "pkg:golang/example.com/source@v1.0.0")
        self.assertEqual(go["licenses"], [])
        detected = [entry["license"]["name"] for entry in go["observed_licenses"]]
        self.assertEqual(detected, ["Apache-2.0", "MIT"])
        document["components"][0]["licenses"] = []
        with self.assertRaisesRegex(reports.Regression, "Missing expected evidence"):
            reports.license_report(document, 0, expected)

    def test_license_coverage_keeps_subjects_and_rejects_unresolved_references(self):
        document = json.loads((runner.ROOT / "tests/fixtures/licenses/report-v2.json").read_bytes())
        expected = {"completeness": "mixed_dependency_inventory", "witnesses": [
            {"name": "license-example", "paths": ["app/package.json"]}
        ]}
        before = reports.license_report(document, 0, expected)
        go = next(row for row in document["components"] if row["bom_ref"] == "go")
        go["version"] = "v1.0.1"
        go["purl"] = "pkg:golang/example.com/source@v1.0.1"
        after = reports.license_report(document, 0, expected)
        self.assertEqual(before["stable"], after["stable"])
        self.assertNotEqual(before["observations"], after["observations"])
        dependencies = document["inventory"]["coverage"][1]["dependencies"]
        dependencies.remove("go")
        after = reports.license_report(document, 0, expected)
        self.assertNotEqual(before["stable"]["coverage"], after["stable"]["coverage"])
        document["inventory"]["dependency_coverage"]["absent"] = {"state": "unknown"}
        with self.assertRaisesRegex(reports.BadReport, "absent occurrence"):
            reports.license_report(document, 0, expected)
        del document["inventory"]["dependency_coverage"]["absent"]
        dependencies.append("absent")
        with self.assertRaisesRegex(reports.BadReport, "absent occurrence"):
            reports.license_report(document, 0, expected)

    def test_revision_lookup_drift_stays_visible_and_reported_licenses_remain_stable(self):
        revision = "a" * 40
        document = {
            "schema_version": 2,
            "inventory": {"completeness": "recorded_lockfile_inventory", "coverage": []},
            "components": [{
                "name": "example.net/locked", "version": revision,
                "record_kind": "locked_package", "source_kind": "LOCKED_PACKAGE_SOURCE_KIND_OTHER",
                "source_revision": revision, "inputs": {"lockfile_paths": ["Gopkg.lock"], "manifest_paths": []},
                "licenses": [], "observed_licenses": [], "external_references": [],
                "metadata_status": "available",
                "license_evidence": {"applicability_reason": "absent_declaration",
                                     "artifact_verification": "not_checked"},
            }],
        }
        expected = {"completeness": "recorded_lockfile_inventory", "witnesses": [
            {"name": "example.net/locked", "version": revision, "paths": ["Gopkg.lock"]}
        ]}
        available = reports.license_report(document, 0, expected)
        component = document["components"][0]
        del component["license_evidence"]
        component["metadata_status"] = "not_eligible"
        component["metadata_reason"] = "missing_coordinate"
        not_eligible = reports.license_report(document, 0, expected)
        self.assertEqual(available["stable"], not_eligible["stable"])
        self.assertEqual(not_eligible["observations"]["revision_only_license_metadata"][0]["metadata_reason"],
                         "missing_coordinate")
        self.assertNotEqual(available["observations"], not_eligible["observations"])
        component["licenses"] = [{"expression": "BSD-3-Clause"}]
        self.assertNotEqual(reports.license_report(document, 0, expected)["stable"], not_eligible["stable"])

        component["license_evidence"] = {
            "source": "repository_detected", "origin_scope": "repository_package", "status": "absent",
            "applicability_reason": "repository_source_license", "artifact_verification": "not_checked",
        }
        repository_lookup = reports.license_report(document, 0, expected)
        component["metadata_status"] = "available"
        del component["metadata_reason"]
        component["license_evidence"] = {
            "source": "registry_declared", "lookup_basis": "registry_name_version",
            "applicability_reason": "repository_source_license", "artifact_verification": "not_checked",
        }
        registry_lookup = reports.license_report(document, 0, expected)
        self.assertEqual(repository_lookup["stable"], registry_lookup["stable"])
        self.assertNotEqual(repository_lookup["observations"], registry_lookup["observations"])
        component["license_evidence"]["applicability_reason"] = "absent_declaration"
        self.assertNotEqual(reports.license_report(document, 0, expected)["stable"], registry_lookup["stable"])


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inventory = self.root / "fixtures.json"
        source = self.root / "local"
        source.mkdir()
        contents = b"test package"
        (source / "Cargo.toml").write_bytes(contents)
        self.fixtures = [
            {"id": key, "ecosystem": "rust", "local": "local",
             "files": {"Cargo.toml": sha256(contents).hexdigest()}, "upload_paths": ["Cargo.toml"],
             "checks": {"audit": {"manifests": ["Cargo.toml"], "locked": True}}}
            for key in ("first", "second")
        ]
        self.write_inventory()
        self.environment = {runner.TOKEN_ENV: "sentinel-not-a-real-credential"}
        self.results = {}
        self.exit_codes = {}

    def write_inventory(self):
        self.inventory.write_text(json.dumps(self.fixtures), encoding="utf-8")

    def fake_scan(self, arguments, root, environment, context):
        self.assertNotIn(self.environment[runner.TOKEN_ENV], arguments)
        self.assertIn("--quiet", arguments)
        if "detect" in arguments:
            self.assertNotIn(runner.TOKEN_ENV, environment)
            data = {"schema_version": 2, "upload_paths": self.results.get("paths", ["Cargo.toml"])}
        else:
            self.assertEqual(environment[runner.TOKEN_ENV], self.environment[runner.TOKEN_ENV])
            data = self.results.get(root.name, audit_document())
            return CompletedProcess(arguments, self.exit_codes.get(root.name, 0), json.dumps(data).encode(), b"")
        return CompletedProcess(arguments, 0, json.dumps(data).encode(), b"")

    def run_fixture(self, command, selection=None, clean_projects=False, **kwargs):
        options = argparse.Namespace(command=command, fixture=selection, binary=Path(sys.executable),
                                     clean_projects=clean_projects)
        with redirect_stdout(StringIO()) as output, patch.object(runner, "process", side_effect=self.fake_scan) as child:
            result = runner.execute(options, self.root, self.root, self.environment, **kwargs)
        return result, output.getvalue(), child.call_args_list

    def test_single_and_all_refresh_and_check_use_only_selected_files(self):
        code, output, calls = self.run_fixture("refresh")
        paths = self.root / "baselines"
        first = paths / "first.json"
        second = paths / "second.json"
        originals = [file.read_bytes() for file in (first, second)]
        self.assertEqual(code, 0)
        self.assertIn("2 checks, 2 planned API jobs", output)
        self.assertEqual([call.args[0][1] for call in calls], ["detect", "detect", "audit", "audit"])
        code, _, calls = self.run_fixture("check")
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 4)
        self.assertEqual([file.read_bytes() for file in (first, second)], originals)
        self.results["first"] = audit_document(dependencies=3)
        self.results["second"] = audit_document(dependencies=4)
        code, output, calls = self.run_fixture("check", "first")
        self.assertEqual(code, 1)
        self.assertIn("first audit stable changed", output)
        self.assertRegex(output, r'(?m)^\+ +"dependencies": 3,')
        self.assertEqual([call.args[0][1] for call in calls], ["detect", "audit"])
        self.assertEqual(first.read_bytes(), originals[0])
        self.run_fixture("refresh", "first")
        self.assertNotEqual(first.read_bytes(), originals[0])
        self.assertEqual(second.read_bytes(), originals[1])
        self.run_fixture("refresh")
        self.assertNotEqual(second.read_bytes(), originals[1])

    def test_list_reports_job_count_offline(self):
        code, output, calls = self.run_fixture("list")
        self.assertEqual(code, 0)
        self.assertEqual(calls, [])
        self.assertIn("2 fixtures, 2 planned API jobs.", output)

    def run_fixture_with_new_clean_baseline(self):
        suite = self.root / "clean-projects"
        suite.mkdir()
        (suite / "fixtures.json").write_bytes(self.inventory.read_bytes())
        code, _, _ = self.run_fixture("refresh", clean_projects=True)
        self.assertEqual(code, 0)

    def clean_project_baselines(self):
        known = constructed_archive_gap("known")
        self.results = {"first": constructed_clean_project_report(),
                        "second": constructed_clean_project_report(known)}
        self.exit_codes["second"] = 1
        self.run_fixture_with_new_clean_baseline()
        return known

    def test_clean_projects_fail_for_new_actionable_checks_with_or_without_known_gaps(self):
        known = self.clean_project_baselines()
        new = constructed_archive_gap("added")
        self.results["first"] = constructed_clean_project_report(new)
        self.exit_codes["first"] = 1
        self.results["second"] = constructed_clean_project_report(known, new)
        code, output, _ = self.run_fixture("check", clean_projects=True)
        self.assertEqual(code, 1)
        for project in ("first", "second"):
            self.assertIn(f"{project}. New unfinished check for pypi:added@1.0 in added-1.0-py3-none-any.whl. "
                          "The service could not read all the code shipped in this archive.", output)
        self.assertNotIn("archive_read_failed", output)
        self.assertNotIn("pypi:known", output)

    def test_clean_projects_pass_with_fewer_gaps_and_new_advisory_or_update(self):
        self.clean_project_baselines()
        first = constructed_clean_project_report()
        first["outdated"] = [{"package": "crates:one@1.0.0", "latest": "1.1.0", "files": ["Cargo.lock"]}]
        first["bundled"]["coverage"]["checked_artifacts"] = [
            {**constructed_archive_gap("unsupported"), "actionable": False, "status": "unsupported"}
        ]
        second = constructed_clean_project_report()
        second["vulnerabilities"] = [
            {"package": "crates:two@1.0.0", "advisory": "GHSA-1111-2222-3333", "files": ["Cargo.lock"]}
        ]
        self.results = {"first": first, "second": second}
        self.exit_codes["first"] = 1
        code, output, _ = self.run_fixture("check", clean_projects=True)
        self.assertEqual(code, 0)
        self.assertIn("Unfinished check cleared for pypi:known@1.0 in known-1.0-py3-none-any.whl", output)
        self.assertIn("New advisory GHSA-1111-2222-3333 for crates:two@1.0.0 in Cargo.lock", output)
        self.assertIn("No new unfinished checks", output)

    def test_clean_projects_require_scan_actionability_in_reports_and_baselines(self):
        self.clean_project_baselines()
        row = constructed_archive_gap("missing")
        del row["actionable"]
        for kind in ("checked_artifacts", "gaps"):
            document = constructed_clean_project_report()
            document["bundled"]["coverage"][kind] = [row]
            self.results["first"] = document
            with self.subTest(kind=kind), self.assertRaisesRegex(reports.BadReport, "actionable"):
                self.run_fixture("check", "first", clean_projects=True)
        path = self.root / "clean-projects/baselines/second.json"
        baseline = runner.read_object(path)
        del baseline["audit"]["stable"]["actionable_gaps"][0]["actionable"]
        path.write_text(json.dumps(baseline), encoding="utf-8")
        with patch.object(runner, "process") as child:
            with self.assertRaisesRegex(runner.UsageError, "invalid clean-project baseline"):
                self.run_fixture("check", "second", clean_projects=True)
            child.assert_not_called()

    def test_clean_projects_distinguish_vendored_paths_inside_one_archive(self):
        gap = constructed_archive_gap("wheel", "bundled_nested_scope_unresolved")
        gap["message"] = 'GHSA-1111-2222-3333 — This wheel ships one under "wheel/_vendor/one".'
        self.results["first"] = constructed_clean_project_report(gap)
        self.exit_codes["first"] = 1
        self.run_fixture_with_new_clean_baseline()
        updated = {**gap, "message": '2 advisories (CVE-2025-1111, GHSA-1111-2222-3333). '
                                     'This wheel ships one under "wheel/_vendor/one".'}
        self.results["first"] = constructed_clean_project_report(updated)
        self.assertEqual(self.run_fixture("check", "first", clean_projects=True)[0], 0)
        added = {**gap, "message": 'This wheel ships two under "wheel/_vendor/two".'}
        self.results["first"] = constructed_clean_project_report(updated, added)
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 1)
        self.assertIn('under "wheel/_vendor/two"', output)
        self.assertNotIn('under "wheel/_vendor/one"', output)

    def test_clean_projects_report_an_unexplained_archive_result_once(self):
        self.clean_project_baselines()
        archive = constructed_archive_gap("wheel")
        document = constructed_clean_project_report()
        document["incomplete"] = document["actionable_incomplete"] = True
        document["bundled"]["coverage"]["checked_artifacts"] = [{**archive, "status": "partial"}]
        self.results["first"] = document
        self.exit_codes["first"] = 1
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 1)
        self.assertIn("The service did not explain what remained unchecked.", output)
        document["bundled"]["coverage"]["gaps"] = [archive]
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 1)
        self.assertEqual(output.count("New unfinished check for"), 1)
        self.assertIn("The service could not read all the code shipped in this archive.", output)

    def test_clean_projects_do_not_let_old_gaps_hide_new_archive_results(self):
        gap = self.clean_project_baselines()
        for gaps, status in (([gap], "new_status"), ([], "partial")):
            with self.subTest(status=status):
                document = constructed_clean_project_report(*gaps)
                document["incomplete"] = document["actionable_incomplete"] = True
                document["bundled"]["coverage"]["checked_artifacts"] = [{**gap, "status": status}]
                self.results["second"] = document
                code, output, _ = self.run_fixture("check", "second", clean_projects=True)
                self.assertEqual(code, 1)
                self.assertIn("New unfinished check for pypi:known@1.0", output)

    def test_clean_projects_treat_a_gap_at_a_different_archive_digest_as_new(self):
        known = self.clean_project_baselines()
        self.results["second"] = constructed_clean_project_report({**known, "artifact_digest": "different"})
        self.assertEqual(self.run_fixture("check", "second", clean_projects=True)[0], 1)

    def test_clean_projects_fail_for_another_unresolved_advisory_for_the_same_package(self):
        document = constructed_clean_project_report()
        document["incomplete"] = document["actionable_incomplete"] = True
        issue = {"actionable": True, "check": "vulnerabilities", "reason": "The package contents were unavailable.",
                 "packages": ["pypi:fixture@1.0"], "files": ["uv.lock"], "advisories": ["CVE-2025-1111"]}
        document["issues"] = [issue]
        self.results["first"] = document
        self.exit_codes["first"] = 1
        self.run_fixture_with_new_clean_baseline()
        issue["advisories"].append("CVE-2025-2222")
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 1)
        self.assertIn("New unfinished check for CVE-2025-2222 on pypi:fixture@1.0 in uv.lock", output)
        self.assertNotIn("CVE-2025-1111", output)

    def test_clean_projects_report_an_existing_advisory_at_a_new_archive_member(self):
        group = {**constructed_archive_gap("wheel"), "component": "vendored", "component_version": "1.0",
                 "member_paths": ["wheel/_vendor/one.py"], "advisory_ids": ["CVE-2025-1111"]}
        document = constructed_clean_project_report()
        document["bundled"]["groups"] = [group]
        self.results["first"] = document
        self.exit_codes["first"] = 1
        self.run_fixture_with_new_clean_baseline()
        document["bundled"]["groups"].append({**group, "member_paths": ["wheel/_vendor/two.py"]})
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 0)
        self.assertIn("at wheel/_vendor/two.py", output)
        self.assertNotIn("at wheel/_vendor/one.py", output)

    def test_a_smaller_incomplete_check_summary_is_an_improvement(self):
        document = constructed_clean_project_report()
        document["incomplete"] = document["actionable_incomplete"] = True
        issue = {"actionable": True, "check": "vulnerabilities",
                 "reason": "the service completed 2 of 5 package checks"}
        document["issues"] = [issue]
        self.results["first"] = self.results["second"] = document
        self.exit_codes = {"first": 1, "second": 1}
        self.run_fixture_with_new_clean_baseline()
        issue["reason"] = "the service completed 3 of 5 package checks"
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 0)
        self.assertIn("The service reported fewer unfinished checks for the project.", output)
        self.assertNotIn("3 of 5", output)
        issue["reason"] = "the service completed 1 of 5 package checks"
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 1)
        self.assertIn("The service completed fewer package checks than in the baseline.", output)

    def test_clean_projects_detect_more_affected_packages_in_a_compact_issue(self):
        document = constructed_clean_project_report()
        document["incomplete"] = document["actionable_incomplete"] = True
        issue = {"actionable": True, "check": "outdated", "status": "unsupported", "package_count": 1,
                 "files": ["Cargo.lock"], "reason": "the service does not support these sources"}
        document["issues"] = [issue]
        self.results["first"] = document
        self.exit_codes["first"] = 1
        self.run_fixture_with_new_clean_baseline()
        issue["package_count"] = 2
        code, output, _ = self.run_fixture("check", "first", clean_projects=True)
        self.assertEqual(code, 1)
        self.assertIn("More packages have an unfinished check in Cargo.lock. "
                      "The service does not support these sources.\n", output)
        self.assertEqual(self.run_fixture("refresh", "first", clean_projects=True)[0], 0)
        issue["package_count"] = 1
        self.assertEqual(self.run_fixture("check", "first", clean_projects=True)[0], 0)

    def test_failed_selected_command_preserves_every_baseline(self):
        self.run_fixture("refresh")
        paths = sorted((self.root / "baselines").glob("*.json"))
        original = [file.read_bytes() for file in paths]
        self.results["first"] = audit_document(dependencies=3)
        self.results["second"] = audit_document(dependencies=0)
        with self.assertRaisesRegex(reports.Regression, "did not account"):
            self.run_fixture("refresh")
        self.assertEqual([file.read_bytes() for file in paths], original)

    def test_preflight_finishes_before_credentials_or_any_paid_work(self):
        with patch.object(runner, "acquire_token") as auth:
            self.fixtures[1]["files"]["Cargo.toml"] = "0" * 64
            self.write_inventory()
            with self.assertRaisesRegex(runner.ExecutionError, "SHA-256 mismatch"):
                self.run_fixture("refresh")
            auth.assert_not_called()
            self.fixtures[1]["files"] = self.fixtures[0]["files"]
            self.write_inventory()
            self.results["paths"] = ["different.toml"]
            with self.assertRaisesRegex(reports.Regression, "selected"):
                self.run_fixture("refresh")
            auth.assert_not_called()

    def test_each_online_command_obtains_a_current_credential_after_preflight(self):
        with patch.object(runner, "acquire_token", wraps=runner.acquire_token) as auth:
            _, _, calls = self.run_fixture("refresh")
        self.assertEqual(auth.call_count, 2)
        self.assertEqual([call.args[0][1] for call in calls], ["detect", "detect", "audit", "audit"])

    def test_invalid_selection_inventory_and_baseline_fail_closed(self):
        with self.assertRaisesRegex(runner.UsageError, "Unknown fixture"):
            self.run_fixture("refresh", "typo")
        with self.assertRaisesRegex(runner.UsageError, "Cannot read fixture data"):
            self.run_fixture("check")
        self.fixtures[1]["files"] = {"../Cargo.toml": "0" * 64}
        self.write_inventory()
        with self.assertRaisesRegex(runner.UsageError, "relative paths"):
            self.run_fixture("refresh")
        self.fixtures = []
        self.write_inventory()
        with self.assertRaisesRegex(runner.UsageError, "empty"):
            self.run_fixture("list")

    def test_license_expression_is_rejected_as_an_sbom_expectation(self):
        fixture = self.fixtures[0]
        fixture["checks"] = {
            "sbom": {"completeness": "recorded_lockfile_inventory", "witnesses": [
                {"name": "example", "paths": ["Cargo.toml"], "expression": "MIT"}
            ]}
        }
        with self.assertRaises(runner.UsageError) as failure:
            runner.validate_fixture(fixture)
        self.assertEqual(failure.exception.exit_code, 2)

    def test_remote_fetch_uses_pinned_files_rejects_redirect_and_checks_bytes(self):
        fixture = self.fixtures[0]
        fixture["project"] = {"repository": "owner/repo", "release": "v1", "commit": "a" * 40}
        del fixture["local"]
        runner.validate_fixture(fixture)
        opener = Mock()
        with patch.object(runner.urllib.request, "build_opener", return_value=opener) as build_opener:
            opener.open.return_value = BytesIO(b"test package")
            staged = self.root / "staged"
            runner.stage_inputs(fixture, staged, self.root)
            opener.open.assert_called_once_with(
                "https://raw.githubusercontent.com/owner/repo/" + "a" * 40 + "/Cargo.toml", timeout=30)
            self.assertIsInstance(build_opener.call_args.args[0], runner.NoRedirect)
            self.assertIsNone(build_opener.call_args.args[0].redirect_request(None, None, 302, "", {}, ""))
            self.assertEqual((staged / "Cargo.toml").read_bytes(), b"test package")
            opener.open.side_effect = HTTPError("", 302, "redirect", {}, None)
            with self.assertRaisesRegex(runner.ExecutionError, "HTTP 302"):
                runner.stage_inputs(fixture, self.root / "redirected", self.root)
            opener.open.side_effect = IncompleteRead(b"partial package data")
            with self.assertRaisesRegex(runner.ExecutionError, "IncompleteRead") as failure:
                runner.stage_inputs(fixture, self.root / "truncated", self.root)
            self.assertEqual(failure.exception.exit_code, 3)
            self.assertNotIn("partial package data", str(failure.exception))

    def test_remote_subdirectory_is_verified_and_preserves_the_project_root(self):
        fixture = self.fixtures[0]
        fixture["project"] = {"repository": "owner/repo", "commit": "a" * 40, "subdirectory": "test projects/example"}
        del fixture["local"]
        runner.validate_fixture(fixture)
        opener = Mock()
        opener.open.return_value = BytesIO(b"test package")
        with patch.object(runner.urllib.request, "build_opener", return_value=opener):
            staged = self.root / "staged"
            runner.stage_inputs(fixture, staged, self.root)
            opener.open.assert_called_once_with(
                "https://raw.githubusercontent.com/owner/repo/" + "a" * 40
                + "/test%20projects/example/Cargo.toml", timeout=30
            )
            self.assertEqual((staged / "Cargo.toml").read_bytes(), b"test package")
        for path in ("../escape", "/root", "a//b", "a\\b"):
            with self.subTest(path=path), self.assertRaises(runner.UsageError):
                fixture["project"]["subdirectory"] = path
                runner.validate_fixture(fixture)

    def test_echoed_token_is_withheld_before_report_or_baseline(self):
        original = self.fake_scan

        def leaking_scan(arguments, root, environment, context):
            result = original(arguments, root, environment, context)
            if context == "second audit":
                result.stderr = environment[runner.TOKEN_ENV].encode()
            return result

        self.fake_scan = leaking_scan
        with self.assertRaisesRegex(runner.ExecutionError, "Output withheld") as failure:
            self.run_fixture("refresh")
        self.assertNotIn(self.environment[runner.TOKEN_ENV], str(failure.exception))
        self.assertFalse((self.root / "baselines").exists())

    def test_missing_credential_fails_closed_in_ci_and_bad_reports_fail(self):
        with self.assertRaisesRegex(runner.ExecutionError, "secret"):
            runner.acquire_token({"CI": "true"}, self.root)
        with self.assertRaisesRegex(runner.ExecutionError, "empty"):
            runner.acquire_token({runner.TOKEN_ENV: ""}, self.root)
        with patch.object(runner, "process") as child:
            with self.assertRaisesRegex(runner.ExecutionError, "matching"):
                runner.acquire_token({"GITHITS_API_URL": "https://example.com"}, self.root)
            child.assert_not_called()
        for code, output in [(3, b"{}"), (0, b"malformed"), (0, b"[]")]:
            with self.subTest(code=code, output=output):
                with patch.object(runner, "process", return_value=CompletedProcess([], code, output, b"")):
                    with self.assertRaises(runner.ExecutionError):
                        runner.scan_json(Path(sys.executable), [], self.root, {}, "fixture audit", (0, 1))


if __name__ == "__main__":
    unittest.main()
