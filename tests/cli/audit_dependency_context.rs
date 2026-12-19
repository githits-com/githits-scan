//! The CLI projects source-local copies and request paths on live results and replay.
use super::*;
use serde_json::{Value, json};

const BUN: &str = "bun.lock";
const NPM: &str = "package-lock.json";
const NODE_COUNT: usize = 7;

fn coordinate(name: &str, version: &str) -> Value {
    json!({"registry":"npm","name":name,"version":version})
}

fn node(file: &str, name: &str, version: &str, root: bool) -> Value {
    json!({
        "path": file, "name": name, "version": version,
        "kind": if root { "manifest" } else { "locked_package" },
        "coordinate": if root { Value::Null } else { coordinate(name, version) },
        "project_root": root, "dependency_coverage":{"state":"complete","reasons":[]}
    })
}

fn relation(nodes: &[Value], from: usize, to: usize, kind: &str) -> Value {
    let node = &nodes[from];
    let root = node["project_root"] == true;
    let (path, role, basis) = if root {
        (json!("package.json"), "project", "manifest")
    } else {
        (node["path"].clone(), "third_party", "lockfile")
    };
    json!({
        "from_ref": from, "to_ref": to, "path": node["path"], "kind":"dependency",
        "basis":"lockfile","disposition":"standard_dependency",
        "requests":[{"owner":{"name":node["name"],"version":node["version"]},
            "owner_role":role,"path":path,"kind":kind,
            "requested_requirement":format!("^{}", nodes[to]["version"].as_str().expect("version")),
            "requirement_status":"recorded","basis":basis}]
    })
}

fn report() -> Value {
    let mut document = clean();
    let template = fixture()["findings"]["vulnerabilities"][0].clone();
    let findings = [
        ("vite", "5.4.0", "GHSA-1111-2222-3333", vec![BUN, NPM]),
        ("flatted", "3.3.1", "GHSA-4444-5555-6666", vec![BUN, NPM]),
        (
            "runtime-leaf",
            "1.0.0",
            "GHSA-7777-8888-9999",
            vec![BUN, NPM],
        ),
        (
            "example:inventory-only",
            "1.0.0",
            "GHSA-aaaa-bbbb-cccc",
            vec!["gradle.lockfile"],
        ),
    ];
    document["summary"]["dependencies"] = json!(7);
    document["summary"]["vulnerabilities"] = json!(findings.len());
    document["summary"]["incomplete_sources"] = json!(1);
    for facet in ["vulnerabilities", "outdated"] {
        document["coverage"][facet]["candidates_count"] = json!(7);
        document["coverage"][facet]["checked_count"] = json!(7);
    }
    for facet in [
        "deprecation",
        "withdrawal",
        "registry_archival",
        "repository_archival",
    ] {
        document["lifecycle"]["coverage"][facet]["candidates_count"] = json!(7);
        document["lifecycle"]["coverage"][facet]["checked_count"] = json!(7);
    }
    document["findings"]["vulnerabilities"] = Value::Array(
        findings
            .into_iter()
            .map(|(name, version, advisory, files)| {
                let mut f = template.clone();
                f["coordinate"] = coordinate(name, version);
                if files == ["gradle.lockfile"] {
                    f["coordinate"]["registry"] = json!("maven");
                }
                f["advisory_id"] = json!(advisory);
                f["paths"] = json!(files);
                f
            })
            .collect(),
    );
    document["unknowns"]["sources"] = json!([{
        "path":"gradle.lockfile","reasons":["untargeted_requirement"]
    }]);
    let mut nodes = Vec::new();
    let mut relations = Vec::new();
    for file in [BUN, NPM] {
        let start = nodes.len();
        nodes.extend([
            node(file, "web", "1.0.0", true),
            node(file, "vite", "5.4.0", false),
            node(file, "flat-cache", "4.0.1", false),
            node(file, "flatted", "3.3.1", false),
            node(file, "runtime-a", "2.0.0", false),
            node(file, "runtime-b", "3.0.0", false),
            node(file, "runtime-leaf", "1.0.0", false),
        ]);
        for (from, to, kind) in [
            (0, 1, "DEVELOPMENT"),
            (0, 2, "DEVELOPMENT"),
            (2, 3, "RUNTIME"),
            (0, 4, "OPTIONAL_PEER"),
            (0, 5, "RUNTIME"),
            (4, 6, "RUNTIME"),
            (5, 6, "RUNTIME"),
        ] {
            relations.push(relation(&nodes, start + from, start + to, kind));
        }
    }
    document["remediation"] = json!({
        "status":"limited","recommendations":[],
        "trace":{"status":"retained","occurrences":nodes,"relations":relations},
        "limits":{"reasons":["candidate_limit"],"omitted_recommendations":0,"omitted_occurrences":0,"omitted_relations":0}
    });
    document
}

fn repo() -> tempfile::TempDir {
    repository(&[
        (
            "package.json",
            include_str!("../fixtures/audit/dependency-context/package.json"),
        ),
        (
            BUN,
            include_str!("../fixtures/audit/dependency-context/bun.lock"),
        ),
        (
            NPM,
            include_str!("../fixtures/audit/dependency-context/package-lock.json"),
        ),
        (
            "gradle.lockfile",
            "example:inventory-only:1.0.0=compileClasspath\n",
        ),
    ])
}

fn json_view(result: &Output) -> Value {
    assert_eq!(result.status.code(), Some(1), "{}", stderr(result));
    serde_json::from_slice(&result.stdout).expect("audit JSON")
}

fn copies<'a>(view: &'a Value, package: &str) -> &'a [Value] {
    view["dependency_copies"][package]
        .as_array()
        .expect("copies")
}

#[test]
fn audit_dependency_context_mirrors_bun_and_npm_copies_and_replays() {
    let root = repo();
    let archive = root.path().join("archive.json");
    let s = server(&serde_json::to_vec(&report()).expect("fixture"));
    let view = json_view(&run(
        root.path(),
        Some(&s.origin()),
        &[
            "--json",
            "--save-analysis",
            archive.to_str().expect("archive path"),
        ],
    ));
    assert_eq!(view["schema_version"], 3);
    let requests = s.requests();
    assert_eq!(requests.len(), 3);
    for name in [BUN, NPM] {
        assert!(String::from_utf8_lossy(&requests[0]).contains(&format!("filename=\"{name}\"")));
    }
    for (i, file) in [BUN, NPM].into_iter().enumerate() {
        let vite = &copies(&view, "npm:vite@5.4.0")[i];
        assert_eq!(vite["file"], file);
        assert_eq!(vite["relationship"], "direct");
        assert_eq!(vite["scope"], "development");
        assert_eq!(
            vite["projects"],
            json!([{"name":"web","version":"1.0.0","file":"package.json"}])
        );
        assert_eq!(
            vite["requested_by"][0],
            json!({"name":"web","version":"1.0.0","requirement":"^5.4.0","kind":"development","file":"package.json","role":"project"})
        );
        let flatted = &copies(&view, "npm:flatted@3.3.1")[i];
        assert_eq!(
            flatted,
            &json!({
                "file":file, "occurrence":1, "projects":vite["projects"], "relationship":"transitive",
                "scope":"development",
                "requested_by":[{"name":"flat-cache","version":"4.0.1","requirement":"^3.3.1","kind":"runtime","role":"third_party"}],
                "shortest_path":[{"name":"web","version":"1.0.0"},{"name":"flat-cache","version":"4.0.1"},{"name":"flatted","version":"3.3.1"}]
            })
        );
        let leaf = &copies(&view, "npm:runtime-leaf@1.0.0")[i];
        assert_eq!(leaf["relationship"], "transitive");
        assert_eq!(leaf["scope"], "production");
        assert_eq!(leaf["scope_qualifiers"], json!(["optional", "peer"]));
        let parents = leaf["requested_by"].as_array().expect("parents");
        assert_eq!(parents.len(), 2);
        assert_eq!(parents[0]["name"], "runtime-a");
        assert_eq!(parents[1]["name"], "runtime-b");
    }
    let inventory = &copies(&view, "maven:example:inventory-only@1.0.0")[0];
    assert_eq!(inventory["file"], "gradle.lockfile");
    assert_eq!(inventory["occurrence"], Value::Null);
    assert_eq!(inventory["relationship"], "undetermined");
    assert_eq!(inventory["scope"], "undetermined");
    assert_eq!(
        inventory["limitations"],
        json!([{
            "reason":"occurrence_unavailable","service_reasons":["untargeted_requirement"]
        }])
    );
    let mut replayed = json_view(&offline(&archive, &["--json"]));
    replayed.as_object_mut().expect("report").remove("analysis");
    assert_eq!(replayed, view);
    let human = offline(&archive, &["--no-color"]);
    assert_eq!(human.status.code(), Some(1));
    let human = stdout(&human);
    assert!(human.contains("flatted@3.3.1"), "{human}");
    for field in [
        "dependency_copies",
        "scope_qualifiers",
        "occurrence_unavailable",
        "untargeted_requirement",
    ] {
        assert!(!human.contains(field), "{field}: {human}");
    }
}

#[test]
fn audit_dependency_context_groups_advisories_without_repeating_copies() {
    let root = repo();
    let mut data = report();
    let findings = data["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("findings");
    let flatted = &mut findings[1];
    flatted["paths"] = json!([BUN]);
    let mut both_sources = flatted.clone();
    both_sources["advisory_id"] = json!("GHSA-shared-paths");
    both_sources["paths"] = json!([BUN, NPM]);
    let mut no_source = flatted.clone();
    no_source["advisory_id"] = json!("GHSA-no-paths");
    no_source["paths"] = json!([]);
    findings.extend([both_sources, no_source]);
    data["summary"]["vulnerabilities"] = json!(findings.len());

    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let findings = view["vulnerabilities"].as_array().expect("findings");
    assert!(
        findings
            .iter()
            .all(|finding| finding.get("copies").is_none())
    );
    assert_eq!(findings[1]["files"], json!([BUN]));
    assert_eq!(findings[4]["files"], json!([BUN, NPM]));
    assert_eq!(findings[5]["files"], json!([]));
    let rows = copies(&view, "npm:flatted@3.3.1");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["file"], BUN);
    assert_eq!(rows[1]["file"], NPM);
    assert_eq!(rows[2]["file"], Value::Null);
    assert_eq!(
        rows[2]["limitations"],
        json!([{"reason":"source_unavailable"}])
    );
}

#[test]
fn audit_dependency_context_keeps_distinct_coordinates_with_the_same_package_label() {
    let root = repo();
    let mut data = report();
    let first = json!({"registry":"maven","name":"example:demo","version":"1"});
    let second = json!({"registry":"maven:example","name":"demo","version":"1"});
    let findings = data["findings"]["vulnerabilities"]
        .as_array_mut()
        .expect("findings");
    findings[0]["coordinate"] = first.clone();
    findings[0]["paths"] = json!([BUN]);
    findings[1]["coordinate"] = second.clone();
    findings[1]["paths"] = json!([BUN, NPM]);
    let nodes = data["remediation"]["trace"]["occurrences"]
        .as_array_mut()
        .expect("occurrences");
    nodes[1]["coordinate"] = first.clone();
    nodes[3]["coordinate"] = second.clone();
    nodes[NODE_COUNT + 3]["coordinate"] = second.clone();

    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let label = "maven:example:demo@1";
    let rows = copies(&view, label);
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .any(|row| row["coordinate"] == first && row["file"] == BUN)
    );
    assert!(
        rows.iter()
            .any(|row| row["coordinate"] == second && row["file"] == BUN)
    );
    assert!(
        rows.iter()
            .any(|row| row["coordinate"] == second && row["file"] == NPM)
    );
    for (i, coordinate) in [first, second].into_iter().enumerate() {
        assert_eq!(view["vulnerabilities"][i]["package"], label);
        assert_eq!(view["vulnerabilities"][i]["coordinate"], coordinate);
    }
    assert!(view["vulnerabilities"][2].get("coordinate").is_none());
}

#[test]
fn audit_dependency_context_qualifies_partial_and_duplicate_copies() {
    let root = repo();
    let mut data = report();
    let trace = &mut data["remediation"]["trace"];
    let nodes = trace["occurrences"].as_array_mut().expect("occurrences");
    nodes[2]["dependency_coverage"] =
        json!({"state":"incomplete","reasons":["dev_dependency_unresolved"]});
    nodes[NODE_COUNT + 4]["dependency_coverage"] =
        json!({"state":"incomplete","reasons":["untargeted_requirement"]});
    let runtime_copy = nodes.len();
    nodes.push(node(BUN, "flatted", "3.3.1", false));
    let workspace = nodes.len();
    nodes.push(node(BUN, "worker", "2.0.0", true));
    let duplicate = relation(nodes, 4, runtime_copy, "RUNTIME");
    let mut workspace_request = relation(nodes, workspace, 6, "DEVELOPMENT");
    workspace_request["requests"][0]["path"] = json!("worker/package.json");
    let edges = trace["relations"].as_array_mut().expect("relations");
    edges.extend([duplicate, workspace_request]);
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let flatted = copies(&view, "npm:flatted@3.3.1");
    assert_eq!(flatted.len(), 3);
    assert_eq!(flatted[0]["scope"], "development");
    assert_eq!(flatted[1]["file"], BUN);
    assert_eq!(flatted[1]["occurrence"], 2);
    assert_eq!(flatted[1]["scope"], "production");
    assert_eq!(flatted[2]["file"], NPM);
    assert_eq!(flatted[2]["scope"], "undetermined");
    assert_eq!(flatted[2]["relationship"], "transitive");
    assert_eq!(
        flatted[2]["limitations"],
        json!([{
            "reason":"dependency_coverage_incomplete","service_reasons":["untargeted_requirement"]
        }])
    );
    let mixed = &copies(&view, "npm:runtime-leaf@1.0.0")[0];
    assert_eq!(mixed["scope"], "production");
    assert_eq!(mixed["relationship"], "direct");
    assert_eq!(
        mixed["projects"][1],
        json!({"name":"worker","version":"2.0.0","file":"worker/package.json"})
    );
    assert_eq!(mixed["shortest_path"][0]["name"], "worker");
}

#[test]
fn audit_dependency_context_reports_when_trace_is_not_available() {
    let root = repo();
    let mut data = report();
    data["remediation"]["trace"] = json!({"status":"not_retained","occurrences":[],"relations":[]});
    data["remediation"]["limits"]["omitted_occurrences"] = json!(14);
    data["remediation"]["limits"]["reasons"] = json!(["report_size_limit"]);
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    for (copy, file) in copies(&view, "npm:vite@5.4.0").iter().zip([BUN, NPM]) {
        assert_eq!(
            copy,
            &json!({
                "file":file,"occurrence":null,"projects":[],"relationship":"undetermined",
                "scope":"undetermined","requested_by":[],"shortest_path":null,
                "limitations":[{"reason":"trace_unavailable","service_reasons":["report_size_limit"]}]
            })
        );
    }
}

#[test]
fn audit_dependency_context_preserves_the_reason_trace_was_not_assessed() {
    let root = repo();
    let mut data = report();
    data["remediation"]["status"] = json!("not_assessed");
    data["remediation"]["trace"] = json!({"status":"not_retained","occurrences":[],"relations":[]});
    data["remediation"]["limits"]["reasons"] = json!(["remediation_deadline"]);
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let copy = &copies(&view, "npm:flatted@3.3.1")[0];
    assert_eq!(copy["scope"], "undetermined");
    assert_eq!(copy["relationship"], "undetermined");
    assert_eq!(
        copy["limitations"],
        json!([{
            "reason":"trace_unavailable","service_reasons":["remediation_deadline"]
        }])
    );
}

#[test]
fn audit_dependency_context_preserves_go_indirect_requirements_without_proving_directness() {
    const FILE: &str = "go.mod";
    let root = repository(&[(FILE, "module example.com/app\n\ngo 1.24\n")]);
    let mut data = report();
    let mut finding = data["findings"]["vulnerabilities"][0].clone();
    finding["coordinate"] = json!({"registry":"go","name":"example.com/leaf","version":"v1.0.0"});
    finding["paths"] = json!([FILE]);
    data["findings"]["vulnerabilities"] = json!([finding]);
    data["summary"]["vulnerabilities"] = json!(1);
    data["summary"]["incomplete_sources"] = json!(0);
    data["unknowns"]["sources"] = json!([]);
    let mut nodes = [
        node(FILE, "example.com/app", "v1.0.0", true),
        node(FILE, "example.com/middle", "v1.0.0", false),
        node(FILE, "example.com/leaf", "v1.0.0", false),
    ];
    for i in [1, 2] {
        nodes[i]["coordinate"]["registry"] = json!("go");
    }
    let mut direct = relation(&nodes, 0, 1, "go_module");
    direct["requests"][0]["path"] = json!(FILE);
    let mut nested = relation(&nodes, 1, 2, "go_module");
    nested["requests"][0]["requested_requirement"] = json!("v0.9.0");
    let mut indirect = relation(&nodes, 0, 2, "go_module");
    indirect["disposition"] = json!("indirect_root_seed");
    indirect["requests"][0]["path"] = json!(FILE);
    indirect["requests"][0]["requested_requirement"] = json!("v1.0.0");
    data["remediation"]["trace"] =
        json!({"status":"retained","occurrences":nodes,"relations":[direct,nested,indirect]});
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let copy = &copies(&view, "go:example.com/leaf@v1.0.0")[0];
    assert_eq!(copy["relationship"], "transitive");
    assert_eq!(copy["scope"], "undetermined");
    assert_eq!(
        copy["limitations"],
        json!([{
            "reason":"root_request_kind_unclassified"
        }])
    );
    let requests = copy["requested_by"].as_array().expect("requests");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["requirement"], "v0.9.0");
    assert_eq!(
        requests[1],
        json!({
            "name":"example.com/app","version":"v1.0.0","requirement":"v1.0.0",
            "kind":"go_module","role":"project"
        })
    );
    assert_eq!(copy["shortest_path"][1]["name"], "example.com/middle");
}

#[test]
fn audit_dependency_context_retains_partial_occurrences_and_all_observed_requests() {
    let root = repo();
    let mut data = report();
    data["remediation"]["limits"]["omitted_relations"] = json!(1);
    data["remediation"]["limits"]["reasons"] = json!(["report_size_limit"]);
    let trace = &mut data["remediation"]["trace"];
    let mut unexported = trace["relations"][2].clone();
    unexported["from_ref"] = Value::Null;
    unexported["disposition"] = json!("unexported_endpoint");
    unexported["requests"][0]["owner"]["name"] = json!("another-parent");
    trace["relations"]
        .as_array_mut()
        .expect("relations")
        .push(unexported);
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let [bun, npm] =
        <&[Value; 2]>::try_from(copies(&view, "npm:flatted@3.3.1")).expect("both copies");
    for (copy, file) in [(bun, BUN), (npm, NPM)] {
        assert_eq!(copy["file"], file);
        assert_eq!(copy["occurrence"], 1);
        assert_eq!(copy["scope"], "undetermined");
        assert_eq!(copy["relationship"], "undetermined");
        assert_eq!(copy["requested_by"][0]["name"], "flat-cache");
        assert!(
            copy["limitations"]
                .as_array()
                .expect("limits")
                .contains(&json!({
                    "reason":"trace_incomplete","service_reasons":["report_size_limit"]
                }))
        );
    }
    assert_eq!(bun["requested_by"][1]["name"], "another-parent");
    assert!(
        bun["limitations"]
            .as_array()
            .expect("limits")
            .contains(&json!({
                "reason":"relation_endpoint_unavailable"
            }))
    );
}

#[test]
fn audit_dependency_context_qualifies_an_attribution_gap_shared_by_a_dev_node() {
    let root = repo();
    let mut data = report();
    data["unknowns"]["sources"] = json!([{"path":BUN,"reasons":["untargeted_requirement"]}]);
    data["remediation"]["trace"]["occurrences"][2]["dependency_coverage"] =
        json!({"state":"incomplete","reasons":["untargeted_requirement"]});
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let [bun, npm] =
        <&[Value; 2]>::try_from(copies(&view, "npm:flatted@3.3.1")).expect("both copies");
    assert_eq!(bun["scope"], "undetermined");
    assert_eq!(bun["requested_by"][0]["name"], "flat-cache");
    assert_eq!(
        bun["limitations"],
        json!([{
            "reason":"dependency_coverage_incomplete","service_reasons":["untargeted_requirement"]
        }])
    );
    assert_eq!(npm["scope"], "development");
}

#[test]
fn audit_dependency_context_qualifies_coverage_without_a_service_reason() {
    let root = repo();
    let mut data = report();
    data["unknowns"]["sources"] = json!([{"path":BUN,"reasons":[]}]);
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let bun = &copies(&view, "npm:flatted@3.3.1")[0];
    assert_eq!(bun["scope"], "undetermined");
    assert_eq!(
        bun["limitations"],
        json!([{
            "reason":"dependency_coverage_incomplete"
        }])
    );
}

#[test]
fn audit_dependency_context_reports_invalid_relation_references_and_sources() {
    let root = repo();
    for (to, reason) in [
        (99, "relation_refs_unverified"),
        (NODE_COUNT + 1, "relation_source_unverified"),
    ] {
        let mut data = report();
        data["remediation"]["trace"]["relations"][2]["to_ref"] = json!(to);
        let s = server(&serde_json::to_vec(&data).expect("fixture"));
        let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
        let copy = &copies(&view, "npm:flatted@3.3.1")[0];
        assert_eq!(copy["file"], BUN);
        assert_eq!(copy["occurrence"], 1);
        assert_eq!(copy["scope"], "undetermined");
        assert_eq!(copy["relationship"], "undetermined");
        assert_eq!(copy["requested_by"], json!([]));
        assert_eq!(copy["shortest_path"], Value::Null);
        assert_eq!(
            copy["limitations"],
            json!([
                {"reason":reason},
                {"reason":"project_path_unavailable"}
            ])
        );
    }
}

#[test]
fn audit_dependency_context_reports_missing_finding_paths_and_request_details() {
    let root = repo();
    let mut data = report();
    data["findings"]["vulnerabilities"][0]["paths"] = json!([]);
    data["remediation"]["trace"]["relations"][2]["requests"] = json!([]);
    let s = server(&serde_json::to_vec(&data).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let missing = &copies(&view, "npm:vite@5.4.0")[0];
    assert_eq!(
        missing,
        &json!({
            "file":null,"occurrence":null,"projects":[],"relationship":"undetermined",
            "scope":"undetermined","requested_by":[],"shortest_path":null,
            "limitations":[{"reason":"source_unavailable"}]
        })
    );
    let copy = &copies(&view, "npm:flatted@3.3.1")[0];
    assert_eq!(copy["scope"], "development");
    assert_eq!(copy["relationship"], "transitive");
    assert_eq!(copy["requested_by"], json!([]));
    assert_eq!(copy["shortest_path"][1]["name"], "flat-cache");
    assert_eq!(
        copy["limitations"],
        json!([{
            "reason":"request_details_unavailable"
        }])
    );
}

fn python_report() -> Value {
    let python = "uv.lock";
    let mut data = report();
    let mut finding = data["findings"]["vulnerabilities"][1].clone();
    finding["coordinate"]["registry"] = json!("pypi");
    finding["paths"] = json!([python]);
    let mut parent = finding.clone();
    parent["coordinate"]["name"] = json!("flat-cache");
    parent["coordinate"]["version"] = json!("4.0.1");
    data["findings"]["vulnerabilities"] = json!([finding, parent]);
    data["summary"]["vulnerabilities"] = json!(2);
    data["summary"]["incomplete_sources"] = json!(0);
    data["unknowns"]["sources"] = json!([]);
    let mut nodes = [
        node(python, "web", "1.0.0", true),
        node(python, "flat-cache", "4.0.1", false),
        node(python, "flatted", "3.3.1", false),
        node(python, "worker", "2.0.0", true),
    ];
    for i in [1, 2] {
        nodes[i]["coordinate"]["registry"] = json!("pypi");
    }
    let mut runtime = relation(&nodes, 0, 1, "RUNTIME");
    runtime["context"] = json!({"python_contexts":["first-context"]});
    runtime["requests"][0]["path"] = json!("pyproject.toml");
    let mut dev = relation(&nodes, 3, 1, "DEVELOPMENT");
    dev["context"] = json!({"python_contexts":["second-context"]});
    dev["requests"][0]["path"] = json!("worker/pyproject.toml");
    dev["requests"].as_array_mut().expect("requests").push(json!({
        "owner":{"name":"worker","version":"2.0.0"},"owner_role":"project","path":"constraints.txt",
        "kind":"DEVELOPMENT","requested_requirement":"==4.0.1","requirement_status":"recorded",
        "basis":"manifest","context":{"request":{"section":"pip.constraints"}}
    }));
    let mut nested = relation(&nodes, 1, 2, "RUNTIME");
    nested["context"] = json!({"python_contexts":["second-context"]});
    data["remediation"]["trace"] =
        json!({"status":"retained","occurrences":nodes,"relations":[runtime,dev,nested]});
    data
}

#[test]
fn audit_dependency_context_replays_python_paths_without_joining_incompatible_contexts() {
    let root = repository(&[
        ("uv.lock", "version = 1"),
        ("pyproject.toml", "[project]\nname='web'"),
    ]);
    let archive = root.path().join("archive.json");
    let s = server(&serde_json::to_vec(&python_report()).expect("fixture"));
    let view = json_view(&run(
        root.path(),
        Some(&s.origin()),
        &["--json", "--save-analysis", archive.to_str().expect("path")],
    ));
    let copy = &copies(&view, "pypi:flatted@3.3.1")[0];
    assert_eq!(copy["scope"], "development");
    assert_eq!(copy["relationship"], "transitive");
    assert_eq!(
        copy["projects"],
        json!([{"name":"worker","version":"2.0.0","file":"worker/pyproject.toml"}])
    );
    assert_eq!(copy["shortest_path"][0]["name"], "worker");
    let parent = &copies(&view, "pypi:flat-cache@4.0.1")[0];
    assert_eq!(parent["scope"], "production");
    let requests = parent["requested_by"]
        .as_array()
        .expect("direct requesters");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1]["file"], "worker/pyproject.toml");
    let replayed = json_view(&offline(&archive, &["--json"]));
    assert_eq!(copies(&replayed, "pypi:flatted@3.3.1")[0], *copy);

    let mut legacy: Value =
        serde_json::from_slice(&fs::read(&archive).expect("archive")).expect("JSON");
    let edges = legacy["producer_report"]["remediation"]["trace"]["relations"]
        .as_array_mut()
        .expect("relations");
    for edge in edges {
        edge.as_object_mut().expect("relation").remove("context");
    }
    fs::write(&archive, serde_json::to_vec(&legacy).expect("legacy JSON")).expect("legacy archive");
    let replayed = json_view(&offline(&archive, &["--json"]));
    let copy = &copies(&replayed, "pypi:flatted@3.3.1")[0];
    assert_eq!(copy["scope"], "undetermined");
    assert_eq!(copy["relationship"], "undetermined");
    assert_eq!(copy["shortest_path"], Value::Null);
    assert_eq!(copy["requested_by"][0]["name"], "flat-cache");
    assert!(
        copy["limitations"]
            .as_array()
            .expect("limits")
            .contains(&json!({
                "reason":"request_context_unavailable"
            }))
    );
}

#[test]
fn audit_dependency_context_composes_plain_python_relations_with_retained_context() {
    let root = repository(&[
        ("uv.lock", "version = 1"),
        ("pyproject.toml", "[project]\nname='web'"),
    ]);
    let mut input = python_report();
    let edges = input["remediation"]["trace"]["relations"]
        .as_array_mut()
        .expect("relations");
    for edge in edges {
        edge["context"] = json!({});
    }
    let s = server(&serde_json::to_vec(&input).expect("fixture"));
    let view = json_view(&run(root.path(), Some(&s.origin()), &["--json"]));
    let copy = &copies(&view, "pypi:flatted@3.3.1")[0];
    assert_eq!(copy["scope"], "production");
    assert_eq!(copy["relationship"], "transitive");
    assert_eq!(copy["projects"].as_array().expect("projects").len(), 2);
    assert_eq!(copy["shortest_path"][1]["name"], "flat-cache");
    assert!(copy.get("limitations").is_none());
}
