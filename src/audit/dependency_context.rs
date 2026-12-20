//! Project paths and immediate requests proved by the audit's source-local trace.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use serde::{Serialize, Serializer};

use crate::api::audit::{
    remediation::{Remediation, Trace},
    report::Data,
    trace::{Occurrence, Relation, Request, relation_issue},
    wire::Coordinate,
};

/// Copy rows indexed by the package label used in the audit report.
pub(crate) struct Projection {
    /// Copy rows for each displayed vulnerable package.
    pub rows: BTreeMap<String, Vec<Copy>>,
    /// Labels that need an exact coordinate to distinguish their findings and copies.
    pub ambiguous_labels: BTreeSet<String>,
}

/// A vulnerable dependency occurrence with its recorded project and requester evidence.
#[derive(Serialize)]
pub(crate) struct Copy {
    #[serde(skip_serializing_if = "Option::is_none")]
    coordinate: Option<Coordinate>,
    file: Option<String>,
    occurrence: Option<usize>,
    #[serde(serialize_with = "serialize_projects")]
    projects: Vec<Rc<Project>>,
    relationship: Relationship,
    scope: Scope,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scope_qualifiers: Vec<&'static str>,
    requested_by: Vec<Requester>,
    shortest_path: Option<ShortestPath>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    limitations: Vec<Limitation>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Relationship {
    Direct,
    Transitive,
    Undetermined,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Production,
    Development,
    Undetermined,
}

#[derive(Serialize)]
struct Project {
    #[serde(flatten)]
    package: Package,
    file: Option<String>,
}

#[derive(Serialize)]
struct Package {
    name: String,
    version: Option<String>,
}

impl From<&Occurrence> for Package {
    fn from(node: &Occurrence) -> Self {
        Self {
            name: node.name.clone(),
            version: node.version.clone(),
        }
    }
}

#[derive(Serialize)]
struct Requester {
    #[serde(flatten)]
    package: Package,
    requirement: Option<String>,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    role: String,
}

impl Requester {
    fn new(request: &Request, copy_file: &str) -> Self {
        Self {
            package: Package {
                name: request.owner.name.clone(),
                version: request.owner.version.clone(),
            },
            requirement: request.requested_requirement.clone(),
            kind: request.kind.to_ascii_lowercase(),
            file: (request.path != copy_file).then(|| request.path.clone()),
            role: request.owner_role.clone(),
        }
    }
}

#[derive(Serialize)]
struct Limitation {
    reason: &'static str,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    service_reasons: BTreeSet<String>,
}

fn serialize_projects<S: Serializer>(projects: &[Rc<Project>], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(projects.iter().map(Rc::as_ref))
}

type SourceCopies<'a> = BTreeMap<&'a str, BTreeMap<&'a Coordinate, Vec<Copy>>>;

/// Project context grouped by the package labels used in vulnerability findings.
pub(crate) fn for_findings(data: &Data) -> Projection {
    let mut sources = BTreeMap::<&str, Source<'_>>::new();
    for (coordinate, file) in data.findings.vulnerabilities.iter().flat_map(|finding| {
        finding
            .paths
            .iter()
            .map(|file| (&finding.coordinate, file.as_str()))
    }) {
        sources
            .entry(file)
            .or_default()
            .targets
            .entry(coordinate)
            .or_default();
    }
    for gap in &data.unknowns.sources {
        if let Some(source) = sources.get_mut(gap.path.as_str()) {
            source
                .file_gap
                .get_or_insert_with(BTreeSet::new)
                .extend(gap.reasons.iter().cloned());
        }
    }
    for gap in data
        .unknowns
        .resolution
        .iter()
        .filter(|gap| gap.name.is_none())
    {
        if let Some(source) = sources.get_mut(gap.path.as_str()) {
            source
                .file_gap
                .get_or_insert_with(BTreeSet::new)
                .insert(gap.reason.clone());
        }
    }
    let mut copies = BTreeMap::<&Coordinate, Vec<Copy>>::new();
    for (coordinate, rows) in collect(sources, data.remediation.as_ref())
        .into_values()
        .flatten()
    {
        copies.entry(coordinate).or_default().extend(rows);
    }
    let unlocated: BTreeSet<_> = data
        .findings
        .vulnerabilities
        .iter()
        .filter(|finding| finding.paths.is_empty())
        .map(|finding| &finding.coordinate)
        .collect();
    for coordinate in unlocated {
        copies.entry(coordinate).or_default().push(unavailable(
            None,
            "source_unavailable",
            BTreeSet::new(),
        ));
    }
    by_label(copies)
}

fn by_label(copies: BTreeMap<&Coordinate, Vec<Copy>>) -> Projection {
    let mut seen = BTreeSet::new();
    let ambiguous_labels: BTreeSet<_> = copies
        .keys()
        .map(ToString::to_string)
        .filter(|label| !seen.insert(label.clone()))
        .collect();
    let mut rows = BTreeMap::<String, Vec<Copy>>::new();
    for (coordinate, copy_rows) in copies {
        let label = coordinate.to_string();
        let exact = ambiguous_labels.contains(&label).then_some(coordinate);
        rows.entry(label)
            .or_default()
            .extend(copy_rows.into_iter().map(|mut row| {
                row.coordinate = exact.cloned();
                row
            }));
    }
    Projection {
        rows,
        ambiguous_labels,
    }
}

fn collect<'a>(
    mut sources: BTreeMap<&'a str, Source<'a>>,
    remediation: Option<&'a Remediation>,
) -> SourceCopies<'a> {
    if sources.is_empty() {
        return BTreeMap::new();
    }
    let limited_trace = remediation.filter(|r| {
        r.trace.status != "retained"
            || r.limits.omitted_occurrences != 0
            || r.limits.omitted_relations != 0
    });
    for source in sources.values_mut() {
        source.trace_omissions = limited_trace.map(|r| r.limits.reasons.iter().cloned().collect());
    }
    if let Some(report) = remediation.filter(|r| r.trace.status == "retained") {
        index(&mut sources, &report.trace);
        let packages: Rc<[_]> = report.trace.occurrences.iter().map(Package::from).collect();
        return sources
            .into_iter()
            .map(|(file, source)| (file, source.copies(file, &report.trace, &packages)))
            .collect();
    }
    sources
        .into_iter()
        .map(|(file, source)| {
            let reasons = source.reasons();
            let copies = source.targets.into_keys().map(|coordinate| {
                let copy = unavailable(Some(file), "trace_unavailable", reasons.clone());
                (coordinate, vec![copy])
            });
            (file, copies.collect())
        })
        .collect()
}

fn unavailable(
    file: Option<&str>,
    reason: &'static str,
    service_reasons: BTreeSet<String>,
) -> Copy {
    Copy {
        coordinate: None,
        file: file.map(str::to_owned),
        occurrence: None,
        projects: Vec::new(),
        relationship: Relationship::Undetermined,
        scope: Scope::Undetermined,
        scope_qualifiers: Vec::new(),
        requested_by: Vec::new(),
        shortest_path: None,
        limitations: vec![Limitation {
            reason,
            service_reasons,
        }],
    }
}

// Plain and context-qualified arrivals are distinct states. A shared package
// occurrence cannot join edges belonging to different Python contexts.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct State<'a> {
    node: usize,
    context: Option<&'a str>,
}

#[derive(Default)]
struct Source<'a> {
    roots: BTreeSet<usize>,
    targets: BTreeMap<&'a Coordinate, Vec<usize>>,
    forward: BTreeMap<State<'a>, Vec<Step<'a>>>,
    incoming: BTreeMap<usize, Vec<&'a Relation>>,
    file_gap: Option<BTreeSet<String>>,
    node_reasons: BTreeSet<String>,
    incomplete: BTreeSet<usize>,
    python: bool,
    missing_context: bool,
    invalid_relation: Option<&'static str>,
    trace_omissions: Option<BTreeSet<String>>,
}

struct Step<'a> {
    to: State<'a>,
    requests: &'a [Request],
}

fn index<'a>(sources: &mut BTreeMap<&str, Source<'a>>, trace: &'a Trace) {
    for (i, node) in trace.occurrences.iter().enumerate() {
        let Some(source) = sources.get_mut(node.path.as_str()) else {
            continue;
        };
        source.index_node(i, node);
    }
    for relation in &trace.relations {
        index_relation(sources, trace, relation);
    }
}

fn index_relation<'a>(
    sources: &mut BTreeMap<&str, Source<'a>>,
    trace: &Trace,
    relation: &'a Relation,
) {
    if !matches!(
        relation.disposition.as_str(),
        "standard_dependency" | "unexported_endpoint" | "indirect_root_seed"
    ) {
        return;
    }
    if let Some(issue) = relation_issue(trace, relation) {
        for path in std::iter::once(relation.path.as_str()).chain(
            [relation.from_ref, relation.to_ref]
                .into_iter()
                .flatten()
                .filter_map(|i| trace.occurrences.get(i))
                .map(|n| n.path.as_str()),
        ) {
            invalidate(sources, path, issue);
        }
        return;
    }
    if let Some(source) = sources.get_mut(relation.path.as_str()) {
        source.index_relation(relation);
    }
}

fn invalidate(sources: &mut BTreeMap<&str, Source<'_>>, file: &str, reason: &'static str) {
    if let Some(source) = sources.get_mut(file) {
        source.invalid_relation = Some(reason);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Development,
    Runtime,
    Optional,
    Peer,
    OptionalPeer,
    Unrecognized,
}

impl Kind {
    fn from_request(request: &Request) -> Self {
        match request.kind.as_str() {
            "DEVELOPMENT" => Self::Development,
            "RUNTIME" => Self::Runtime,
            "OPTIONAL" => Self::Optional,
            "PEER" => Self::Peer,
            "OPTIONAL_PEER" => Self::OptionalPeer,
            _ => Self::Unrecognized,
        }
    }

    const fn production(self) -> bool {
        matches!(
            self,
            Self::Runtime | Self::Optional | Self::Peer | Self::OptionalPeer
        )
    }
}

impl Step<'_> {
    fn root_kinds(&self) -> impl Iterator<Item = Kind> + '_ {
        dependency_requests(self.requests)
            .filter(|r| r.owner_role == "project")
            .map(Kind::from_request)
    }

    fn root_kind_unknown(&self) -> bool {
        self.root_kinds().next().is_none() || self.root_kinds().any(|k| k == Kind::Unrecognized)
    }
}

fn dependency_requests(requests: &[Request]) -> impl Iterator<Item = &Request> {
    requests.iter().filter(|r| !r.is_pip_constraint())
}

struct Visit<'a> {
    previous: Option<State<'a>>,
    distance: usize,
}

type Walk<'a> = BTreeMap<State<'a>, Visit<'a>>;
type Projects = BTreeMap<usize, Vec<Rc<Project>>>;

struct PathScopes {
    production: BTreeSet<usize>,
    development: BTreeSet<usize>,
    unclassified: BTreeSet<usize>,
    optional_production: BTreeSet<usize>,
    peer_production: BTreeSet<usize>,
    optional_development: BTreeSet<usize>,
    peer_development: BTreeSet<usize>,
    root_gap: bool,
    production_gap: bool,
}

impl<'a> Source<'a> {
    fn index_node(&mut self, i: usize, node: &Occurrence) {
        if node.project_root {
            self.roots.insert(i);
        }
        self.python |= node
            .coordinate
            .as_ref()
            .is_some_and(|c| c.registry == "pypi");
        if let Some(copies) = node
            .coordinate
            .as_ref()
            .and_then(|c| self.targets.get_mut(c))
        {
            copies.push(i);
        }
        if node
            .dependency_coverage
            .as_ref()
            .is_none_or(|c| c.state != "complete")
        {
            self.incomplete.insert(i);
        }
        self.node_reasons.extend(
            node.dependency_coverage
                .iter()
                .flat_map(|c| c.reasons.iter().cloned()),
        );
    }

    fn index_relation(&mut self, relation: &'a Relation) {
        if let Some(to) = relation.to_ref {
            self.incoming.entry(to).or_default().push(relation);
        }
        // A Go indirect requirement selects a version for the root's module
        // graph without establishing a direct dependency path.
        if relation.disposition == "indirect_root_seed" {
            return;
        }
        let (Some(from), Some(to), "standard_dependency") = (
            relation.from_ref,
            relation.to_ref,
            relation.disposition.as_str(),
        ) else {
            self.invalid_relation = Some("relation_endpoint_unavailable");
            return;
        };
        // Older Scan archives discarded the relation context. A single observed
        // root edge still proves a direct request, but cannot compose a Python path.
        let legacy_python = self.python && relation.context.is_none();
        self.missing_context |= legacy_python;
        if legacy_python && !self.roots.contains(&from) {
            return;
        }
        let contexts = relation
            .context
            .iter()
            .flat_map(|c| c.python_contexts.iter())
            .map(String::as_str);
        for context in contexts.map(Some).chain(
            relation
                .context
                .as_ref()
                .is_none_or(|c| c.python_contexts.is_empty())
                .then_some(None),
        ) {
            self.forward
                .entry(State {
                    node: from,
                    context,
                })
                .or_default()
                .push(Step {
                    to: State { node: to, context },
                    requests: &relation.requests,
                });
        }
    }

    fn outgoing(&self, from: State<'a>) -> impl Iterator<Item = &Step<'a>> {
        self.forward.get(&from).into_iter().flatten()
    }

    fn parents(&self, to: usize) -> impl Iterator<Item = &'a Relation> + '_ {
        self.incoming.get(&to).into_iter().flatten().copied()
    }

    fn root_states(&self) -> impl Iterator<Item = State<'a>> + '_ {
        self.forward
            .keys()
            .copied()
            .filter(|s| self.roots.contains(&s.node))
    }

    fn reasons(&self) -> BTreeSet<String> {
        self.file_gap
            .iter()
            .flatten()
            .chain(&self.node_reasons)
            .chain(self.trace_omissions.iter().flatten())
            .cloned()
            .collect()
    }

    fn scopes(&self) -> PathScopes {
        let entries: Vec<_> = self
            .root_states()
            .flat_map(|root| self.outgoing(root))
            .collect();
        let production = walk_from(
            self,
            entries
                .iter()
                .filter(|e| e.root_kinds().any(Kind::production))
                .map(|e| e.to),
        );
        let development = walk_from(
            self,
            entries
                .iter()
                .filter(|e| e.root_kinds().any(|k| k == Kind::Development))
                .map(|e| e.to),
        );
        let unclassified = walk_from(
            self,
            entries
                .iter()
                .filter(|e| e.root_kind_unknown())
                .map(|e| e.to),
        );
        // Source-wide reasons do not identify their occurrence. Other nodes with
        // the same reason cannot prove that the gap lies outside production.
        let root_gap = self.file_gap.is_some()
            || self.missing_context
            || self.invalid_relation.is_some()
            || self.trace_omissions.is_some()
            || !self.roots.is_disjoint(&self.incomplete);
        let production_gap = root_gap
            || production
                .keys()
                .chain(unclassified.keys())
                .any(|s| self.incomplete.contains(&s.node));
        let optional = |k| matches!(k, Kind::Optional | Kind::OptionalPeer);
        let peer = |k| matches!(k, Kind::Peer | Kind::OptionalPeer);
        PathScopes {
            optional_production: self.qualified(&production, &entries, optional),
            peer_production: self.qualified(&production, &entries, peer),
            optional_development: self.qualified(&development, &[], optional),
            peer_development: self.qualified(&development, &[], peer),
            production: production.into_keys().map(|s| s.node).collect(),
            development: development.into_keys().map(|s| s.node).collect(),
            unclassified: unclassified.into_keys().map(|s| s.node).collect(),
            root_gap,
            production_gap,
        }
    }

    fn qualified(
        &self,
        walk: &Walk<'a>,
        entries: &[&Step<'a>],
        qualifies: fn(Kind) -> bool,
    ) -> BTreeSet<usize> {
        let first = entries
            .iter()
            .filter(|e| e.root_kinds().any(qualifies))
            .map(|e| e.to);
        let nested = walk
            .keys()
            .flat_map(|&s| self.outgoing(s))
            .filter(|e| {
                dependency_requests(e.requests)
                    .map(Kind::from_request)
                    .any(qualifies)
            })
            .map(|e| e.to);
        walk_from(self, first.chain(nested))
            .into_keys()
            .map(|s| s.node)
            .collect()
    }

    fn project(&self, root: usize, trace: &Trace, states: &[State<'a>]) -> Project {
        let node = &trace.occurrences[root];
        let files: BTreeSet<_> = states
            .iter()
            .flat_map(|&s| self.outgoing(s))
            .flat_map(|e| dependency_requests(e.requests))
            .filter(|r| {
                r.owner_role == "project"
                    && r.basis == "manifest"
                    && r.owner.name == node.name
                    && r.owner.version == node.version
            })
            .map(|r| &r.path)
            .collect();
        Project {
            package: node.into(),
            file: files
                .first()
                .filter(|_| files.len() == 1)
                .map(|file| (*file).clone()),
        }
    }

    fn projects(&self, trace: &Trace) -> Projects {
        let mut by_copy: Projects = self
            .targets
            .values()
            .flatten()
            .map(|&i| (i, Vec::new()))
            .collect();
        let mut roots = BTreeMap::<_, Vec<_>>::new();
        for s in self.root_states() {
            roots.entry(s.node).or_default().push(s);
        }
        for (root, states) in roots {
            let project = Rc::new(self.project(root, trace, &states));
            let reached = walk_from(self, states)
                .into_iter()
                .filter(|(_, visit)| visit.distance != 0)
                .map(|(s, _)| s.node)
                .collect::<BTreeSet<_>>();
            record_project(&mut by_copy, reached, &project);
        }
        by_copy
    }

    fn copies(
        &self,
        file: &str,
        trace: &Trace,
        packages: &Rc<[Package]>,
    ) -> BTreeMap<&'a Coordinate, Vec<Copy>> {
        let scopes = self.scopes();
        let mut projects = self.projects(trace);
        let paths = shortest_paths(walk_from(self, self.root_states()), packages);
        let mut result = BTreeMap::new();
        for (&coordinate, nodes) in &self.targets {
            let copies = self.copy_rows(file, nodes, &mut projects, &paths, &scopes);
            result.insert(coordinate, copies);
        }
        result
    }

    fn copy_rows(
        &self,
        file: &str,
        nodes: &[usize],
        projects: &mut Projects,
        paths: &ShortestPaths,
        scopes: &PathScopes,
    ) -> Vec<Copy> {
        if nodes.is_empty() {
            return vec![unavailable(
                Some(file),
                "occurrence_unavailable",
                self.reasons(),
            )];
        }
        nodes
            .iter()
            .enumerate()
            .map(|(offset, &target)| {
                let projects = projects.remove(&target).unwrap_or_default();
                self.copy(
                    file,
                    offset + 1,
                    target,
                    projects,
                    paths.path(target),
                    scopes,
                )
            })
            .collect()
    }

    fn copy(
        &self,
        file: &str,
        occurrence: usize,
        target: usize,
        projects: Vec<Rc<Project>>,
        shortest_path: Option<ShortestPath>,
        scopes: &PathScopes,
    ) -> Copy {
        let relationship = if self.parents(target).any(|r| {
            r.disposition == "standard_dependency"
                && r.from_ref.is_some_and(|from| self.roots.contains(&from))
        }) {
            Relationship::Direct
        } else if !projects.is_empty() && !scopes.root_gap {
            Relationship::Transitive
        } else {
            Relationship::Undetermined
        };
        let (scope, scope_qualifiers) = scopes.for_copy(target);
        Copy {
            coordinate: None,
            file: Some(file.to_owned()),
            occurrence: Some(occurrence),
            limitations: self.limitations(target, &projects, scopes),
            projects,
            relationship,
            scope,
            scope_qualifiers,
            requested_by: self
                .parents(target)
                .flat_map(|r| dependency_requests(&r.requests))
                .map(|request| Requester::new(request, file))
                .collect(),
            shortest_path,
        }
    }

    fn limitations(
        &self,
        target: usize,
        projects: &[Rc<Project>],
        scopes: &PathScopes,
    ) -> Vec<Limitation> {
        let mut limitations = Vec::new();
        if let Some(issue) = self.invalid_relation {
            limitations.push(limit(issue));
        }
        if projects.is_empty() {
            limitations.push(limit("project_path_unavailable"));
        }
        if self.missing_context {
            limitations.push(limit("request_context_unavailable"));
        }
        if scopes.unclassified.contains(&target) {
            limitations.push(limit("root_request_kind_unclassified"));
        }
        if self
            .parents(target)
            .any(|r| dependency_requests(&r.requests).next().is_none())
        {
            limitations.push(limit("request_details_unavailable"));
        }
        if let Some(reasons) = &self.trace_omissions {
            limitations.push(Limitation {
                reason: "trace_incomplete",
                service_reasons: reasons.clone(),
            });
        }
        if !self.incomplete.is_empty() || self.file_gap.is_some() {
            limitations.push(Limitation {
                reason: "dependency_coverage_incomplete",
                service_reasons: self
                    .file_gap
                    .iter()
                    .flatten()
                    .chain(&self.node_reasons)
                    .cloned()
                    .collect(),
            });
        }
        limitations
    }
}

impl PathScopes {
    fn for_copy(&self, target: usize) -> (Scope, Vec<&'static str>) {
        let (scope, optional, peer) = if self.production.contains(&target) {
            (
                Scope::Production,
                &self.optional_production,
                &self.peer_production,
            )
        } else if self.development.contains(&target)
            && !self.production_gap
            && !self.unclassified.contains(&target)
        {
            (
                Scope::Development,
                &self.optional_development,
                &self.peer_development,
            )
        } else {
            return (Scope::Undetermined, Vec::new());
        };
        let qualifiers = [
            ("optional", optional.contains(&target)),
            ("peer", peer.contains(&target)),
        ];
        (
            scope,
            qualifiers
                .into_iter()
                .filter_map(|(name, present)| present.then_some(name))
                .collect(),
        )
    }
}

fn walk_from<'a>(source: &Source<'a>, seeds: impl IntoIterator<Item = State<'a>>) -> Walk<'a> {
    let mut visited = Walk::new();
    let mut queue = VecDeque::new();
    for seed in seeds {
        enqueue(&mut visited, &mut queue, seed, None, 0);
    }
    while let Some(from) = queue.pop_front() {
        let distance = visited[&from].distance + 1;
        for step in source.outgoing(from) {
            enqueue(&mut visited, &mut queue, step.to, Some(from), distance);
        }
    }
    visited
}

fn enqueue<'a>(
    visited: &mut Walk<'a>,
    queue: &mut VecDeque<State<'a>>,
    state: State<'a>,
    previous: Option<State<'a>>,
    distance: usize,
) {
    if let std::collections::btree_map::Entry::Vacant(slot) = visited.entry(state) {
        slot.insert(Visit { previous, distance });
        queue.push_back(state);
    }
}

fn record_project(by_copy: &mut Projects, reached: BTreeSet<usize>, project: &Rc<Project>) {
    for target in reached {
        if let Some(projects) = by_copy.get_mut(&target) {
            projects.push(Rc::clone(project));
        }
    }
}

struct PathTree {
    steps: Vec<(usize, Option<usize>)>,
    packages: Rc<[Package]>,
}

struct ShortestPaths {
    tree: Rc<PathTree>,
    endpoints: BTreeMap<usize, (usize, usize)>,
}

struct ShortestPath {
    tree: Rc<PathTree>,
    end: usize,
}

fn shortest_paths(walk: Walk<'_>, packages: &Rc<[Package]>) -> ShortestPaths {
    let indices: BTreeMap<_, _> = walk
        .keys()
        .enumerate()
        .map(|(i, &state)| (state, i))
        .collect();
    let mut endpoints = BTreeMap::<_, (usize, usize)>::new();
    let mut steps = Vec::with_capacity(walk.len());
    for (state, visit) in walk {
        let step = steps.len();
        steps.push((
            state.node,
            visit.previous.map(|previous| indices[&previous]),
        ));
        if visit.distance != 0
            && endpoints
                .get(&state.node)
                .is_none_or(|(_, distance)| *distance > visit.distance)
        {
            endpoints.insert(state.node, (step, visit.distance));
        }
    }
    ShortestPaths {
        tree: Rc::new(PathTree {
            steps,
            packages: Rc::clone(packages),
        }),
        endpoints,
    }
}

impl ShortestPaths {
    fn path(&self, target: usize) -> Option<ShortestPath> {
        let &(end, _) = self.endpoints.get(&target)?;
        Some(ShortestPath {
            tree: Rc::clone(&self.tree),
            end,
        })
    }
}

impl Serialize for ShortestPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Keep shared route prefixes in one tree. Expand only the path currently
        // being serialized, even when many advisories cover the same long route.
        let mut path: Vec<_> = std::iter::successors(Some(self.end), |&i| self.tree.steps[i].1)
            .map(|i| &self.tree.packages[self.tree.steps[i].0])
            .collect();
        path.reverse();
        serializer.collect_seq(path)
    }
}

const fn limit(reason: &'static str) -> Limitation {
    Limitation {
        reason,
        service_reasons: BTreeSet::new(),
    }
}
