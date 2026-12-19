//! Project paths and immediate requests proved by the audit's source-local trace.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;

use crate::api::audit::{
    remediation::{Remediation, Trace},
    report::Data,
    trace::{Occurrence, Relation, Request, relation_issue},
    wire::Coordinate,
};

/// The retained context for one vulnerable occurrence or an unenumerated source.
#[derive(Clone, Serialize)]
pub(crate) struct Copy {
    file: Option<String>,
    occurrence: Option<usize>,
    projects: Vec<Project>,
    relationship: Relationship,
    scope: Scope,
    scope_qualifiers: Vec<&'static str>,
    requested_by: Vec<Requester>,
    shortest_path: Option<Vec<Package>>,
    limitations: Vec<Limitation>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "snake_case")]
enum Relationship {
    Direct,
    Transitive,
    Undetermined,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Production,
    Development,
    Undetermined,
}

#[derive(Clone, Serialize)]
struct Project {
    #[serde(flatten)]
    package: Package,
    file: Option<String>,
}

#[derive(Clone, Serialize)]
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

#[derive(Clone, Serialize)]
struct Requester {
    #[serde(flatten)]
    package: Package,
    requirement: Option<String>,
    kind: String,
    file: String,
    role: String,
}

impl From<&Request> for Requester {
    fn from(request: &Request) -> Self {
        Self {
            package: Package {
                name: request.owner.name.clone(),
                version: request.owner.version.clone(),
            },
            requirement: request.requested_requirement.clone(),
            kind: request.kind.clone(),
            file: request.path.clone(),
            role: request.owner_role.clone(),
        }
    }
}

#[derive(Clone, Serialize)]
struct Limitation {
    reason: &'static str,
    service_reasons: BTreeSet<String>,
}

type Copies<'a> = BTreeMap<&'a str, BTreeMap<&'a Coordinate, Vec<Copy>>>;

/// Project context in the producer's vulnerability finding order.
pub(crate) fn for_findings(data: &Data) -> Vec<Vec<Copy>> {
    let mut sources = BTreeMap::<&str, Source<'_>>::new();
    for (coordinate, file) in data.findings.vulnerabilities.iter().flat_map(|finding| {
        finding
            .paths
            .iter()
            .map(|file| (&finding.coordinate, file.as_str()))
    }) {
        let source = sources.entry(file).or_default();
        source.targets.entry(coordinate).or_default();
    }
    for gap in &data.unknowns.sources {
        if let Some(source) = sources.get_mut(gap.path.as_str()) {
            source.service_reasons.extend(gap.reasons.iter().cloned());
        }
    }
    let copies = collect(sources, data.remediation.as_ref());
    data.findings
        .vulnerabilities
        .iter()
        .map(|finding| {
            if finding.paths.is_empty() {
                return vec![unavailable(None, "source_unavailable", BTreeSet::new())];
            }
            finding
                .paths
                .iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .flat_map(|file| copies[file.as_str()][&finding.coordinate].iter().cloned())
                .collect()
        })
        .collect()
}

fn collect<'a>(
    mut sources: BTreeMap<&'a str, Source<'a>>,
    remediation: Option<&'a Remediation>,
) -> Copies<'a> {
    let trace = remediation.filter(|r| {
        r.trace.status == "retained"
            && r.limits.omitted_occurrences == 0
            && r.limits.omitted_relations == 0
    });
    if let Some(report) = trace {
        index(&mut sources, &report.trace);
        return sources
            .into_iter()
            .map(|(file, source)| (file, source.copies(file, &report.trace)))
            .collect();
    }
    sources
        .into_iter()
        .map(|(file, mut source)| {
            if let Some(r) = remediation
                && (r.limits.omitted_occurrences != 0 || r.limits.omitted_relations != 0)
            {
                source
                    .service_reasons
                    .extend(r.limits.reasons.iter().cloned());
            }
            let copies = source.targets.into_keys().map(|coordinate| {
                let copy = unavailable(
                    Some(file),
                    "trace_unavailable",
                    source.service_reasons.clone(),
                );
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

#[derive(Default)]
struct Source<'a> {
    roots: Vec<usize>,
    targets: BTreeMap<&'a Coordinate, Vec<usize>>,
    forward: BTreeMap<usize, Vec<Edge<'a>>>,
    incoming: BTreeMap<usize, Vec<Edge<'a>>>,
    service_reasons: BTreeSet<String>,
    incomplete: BTreeSet<usize>,
    unattributed_gap: bool,
    invalid_relation: Option<&'static str>,
}

#[derive(Clone, Copy)]
struct Edge<'a> {
    from: usize,
    to: usize,
    requests: &'a [Request],
}

fn index<'a>(sources: &mut BTreeMap<&str, Source<'a>>, trace: &'a Trace) {
    for (i, node) in trace.occurrences.iter().enumerate() {
        let Some(source) = sources.get_mut(node.path.as_str()) else {
            continue;
        };
        if node.project_root {
            source.roots.push(i);
        }
        if let Some(copies) = node
            .coordinate
            .as_ref()
            .and_then(|c| source.targets.get_mut(c))
        {
            copies.push(i);
        }
        if node
            .dependency_coverage
            .as_ref()
            .is_none_or(|c| c.state != "complete")
        {
            source.incomplete.insert(i);
        }
    }
    for source in sources.values_mut() {
        let attributed: BTreeSet<_> = source
            .incomplete
            .iter()
            .filter_map(|&i| trace.occurrences[i].dependency_coverage.as_ref())
            .flat_map(|coverage| coverage.reasons.iter().cloned())
            .collect();
        source.unattributed_gap = !source.service_reasons.is_subset(&attributed);
        source.service_reasons.extend(attributed);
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
    if relation.disposition != "standard_dependency" {
        return;
    }
    let (Some(from), Some(to)) = (relation.from_ref, relation.to_ref) else {
        invalidate(sources, &relation.path, "relation_endpoint_unavailable");
        return;
    };
    if let Some(issue) = relation_issue(trace, relation) {
        for path in std::iter::once(relation.path.as_str()).chain(
            [from, to]
                .iter()
                .filter_map(|i| trace.occurrences.get(*i))
                .map(|n| n.path.as_str()),
        ) {
            invalidate(sources, path, issue);
        }
        return;
    }
    if let Some(source) = sources.get_mut(relation.path.as_str()) {
        let edge = Edge {
            from,
            to,
            requests: &relation.requests,
        };
        source.forward.entry(from).or_default().push(edge);
        source.incoming.entry(to).or_default().push(edge);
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

impl Edge<'_> {
    fn root_kinds(&self) -> impl Iterator<Item = Kind> + '_ {
        self.requests
            .iter()
            .filter(|r| r.owner_role == "project")
            .map(Kind::from_request)
    }

    fn root_kind_unknown(&self) -> bool {
        self.root_kinds().next().is_none() || self.root_kinds().any(|k| k == Kind::Unrecognized)
    }
}

struct Visit {
    previous: Option<usize>,
    distance: usize,
}

type Walk = BTreeMap<usize, Visit>;

#[derive(Default)]
struct Ownership {
    projects: Vec<Project>,
    shortest: Option<Vec<Package>>,
}

struct PathScopes {
    production: Walk,
    development: Walk,
    unclassified: Walk,
    optional_production: Walk,
    peer_production: Walk,
    optional_development: Walk,
    peer_development: Walk,
    root_gap: bool,
    production_gap: bool,
}

impl<'a> Source<'a> {
    fn outgoing(&self, from: usize) -> impl Iterator<Item = &Edge<'_>> {
        self.forward.get(&from).into_iter().flatten()
    }

    fn parents(&self, to: usize) -> impl Iterator<Item = &Edge<'_>> {
        self.incoming.get(&to).into_iter().flatten()
    }

    fn scopes(&self) -> PathScopes {
        let entries: Vec<_> = self
            .roots
            .iter()
            .flat_map(|&root| self.outgoing(root))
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
        let root_gap = self.unattributed_gap
            || self.invalid_relation.is_some()
            || self.roots.iter().any(|root| self.incomplete.contains(root));
        let production_gap = root_gap
            || production
                .keys()
                .chain(unclassified.keys())
                .any(|i| self.incomplete.contains(i));
        let qualifiers = |walk: &Walk, production: bool, qualifies: fn(Kind) -> bool| {
            let first = entries
                .iter()
                .filter(|e| production && e.root_kinds().any(qualifies))
                .map(|e| e.to);
            let nested = walk
                .keys()
                .flat_map(|&i| self.outgoing(i))
                .filter(|e| e.requests.iter().map(Kind::from_request).any(qualifies))
                .map(|e| e.to);
            walk_from(self, first.chain(nested))
        };
        let optional = |k| matches!(k, Kind::Optional | Kind::OptionalPeer);
        let peer = |k| matches!(k, Kind::Peer | Kind::OptionalPeer);
        PathScopes {
            optional_production: qualifiers(&production, true, optional),
            peer_production: qualifiers(&production, true, peer),
            optional_development: qualifiers(&development, false, optional),
            peer_development: qualifiers(&development, false, peer),
            production,
            development,
            unclassified,
            root_gap,
            production_gap,
        }
    }

    fn project(&self, root: usize, trace: &Trace) -> Project {
        let node = &trace.occurrences[root];
        let files: BTreeSet<_> = self
            .outgoing(root)
            .flat_map(|e| e.requests)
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

    fn ownership(&self, trace: &Trace) -> BTreeMap<usize, Ownership> {
        let mut by_copy: BTreeMap<_, _> = self
            .targets
            .values()
            .flatten()
            .map(|&i| (i, Ownership::default()))
            .collect();
        for &root in &self.roots {
            let walk = walk_from(self, [root]);
            let project = self.project(root, trace);
            record_ownership(trace, &walk, &project, &mut by_copy);
        }
        by_copy
    }

    fn copies(&self, file: &str, trace: &Trace) -> BTreeMap<&'a Coordinate, Vec<Copy>> {
        let scopes = self.scopes();
        let mut ownership = self.ownership(trace);
        let mut result = BTreeMap::new();
        for (&coordinate, nodes) in &self.targets {
            let copies = self.copy_rows(file, nodes, &mut ownership, trace, &scopes);
            result.insert(coordinate, copies);
        }
        result
    }

    fn copy_rows(
        &self,
        file: &str,
        nodes: &[usize],
        ownership: &mut BTreeMap<usize, Ownership>,
        trace: &Trace,
        scopes: &PathScopes,
    ) -> Vec<Copy> {
        if nodes.is_empty() {
            return vec![unavailable(
                Some(file),
                "occurrence_unavailable",
                self.service_reasons.clone(),
            )];
        }
        nodes
            .iter()
            .enumerate()
            .map(|(offset, &target)| {
                let owner = ownership.remove(&target).unwrap_or_default();
                self.copy(file, offset + 1, target, owner, trace, scopes)
            })
            .collect()
    }

    fn copy(
        &self,
        file: &str,
        occurrence: usize,
        target: usize,
        owner: Ownership,
        trace: &Trace,
        scopes: &PathScopes,
    ) -> Copy {
        let mut limitations = Vec::new();
        if let Some(issue) = self.invalid_relation {
            limitations.push(limit(issue));
        }
        if owner.projects.is_empty() {
            limitations.push(limit("project_path_unavailable"));
        }
        if scopes.unclassified.contains_key(&target) {
            limitations.push(limit("root_request_kind_unavailable"));
        }
        if self.parents(target).any(|e| e.requests.is_empty()) {
            limitations.push(limit("request_details_unavailable"));
        }
        if !self.incomplete.is_empty() || self.unattributed_gap {
            limitations.push(Limitation {
                reason: "dependency_coverage_incomplete",
                service_reasons: self.service_reasons.clone(),
            });
        }
        let relationship = if self
            .parents(target)
            .any(|e| trace.occurrences[e.from].project_root)
        {
            Relationship::Direct
        } else if !owner.projects.is_empty() && !scopes.root_gap {
            Relationship::Transitive
        } else {
            Relationship::Undetermined
        };
        let (scope, scope_qualifiers) = scopes.for_copy(target);
        Copy {
            file: Some(file.to_owned()),
            occurrence: Some(occurrence),
            projects: owner.projects,
            relationship,
            scope,
            scope_qualifiers,
            requested_by: self
                .parents(target)
                .flat_map(|e| e.requests)
                .map(Requester::from)
                .collect(),
            shortest_path: owner.shortest,
            limitations,
        }
    }
}

fn walk_from(source: &Source<'_>, seeds: impl IntoIterator<Item = usize>) -> Walk {
    let mut visited = Walk::new();
    let mut queue = VecDeque::new();
    for seed in seeds {
        enqueue(&mut visited, &mut queue, seed, None, 0);
    }
    while let Some(from) = queue.pop_front() {
        let distance = visited[&from].distance + 1;
        for edge in source.outgoing(from) {
            enqueue(&mut visited, &mut queue, edge.to, Some(from), distance);
        }
    }
    visited
}

fn record_ownership(
    trace: &Trace,
    walk: &Walk,
    project: &Project,
    by_copy: &mut BTreeMap<usize, Ownership>,
) {
    for (&target, visit) in walk.iter().filter(|(_, visit)| visit.distance != 0) {
        let Some(info) = by_copy.get_mut(&target) else {
            continue;
        };
        info.projects.push(project.clone());
        if info
            .shortest
            .as_ref()
            .is_none_or(|path| path.len() > visit.distance + 1)
        {
            info.shortest = Some(shortest_path(trace, walk, target));
        }
    }
}

impl PathScopes {
    fn for_copy(&self, target: usize) -> (Scope, Vec<&'static str>) {
        let (scope, optional, peer) = if self.production.contains_key(&target) {
            (
                Scope::Production,
                &self.optional_production,
                &self.peer_production,
            )
        } else if self.development.contains_key(&target)
            && !self.production_gap
            && !self.unclassified.contains_key(&target)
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
            ("optional", optional.contains_key(&target)),
            ("peer", peer.contains_key(&target)),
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

fn enqueue(
    visited: &mut Walk,
    queue: &mut VecDeque<usize>,
    node: usize,
    previous: Option<usize>,
    distance: usize,
) {
    if let std::collections::btree_map::Entry::Vacant(slot) = visited.entry(node) {
        slot.insert(Visit { previous, distance });
        queue.push_back(node);
    }
}

fn shortest_path(trace: &Trace, walk: &Walk, target: usize) -> Vec<Package> {
    let mut path: Vec<_> = std::iter::successors(Some(target), |i| walk[i].previous)
        .map(|i| Package::from(&trace.occurrences[i]))
        .collect();
    path.reverse();
    path
}

const fn limit(reason: &'static str) -> Limitation {
    Limitation {
        reason,
        service_reasons: BTreeSet::new(),
    }
}
