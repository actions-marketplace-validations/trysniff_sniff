use super::{
    DossierRepositoryIndex, contains_identifier, has_external_visibility,
    is_inline_anonymous_callback, is_language_protocol_method, is_protocol_stub_method,
    is_test_path,
};
use crate::roles::{
    FileRole, classify_file_role, is_compatibility_shim_record, is_protocol_surface_module,
};
use crate::symbol_graph::SymbolGraph;
use crate::types::{FileRecord, MethodRecord, SymbolKind};
use std::collections::{HashMap, HashSet, VecDeque};

pub(super) type ReachabilityMethodKey = (String, String, usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReachabilityFinding {
    /// Multi-hop dead internal subgraph: the method has >= 1 resolved caller,
    /// so single-hop `real_ref_count == 0` misses it, yet no transitive caller
    /// is reachable from any production entrypoint, export, top-level statement,
    /// callback, or test.
    DeadInternalSubgraph {
        direct_caller_count: usize,
        subgraph_size: usize,
        dead_roots: Vec<String>,
        has_exported_root: bool,
    },
    /// Transitive test-only production subgraph: the method has >= 1 direct
    /// production-file caller (so single-hop `production vs test caller split`
    /// misses it), yet the entire transitive caller chain is only reached by
    /// tests and never by any production entrypoint/export/top-level code.
    TransitiveTestOnlySubgraph {
        direct_prod_caller_count: usize,
        subgraph_size: usize,
        depth_from_test: usize,
        nearest_test_root: String,
        has_exported_root: bool,
    },
}

impl ReachabilityFinding {
    pub(super) fn render(&self) -> String {
        match self {
            Self::DeadInternalSubgraph {
                direct_caller_count,
                subgraph_size,
                dead_roots,
                has_exported_root,
            } => {
                let caveat = if *has_exported_root {
                    " (note: at least one subgraph root is module-exported; verify no external package consumer calls it)"
                } else {
                    ""
                };
                format!(
                    "entrypoint reachability: dead internal subgraph (size {subgraph_size} production methods) — although this method has {direct_caller_count} resolved caller(s), none of its transitive callers ({}) are reachable from any production entrypoint, export, top-level statement, callback, or test{caveat}",
                    dead_roots.join(", ")
                )
            }
            Self::TransitiveTestOnlySubgraph {
                direct_prod_caller_count,
                subgraph_size,
                depth_from_test,
                nearest_test_root,
                has_exported_root,
            } => {
                let caveat = if *has_exported_root {
                    " (note: at least one subgraph root is module-exported; verify no external consumer exists)"
                } else {
                    ""
                };
                format!(
                    "entrypoint reachability: transitive test-only production subgraph (size {subgraph_size} production methods, {direct_prod_caller_count} direct production-file caller(s), depth {depth_from_test} from test `{nearest_test_root}`) — none of its transitive callers are reachable from any production entrypoint, export, or top-level code; the entire subgraph is only reached by tests{caveat}"
                )
            }
        }
    }
}

struct MethodNode<'a> {
    file_index: usize,
    file: &'a FileRecord,
    method: &'a MethodRecord,
    lower_path: String,
    is_test: bool,
    label: String,
    is_exported: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_reachability_index(
    graph: &SymbolGraph,
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    source_lines: &[Vec<&str>],
    test_runner_methods: &HashSet<(String, usize)>,
    private_js_ts_package_files: &HashSet<String>,
    unresolved_sites_by_leaf: &HashMap<String, HashSet<(String, usize)>>,
) -> HashMap<ReachabilityMethodKey, ReachabilityFinding> {
    let mut nodes = Vec::<MethodNode<'_>>::new();
    let mut methods_in_file = vec![Vec::<(usize, usize, usize)>::new(); file_records.len()];

    for (file_index, file) in file_records.iter().enumerate() {
        let lower_path = file.file_path.to_lowercase();
        let file_is_test = is_test_path(&lower_path);
        for method in &file.methods {
            let node_id = nodes.len();
            let is_test = file_is_test
                || test_runner_methods.contains(&(lower_path.clone(), method.start_line));
            let label = format!("{}:{}::{}", file.file_path, method.start_line, method.name);
            nodes.push(MethodNode {
                file_index,
                file,
                method,
                lower_path: lower_path.clone(),
                is_test,
                label,
                is_exported: has_external_visibility(method),
            });
            methods_in_file[file_index].push((node_id, method.start_line, method.end_line));
        }
    }

    let node_count = nodes.len();
    if node_count == 0 {
        return HashMap::new();
    }

    let mut forward = vec![Vec::<usize>::new(); node_count];
    let mut reverse = vec![Vec::<usize>::new(); node_count];
    let mut prod_roots = vec![false; node_count];
    let mut direct_test_root_label: Vec<Option<String>> = vec![None; node_count];
    let mut direct_prod_callers = vec![0usize; node_count];

    // 1. Nested methods inherit reachability from their tightest enclosing method.
    for (file_index, spans) in methods_in_file.iter().enumerate() {
        let _ = file_index;
        for &(inner_id, inner_start, inner_end) in spans {
            let enclosing = spans
                .iter()
                .filter(|&&(outer_id, outer_start, outer_end)| {
                    outer_id != inner_id && outer_start < inner_start && inner_end <= outer_end
                })
                .min_by_key(|&&(_, outer_start, outer_end)| outer_end.saturating_sub(outer_start))
                .map(|&(outer_id, _, _)| outer_id);
            if let Some(outer_id) = enclosing {
                forward[outer_id].push(inner_id);
                reverse[inner_id].push(outer_id);
            }
        }
    }

    // Precompute types with bases/traits (dynamic dispatch targets) and non-test callable-value sites.
    let mut polymorphic_owners = HashSet::<String>::new();
    let mut non_test_callable_value_leaves = HashSet::<String>::new();
    for (path, symbols) in &graph.files {
        let lower_path = path.to_lowercase();
        let file_is_test = is_test_path(&lower_path);
        for ty in &symbols.types {
            if !ty.bases.is_empty() {
                polymorphic_owners.insert(ty.name.clone());
            }
        }
        if !file_is_test {
            for reference in &symbols.references {
                if reference.is_callable_value {
                    let leaf = reference
                        .name
                        .rsplit(['.', ':'])
                        .find(|part| !part.is_empty())
                        .unwrap_or(&reference.name);
                    non_test_callable_value_leaves.insert(leaf.to_string());
                }
            }
        }
    }

    // Precompute Python __all__ exported names per file.
    let mut python_dunder_all = HashMap::<usize, HashSet<String>>::new();
    for (file_index, file) in file_records.iter().enumerate() {
        if file.language == "python" && file.source.contains("__all__") {
            let names = extract_python_dunder_all(&file.source);
            if !names.is_empty() {
                python_dunder_all.insert(file_index, names);
            }
        }
    }

    // 2. Build call edges from compiler/graph-resolved MethodRecord.references.
    for callee_id in 0..node_count {
        let mut seen_callers = HashSet::<usize>::new();
        for reference in &nodes[callee_id].method.references {
            let ref_lower = reference.file_path.to_lowercase();
            let ref_is_test_file = is_test_path(&ref_lower);
            if let Some(&caller_file_idx) = files_by_lower_path.get(&ref_lower) {
                let enclosing = methods_in_file[caller_file_idx]
                    .iter()
                    .filter(|&&(cand_id, start, end)| {
                        cand_id != callee_id && start <= reference.line && reference.line <= end
                    })
                    .min_by_key(|&&(_, start, end)| end.saturating_sub(start))
                    .map(|&(cand_id, _, _)| cand_id);
                if let Some(caller_id) = enclosing {
                    if seen_callers.insert(caller_id) {
                        forward[caller_id].push(callee_id);
                        reverse[callee_id].push(caller_id);
                        if !nodes[caller_id].is_test {
                            direct_prod_callers[callee_id] += 1;
                        }
                    }
                } else if ref_is_test_file {
                    direct_test_root_label[callee_id].get_or_insert_with(|| {
                        format!("{}:{}", reference.file_path, reference.line)
                    });
                } else {
                    // Called from top-level module statement / registration / route table.
                    prod_roots[callee_id] = true;
                }
            } else if ref_is_test_file {
                direct_test_root_label[callee_id]
                    .get_or_insert_with(|| format!("{}:{}", reference.file_path, reference.line));
            } else {
                // Fail-closed: non-test reference in a file not present in file_records.
                prod_roots[callee_id] = true;
            }
        }
    }

    // 3. Identify conservative production roots (fail-closed).
    for (node_id, node) in nodes.iter().enumerate() {
        if node.is_test || prod_roots[node_id] {
            continue;
        }
        if is_production_root(
            node,
            graph,
            source_lines[node.file_index].as_slice(),
            private_js_ts_package_files,
            unresolved_sites_by_leaf,
            &polymorphic_owners,
            &non_test_callable_value_leaves,
            python_dunder_all.get(&node.file_index),
        ) {
            prod_roots[node_id] = true;
        }
    }

    // 4. Forward BFS from all production roots.
    let mut prod_reachable = vec![false; node_count];
    let mut queue = VecDeque::new();
    for (node_id, &is_root) in prod_roots.iter().enumerate() {
        if is_root && !nodes[node_id].is_test {
            prod_reachable[node_id] = true;
            queue.push_back(node_id);
        }
    }
    while let Some(current) = queue.pop_front() {
        for &callee in &forward[current] {
            if !prod_reachable[callee] {
                prod_reachable[callee] = true;
                queue.push_back(callee);
            }
        }
    }

    // 5. Forward BFS from all test nodes & direct test-file top-level references.
    let mut test_depth: Vec<Option<usize>> = vec![None; node_count];
    let mut test_origin: Vec<Option<String>> = vec![None; node_count];
    let mut test_queue = VecDeque::new();
    for (node_id, node) in nodes.iter().enumerate() {
        if node.is_test {
            test_depth[node_id] = Some(0);
            test_origin[node_id] = Some(node.label.clone());
            test_queue.push_back(node_id);
        } else if let Some(origin) = direct_test_root_label[node_id].clone() {
            test_depth[node_id] = Some(1);
            test_origin[node_id] = Some(origin);
            test_queue.push_back(node_id);
        }
    }
    while let Some(current) = test_queue.pop_front() {
        let next_depth = test_depth[current].unwrap_or(0) + 1;
        let origin = test_origin[current].clone();
        for &callee in &forward[current] {
            if test_depth[callee].is_none() {
                test_depth[callee] = Some(next_depth);
                test_origin[callee] = origin.clone();
                test_queue.push_back(callee);
            }
        }
    }

    // 6. Classify unreachable production methods into multi-hop dead subgraphs
    //    or transitive test-only production subgraphs.
    let mut findings = HashMap::new();
    for (node_id, node) in nodes.iter().enumerate() {
        if node.is_test || prod_reachable[node_id] {
            continue;
        }
        // Only emit for non-trivial multi-hop/transitive cases where single-hop checks are blind:
        // - DeadInternalSubgraph: has >= 1 resolved caller, none reachable from prod or tests.
        // - TransitiveTestOnlySubgraph: has >= 1 direct production-file caller, reached only via tests (depth >= 2).
        if let Some(depth) = test_depth[node_id] {
            if depth >= 2 && direct_prod_callers[node_id] > 0 {
                let (subgraph_size, has_exported_root) = unreachable_prod_component_stats(
                    node_id,
                    &nodes,
                    &forward,
                    &reverse,
                    &prod_reachable,
                    true,
                    &test_depth,
                );
                let nearest_test_root = test_origin[node_id]
                    .clone()
                    .unwrap_or_else(|| "test suite".to_string());
                findings.insert(
                    (
                        node.lower_path.clone(),
                        node.method.name.clone(),
                        node.method.start_line,
                    ),
                    ReachabilityFinding::TransitiveTestOnlySubgraph {
                        direct_prod_caller_count: direct_prod_callers[node_id],
                        subgraph_size,
                        depth_from_test: depth,
                        nearest_test_root,
                        has_exported_root,
                    },
                );
            }
        } else if node.method.real_ref_count > 0 && !reverse[node_id].is_empty() {
            let (subgraph_size, has_exported_root) = unreachable_prod_component_stats(
                node_id,
                &nodes,
                &forward,
                &reverse,
                &prod_reachable,
                false,
                &test_depth,
            );
            let dead_roots =
                collect_dead_ancestor_roots(node_id, &nodes, &reverse, &prod_reachable);
            findings.insert(
                (
                    node.lower_path.clone(),
                    node.method.name.clone(),
                    node.method.start_line,
                ),
                ReachabilityFinding::DeadInternalSubgraph {
                    direct_caller_count: node.method.real_ref_count,
                    subgraph_size,
                    dead_roots,
                    has_exported_root,
                },
            );
        }
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn is_production_root(
    node: &MethodNode<'_>,
    graph: &SymbolGraph,
    file_lines: &[&str],
    private_js_ts_package_files: &HashSet<String>,
    unresolved_sites_by_leaf: &HashMap<String, HashSet<(String, usize)>>,
    polymorphic_owners: &HashSet<String>,
    non_test_callable_value_leaves: &HashSet<String>,
    python_dunder_all: Option<&HashSet<String>>,
) -> bool {
    let method = node.method;
    let role = classify_file_role(&node.file.file_path);
    if matches!(
        role,
        FileRole::Entrypoint
            | FileRole::Script
            | FileRole::Example
            | FileRole::Fixture
            | FileRole::Docs
            | FileRole::Generated
    ) || is_compatibility_shim_record(node.file)
        || is_protocol_surface_module(node.file)
    {
        return true;
    }

    if is_language_protocol_method(method)
        || is_protocol_stub_method(method)
        || is_inline_anonymous_callback(method)
    {
        return true;
    }

    if matches!(
        method.name.as_str(),
        "main" | "init" | "default" | "constructor" | "fetch" | "scheduled" | "queue" | "alarm"
    ) {
        return true;
    }

    // Exported/public visibility rules per language:
    let in_private_js_ts = matches!(method.language.as_str(), "javascript" | "typescript")
        && private_js_ts_package_files.contains(&node.lower_path);
    if method.language == "python" {
        if python_dunder_all.is_some_and(|names| names.contains(&method.name)) {
            return true;
        }
        if is_entrypoint_like_filename(&node.lower_path) && method.is_exported {
            return true;
        }
    } else if (has_external_visibility(method) && !in_private_js_ts)
        || (in_private_js_ts && method.is_exported && is_entrypoint_like_filename(&node.lower_path))
    {
        return true;
    }

    // Decorator / attribute / framework registration check on the method or immediately preceding lines.
    if has_framework_or_registration_attribute(method, file_lines) {
        return true;
    }

    // Fail-closed if the compiler/symbol graph saw any unresolved reference to this leaf in production code,
    // or if this leaf is passed as a callable value in production code.
    if unresolved_sites_by_leaf
        .get(&method.name)
        .is_some_and(|sites| sites.iter().any(|(path, _)| !is_test_path(path)))
    {
        return true;
    }
    if non_test_callable_value_leaves.contains(&method.name) {
        return true;
    }

    // Check owner-based contracts: polymorphic classes/traits, object literals, or exported owners.
    if let Some(symbols) = graph.files.get(&node.file.file_path) {
        if let Some(def) = symbols.definitions.iter().find(|definition| {
            matches!(definition.kind, SymbolKind::Method)
                && definition.name == method.name
                && definition.start_line <= method.start_line
                && method.end_line <= definition.end_line
        }) && let Some(owner) = def.owner_type.as_deref()
        {
            if owner.starts_with("<object@") || polymorphic_owners.contains(owner) {
                return true;
            }
            if symbols.definitions.iter().any(|candidate| {
                matches!(candidate.kind, SymbolKind::Variable) && candidate.name == owner
            }) {
                return true;
            }
        }

        // Re-exported from an entrypoint/barrel or explicitly exported in a non-private package.
        if symbols.exports.iter().any(|export| {
            (export.local_symbol_name == method.name
                || export.source_symbol_name.as_deref() == Some(method.name.as_str()))
                && (!in_private_js_ts || is_entrypoint_like_filename(&node.lower_path))
        }) {
            return true;
        }
    }

    // Rust `impl Trait for Type` methods are dynamically/trait-dispatched.
    if method.language == "rust" && is_inside_rust_trait_impl(file_lines, method.start_line) {
        return true;
    }

    // String-literal reflection guard in the same file (e.g., getattr(obj, "method_name") or dispatch tables).
    let double_quoted = format!("\"{}\"", method.name);
    let single_quoted = format!("'{}'", method.name);
    if file_lines.iter().enumerate().any(|(idx, line)| {
        let line_no = idx + 1;
        !(method.start_line..=method.end_line).contains(&line_no)
            && (line.contains(&double_quoted) || line.contains(&single_quoted))
    }) {
        return true;
    }

    false
}

fn is_entrypoint_like_filename(lower_path: &str) -> bool {
    let file_name = lower_path.rsplit(['/', '\\']).next().unwrap_or(lower_path);
    matches!(
        file_name,
        "__init__.py"
            | "__main__.py"
            | "main.py"
            | "app.py"
            | "cli.py"
            | "server.py"
            | "wsgi.py"
            | "asgi.py"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.mjs"
            | "main.ts"
            | "main.js"
            | "worker.ts"
            | "server.ts"
            | "routes.ts"
            | "router.ts"
            | "lib.rs"
            | "main.rs"
    )
}

fn has_framework_or_registration_attribute(method: &MethodRecord, file_lines: &[&str]) -> bool {
    let start_idx = method.start_line.saturating_sub(1);
    let scan_from = start_idx.saturating_sub(6);
    let header_slice = &file_lines[scan_from..start_idx.min(file_lines.len())];
    let first_method_lines = method.source.lines().take(4);
    for line in header_slice
        .iter()
        .copied()
        .chain(first_method_lines)
        .map(str::trim)
    {
        if line.starts_with('@')
            || line.starts_with("#[")
            || line.starts_with("//go:")
            || line.contains("export default")
        {
            let lower = line.to_lowercase();
            // Skip plain comments or non-registration lint suppresses.
            if lower.starts_with("#[allow(")
                || lower.starts_with("#[expect(")
                || lower.starts_with("#[inline")
                || lower.starts_with("#[must_use")
                || lower.starts_with("#[doc")
            {
                continue;
            }
            return true;
        }
    }
    false
}

fn is_inside_rust_trait_impl(file_lines: &[&str], method_start_line: usize) -> bool {
    let start_idx = method_start_line.saturating_sub(1).min(file_lines.len());
    for line in file_lines[..start_idx].iter().rev().take(120) {
        let trimmed = line.trim();
        if trimmed.starts_with("impl ") || trimmed.starts_with("impl<") {
            return trimmed.contains(" for ");
        }
        if trimmed.starts_with("trait ") || trimmed.starts_with("pub trait ") {
            return true;
        }
        if trimmed == "}" && !line.starts_with([' ', '\t']) {
            return false;
        }
    }
    false
}

fn extract_python_dunder_all(source: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let Some(pos) = source.find("__all__") else {
        return names;
    };
    let tail = &source[pos..];
    let Some(open_rel) = tail.find(['[', '(']) else {
        return names;
    };
    let close_char = if tail.as_bytes()[open_rel] == b'[' {
        ']'
    } else {
        ')'
    };
    let inside = &tail[open_rel + 1..];
    let Some(close_rel) = inside.find(close_char) else {
        return names;
    };
    let body = &inside[..close_rel];
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if quote == b'"' || quote == b'\'' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i < bytes.len() {
                let candidate = body[start..i].trim();
                if !candidate.is_empty() && contains_identifier(candidate, candidate) {
                    names.insert(candidate.to_string());
                }
            }
        }
        i += 1;
    }
    names
}

fn unreachable_prod_component_stats(
    start: usize,
    nodes: &[MethodNode<'_>],
    forward: &[Vec<usize>],
    reverse: &[Vec<usize>],
    prod_reachable: &[bool],
    require_test_reachable: bool,
    test_depth: &[Option<usize>],
) -> (usize, bool) {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);
    let mut has_exported_root = false;

    while let Some(current) = queue.pop_front() {
        let has_prod_caller = reverse[current]
            .iter()
            .any(|&caller| !nodes[caller].is_test && !prod_reachable[caller]);
        if !has_prod_caller && nodes[current].is_exported {
            has_exported_root = true;
        }
        for &neighbor in forward[current].iter().chain(reverse[current].iter()) {
            if visited.contains(&neighbor) || nodes[neighbor].is_test || prod_reachable[neighbor] {
                continue;
            }
            let neighbor_is_test_reached = test_depth[neighbor].is_some();
            if neighbor_is_test_reached != require_test_reachable {
                continue;
            }
            visited.insert(neighbor);
            queue.push_back(neighbor);
        }
    }

    (visited.len(), has_exported_root)
}

fn collect_dead_ancestor_roots(
    start: usize,
    nodes: &[MethodNode<'_>],
    reverse: &[Vec<usize>],
    prod_reachable: &[bool],
) -> Vec<String> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut roots = Vec::new();
    visited.insert(start);
    queue.push_back(start);

    while let Some(current) = queue.pop_front() {
        let callers = reverse[current]
            .iter()
            .copied()
            .filter(|&caller| !nodes[caller].is_test && !prod_reachable[caller])
            .collect::<Vec<_>>();
        if callers.is_empty() {
            if current != start {
                roots.push(nodes[current].label.clone());
            }
        } else {
            for caller in callers {
                if visited.insert(caller) {
                    queue.push_back(caller);
                }
            }
        }
    }
    if roots.is_empty() {
        // Pure dead cycle: every node in the ancestor closure has an ancestor in the cycle.
        roots = visited
            .into_iter()
            .filter(|&id| id != start)
            .map(|id| nodes[id].label.clone())
            .collect();
    }
    roots.sort();
    roots.dedup();
    roots.truncate(3);
    roots
}

pub(super) fn lookup_reachability_finding<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a ReachabilityFinding> {
    index.reachability_by_method.get(&(
        file.file_path.to_lowercase(),
        method.name.clone(),
        method.start_line,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Reference;

    fn method(
        file_path: &str,
        name: &str,
        start_line: usize,
        end_line: usize,
        source: &str,
        is_exported: bool,
        references: Vec<Reference>,
    ) -> MethodRecord {
        MethodRecord {
            name: name.to_string(),
            file_path: file_path.to_string(),
            source: source.to_string(),
            loc: end_line - start_line + 1,
            param_count: 0,
            start_line,
            end_line,
            is_exported,
            language: "python".to_string(),
            nesting_depth: 0,
            real_ref_count: references.len(),
            references,
        }
    }

    #[test]
    fn detects_multi_hop_dead_internal_subgraph_and_ignores_reachable_chain() {
        let src_a = "def _dead_entry():\n    return _dead_leaf()\n\ndef _dead_leaf():\n    return 1\n\ndef main():\n    return _live_leaf()\n\ndef _live_leaf():\n    return 2\n";
        let file = FileRecord {
            file_path: "src/app/worker.py".to_string(),
            source: src_a.to_string(),
            language: "python".to_string(),
            methods: vec![
                method(
                    "src/app/worker.py",
                    "_dead_entry",
                    1,
                    2,
                    "def _dead_entry():\n    return _dead_leaf()",
                    false,
                    vec![],
                ),
                method(
                    "src/app/worker.py",
                    "_dead_leaf",
                    4,
                    5,
                    "def _dead_leaf():\n    return 1",
                    false,
                    vec![Reference {
                        file_path: "src/app/worker.py".to_string(),
                        line: 2,
                        snippet: "return _dead_leaf()".to_string(),
                    }],
                ),
                method(
                    "src/app/worker.py",
                    "main",
                    7,
                    8,
                    "def main():\n    return _live_leaf()",
                    true,
                    vec![],
                ),
                method(
                    "src/app/worker.py",
                    "_live_leaf",
                    10,
                    11,
                    "def _live_leaf():\n    return 2",
                    false,
                    vec![Reference {
                        file_path: "src/app/worker.py".to_string(),
                        line: 8,
                        snippet: "return _live_leaf()".to_string(),
                    }],
                ),
            ],
        };
        let files = vec![file];
        let mut by_path = HashMap::new();
        by_path.insert("src/app/worker.py".to_string(), 0);
        let lines = vec![files[0].source.lines().collect::<Vec<_>>()];
        let graph = SymbolGraph::new(".");

        let findings = build_reachability_index(
            &graph,
            &files,
            &by_path,
            &lines,
            &HashSet::new(),
            &HashSet::new(),
            &HashMap::new(),
        );

        let dead_leaf =
            findings.get(&("src/app/worker.py".to_string(), "_dead_leaf".to_string(), 4));
        assert!(
            matches!(
                dead_leaf,
                Some(ReachabilityFinding::DeadInternalSubgraph {
                    direct_caller_count: 1,
                    subgraph_size: 2,
                    ..
                })
            ),
            "expected dead internal subgraph on _dead_leaf, got {dead_leaf:?}"
        );
        assert!(
            !findings.contains_key(&(
                "src/app/worker.py".to_string(),
                "_live_leaf".to_string(),
                10,
            )),
            "reachable _live_leaf must not be flagged"
        );
    }

    #[test]
    fn detects_transitive_test_only_production_subgraph() {
        let prod_src = "def _helper_outer():\n    return _helper_inner()\n\ndef _helper_inner():\n    return 42\n";
        let test_src = "def test_outer():\n    assert _helper_outer() == 42\n";
        let files = vec![
            FileRecord {
                file_path: "src/app/helpers.py".to_string(),
                source: prod_src.to_string(),
                language: "python".to_string(),
                methods: vec![
                    method(
                        "src/app/helpers.py",
                        "_helper_outer",
                        1,
                        2,
                        "def _helper_outer():\n    return _helper_inner()",
                        false,
                        vec![Reference {
                            file_path: "tests/test_helpers.py".to_string(),
                            line: 2,
                            snippet: "assert _helper_outer() == 42".to_string(),
                        }],
                    ),
                    method(
                        "src/app/helpers.py",
                        "_helper_inner",
                        4,
                        5,
                        "def _helper_inner():\n    return 42",
                        false,
                        vec![Reference {
                            file_path: "src/app/helpers.py".to_string(),
                            line: 2,
                            snippet: "return _helper_inner()".to_string(),
                        }],
                    ),
                ],
            },
            FileRecord {
                file_path: "tests/test_helpers.py".to_string(),
                source: test_src.to_string(),
                language: "python".to_string(),
                methods: vec![method(
                    "tests/test_helpers.py",
                    "test_outer",
                    1,
                    2,
                    "def test_outer():\n    assert _helper_outer() == 42",
                    true,
                    vec![],
                )],
            },
        ];
        let mut by_path = HashMap::new();
        by_path.insert("src/app/helpers.py".to_string(), 0);
        by_path.insert("tests/test_helpers.py".to_string(), 1);
        let lines = files
            .iter()
            .map(|f| f.source.lines().collect::<Vec<_>>())
            .collect::<Vec<_>>();
        let graph = SymbolGraph::new(".");

        let findings = build_reachability_index(
            &graph,
            &files,
            &by_path,
            &lines,
            &HashSet::new(),
            &HashSet::new(),
            &HashMap::new(),
        );

        let inner = findings.get(&(
            "src/app/helpers.py".to_string(),
            "_helper_inner".to_string(),
            4,
        ));
        assert!(
            matches!(
                inner,
                Some(ReachabilityFinding::TransitiveTestOnlySubgraph {
                    direct_prod_caller_count: 1,
                    subgraph_size: 2,
                    depth_from_test: 2,
                    ..
                })
            ),
            "expected transitive test-only subgraph on _helper_inner, got {inner:?}"
        );
    }
}
