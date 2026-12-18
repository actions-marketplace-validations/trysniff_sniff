use super::{DossierRepositoryIndex, contains_identifier, is_test_path};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeSet, HashMap, HashSet};

pub(super) type SummaryMethodKey = (String, String, usize);

const MAX_PROPAGATION_HOPS: usize = 3;
const MAX_SUMMARIZED_CALLEES_PER_CALLER: usize = 6;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MethodEffects {
    swallows_errors: bool,
    returns_none_or_empty: bool,
    performs_network_io: bool,
    performs_subprocess: bool,
    performs_fs_write: bool,
    performs_db_or_kv_write: bool,
    mutates_workflow_state: bool,
    raises: BTreeSet<String>,
}

impl MethodEffects {
    fn is_empty(&self) -> bool {
        !self.swallows_errors
            && !self.returns_none_or_empty
            && !self.performs_network_io
            && !self.performs_subprocess
            && !self.performs_fs_write
            && !self.performs_db_or_kv_write
            && !self.mutates_workflow_state
            && self.raises.is_empty()
    }

    fn merge_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        macro_rules! or_flag {
            ($field:ident) => {
                if other.$field && !self.$field {
                    self.$field = true;
                    changed = true;
                }
            };
        }
        or_flag!(swallows_errors);
        or_flag!(returns_none_or_empty);
        or_flag!(performs_network_io);
        or_flag!(performs_subprocess);
        or_flag!(performs_fs_write);
        or_flag!(performs_db_or_kv_write);
        or_flag!(mutates_workflow_state);
        for err in &other.raises {
            if self.raises.len() < 4 && self.raises.insert(err.clone()) {
                changed = true;
            }
        }
        changed
    }

    fn priority_score(&self) -> usize {
        let mut score = 0;
        if self.swallows_errors {
            score += 50;
        }
        if self.performs_db_or_kv_write {
            score += 35;
        }
        if self.performs_network_io {
            score += 30;
        }
        if self.performs_subprocess {
            score += 30;
        }
        if self.performs_fs_write {
            score += 25;
        }
        if !self.raises.is_empty() {
            score += 20;
        }
        if self.returns_none_or_empty {
            score += 15;
        }
        if self.mutates_workflow_state {
            score += 15;
        }
        score
    }

    fn describe(&self) -> Vec<String> {
        let mut parts = Vec::new();
        if self.swallows_errors {
            parts.push("swallows errors with fallback/empty handler".to_string());
        }
        if self.performs_subprocess {
            parts.push("runs subprocess".to_string());
        }
        if self.performs_network_io {
            parts.push("performs network/HTTP I/O".to_string());
        }
        if self.performs_fs_write {
            parts.push("writes/deletes filesystem".to_string());
        }
        if self.performs_db_or_kv_write {
            parts.push("writes DB/KV state".to_string());
        }
        if self.mutates_workflow_state {
            parts.push("mutates workflow status/state".to_string());
        }
        if !self.raises.is_empty() {
            let names = self.raises.iter().take(3).cloned().collect::<Vec<_>>();
            parts.push(format!("raises/throws {}", names.join(", ")));
        }
        if self.returns_none_or_empty {
            parts.push("can return None/null/empty fallback".to_string());
        }
        parts
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CalleeSummaryEntry {
    pub(super) callee_label: String,
    pub(super) summary: String,
    priority: usize,
}

pub(super) fn render_callee_summaries(entries: &[CalleeSummaryEntry]) -> String {
    let mut lines = vec!["interprocedural callee behavioral summaries:".to_string()];
    for entry in entries {
        lines.push(format!("  - `{}`: {}", entry.callee_label, entry.summary));
    }
    lines.join("\n")
}

struct SummaryNode<'a> {
    method: &'a MethodRecord,
    lower_path: String,
    is_test: bool,
    label: String,
}

pub(super) fn build_callee_summary_index(
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
) -> HashMap<SummaryMethodKey, Vec<CalleeSummaryEntry>> {
    let mut nodes = Vec::<SummaryNode<'_>>::new();
    let mut methods_in_file = vec![Vec::<(usize, usize, usize)>::new(); file_records.len()];

    for (file_index, file) in file_records.iter().enumerate() {
        let lower_path = file.file_path.to_lowercase();
        let file_is_test = is_test_path(&lower_path);
        for method in &file.methods {
            let node_id = nodes.len();
            let is_test = file_is_test
                || test_runner_methods.contains(&(lower_path.clone(), method.start_line));
            let label = format!(
                "{}:{}::{}",
                short_path(&file.file_path),
                method.start_line,
                method.name
            );
            nodes.push(SummaryNode {
                method,
                lower_path: lower_path.clone(),
                is_test,
                label,
            });
            methods_in_file[file_index].push((node_id, method.start_line, method.end_line));
        }
    }

    let node_count = nodes.len();
    if node_count == 0 {
        return HashMap::new();
    }

    // 1. Build caller -> resolved callees graph.
    let mut forward = vec![Vec::<usize>::new(); node_count];
    for (callee_id, node) in nodes.iter().enumerate() {
        let mut seen = HashSet::new();
        for reference in &node.method.references {
            let ref_lower = reference.file_path.to_lowercase();
            let Some(&caller_file_idx) = files_by_lower_path.get(&ref_lower) else {
                continue;
            };
            let enclosing = methods_in_file[caller_file_idx]
                .iter()
                .filter(|&&(cand_id, start, end)| {
                    cand_id != callee_id && start <= reference.line && reference.line <= end
                })
                .min_by_key(|&&(_, start, end)| end.saturating_sub(start))
                .map(|&(cand_id, _, _)| cand_id);
            if let Some(caller_id) = enclosing
                && seen.insert(caller_id)
            {
                forward[caller_id].push(callee_id);
            }
        }
    }

    // 2. Extract direct local behavioral effects for every production method.
    let direct: Vec<MethodEffects> = nodes
        .iter()
        .map(|node| {
            if node.is_test {
                MethodEffects::default()
            } else {
                extract_direct_effects(node.method)
            }
        })
        .collect();

    // 3. Propagate bottom-up up to MAX_PROPAGATION_HOPS (cycle-safe fixed-point).
    let mut combined = direct.clone();
    for _ in 0..MAX_PROPAGATION_HOPS {
        let snapshot = combined.clone();
        let mut any_changed = false;
        for caller_id in 0..node_count {
            if nodes[caller_id].is_test {
                continue;
            }
            for &callee_id in &forward[caller_id] {
                if nodes[callee_id].is_test {
                    continue;
                }
                // Propagate I/O, mutation, error swallowing, and raises bottom-up.
                // Note: `returns_none_or_empty` is kept direct-only because callers often handle
                // or unwrap a callee's None/empty return without returning None themselves.
                let mut propagated = snapshot[callee_id].clone();
                propagated.returns_none_or_empty = false;
                if combined[caller_id].merge_from(&propagated) {
                    any_changed = true;
                }
            }
        }
        if !any_changed {
            break;
        }
    }

    // 4. Build top-6 callee summaries for each production caller.
    let mut index = HashMap::new();
    for (caller_id, node) in nodes.iter().enumerate() {
        if node.is_test || forward[caller_id].is_empty() {
            continue;
        }
        let mut entries = Vec::<CalleeSummaryEntry>::new();
        for &callee_id in &forward[caller_id] {
            if nodes[callee_id].is_test {
                continue;
            }
            let total_eff = &combined[callee_id];
            if total_eff.is_empty() {
                continue;
            }
            let direct_eff = &direct[callee_id];
            let has_transitive_extra = *total_eff != *direct_eff;
            let scope_tag = if direct_eff.is_empty() {
                "via transitive callee"
            } else if has_transitive_extra {
                "direct + via callee"
            } else {
                "direct"
            };
            let parts = total_eff.describe();
            if parts.is_empty() {
                continue;
            }
            entries.push(CalleeSummaryEntry {
                callee_label: nodes[callee_id].label.clone(),
                summary: format!("{} ({scope_tag})", parts.join("; ")),
                priority: total_eff.priority_score(),
            });
        }
        if entries.is_empty() {
            continue;
        }
        entries.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.callee_label.cmp(&b.callee_label))
        });
        entries.truncate(MAX_SUMMARIZED_CALLEES_PER_CALLER);
        index.insert(
            (
                node.lower_path.clone(),
                node.method.name.clone(),
                node.method.start_line,
            ),
            entries,
        );
    }

    index
}

fn extract_direct_effects(method: &MethodRecord) -> MethodEffects {
    let mut effects = MethodEffects::default();
    let lines: Vec<&str> = method.source.lines().collect();

    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        // 1. Explicit None / null / empty fallback returns.
        if is_none_or_empty_return(trimmed, &method.language) {
            effects.returns_none_or_empty = true;
        }

        // 2. Swallowed exceptions (`except ...:` / `catch ...` followed by fallback return or pass/empty without re-raising).
        if is_swallowed_error_handler(&lines, idx, &method.language) {
            effects.swallows_errors = true;
        }

        // 3. Explicit raise / throw / panic.
        if let Some(err_name) = extract_raised_error_name(trimmed)
            && effects.raises.len() < 4
        {
            effects.raises.insert(err_name);
        }

        // Strip quoted string contents before matching code-level API calls so
        // string constants mentioning e.g. `"subprocess."` or `"fetch("` never
        // trigger false I/O effects.
        let code_only = strip_quoted_string_contents(trimmed);

        // 4. Subprocess / shell execution.
        if code_only.contains("subprocess.")
            || code_only.contains("Command::new(")
            || code_only.contains("exec.Command(")
            || code_only.contains("child_process")
            || code_only.contains("ProcessBuilder(")
            || contains_identifier(&code_only, "execFile")
            || contains_identifier(&code_only, "execSync")
            || contains_identifier(&code_only, "spawnSync")
        {
            effects.performs_subprocess = true;
        }

        // 5. Network / HTTP I/O.
        if code_only.contains("fetch(")
            || code_only.contains("requests.")
            || code_only.contains("urllib.request")
            || code_only.contains("httpx.")
            || code_only.contains("aiohttp.")
            || code_only.contains("reqwest::")
            || code_only.contains("http.NewRequest")
            || code_only.contains("http.Get(")
            || code_only.contains("http.Post(")
            || code_only.contains("urlopen(")
        {
            effects.performs_network_io = true;
        }

        // 6. Filesystem mutation.
        if code_only.contains(".write_text(")
            || code_only.contains(".write_bytes(")
            || code_only.contains("fs::write(")
            || code_only.contains("fs::remove_")
            || code_only.contains("fs::rename(")
            || code_only.contains("writeFile(")
            || code_only.contains("writeFileSync(")
            || code_only.contains("unlinkSync(")
            || code_only.contains("os.remove(")
            || code_only.contains("os.unlink(")
            || code_only.contains("shutil.rmtree(")
            || (code_only.contains("open(")
                && (trimmed.contains("\"w\"") || trimmed.contains("'w'")))
        {
            effects.performs_fs_write = true;
        }

        // 7. DB / KV state writes.
        if (code_only.contains(".execute(")
            && (trimmed.contains("INSERT INTO")
                || trimmed.contains("UPDATE ")
                || trimmed.contains("DELETE FROM")))
            || code_only.contains(".commit(")
            || code_only.contains("KV.put(")
            || code_only.contains("kv.put(")
            || code_only.contains("KV.delete(")
            || code_only.contains("kv.delete(")
        {
            effects.performs_db_or_kv_write = true;
        }

        // 8. Workflow status/state field mutation.
        if is_status_field_mutation(&code_only) {
            effects.mutates_workflow_state = true;
        }
    }

    effects
}

fn strip_quoted_string_contents(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut active_quote: Option<char> = None;
    while let Some(ch) = chars.next() {
        if let Some(q) = active_quote {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == q {
                out.push(q);
                active_quote = None;
            }
        } else if ch == '"' || ch == '\'' || ch == '`' {
            out.push(ch);
            active_quote = Some(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_none_or_empty_return(trimmed: &str, language: &str) -> bool {
    let cleaned = trimmed.trim_end_matches(';').trim();
    if matches!(
        cleaned,
        "return None"
            | "return null"
            | "return undefined"
            | "return \"\""
            | "return ''"
            | "return []"
            | "return {}"
            | "return Ok(None)"
            | "return None;"
            | "None"
    ) {
        return true;
    }
    if language == "go" && (cleaned == "return nil" || cleaned.ends_with(", nil")) {
        return false; // `return val, nil` is Go's happy path, NOT a None/error fallback!
    }
    if language == "go" && cleaned == "return \"\"" {
        return true;
    }
    false
}

fn is_swallowed_error_handler(lines: &[&str], idx: usize, language: &str) -> bool {
    let trimmed = lines[idx].trim();
    if language == "python" {
        if !(trimmed.starts_with("except ") || trimmed.starts_with("except:")) {
            return false;
        }
        let except_indent = lines[idx].len() - lines[idx].trim_start_matches([' ', '\t']).len();
        let mut saw_fallback_or_pass = false;
        let mut saw_reraise = false;
        for body_line in lines.iter().skip(idx + 1).take(12) {
            let bt = body_line.trim();
            if bt.is_empty() || bt.starts_with('#') {
                continue;
            }
            let indent = body_line.len() - body_line.trim_start_matches([' ', '\t']).len();
            if indent <= except_indent {
                break;
            }
            if bt.starts_with("raise") {
                saw_reraise = true;
            }
            if matches!(
                bt,
                "pass"
                    | "return None"
                    | "return \"\""
                    | "return ''"
                    | "return []"
                    | "return {}"
                    | "return False"
                    | "return 0"
                    | "continue"
            ) {
                saw_fallback_or_pass = true;
            }
        }
        return saw_fallback_or_pass && !saw_reraise;
    }

    // Brace languages (JS/TS, Kotlin): `catch (...) { ... }`
    if trimmed.starts_with("catch") || trimmed.contains("} catch") {
        // Inline empty catch: `catch {}` or `catch (e) {}`
        if trimmed.contains("{}") || trimmed.contains("{ }") {
            return true;
        }
        let mut saw_fallback = false;
        let mut saw_rethrow = false;
        let mut depth = 0i32;
        let mut opened = false;
        for body_line in lines.iter().skip(idx).take(14) {
            let bt = body_line.trim();
            for ch in bt.chars() {
                if ch == '{' {
                    depth += 1;
                    opened = true;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            if bt.contains("throw ") || bt.contains("rethrow") {
                saw_rethrow = true;
            }
            let c = bt.trim_end_matches(';').trim();
            if matches!(
                c,
                "return null"
                    | "return undefined"
                    | "return \"\""
                    | "return ''"
                    | "return false"
                    | "return []"
                    | "return {}"
                    | "return 0"
                    | "return"
            ) {
                saw_fallback = true;
            }
            if opened && depth <= 0 {
                break;
            }
        }
        return saw_fallback && !saw_rethrow;
    }

    false
}

fn extract_raised_error_name(trimmed: &str) -> Option<String> {
    let rest = if let Some(r) = trimmed.strip_prefix("raise ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("throw new ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("throw ") {
        r
    } else if trimmed.starts_with("panic!(") {
        return Some("panic!".to_string());
    } else {
        return None;
    };
    let ident_end = rest
        .char_indices()
        .find(|&(_, ch)| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '.'))
        .map(|(i, _)| i)
        .unwrap_or(rest.len());
    let name = rest[..ident_end].rsplit('.').next().unwrap_or("");
    (!name.is_empty() && name.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .then(|| name.to_string())
}

fn is_status_field_mutation(trimmed: &str) -> bool {
    const MARKERS: &[&str] = &[
        ".status =",
        ".state =",
        ".phase =",
        ".stage =",
        ".outcome =",
        ".verdict =",
        "Status =",
        "State =",
    ];
    MARKERS.iter().any(|marker| {
        if let Some(pos) = trimmed.find(marker) {
            let after = trimmed.as_bytes().get(pos + marker.len()).copied();
            after != Some(b'=')
        } else {
            false
        }
    })
}

fn short_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    if parts.len() <= 3 {
        normalized
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

pub(super) fn lookup_callee_summaries<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [CalleeSummaryEntry]> {
    index
        .callee_summaries_by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Reference;

    fn py_method(
        file_path: &str,
        name: &str,
        start_line: usize,
        end_line: usize,
        source: &str,
        references: Vec<Reference>,
    ) -> MethodRecord {
        MethodRecord {
            name: name.to_string(),
            file_path: file_path.to_string(),
            source: source.to_string(),
            loc: end_line - start_line + 1,
            param_count: 1,
            start_line,
            end_line,
            is_exported: true,
            language: "python".to_string(),
            nesting_depth: 1,
            real_ref_count: references.len(),
            references,
        }
    }

    #[test]
    fn propagates_swallowed_errors_subprocess_and_raises_bottom_up() {
        let leaf_src = "def run_git(cmd):\n    try:\n        return subprocess.check_output(cmd)\n    except Exception:\n        return \"\"\n";
        let mid_src = "def fetch_tag():\n    out = run_git([\"git\", \"tag\"])\n    if not out:\n        raise RuntimeError(\"missing\")\n    return out\n";
        let top_src = "def preview_release():\n    return fetch_tag()\n";

        let files = vec![
            FileRecord {
                file_path: "src/app/git.py".to_string(),
                source: leaf_src.to_string(),
                language: "python".to_string(),
                methods: vec![py_method(
                    "src/app/git.py",
                    "run_git",
                    1,
                    5,
                    leaf_src,
                    vec![Reference {
                        file_path: "src/app/tags.py".to_string(),
                        line: 2,
                        snippet: "out = run_git([\"git\", \"tag\"])".to_string(),
                    }],
                )],
            },
            FileRecord {
                file_path: "src/app/tags.py".to_string(),
                source: mid_src.to_string(),
                language: "python".to_string(),
                methods: vec![py_method(
                    "src/app/tags.py",
                    "fetch_tag",
                    1,
                    5,
                    mid_src,
                    vec![Reference {
                        file_path: "src/app/preview.py".to_string(),
                        line: 2,
                        snippet: "return fetch_tag()".to_string(),
                    }],
                )],
            },
            FileRecord {
                file_path: "src/app/preview.py".to_string(),
                source: top_src.to_string(),
                language: "python".to_string(),
                methods: vec![py_method(
                    "src/app/preview.py",
                    "preview_release",
                    1,
                    2,
                    top_src,
                    vec![],
                )],
            },
        ];

        let mut by_path = HashMap::new();
        by_path.insert("src/app/git.py".to_string(), 0);
        by_path.insert("src/app/tags.py".to_string(), 1);
        by_path.insert("src/app/preview.py".to_string(), 2);

        let index = build_callee_summary_index(&files, &by_path, &HashSet::new());

        let mid_callees = index
            .get(&("src/app/tags.py".to_string(), "fetch_tag".to_string(), 1))
            .expect("fetch_tag should receive summary of run_git");
        assert!(
            mid_callees[0].summary.contains("swallows errors")
                && mid_callees[0].summary.contains("runs subprocess")
                && mid_callees[0].summary.contains("direct"),
            "unexpected run_git summary: {:?}",
            mid_callees[0]
        );

        let top_callees = index
            .get(&(
                "src/app/preview.py".to_string(),
                "preview_release".to_string(),
                1,
            ))
            .expect("preview_release should receive transitive summary of fetch_tag");
        assert!(
            top_callees[0]
                .summary
                .contains("raises/throws RuntimeError")
                && top_callees[0].summary.contains("runs subprocess")
                && top_callees[0].summary.contains("swallows errors")
                && top_callees[0].summary.contains("direct + via callee"),
            "unexpected transitive fetch_tag summary: {:?}",
            top_callees[0]
        );
    }

    #[test]
    fn quoted_string_literals_do_not_trigger_false_io_effects() {
        let method = py_method(
            "src/app/matcher.py",
            "mentions_io",
            1,
            3,
            "def mentions_io(text):\n    return \"subprocess.\" in text or \"fetch(\" in text\n",
            vec![],
        );
        let effects = extract_direct_effects(&method);
        assert!(
            effects.is_empty(),
            "quoted strings must not trigger I/O effects, got {effects:?}"
        );
    }
}
