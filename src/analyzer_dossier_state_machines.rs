use super::{DossierRepositoryIndex, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) type StateMachineMethodKey = (String, String, usize);

const MIN_SCATTERED_STATE_VALUES: usize = 3;
const MIN_SCATTERED_WRITE_FILES: usize = 2;
const MIN_SCATTERED_TOUCHING_FILES: usize = 3;
const MIN_FLAG_SOUP_FLAGS: usize = 5;
const MIN_FLAG_SOUP_BRANCHES: usize = 4;
const MIN_FLAG_SOUP_LOC: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StateMachineFinding {
    ScatteredStateField {
        field_name: String,
        local_writes: Vec<String>,
        local_checks: Vec<String>,
        total_files: usize,
        writer_count: usize,
        reader_count: usize,
        all_written_values: Vec<String>,
        all_checked_values: Vec<String>,
        checked_not_written: Vec<String>,
        peer_writers: Vec<String>,
        peer_readers: Vec<String>,
    },
    BooleanFlagSoup {
        flags: Vec<String>,
        branch_count: usize,
    },
}

impl StateMachineFinding {
    pub(super) fn render(&self) -> String {
        match self {
            Self::ScatteredStateField {
                field_name,
                local_writes,
                local_checks,
                total_files,
                writer_count,
                reader_count,
                all_written_values,
                all_checked_values,
                checked_not_written,
                peer_writers,
                peer_readers,
            } => {
                let mut parts = Vec::new();
                if !local_writes.is_empty() {
                    parts.push(format!("this method writes [{}]", local_writes.join(", ")));
                }
                if !local_checks.is_empty() {
                    parts.push(format!("this method checks [{}]", local_checks.join(", ")));
                }
                let mut detail = format!(
                    "implicit state machine observation: workflow field `{field_name}` is scattered across {total_files} production files ({writer_count} writer method(s), {reader_count} branching reader method(s)); {}",
                    parts.join(" and ")
                );
                if !all_written_values.is_empty() {
                    detail.push_str(&format!(
                        "; repo-written values: [{}]",
                        all_written_values.join(", ")
                    ));
                }
                if !all_checked_values.is_empty() {
                    detail.push_str(&format!(
                        "; repo-checked values: [{}]",
                        all_checked_values.join(", ")
                    ));
                }
                if !checked_not_written.is_empty() {
                    detail.push_str(&format!(
                        "; checked-only values (not literally assigned in scanned production files — verify external input vs stale state): [{}]",
                        checked_not_written.join(", ")
                    ));
                }
                if !peer_writers.is_empty() {
                    detail.push_str(&format!("; peer writers: {}", peer_writers.join(", ")));
                }
                if !peer_readers.is_empty() {
                    detail.push_str(&format!("; peer readers: {}", peer_readers.join(", ")));
                }
                detail
            }
            Self::BooleanFlagSoup {
                flags,
                branch_count,
            } => format!(
                "implicit state machine observation (boolean flag soup): {} distinct boolean state flags ({}) participate across {branch_count} conditional branches in this method (weigh whether an explicit state enum/transition model would eliminate implicit state combinations)",
                flags.len(),
                flags.join(", ")
            ),
        }
    }
}

#[derive(Default)]
struct MethodFieldUsage {
    writes: BTreeSet<String>,
    checks: BTreeSet<String>,
}

#[derive(Default)]
struct RepoFieldStats {
    display_name: String,
    write_files: BTreeSet<String>,
    all_files: BTreeSet<String>,
    writer_methods: BTreeMap<StateMachineMethodKey, String>,
    reader_methods: BTreeMap<StateMachineMethodKey, String>,
    written_values: BTreeSet<String>,
    checked_values: BTreeSet<String>,
    per_method: HashMap<StateMachineMethodKey, MethodFieldUsage>,
}

pub(super) fn build_state_machine_index(
    file_records: &[FileRecord],
    test_runner_methods: &HashSet<(String, usize)>,
) -> HashMap<StateMachineMethodKey, Vec<StateMachineFinding>> {
    let mut field_stats = BTreeMap::<String, RepoFieldStats>::new();
    let mut findings = HashMap::<StateMachineMethodKey, Vec<StateMachineFinding>>::new();

    for file in file_records {
        let lower_path = file.file_path.to_lowercase();
        if is_test_path(&lower_path) {
            continue;
        }
        let role = classify_file_role(&file.file_path);
        if matches!(
            role,
            FileRole::Test
                | FileRole::Example
                | FileRole::Fixture
                | FileRole::Docs
                | FileRole::Generated
        ) {
            continue;
        }

        for method in &file.methods {
            if test_runner_methods.contains(&(lower_path.clone(), method.start_line)) {
                continue;
            }
            let key: StateMachineMethodKey =
                (lower_path.clone(), method.name.clone(), method.start_line);
            let label = format!(
                "{}:{}::{}",
                short_path(&file.file_path),
                method.start_line,
                method.name
            );

            // 1. Collect workflow state field writes & checks.
            let local_fields = extract_method_state_field_usage(method);
            for (raw_field, usage) in local_fields {
                if usage.writes.is_empty() && usage.checks.is_empty() {
                    continue;
                }
                let canonical = canonical_field_key(&raw_field);
                let stats = field_stats
                    .entry(canonical)
                    .or_insert_with(|| RepoFieldStats {
                        display_name: raw_field.clone(),
                        ..RepoFieldStats::default()
                    });
                stats.all_files.insert(lower_path.clone());
                if !usage.writes.is_empty() {
                    stats.write_files.insert(lower_path.clone());
                    stats.writer_methods.insert(key.clone(), label.clone());
                    stats.written_values.extend(usage.writes.iter().cloned());
                }
                if !usage.checks.is_empty() {
                    stats.reader_methods.insert(key.clone(), label.clone());
                    stats.checked_values.extend(usage.checks.iter().cloned());
                }
                let entry = stats.per_method.entry(key.clone()).or_default();
                entry.writes.extend(usage.writes);
                entry.checks.extend(usage.checks);
            }

            // 2. Detect local boolean flag-soup clusters.
            if method.loc >= MIN_FLAG_SOUP_LOC
                && let Some((flags, branch_count)) = detect_boolean_flag_soup(method)
            {
                findings
                    .entry(key)
                    .or_default()
                    .push(StateMachineFinding::BooleanFlagSoup {
                        flags,
                        branch_count,
                    });
            }
        }
    }

    // 3. Emit scattered state machine observations for workflow fields that truly span
    //    multiple files and encode >= 3 distinct state values.
    for stats in field_stats.values() {
        let mut union_values = stats.written_values.clone();
        union_values.extend(stats.checked_values.iter().cloned());
        if union_values.len() < MIN_SCATTERED_STATE_VALUES
            || stats.write_files.len() < MIN_SCATTERED_WRITE_FILES
            || stats.all_files.len() < MIN_SCATTERED_TOUCHING_FILES
            || stats.reader_methods.is_empty()
        {
            continue;
        }
        // Skip overly generic single-word `status` / `mode` / `state` if it spans huge unrelated
        // subsystems (> 18 values usually means heterogeneous HTTP/CLI/UI statuses rather than one workflow).
        if union_values.len() > 18 {
            continue;
        }

        let all_written: Vec<String> = stats.written_values.iter().take(10).cloned().collect();
        let all_checked: Vec<String> = stats.checked_values.iter().take(10).cloned().collect();
        let checked_not_written: Vec<String> = if stats.written_values.len() >= 2 {
            stats
                .checked_values
                .difference(&stats.written_values)
                .take(4)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        for (method_key, usage) in &stats.per_method {
            // Only attach to methods that actually write or branch on at least 1 state value,
            // and cap per-method state-field annotations to 2 highest-signal fields.
            let existing_scattered = findings.get(method_key).map_or(0, |list| {
                list.iter()
                    .filter(|f| matches!(f, StateMachineFinding::ScatteredStateField { .. }))
                    .count()
            });
            if existing_scattered >= 2 {
                continue;
            }
            let peer_writers = stats
                .writer_methods
                .iter()
                .filter(|(k, _)| *k != method_key)
                .map(|(_, label)| label.clone())
                .take(4)
                .collect::<Vec<_>>();
            let peer_readers = stats
                .reader_methods
                .iter()
                .filter(|(k, _)| *k != method_key)
                .map(|(_, label)| label.clone())
                .take(4)
                .collect::<Vec<_>>();

            findings.entry(method_key.clone()).or_default().push(
                StateMachineFinding::ScatteredStateField {
                    field_name: stats.display_name.clone(),
                    local_writes: usage.writes.iter().take(6).cloned().collect(),
                    local_checks: usage.checks.iter().take(6).cloned().collect(),
                    total_files: stats.all_files.len(),
                    writer_count: stats.writer_methods.len(),
                    reader_count: stats.reader_methods.len(),
                    all_written_values: all_written.clone(),
                    all_checked_values: all_checked.clone(),
                    checked_not_written: checked_not_written.clone(),
                    peer_writers,
                    peer_readers,
                },
            );
        }
    }

    findings
}

fn extract_method_state_field_usage(method: &MethodRecord) -> BTreeMap<String, MethodFieldUsage> {
    let mut usage = BTreeMap::<String, MethodFieldUsage>::new();
    let mut active_match_field: Option<String> = None;

    for raw_line in method.source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let line = strip_inline_comment(trimmed, &method.language);
        if line.is_empty() {
            continue;
        }

        // Track `switch (x.status)` / `match x.status` / `when (x.status)` headers.
        if let Some(matched_field) = extract_switch_or_match_field(line) {
            active_match_field = Some(matched_field);
            continue;
        }
        if let Some(ref field) = active_match_field {
            if line == "}" {
                active_match_field = None;
            } else if let Some(vals) = extract_case_or_arm_values(line) {
                let entry = usage.entry(field.clone()).or_default();
                entry.checks.extend(vals);
            }
        }

        // Scan comparisons: `field == "val"`, `field != "val"`, `field in {"a", "b"}`, etc.
        scan_line_checks(line, &mut usage);

        // Scan writes: `obj.field = "val"`, `field="val"`, `"field": "val"`, `field: "val"`.
        scan_line_writes(line, &mut usage);
    }

    usage
}

fn scan_line_checks(line: &str, usage: &mut BTreeMap<String, MethodFieldUsage>) {
    // Pattern 1: `<ident> (==|!=|===|!==) <literal/enum>`
    for op in ["===", "!==", "==", "!="] {
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(op) {
            let pos = offset + rel;
            let lhs = line[..pos].trim_end();
            let rhs = line[pos + op.len()..].trim_start();
            let local_lhs = lhs
                .rsplit(['&', '|', '(', ',', ';', '?'])
                .next()
                .unwrap_or(lhs)
                .trim();
            let is_typeof_check = local_lhs.starts_with("typeof ")
                || local_lhs.starts_with("typeof(")
                || local_lhs.contains(" typeof ")
                || local_lhs.contains(" typeof(")
                || local_lhs.contains("!typeof ")
                || local_lhs.contains("!typeof(");
            if !is_typeof_check
                && let Some(field) = trailing_workflow_field(lhs)
                && let Some(val) = leading_state_value(rhs)
            {
                usage.entry(field).or_default().checks.insert(val);
            }
            offset = pos + op.len();
        }
    }

    // Pattern 2: `<ident> in { "a", "b" }` / `<ident> not in ("a", "b")` (Python / Kotlin / JS)
    for kw in [" not in ", " in "] {
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(kw) {
            let pos = offset + rel;
            let lhs = line[..pos].trim_end();
            let rhs = line[pos + kw.len()..].trim_start();
            if let Some(field) = trailing_workflow_field(lhs)
                && matches!(rhs.as_bytes().first(), Some(b'{' | b'[' | b'('))
            {
                let vals = extract_collection_state_values(rhs);
                if !vals.is_empty() {
                    usage.entry(field).or_default().checks.extend(vals);
                }
            }
            offset = pos + kw.len();
        }
    }
}

fn scan_line_writes(line: &str, usage: &mut BTreeMap<String, MethodFieldUsage>) {
    // Skip function signature lines (`def foo(status: str = "pending")`) — default parameter
    // declarations are not runtime state transitions unless we explicitly want them, and skipping
    // `def ` / `fn ` / `function ` avoids noisy default-arg hits.
    if line.starts_with("def ")
        || line.starts_with("async def ")
        || line.starts_with("fn ")
        || line.starts_with("pub fn ")
        || line.starts_with("function ")
        || line.starts_with("export function ")
    {
        return;
    }

    // Pattern 1: `obj.status = "published"` or `status="published"` (single `=`, not `==`/`!=`/`<=`/`>=`/`=>`).
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let prev = i.checked_sub(1).map(|idx| bytes[idx]);
            let next = bytes.get(i + 1).copied();
            let is_single_eq = !matches!(prev, Some(b'=' | b'!' | b'<' | b'>' | b':'))
                && !matches!(next, Some(b'=' | b'>'));
            if is_single_eq {
                let lhs = line[..i].trim_end();
                let rhs = line[i + 1..].trim_start();
                if let Some(field) = trailing_workflow_field(lhs)
                    && let Some(val) = leading_state_value(rhs)
                {
                    usage.entry(field).or_default().writes.insert(val);
                }
            }
        }
        i += 1;
    }

    // Pattern 2: dict/struct/JSON field literal `"status": "published"` or `status: "published"`.
    let mut offset = 0;
    while let Some(rel) = line[offset..].find(':') {
        let pos = offset + rel;
        let prev = pos.checked_sub(1).map(|idx| bytes[idx]);
        let next = bytes.get(pos + 1).copied();
        if prev != Some(b':') && next != Some(b':') && next != Some(b'=') {
            let lhs = line[..pos].trim_end();
            let rhs = line[pos + 1..].trim_start();
            // Reject type annotations like `status: str` by requiring rhs to start with a literal or enum variant.
            let field = lhs
                .strip_suffix('"')
                .and_then(|s| s.rsplit_once('"').map(|(_, name)| name))
                .or_else(|| {
                    lhs.strip_suffix('\'')
                        .and_then(|s| s.rsplit_once('\'').map(|(_, name)| name))
                })
                .filter(|name| is_workflow_state_field(name))
                .map(str::to_string)
                .or_else(|| trailing_workflow_field(lhs));
            if let Some(field) = field
                && let Some(val) = leading_state_value(rhs)
            {
                usage.entry(field).or_default().writes.insert(val);
            }
        }
        offset = pos + 1;
    }
}

fn extract_switch_or_match_field(line: &str) -> Option<String> {
    let rest = line
        .strip_prefix("match ")
        .or_else(|| line.strip_prefix("switch "))
        .or_else(|| line.strip_prefix("switch("))
        .or_else(|| line.strip_prefix("when "))
        .or_else(|| line.strip_prefix("when("))?;
    let expr = rest
        .trim_start_matches('(')
        .split(['{', ')', ':'])
        .next()?
        .trim();
    trailing_workflow_field(expr)
}

fn extract_case_or_arm_values(line: &str) -> Option<Vec<String>> {
    let candidate = if let Some(rest) = line.strip_prefix("case ") {
        rest.split(':').next()?
    } else if let Some((lhs, _)) = line.split_once("=>") {
        lhs
    } else if let Some((lhs, _)) = line.split_once("->") {
        lhs
    } else {
        return None;
    };
    let mut vals = Vec::new();
    for piece in candidate.split(['|', ',']) {
        let piece = piece.trim();
        if let Some(val) = leading_state_value(piece) {
            vals.push(val);
        }
    }
    (!vals.is_empty()).then_some(vals)
}

fn trailing_workflow_field(lhs: &str) -> Option<String> {
    let trimmed = lhs.trim_end().trim_end_matches(')');
    // Support dict indexing `payload["status"]` / `row['state']` as well as `obj.status` / `status`.
    if let Some(inner) = trimmed.strip_suffix(']')
        && let Some((_, bracket_expr)) = inner.rsplit_once('[')
    {
        let key = bracket_expr.trim().trim_matches(|c| c == '"' || c == '\'');
        if is_workflow_state_field(key) {
            return Some(key.to_string());
        }
    }
    let bytes = trimmed.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    let ident = &trimmed[start..];
    is_workflow_state_field(ident).then(|| ident.to_string())
}

fn is_workflow_state_field(name: &str) -> bool {
    if name.len() < 4 || name.len() > 40 {
        return false;
    }
    let lower = name.to_lowercase();
    // Exclude HTTP status codes, exit codes, UI/React hook helpers, and error/message text fields.
    const EXCLUDED: &[&str] = &[
        "http_status",
        "httpstatus",
        "status_code",
        "statuscode",
        "exit_status",
        "exitstatus",
        "status_text",
        "statustext",
        "status_message",
        "statusmessage",
        "status_line",
        "statusline",
        "use_state",
        "usestate",
        "set_state",
        "setstate",
        "initial_state",
        "initialstate",
        "loading_state",
        "loadingstate",
        "empty_state",
        "emptystate",
        "prev_state",
        "prevstate",
        "next_state",
        "nextstate",
    ];
    if EXCLUDED.contains(&lower.as_str()) {
        return false;
    }
    if matches!(
        lower.as_str(),
        "status"
            | "state"
            | "phase"
            | "stage"
            | "lifecycle"
            | "outcome"
            | "disposition"
            | "verdict"
    ) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_status",
        "_state",
        "_phase",
        "_stage",
        "_lifecycle",
        "_outcome",
        "_verdict",
        "_disposition",
    ];
    if SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return true;
    }
    const CAMEL_SUFFIXES: &[&str] = &[
        "Status",
        "State",
        "Phase",
        "Stage",
        "Lifecycle",
        "Outcome",
        "Verdict",
        "Disposition",
    ];
    CAMEL_SUFFIXES
        .iter()
        .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
}

fn canonical_field_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn leading_state_value(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim_start();
    // 1. Quoted string literal `"published"` / `'pending'`
    if let Some(&quote) = trimmed.as_bytes().first()
        && (quote == b'"' || quote == b'\'')
    {
        let rest = &trimmed[1..];
        let end = rest.find(quote as char)?;
        let val = &rest[..end];
        if is_valid_state_token(val) {
            return Some(format!("\"{val}\""));
        }
        return None;
    }
    // 2. Qualified enum variant `Status::Ready` or `ReleaseState.PUBLISHED`
    let end = trimmed
        .char_indices()
        .find(|&(_, ch)| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == ':' || ch == '.'))
        .map(|(idx, _)| idx)
        .unwrap_or(trimmed.len());
    let token = &trimmed[..end];
    if (token.contains("::") || token.contains('.'))
        && !token.ends_with('.')
        && !token.ends_with(':')
    {
        let (prefix, variant) = token.rsplit_once("::").or_else(|| token.rsplit_once('.'))?;
        let prefix_starts_upper = prefix
            .rsplit([':', '.'])
            .next()
            .and_then(|seg| seg.chars().next())
            .is_some_and(|c| c.is_ascii_uppercase());
        let variant_is_enum = !variant.is_empty()
            && variant
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
            && variant.len() <= 32
            && variant
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if prefix_starts_upper && variant_is_enum {
            return Some(token.to_string());
        }
    }
    None
}

fn is_valid_state_token(val: &str) -> bool {
    if val.len() < 2 || val.len() > 36 {
        return false;
    }
    // State labels are compact machine tokens (`pending`, `in_progress`, `needs-review`, `PUBLISHED`),
    // not whitespace-containing sentences, file paths, or URLs.
    val.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
        && val.chars().any(|c| c.is_ascii_alphabetic())
}

fn extract_collection_state_values(rhs: &str) -> Vec<String> {
    let close = match rhs.as_bytes().first() {
        Some(b'{') => '}',
        Some(b'[') => ']',
        Some(b'(') => ')',
        _ => return Vec::new(),
    };
    let Some(end) = rhs.find(close) else {
        return Vec::new();
    };
    rhs[1..end]
        .split(',')
        .filter_map(leading_state_value)
        .collect()
}

fn strip_inline_comment<'a>(line: &'a str, language: &str) -> &'a str {
    let marker = if language == "python" { "#" } else { "//" };
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    let mbytes = marker.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            _ if !in_single
                && !in_double
                && i + mbytes.len() <= bytes.len()
                && &bytes[i..i + mbytes.len()] == mbytes =>
            {
                return line[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn detect_boolean_flag_soup(method: &MethodRecord) -> Option<(Vec<String>, usize)> {
    let mut flags = BTreeSet::new();
    let mut branch_count = 0usize;

    for raw_line in method.source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("function ")
        {
            continue;
        }
        let line = strip_inline_comment(trimmed, &method.language);
        let is_conditional = line.starts_with("if ")
            || line.starts_with("if(")
            || line.starts_with("elif ")
            || line.starts_with("else if ")
            || line.starts_with("else if(")
            || line.starts_with("while ")
            || line.starts_with("while(")
            || line.contains(" && ")
            || line.contains(" || ")
            || line.contains(" and ")
            || line.contains(" or ");
        if !is_conditional {
            continue;
        }
        let mut line_has_flag = false;
        let mut start = None;
        for (idx, ch) in line
            .char_indices()
            .chain(std::iter::once((line.len(), ' ')))
        {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                start.get_or_insert(idx);
            } else if let Some(s) = start.take() {
                let ident = &line[s..idx];
                // Skip function calls (`is_valid(...)`) — we want boolean state variables/fields.
                let next_non_ws = line[idx..].trim_start().as_bytes().first().copied();
                if next_non_ws != Some(b'(') && is_boolean_state_flag_ident(ident) {
                    flags.insert(ident.to_string());
                    line_has_flag = true;
                }
            }
        }
        if line_has_flag {
            branch_count += 1;
        }
    }

    if flags.len() >= MIN_FLAG_SOUP_FLAGS && branch_count >= MIN_FLAG_SOUP_BRANCHES {
        Some((flags.into_iter().take(8).collect(), branch_count))
    } else {
        None
    }
}

fn is_boolean_state_flag_ident(ident: &str) -> bool {
    if ident.len() < 4 || ident.len() > 36 {
        return false;
    }
    let lower = ident.to_lowercase();
    const SNAKE_PREFIXES: &[&str] = &[
        "is_", "has_", "can_", "should_", "was_", "did_", "allow_", "force_", "skip_",
    ];
    if SNAKE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    const SNAKE_SUFFIXES: &[&str] = &[
        "_enabled",
        "_disabled",
        "_active",
        "_ready",
        "_done",
        "_failed",
        "_pending",
        "_applied",
        "_blocked",
        "_forced",
        "_skipped",
        "_complete",
        "_completed",
        "_verified",
        "_resolved",
    ];
    if SNAKE_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    const CAMEL_PREFIXES: &[&str] = &["is", "has", "can", "should", "was", "did"];
    for prefix in CAMEL_PREFIXES {
        if let Some(rest) = ident.strip_prefix(prefix)
            && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return true;
        }
    }
    false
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

pub(super) fn lookup_state_machine_findings<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [StateMachineFinding]> {
    index
        .state_machines_by_method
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

    fn py_file(path: &str, name: &str, source: &str) -> FileRecord {
        let loc = source.lines().count();
        FileRecord {
            file_path: path.to_string(),
            source: source.to_string(),
            language: "python".to_string(),
            methods: vec![MethodRecord {
                name: name.to_string(),
                file_path: path.to_string(),
                source: source.to_string(),
                loc,
                param_count: 1,
                start_line: 1,
                end_line: loc,
                is_exported: true,
                language: "python".to_string(),
                nesting_depth: 1,
                references: vec![],
                real_ref_count: 0,
            }],
        }
    }

    #[test]
    fn detects_scattered_workflow_state_field_and_checked_only_state_value() {
        let files = vec![
            py_file(
                "src/app/create.py",
                "create_job",
                "def create_job(job):\n    job.release_status = \"pending\"\n    return job\n",
            ),
            py_file(
                "src/app/publish.py",
                "finish_job",
                "def finish_job(job, ok):\n    if ok:\n        job.release_status = \"published\"\n    else:\n        job.release_status = \"failed\"\n",
            ),
            py_file(
                "src/app/dispatch.py",
                "route_job",
                "def route_job(job):\n    if job.release_status == \"pending\":\n        return 1\n    if job.release_status == \"archived\":\n        return 2\n    return 0\n",
            ),
        ];

        let index = build_state_machine_index(&files, &HashSet::new());
        let dispatch = index.get(&(
            "src/app/dispatch.py".to_string(),
            "route_job".to_string(),
            1,
        ));
        assert!(
            dispatch.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::ScatteredStateField {
                    field_name,
                    total_files: 3,
                    checked_not_written,
                    ..
                } if field_name == "release_status"
                    && checked_not_written.iter().any(|v| v == "\"archived\"")
            ))),
            "expected scattered release_status with checked-only value \"archived\", got {dispatch:?}"
        );
    }

    #[test]
    fn ignores_http_status_code_and_detects_boolean_flag_soup() {
        let soup = "def decide(ctx):\n    if ctx.is_ready and not ctx.is_blocked:\n        pass\n    if ctx.has_token and ctx.can_publish:\n        pass\n    if ctx.should_retry or ctx.force_apply:\n        pass\n    if ctx.is_ready and ctx.skip_checks:\n        return 1\n    x = 1\n    x += 1\n    x += 1\n    x += 1\n    x += 1\n    return x\n";
        let files = vec![
            py_file("src/app/soup.py", "decide", soup),
            py_file(
                "src/app/http1.py",
                "h1",
                "def h1(r):\n    r.status_code = \"ok\"\n",
            ),
            py_file(
                "src/app/http2.py",
                "h2",
                "def h2(r):\n    r.status_code = \"err\"\n",
            ),
            py_file(
                "src/app/http3.py",
                "h3",
                "def h3(r):\n    if r.status_code == \"missing\":\n        return None\n",
            ),
        ];

        let index = build_state_machine_index(&files, &HashSet::new());
        assert!(
            !index.contains_key(&("src/app/http3.py".to_string(), "h3".to_string(), 1)),
            "status_code must not be treated as a domain workflow state machine"
        );
        let soup_hits = index.get(&("src/app/soup.py".to_string(), "decide".to_string(), 1));
        assert!(
            soup_hits.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::BooleanFlagSoup {
                    branch_count: 4,
                    ..
                }
            ))),
            "expected boolean flag soup observation, got {soup_hits:?}"
        );
    }

    #[test]
    fn ignores_js_typeof_status_checks() {
        let mut usage = BTreeMap::new();
        scan_line_checks(
            r#"if (typeof payload.status === "string" && payload.status === "ready") {"#,
            &mut usage,
        );
        let checks = &usage["status"].checks;
        assert!(checks.contains("\"ready\""));
        assert!(!checks.contains("\"string\""));
    }

    #[test]
    fn surfaces_scattered_rust_contract_status_with_checked_only_variant() {
        fn rs_file(path: &str, name: &str, source: &str) -> FileRecord {
            let loc = source.lines().count();
            FileRecord {
                file_path: path.to_string(),
                source: source.to_string(),
                language: "rust".to_string(),
                methods: vec![MethodRecord {
                    name: name.to_string(),
                    file_path: path.to_string(),
                    source: source.to_string(),
                    loc,
                    param_count: 1,
                    start_line: 1,
                    end_line: loc,
                    is_exported: false,
                    language: "rust".to_string(),
                    nesting_depth: 1,
                    references: vec![],
                    real_ref_count: 0,
                }],
            }
        }

        // Mirrors Sniff's own stringly-typed `contract_status` workflow across modules:
        // writers assign "required", "unknown", and "unnecessary", while the parser also
        // checks "divergent" (supplied via external JSON / match default).
        let files = vec![
            rs_file(
                "src/analyzer_method.rs",
                "enforce_dead_code_proof",
                "fn enforce_dead_code_proof() -> Review {\n    Review { contract_status: \"required\".to_string() }\n}\n",
            ),
            rs_file(
                "src/analyzer_method_batch.rs",
                "invalid_semantic_review",
                "fn invalid_semantic_review() -> Review {\n    Review { contract_status: \"unknown\".to_string() }\n}\n",
            ),
            rs_file(
                "src/analyzer_method_refinement.rs",
                "refine_finding",
                "fn refine_finding() -> Review {\n    Review { contract_status: \"unnecessary\".to_string() }\n}\n",
            ),
            rs_file(
                "src/analyzer_result.rs",
                "parse_semantic_method_review",
                "fn parse_semantic_method_review(contract_status: &str) -> bool {\n    contract_status == \"required\" || contract_status == \"unknown\" || contract_status == \"unnecessary\" || contract_status == \"divergent\"\n}\n",
            ),
        ];

        let index = build_state_machine_index(&files, &HashSet::new());
        let parser_hits = index.get(&(
            "src/analyzer_result.rs".to_string(),
            "parse_semantic_method_review".to_string(),
            1,
        ));
        assert!(
            parser_hits.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::ScatteredStateField {
                    field_name,
                    total_files: 4,
                    writer_count: 3,
                    reader_count: 1,
                    all_written_values,
                    checked_not_written,
                    ..
                } if field_name == "contract_status"
                    && all_written_values
                        == &vec![
                            "\"required\"".to_string(),
                            "\"unknown\"".to_string(),
                            "\"unnecessary\"".to_string(),
                        ]
                    && checked_not_written == &vec!["\"divergent\"".to_string()]
            ))),
            "expected scattered contract_status with checked-only \"divergent\", got {parser_hits:?}"
        );
    }

    #[test]
    fn typeof_checks_after_return_or_assignment_do_not_leak_js_type_names_as_state_values() {
        let mut usage = BTreeMap::new();
        scan_line_checks(
            "return typeof record.status === \"number\" || typeof record.status === \"string\";",
            &mut usage,
        );
        scan_line_checks("const ok = typeof item.status === \"string\";", &mut usage);
        assert!(
            usage.is_empty(),
            "expected typeof checks to be ignored, got {} field(s)",
            usage.len()
        );
    }
}
