use crate::types::{FileRecord, MethodRecord};
use rustpython_ast::{Expr, Stmt, Visitor, text_size::TextRange};
use std::collections::HashSet;

pub(super) fn overload_sibling_lines(file: &FileRecord, method: &MethodRecord) -> Vec<u32> {
    if !file.language.eq_ignore_ascii_case("python") {
        return Vec::new();
    }
    let Ok(parsed) = rustpython_parser::parse(
        &file.source,
        rustpython_parser::Mode::Module,
        &file.file_path,
    ) else {
        return Vec::new();
    };
    let rustpython_ast::Mod::Module(module) = parsed else {
        return Vec::new();
    };
    let starts = line_starts(&file.source);
    let mut found = Vec::new();
    collect_overload_siblings_in_block(
        &module.body,
        &starts,
        &method.name,
        method.start_line,
        &mut found,
    );
    found
}

fn collect_overload_siblings_in_block(
    statements: &[Stmt],
    starts: &[usize],
    target_name: &str,
    target_line: usize,
    out: &mut Vec<u32>,
) -> bool {
    let mut overload_lines_by_name = std::collections::HashMap::<String, Vec<u32>>::new();
    for statement in statements {
        match statement {
            Stmt::FunctionDef(node) => {
                let def_line = starts
                    .partition_point(|offset| *offset <= u32::from(node.range.start()) as usize);
                if node.decorator_list.iter().any(is_overload_decorator) {
                    if let Ok(zero_based) = u32::try_from(def_line.saturating_sub(1)) {
                        overload_lines_by_name
                            .entry(node.name.to_string())
                            .or_default()
                            .push(zero_based);
                    }
                } else if node.name.as_str() == target_name && def_line == target_line {
                    if let Some(lines) = overload_lines_by_name.get(target_name) {
                        out.extend(lines.iter().copied());
                    }
                    return true;
                }
                if collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) {
                    return true;
                }
            }
            Stmt::AsyncFunctionDef(node) => {
                let def_line = starts
                    .partition_point(|offset| *offset <= u32::from(node.range.start()) as usize);
                if node.decorator_list.iter().any(is_overload_decorator) {
                    if let Ok(zero_based) = u32::try_from(def_line.saturating_sub(1)) {
                        overload_lines_by_name
                            .entry(node.name.to_string())
                            .or_default()
                            .push(zero_based);
                    }
                } else if node.name.as_str() == target_name && def_line == target_line {
                    if let Some(lines) = overload_lines_by_name.get(target_name) {
                        out.extend(lines.iter().copied());
                    }
                    return true;
                }
                if collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) {
                    return true;
                }
            }
            Stmt::ClassDef(node) => {
                let matched = collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                );
                if matched {
                    return true;
                }
            }
            Stmt::If(node) => {
                let matched = collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || collect_overload_siblings_in_block(
                    &node.orelse,
                    starts,
                    target_name,
                    target_line,
                    out,
                );
                if matched {
                    return true;
                }
            }
            Stmt::Try(node) => {
                let matched = collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || collect_overload_siblings_in_block(
                    &node.orelse,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || collect_overload_siblings_in_block(
                    &node.finalbody,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || node.handlers.iter().any(|handler| {
                    let rustpython_ast::ExceptHandler::ExceptHandler(h) = handler;
                    collect_overload_siblings_in_block(
                        &h.body,
                        starts,
                        target_name,
                        target_line,
                        out,
                    )
                });
                if matched {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub(super) fn excluded_reason(file: &FileRecord, method: &MethodRecord) -> Option<String> {
    if !file.language.eq_ignore_ascii_case("python") {
        return None;
    }
    let parsed = rustpython_parser::parse(
        &file.source,
        rustpython_parser::Mode::Module,
        &file.file_path,
    )
    .ok()?;
    let rustpython_ast::Mod::Module(module) = parsed else {
        return None;
    };
    let mut visitor = PythonExclusionVisitor {
        line_starts: line_starts(&file.source),
        target_name: &method.name,
        target_line: method.start_line,
        excluded_context: None,
        conditional_duplicate_names: HashSet::new(),
        found: None,
    };
    for statement in module.body {
        visitor.visit_stmt(statement);
        if visitor.found.is_some() {
            break;
        }
    }
    visitor.found
}

fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in source.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

struct PythonExclusionVisitor<'a> {
    line_starts: Vec<usize>,
    target_name: &'a str,
    target_line: usize,
    excluded_context: Option<String>,
    conditional_duplicate_names: HashSet<String>,
    found: Option<String>,
}

impl PythonExclusionVisitor<'_> {
    fn start_line(&self, range: TextRange) -> usize {
        self.line_starts
            .partition_point(|offset| *offset <= u32::from(range.start()) as usize)
    }

    fn check_function(&mut self, name: &str, range: TextRange, decorators: &[Expr]) {
        if self.found.is_some() {
            return;
        }
        if name != self.target_name || self.start_line(range) != self.target_line {
            return;
        }
        if decorators.iter().any(is_overload_decorator) {
            self.found = Some(
                "Python @overload signature stub has no separate scip-python runtime definition"
                    .to_string(),
            );
            return;
        }
        if let Some(reason) = self.excluded_context.as_ref() {
            self.found = Some(reason.clone());
            return;
        }
        if self.conditional_duplicate_names.contains(name) {
            self.found = Some(
                "Python conditional if/else redefinition has no unique scip-python definition per branch"
                    .to_string(),
            );
        }
    }
}

impl Visitor for PythonExclusionVisitor<'_> {
    fn visit_match_case(&mut self, node: rustpython_ast::MatchCase) {
        for statement in node.body {
            self.visit_stmt(statement);
        }
    }

    fn visit_stmt_function_def(&mut self, node: rustpython_ast::StmtFunctionDef) {
        self.check_function(node.name.as_str(), node.range, &node.decorator_list);
        if self.found.is_none() {
            self.generic_visit_stmt_function_def(node);
        }
    }

    fn visit_stmt_async_function_def(&mut self, node: rustpython_ast::StmtAsyncFunctionDef) {
        self.check_function(node.name.as_str(), node.range, &node.decorator_list);
        if self.found.is_none() {
            self.generic_visit_stmt_async_function_def(node);
        }
    }

    fn visit_stmt_if(&mut self, node: rustpython_ast::StmtIf) {
        let previous_context = self.excluded_context.clone();
        if self.excluded_context.is_none() {
            self.excluded_context = conditional_if_reason(&node.test);
        }
        let previous_duplicates = self.conditional_duplicate_names.clone();
        let duplicate_names = duplicate_branch_function_names(&node);
        self.conditional_duplicate_names.extend(duplicate_names);

        for statement in node.body {
            self.visit_stmt(statement);
        }
        for statement in node.orelse {
            self.visit_stmt(statement);
        }

        self.excluded_context = previous_context;
        self.conditional_duplicate_names = previous_duplicates;
    }

    fn visit_stmt_try(&mut self, node: rustpython_ast::StmtTry) {
        let previous_context = self.excluded_context.clone();
        if self.excluded_context.is_none() {
            self.excluded_context = Some(
                "Python try/except conditional definition may be excluded by scip-python"
                    .to_string(),
            );
        }
        self.generic_visit_stmt_try(node);
        self.excluded_context = previous_context;
    }

    fn visit_stmt_try_star(&mut self, node: rustpython_ast::StmtTryStar) {
        let previous_context = self.excluded_context.clone();
        if self.excluded_context.is_none() {
            self.excluded_context = Some(
                "Python try/except conditional definition may be excluded by scip-python"
                    .to_string(),
            );
        }
        self.generic_visit_stmt_try_star(node);
        self.excluded_context = previous_context;
    }
}

fn is_overload_decorator(expr: &Expr) -> bool {
    match expr {
        Expr::Name(name) => name.id.as_str() == "overload",
        Expr::Attribute(attr) => attr.attr.as_str() == "overload",
        _ => false,
    }
}

fn conditional_if_reason(test: &Expr) -> Option<String> {
    if expr_references_type_checking(test) {
        return Some(
            "Python TYPE_CHECKING guard is excluded at runtime by scip-python".to_string(),
        );
    }
    if expr_references_env_guard(test) {
        return Some(
            "Python platform/version conditional branch may be excluded by scip-python".to_string(),
        );
    }
    None
}

fn expr_references_type_checking(expr: &Expr) -> bool {
    match expr {
        Expr::Name(name) => name.id.as_str() == "TYPE_CHECKING",
        Expr::Attribute(attr) => attr.attr.as_str() == "TYPE_CHECKING",
        Expr::UnaryOp(op) => expr_references_type_checking(&op.operand),
        Expr::BoolOp(op) => op.values.iter().any(expr_references_type_checking),
        _ => false,
    }
}

fn expr_references_env_guard(expr: &Expr) -> bool {
    match expr {
        Expr::Name(name) => name.id.as_str() == "__debug__",
        Expr::Attribute(attr) => {
            matches!(
                attr.attr.as_str(),
                "version_info" | "platform" | "implementation" | "name"
            ) || expr_references_env_guard(&attr.value)
        }
        Expr::Compare(cmp) => {
            expr_references_env_guard(&cmp.left)
                || cmp.comparators.iter().any(expr_references_env_guard)
        }
        Expr::Call(call) => {
            expr_references_env_guard(&call.func) || call.args.iter().any(expr_references_env_guard)
        }
        Expr::UnaryOp(op) => expr_references_env_guard(&op.operand),
        Expr::BoolOp(op) => op.values.iter().any(expr_references_env_guard),
        Expr::Subscript(sub) => expr_references_env_guard(&sub.value),
        _ => false,
    }
}

fn duplicate_branch_function_names(node: &rustpython_ast::StmtIf) -> HashSet<String> {
    let mut branches = Vec::new();
    collect_if_chain_branches(node, &mut branches);
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for branch_names in branches {
        for name in branch_names {
            if !seen.insert(name.clone()) {
                duplicates.insert(name);
            }
        }
    }
    duplicates
}

fn collect_if_chain_branches(node: &rustpython_ast::StmtIf, branches: &mut Vec<HashSet<String>>) {
    branches.push(direct_function_names(&node.body));
    if node.orelse.len() == 1
        && let Stmt::If(elif_node) = &node.orelse[0]
    {
        collect_if_chain_branches(elif_node, branches);
    } else if !node.orelse.is_empty() {
        branches.push(direct_function_names(&node.orelse));
    }
}

fn direct_function_names(statements: &[Stmt]) -> HashSet<String> {
    let mut names = HashSet::new();
    for statement in statements {
        match statement {
            Stmt::FunctionDef(function) => {
                names.insert(function.name.to_string());
            }
            Stmt::AsyncFunctionDef(function) => {
                names.insert(function.name.to_string());
            }
            _ => {}
        }
    }
    names
}
