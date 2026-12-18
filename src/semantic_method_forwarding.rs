use super::super::{SemanticMethodBinding, SemanticMethodCoverage, SemanticMethodJoin};
use super::repository_relative_path;
use crate::semantic_index::{
    SemanticDocument, SemanticIndex, SemanticLocation, SemanticOccurrence, SemanticOccurrenceRole,
    SemanticPosition, SemanticPositionEncoding, SemanticResolution, SemanticSourceRange,
    SemanticSymbolId, SemanticSymbolOrigin, SemanticVisibility,
};
use crate::types::FileRecord;
use oxc_ast::ast::{
    Argument, BindingPatternKind, Expression, Function, FunctionType, ObjectPropertyKind,
    PropertyKey, PropertyKind, Statement,
};
use oxc_ast::{Visit, visit::walk};
use oxc_span::{SourceType, Span};
use oxc_syntax::scope::ScopeFlags;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_HOPS: usize = 4;

struct Hop<'a> {
    from: &'a SemanticMethodBinding,
    to: &'a SemanticMethodBinding,
    target: &'a SemanticSymbolId,
    callsite: SemanticPosition,
    arity: usize,
    boundary: bool,
    target_source: &'a str,
}

struct ReturnedSurface<'a> {
    factory: &'a SemanticMethodBinding,
    line: u32,
    property: String,
}

#[derive(Default)]
pub(super) struct Forwarding<'a> {
    hops: BTreeMap<&'a SemanticSymbolId, Hop<'a>>,
    returned: BTreeMap<&'a SemanticSymbolId, Vec<ReturnedSurface<'a>>>,
}

impl<'a> Forwarding<'a> {
    pub(super) fn collect(
        root: &Path,
        files: &'a [FileRecord],
        index: &'a SemanticIndex,
        join: &'a SemanticMethodJoin,
    ) -> Self {
        let mut definitions = BTreeMap::new();
        for binding in join.bindings.values() {
            let SemanticResolution::Resolved { value } = &binding.symbol else {
                continue;
            };
            if binding.coverage == SemanticMethodCoverage::Indexed
                && binding.definition.is_some()
                && index.symbols.get(value).is_some_and(|symbol| {
                    symbol.origin == SemanticSymbolOrigin::Repository
                        && symbol.ambiguity_notes.is_empty()
                })
            {
                definitions
                    .entry(value)
                    .and_modify(|existing| *existing = None)
                    .or_insert(Some(binding));
            }
        }
        let mut hops = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        let mut returned = BTreeMap::<_, Vec<_>>::new();
        let mut method_sources = BTreeMap::new();
        for file in files.iter().filter(|file| file.language == "typescript") {
            if let Ok(path) = repository_relative_path(root, Path::new(&file.file_path)) {
                method_sources.insert(path, &file.methods);
            }
        }
        let source_method = |binding: &SemanticMethodBinding| {
            method_sources
                .get(&binding.method.file)?
                .iter()
                .find(|method| {
                    method.start_line == binding.method.start_line as usize
                        && method.end_line == binding.method.end_line as usize
                        && method.name == binding.method.name
                })
        };
        for file in files.iter().filter(|file| file.language == "typescript") {
            let Ok(path) = repository_relative_path(root, Path::new(&file.file_path)) else {
                continue;
            };
            let Some(document) = index.documents.get(&path) else {
                continue;
            };
            if document
                .embedded_text
                .as_ref()
                .is_some_and(|text| text != &file.source)
            {
                continue;
            }
            let candidates = Candidates::parse(file);
            if candidates.hops.is_empty() && candidates.returned.is_empty() {
                continue;
            }
            let coordinates = Coordinates::new(&file.source, document.position_encoding);
            for candidate in candidates.returned {
                let Some((factory_range, value_range)) = coordinates
                    .range(candidate.factory)
                    .zip(coordinates.range(candidate.value))
                else {
                    continue;
                };
                let Some(factory) = exact_symbol(document, &factory_range, true)
                    .and_then(|symbol| definitions.get(symbol).copied().flatten())
                else {
                    continue;
                };
                let Some(symbol) =
                    returned_value_symbol(document, &value_range, candidate.shorthand)
                        .filter(|symbol| definitions.get(symbol).is_some_and(Option::is_some))
                else {
                    continue;
                };
                if factory.definition.as_ref()
                    != Some(&SemanticLocation {
                        document: path.clone(),
                        range: factory_range,
                    })
                {
                    continue;
                }
                returned.entry(symbol).or_default().push(ReturnedSurface {
                    factory,
                    line: value_range.start.line + 1,
                    property: candidate.property,
                });
            }
            for candidate in candidates.hops {
                let Some((definition, call)) = coordinates
                    .range(candidate.definition)
                    .zip(coordinates.range(candidate.callee))
                else {
                    continue;
                };
                let Some((caller, target)) = exact_symbol(document, &definition, true)
                    .zip(exact_symbol(document, &call, false))
                else {
                    continue;
                };
                let Some((from, to)) = definitions
                    .get(caller)
                    .copied()
                    .flatten()
                    .zip(definitions.get(target).copied().flatten())
                else {
                    continue;
                };
                if from.definition.as_ref()
                    != Some(&SemanticLocation {
                        document: path.clone(),
                        range: definition,
                    })
                {
                    continue;
                }
                let boundary = index.symbols.get(caller).is_some_and(|symbol| {
                    symbol.visibility == SemanticVisibility::Public || !symbol.surfaces.is_empty()
                }) || source_method(from).is_some_and(|method| method.is_exported);
                let target_source = source_method(to).map_or("", |method| method.source.as_str());
                if hops
                    .insert(
                        caller,
                        Hop {
                            from,
                            to,
                            target,
                            callsite: call.start,
                            arity: candidate.arity,
                            boundary,
                            target_source,
                        },
                    )
                    .is_some()
                {
                    ambiguous.insert(caller);
                }
            }
        }
        hops.retain(|caller, _| !ambiguous.contains(caller));
        Self { hops, returned }
    }

    pub(super) fn is_returned(&self, symbol: &SemanticSymbolId) -> bool {
        self.returned.contains_key(symbol)
    }

    pub(super) fn render(&self, root: &SemanticSymbolId, lines: &mut Vec<String>) {
        self.render_returned(root, lines);
        let mut chain = Vec::new();
        let mut seen = BTreeSet::from([root]);
        let mut current = root;
        while chain.len() < MAX_HOPS {
            let Some(hop) = self.hops.get(current) else {
                break;
            };
            if !seen.insert(hop.target) {
                return;
            }
            chain.push(hop);
            current = hop.target;
        }
        if chain.is_empty() {
            return;
        }
        lines.push(DIRECT_FORWARDING_HEADER.into());
        for hop in &chain {
            lines.push(format!(
                "  {}:{} {} forwards {} named arguments in order at line {} to {}:{} {}{}",
                hop.from.method.file.0,
                hop.from.method.start_line,
                hop.from.method.name,
                hop.arity,
                hop.callsite.line + 1,
                hop.to.method.file.0,
                hop.to.method.start_line,
                hop.to.method.name,
                if matches!(&hop.from.symbol, SemanticResolution::Resolved { value } if self.is_returned(value)) {
                    " (forwarder is exposed by a returned object; preserve the callable surface)"
                } else if hop.boundary {
                    " (forwarder has an export or compiler surface; preserve its contract)"
                } else {
                    ""
                },
            ));
        }
        if self.hops.contains_key(current) {
            lines.push(format!("  forwarding display limited to {MAX_HOPS} hops"));
        } else if let Some(last) = chain.last() {
            render_target_excerpt(last, lines);
        }
    }

    fn render_returned(&self, root: &SemanticSymbolId, lines: &mut Vec<String>) {
        if let Some(surfaces) = self.returned.get(root) {
            for surface in surfaces.iter().take(4) {
                lines.push(format!(
                    "Returned callable surface: {}:{} {} returns this callable as property {:?}. Preserve this property and its consumers; zero direct calls do not prove it unused.",
                    surface.factory.method.file.0, surface.line, surface.factory.method.name, surface.property,
                ));
            }
        }
    }
}

const DIRECT_FORWARDING_HEADER: &str = "Direct forwarding in this observed compiler world; not a removal proof. Check callers and contracts independently.";

pub(crate) fn has_direct_forwarding(context: &str) -> bool {
    context.lines().any(|line| line == DIRECT_FORWARDING_HEADER)
}

fn render_target_excerpt(last: &Hop<'_>, lines: &mut Vec<String>) {
    let mut source = last.target_source.lines();
    if last.target_source.is_empty() {
        return;
    }
    lines.push(format!(
        "  Last resolved target: {}:{} {} (source excerpt; inspect its behavior before moving work across a boundary)",
        last.to.method.file.0, last.to.method.start_line, last.to.method.name,
    ));
    for (offset, line) in source.by_ref().take(10).enumerate() {
        let mut chars = line.trim().chars();
        let mut clipped: String = chars.by_ref().take(96).collect();
        if chars.next().is_some() {
            clipped.push_str(" ...");
        }
        if !clipped.is_empty() {
            lines.push(format!(
                "    {} | {clipped}",
                last.to.method.start_line as usize + offset
            ));
        }
    }
    if source.next().is_some() {
        lines.push("    (excerpt limited to the first 10 source lines)".into());
    }
}

fn returned_value_symbol<'a>(
    document: &'a SemanticDocument,
    range: &SemanticSourceRange,
    shorthand: bool,
) -> Option<&'a SemanticSymbolId> {
    if !shorthand {
        return exact_symbol(document, range, false);
    }
    use SemanticOccurrenceRole::{Definition, ForwardDefinition, Generated, Import, Write};
    let mut value = None;
    for occurrence in document
        .occurrences
        .iter()
        .filter(|occurrence| &occurrence.range == range)
    {
        // SCIP can put the synthetic property definition beside the value reference.
        if occurrence.roles.contains(&Definition) {
            continue;
        }
        let symbol = occurrence.symbol.as_ref()?;
        if value.is_some_and(|previous| previous != symbol)
            || occurrence
                .roles
                .iter()
                .any(|role| matches!(role, Import | Write | Generated | ForwardDefinition))
        {
            return None;
        }
        value = Some(symbol);
    }
    value
}

fn exact_symbol<'a>(
    document: &'a SemanticDocument,
    range: &SemanticSourceRange,
    definition: bool,
) -> Option<&'a SemanticSymbolId> {
    use SemanticOccurrenceRole::{Definition, ForwardDefinition, Generated, Import, Write};
    let mut matches = document
        .occurrences
        .iter()
        .filter(|occurrence| &occurrence.range == range);
    let occurrence = matches.next()?;
    let symbol = occurrence.symbol.as_ref()?;
    let eligible = |occurrence: &SemanticOccurrence| {
        occurrence.symbol.as_ref() == Some(symbol)
            && occurrence.roles.contains(&Definition) == definition
            && !occurrence
                .roles
                .iter()
                .any(|role| matches!(role, Import | Write | Generated | ForwardDefinition))
    };
    (eligible(occurrence) && matches.all(eligible)).then_some(symbol)
}

struct Coordinates<'a> {
    source: &'a str,
    starts: Vec<usize>,
    encoding: SemanticPositionEncoding,
}

impl<'a> Coordinates<'a> {
    fn new(source: &'a str, encoding: SemanticPositionEncoding) -> Self {
        let mut starts = vec![0];
        let mut characters = source.char_indices().peekable();
        while let Some((offset, character)) = characters.next() {
            match character {
                '\r' if matches!(characters.peek(), Some((_, '\n'))) => {}
                '\n' | '\r' | '\u{2028}' | '\u{2029}' => {
                    starts.push(offset + character.len_utf8());
                }
                _ => {}
            }
        }
        Self {
            source,
            starts,
            encoding,
        }
    }

    fn position(&self, offset: u32) -> Option<SemanticPosition> {
        let offset = offset as usize;
        let line = self.starts.partition_point(|start| *start <= offset) - 1;
        let prefix = self.source.get(self.starts[line]..offset)?;
        let character = match self.encoding {
            SemanticPositionEncoding::Utf8 => prefix.len(),
            SemanticPositionEncoding::Utf16 => prefix.encode_utf16().count(),
            SemanticPositionEncoding::Utf32 => prefix.chars().count(),
        };
        Some(SemanticPosition {
            line: u32::try_from(line).ok()?,
            character: u32::try_from(character).ok()?,
        })
    }

    fn range(&self, span: Span) -> Option<SemanticSourceRange> {
        Some(SemanticSourceRange {
            start: self.position(span.start)?,
            end: self.position(span.end)?,
        })
    }
}

struct Candidate {
    definition: Span,
    callee: Span,
    arity: usize,
}

struct ReturnedCandidate {
    factory: Span,
    value: Span,
    property: String,
    shorthand: bool,
}

#[derive(Default)]
struct Candidates {
    hops: Vec<Candidate>,
    returned: Vec<ReturnedCandidate>,
}

impl Candidates {
    fn parse(file: &FileRecord) -> Self {
        let Ok(source_type) = SourceType::from_path(Path::new(&file.file_path)) else {
            return Self::default();
        };
        let allocator = oxc_allocator::Allocator::default();
        let parsed = oxc_parser::Parser::new(&allocator, &file.source, source_type).parse();
        let mut candidates = Self::default();
        if parsed.errors.is_empty() {
            candidates.visit_program(&parsed.program);
        }
        candidates
    }
}

impl<'a> Visit<'a> for Candidates {
    fn visit_function(&mut self, function: &Function<'a>, flags: Option<ScopeFlags>) {
        if let Some(candidate) = direct_forwarding(function) {
            self.hops.push(candidate);
        }
        if let (Some(id), Some(body)) = (&function.id, &function.body) {
            for statement in &body.statements {
                let Statement::ReturnStatement(ret) = statement else {
                    continue;
                };
                let Some(Expression::ObjectExpression(object)) = &ret.argument else {
                    continue;
                };
                let mut later_keys = BTreeSet::new();
                for property in object.properties.iter().rev() {
                    let ObjectPropertyKind::ObjectProperty(property) = property else {
                        // A later spread can override any earlier key.
                        break;
                    };
                    if property.computed {
                        break;
                    }
                    let name = match &property.key {
                        PropertyKey::StaticIdentifier(key) => key.name.as_str(),
                        PropertyKey::StringLiteral(key) => key.value.as_str(),
                        _ => break,
                    };
                    if name == "__proto__" && !property.shorthand {
                        continue;
                    }
                    if !later_keys.insert(name)
                        || property.method
                        || property.kind != PropertyKind::Init
                    {
                        continue;
                    }
                    let Expression::Identifier(value) = &property.value else {
                        continue;
                    };
                    self.returned.push(ReturnedCandidate {
                        factory: id.span,
                        value: value.span,
                        property: name.to_string(),
                        shorthand: property.shorthand,
                    });
                }
            }
        }
        walk::walk_function(self, function, flags);
    }
}

fn direct_forwarding(function: &Function<'_>) -> Option<Candidate> {
    if !matches!(function.r#type, FunctionType::FunctionDeclaration)
        || function.r#async
        || function.generator
        || function.this_param.is_some()
        || function.params.rest.is_some()
    {
        return None;
    }
    let body = function.body.as_ref()?;
    let [Statement::ReturnStatement(ret)] = body.statements.as_slice() else {
        return None;
    };
    let Expression::CallExpression(call) = ret.argument.as_ref()? else {
        return None;
    };
    let Expression::Identifier(callee) = &call.callee else {
        return None;
    };
    if !body.directives.is_empty()
        || call.optional
        || call.arguments.len() != function.params.items.len()
    {
        return None;
    }
    for (parameter, argument) in function.params.items.iter().zip(&call.arguments) {
        let (
            BindingPatternKind::BindingIdentifier(parameter_name),
            Argument::Identifier(argument_name),
        ) = (&parameter.pattern.kind, argument)
        else {
            return None;
        };
        if !parameter.decorators.is_empty()
            || argument_name.name != parameter_name.name
            || callee.name == parameter_name.name
        {
            return None;
        }
    }
    Some(Candidate {
        definition: function.id.as_ref()?.span,
        callee: callee.span,
        arity: call.arguments.len(),
    })
}

#[cfg(test)]
#[path = "tests/semantic_method_forwarding.rs"]
mod tests;
