use super::*;
use crate::semantic_index::{
    QualifiedSemanticIndex, SemanticIndexSet, SemanticIndexVariant, SemanticVariantId,
};
use crate::semantic_indexer_manifest::SemanticIndexerKind;
use crate::semantic_method_join::{build_compiler_method_evidence, method_context_key};
use protobuf::{EnumOrUnknown, Message, MessageField};
use scip::types::{
    Document, Index, Metadata, Occurrence, PositionEncoding, SymbolInformation, TextEncoding,
    ToolInfo, symbol_information::Kind,
};

const SOURCE: &str = concat!(
    "function leaf(value: number, mode: number) { return value + mode; }\n",
    "function second(value: number, mode: number) { return leaf(value, mode); }\n",
    "export function first(value: number, mode: number) { return /* \u{e9}\u{1f600} */ second(value, mode); }\n",
    "function reversed(value: number, mode: number) { return leaf(mode, value); }\n",
    "function defaulted(value: number, mode: number = 1) { return leaf(value, mode); }\n",
    "function translated(value: number, mode: number) { try { return leaf(value, mode); } catch { throw new Error('translated'); } }\n",
    "function cycleA(value: number, mode: number) { return cycleB(value, mode); }\n",
    "function cycleB(value: number, mode: number) { return cycleA(value, mode); }\n",
);

fn identity(name: &str) -> String {
    format!("scip-typescript npm demo 0.0.0 fixture.ts/{name}().")
}

fn occurrence(name: &str, line: usize, prefix: &str, definition: bool) -> Occurrence {
    let mut occurrence = Occurrence::new();
    occurrence.symbol = identity(name);
    occurrence.symbol_roles = i32::from(definition);
    let column = prefix.encode_utf16().count() as i32;
    occurrence.range = vec![line as i32, column, column + name.len() as i32];
    occurrence
}

fn fixture() -> (tempfile::TempDir, Vec<FileRecord>, SemanticIndex) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("fixture.ts");
    let source = SOURCE.replace("\n", "\r\n");
    std::fs::write(&path, &source).unwrap();
    let file = crate::parser::parse_file_checked(path.to_str().unwrap()).unwrap();
    let names = [
        "leaf",
        "second",
        "first",
        "reversed",
        "defaulted",
        "translated",
        "cycleA",
        "cycleB",
    ];
    let calls = [
        None,
        Some("leaf"),
        Some("second"),
        Some("leaf"),
        Some("leaf"),
        Some("leaf"),
        Some("cycleB"),
        Some("cycleA"),
    ];
    assert_eq!(file.methods.len(), names.len());
    let mut document = Document::new();
    document.relative_path = "fixture.ts".into();
    document.language = "typescript".into();
    document.position_encoding =
        EnumOrUnknown::new(PositionEncoding::UTF16CodeUnitOffsetFromLineStart);
    for (line, ((name, call), text)) in names.into_iter().zip(calls).zip(source.lines()).enumerate()
    {
        let mut symbol = SymbolInformation::new();
        symbol.symbol = identity(name);
        symbol.display_name = name.into();
        symbol.kind = EnumOrUnknown::new(Kind::Function);
        document.symbols.push(symbol);
        document.occurrences.push(occurrence(
            name,
            line,
            text.split_once(name).unwrap().0,
            true,
        ));
        if let Some(callee) = call {
            let needle = format!("{callee}(");
            document.occurrences.push(occurrence(
                callee,
                line,
                text.rsplit_once(&needle).unwrap().0,
                false,
            ));
        }
    }
    let mut metadata = Metadata::new();
    let mut tool = ToolInfo::new();
    tool.name = "scip-typescript".into();
    metadata.tool_info = MessageField::some(tool);
    metadata.text_document_encoding = EnumOrUnknown::new(TextEncoding::UTF8);
    let mut scip = Index::new();
    scip.metadata = MessageField::some(metadata);
    scip.documents.push(document);
    let index =
        crate::semantic_index_scip::ingest_scip_bytes(root.path(), &scip.write_to_bytes().unwrap())
            .unwrap();
    (root, vec![file], index)
}

fn contexts(root: &Path, files: &[FileRecord], set: SemanticIndexSet) -> BTreeMap<String, String> {
    build_compiler_method_evidence(
        root,
        files,
        &BTreeMap::from([(SemanticIndexerKind::TypeScriptJavaScript, set)]),
    )
    .unwrap()
    .contexts
}

fn context<'a>(all: &'a BTreeMap<String, String>, file: &FileRecord, name: &str) -> &'a str {
    let method = file
        .methods
        .iter()
        .find(|method| method.name == name)
        .unwrap();
    &all[&method_context_key(&file.file_path, name, method.start_line)]
}

#[test]
fn compiler_coordinates_cover_typescript_line_breaks_and_surrogate_pairs() {
    let source = "a\r\nb\rc\u{2028}d\u{2029}\u{1f600}target";
    let offset = source.find("target").unwrap() as u32;
    for (encoding, character) in [
        (SemanticPositionEncoding::Utf8, 4),
        (SemanticPositionEncoding::Utf16, 2),
        (SemanticPositionEncoding::Utf32, 1),
    ] {
        assert_eq!(
            Coordinates::new(source, encoding).position(offset),
            Some(SemanticPosition { line: 4, character })
        );
    }
}

#[test]
fn object_shape_does_not_prove_overwritten_or_dynamic_bindings_escape() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("returned.ts");
    std::fs::write(
        &path,
        "function factory(value: () => void, other: any) {\n\
          return { spread: value, ...other, overwritten: value, overwritten: null,\n\
                   __proto__: value, kept: value };\n\
         }",
    )
    .unwrap();
    let file = crate::parser::parse_file_checked(path.to_str().unwrap()).unwrap();
    let candidates = Candidates::parse(&file);
    assert_eq!(
        candidates
            .returned
            .iter()
            .map(|candidate| candidate.property.as_str())
            .collect::<Vec<_>>(),
        ["kept"],
    );
}

#[test]
fn follows_exact_occurrences_without_removing_methods_or_classifying_boundaries() {
    let (root, files, index) = fixture();
    assert!(
        index.calls.is_empty(),
        "the TS evidence must not need a fabricated call edge"
    );
    let all = contexts(
        root.path(),
        &files,
        SemanticIndexSet::Unqualified {
            index: Box::new(index),
        },
    );
    assert_eq!(all.len(), files[0].methods.len());
    let first = context(&all, &files[0], "first");
    assert!(
        first
            .contains("first forwards 2 named arguments in order at line 3 to fixture.ts:2 second"),
        "{first}"
    );
    assert!(
        first.contains("second forwards 2 named arguments in order at line 2 to fixture.ts:1 leaf"),
        "{first}"
    );
    assert!(
        first.contains("preserve its contract") && first.contains("not a removal proof"),
        "{first}"
    );
    for name in [
        "leaf",
        "reversed",
        "defaulted",
        "translated",
        "cycleA",
        "cycleB",
    ] {
        let text = context(&all, &files[0], name);
        assert!(!text.contains("Direct forwarding"), "{name}: {text}");
    }
}

#[test]
fn missing_ambiguous_and_shifted_occurrences_never_become_name_based_hops() {
    let (root, files, index) = fixture();
    for change in 0..3 {
        let mut index = index.clone();
        let document = index
            .documents
            .get_mut(&crate::semantic_index::RepositoryPath("fixture.ts".into()))
            .unwrap();
        let pos = document
            .occurrences
            .iter()
            .position(|item| {
                item.range.start.line == 2
                    && !item.roles.contains(&SemanticOccurrenceRole::Definition)
            })
            .unwrap();
        match change {
            0 => {
                document.occurrences.remove(pos);
            }
            1 => {
                let mut conflict = document.occurrences[pos].clone();
                conflict.symbol = Some(SemanticSymbolId(identity("leaf")));
                document.occurrences.insert(pos + 1, conflict);
            }
            _ => {
                document.occurrences[pos].range.start.character += 1;
                document.occurrences[pos].range.end.character += 1;
            }
        }
        let all = contexts(
            root.path(),
            &files,
            SemanticIndexSet::Unqualified {
                index: Box::new(index),
            },
        );
        assert!(!context(&all, &files[0], "first").contains("Direct forwarding"));
        assert!(context(&all, &files[0], "second").contains("Direct forwarding"));
    }
}

#[test]
fn worlds_do_not_borrow_a_missing_forwarding_hop() {
    let (root, files, index) = fixture();
    let mut variants = BTreeMap::new();
    for (name, retain_call) in [("a", true), ("b", false)] {
        let mut index = index.clone();
        let identity = SemanticVariantId(name.into());
        index.variant = SemanticIndexVariant::Qualified {
            identity: identity.clone(),
            dimensions: BTreeMap::from([("project".into(), name.into())]),
        };
        if !retain_call {
            for document in index.documents.values_mut() {
                document.occurrences.retain(|item| {
                    item.range.start.line != 1
                        || item.roles.contains(&SemanticOccurrenceRole::Definition)
                });
            }
        }
        variants.insert(
            identity,
            QualifiedSemanticIndex {
                index,
                ignored_documents: BTreeSet::new(),
            },
        );
    }
    let all = contexts(
        root.path(),
        &files,
        SemanticIndexSet::Qualified { variants },
    );
    let first = context(&all, &files[0], "first");
    assert_eq!(first.matches("first forwards").count(), 2, "{first}");
    assert_eq!(first.matches("second forwards").count(), 1, "{first}");
    assert!(
        first.contains("facts in observed worlds W1:")
            && first.contains("facts in observed worlds W2:"),
        "{first}"
    );
}

#[test]
#[ignore = "requires pinned scip-typescript, Node.js, and a native sandbox"]
fn native_forwarding_keeps_an_import_alias_and_an_exported_seam_distinct() {
    let _guard = crate::sandbox::sandbox_test_resource_guard();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"module":"commonjs"},"files":["app.ts","worker.ts"]}"#,
    )
    .unwrap();
    let files = [
        (
            "app.ts",
            "import { work as implementation } from './worker';\n\
             function forward(value: number) { return implementation(value); }\n\
             export function stableApi(value: number) { return forward(value); }\n\
             export function translate(value: number) {\n\
               try { return forward(value); }\n\
               catch { throw new Error('request failed'); }\n\
             }\n\
             export function createService() {\n\
               function adapter(value: number) { return implementation(value); }\n\
               function checked(value: number) { try { return implementation(value); } catch { throw new Error('boundary'); } }\n\
               return { adapter, safe: checked };\n\
             }\n",
        ),
        (
            "worker.ts",
            "export function work(value: number) { return value * 2; }\n",
        ),
    ]
    .map(|(name, source)| {
        let path = root.path().join(name);
        std::fs::write(&path, source).unwrap();
        crate::parser::parse_file_checked(path.to_str().unwrap()).unwrap()
    });
    let indexed = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(
            crate::semantic_indexer_runner::run_required_indexers_with_discovered_worlds(
                root.path(),
                &files,
                &files,
            ),
        )
        .unwrap();
    assert!(indexed.failures.is_empty(), "{:?}", indexed.failures);
    let evidence = build_compiler_method_evidence(root.path(), &files, &indexed.indexes).unwrap();
    let all = evidence.contexts;
    assert_eq!(
        all.len(),
        files.iter().map(|file| file.methods.len()).sum::<usize>()
    );
    let public = context(&all, &files[0], "stableApi");
    assert!(
        public.contains("stableApi forwards 1 named arguments"),
        "{public}"
    );
    assert!(public.contains("to worker.ts:1 work"), "{public}");
    assert!(public.contains("preserve its contract"), "{public}");
    assert!(public.contains("return value * 2"), "{public}");
    assert!(!context(&all, &files[0], "translate").contains("Direct forwarding"));
    let adapter = context(&all, &files[0], "adapter");
    assert!(
        adapter.contains("adapter forwards 1 named arguments"),
        "{adapter}"
    );
    assert!(
        adapter.contains("returns this callable as property \"adapter\""),
        "{adapter}"
    );
    let checked = context(&all, &files[0], "checked");
    assert!(!checked.contains("Direct forwarding"), "{checked}");
    assert!(
        checked.contains("returns this callable as property \"safe\""),
        "{checked}"
    );
    assert_eq!(evidence.returned_callables.len(), 2);
}
