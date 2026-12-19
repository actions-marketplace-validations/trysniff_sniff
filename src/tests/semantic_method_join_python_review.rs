use super::*;
use crate::semantic_index::{SemanticCallEdge, SemanticDispatch};
use protobuf::{EnumOrUnknown, Message, MessageField};
use scip::types::{
    Document, Index, Metadata, Occurrence, PositionEncoding, SingleLineRange, SymbolInformation,
    TextEncoding, ToolInfo, symbol_information::Kind,
};

fn fixture() -> (tempfile::TempDir, FileRecord, SemanticIndex) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("example.py");
    let source = "def leaf():\n    return 1\ndef outer():\n    @decorate(leaf())\n    def same(value=leaf()):\n        return leaf()\n    return same\ndef other():\n    async def same():\n        return leaf()\n    return same\n";
    fs::write(&path, source).unwrap();
    let file = crate::parser::parse_file_for_review_checked(path.to_str().unwrap()).unwrap();
    let mut tool = ToolInfo::new();
    tool.name = "scip-python".into();
    let mut metadata = Metadata::new();
    metadata.tool_info = MessageField::some(tool);
    metadata.text_document_encoding = EnumOrUnknown::new(TextEncoding::UTF8);
    let mut document = Document::new();
    document.relative_path = "example.py".into();
    document.language = "python".into();
    document.position_encoding =
        EnumOrUnknown::new(PositionEncoding::UTF8CodeUnitOffsetFromLineStart);
    for (method, identity) in file.methods.iter().zip([
        "leaf().",
        "outer().",
        "outer().same().",
        "other().",
        "other().same().",
    ]) {
        let id = format!("scip-python python demo 1 example/{identity}");
        let mut symbol = SymbolInformation::new();
        symbol.symbol = id.clone();
        symbol.display_name = method.name.clone();
        symbol.kind = EnumOrUnknown::new(Kind::Function);
        document.symbols.push(symbol);
        let line = file.source.lines().nth(method.start_line - 1).unwrap();
        let character = line.find(&method.name).unwrap() as i32;
        document.occurrences.push(occurrence(
            &id,
            method.start_line as i32 - 1,
            character,
            method.name.len() as i32,
            1,
        ));
    }
    // Explicit synthetic SCIP exercises the real ingestion/join boundary, not compiler execution.
    for (line, character) in [(3, 14), (4, 19), (5, 15)] {
        document.occurrences.push(occurrence(
            "scip-python python demo 1 example/leaf().",
            line,
            character,
            4,
            0,
        ));
    }
    let mut input = Index::new();
    input.metadata = MessageField::some(metadata);
    input.documents.push(document);
    let index = crate::semantic_index_scip::ingest_scip_bytes(
        root.path(),
        &input.write_to_bytes().unwrap(),
    )
    .unwrap();
    (root, file, index)
}

fn occurrence(id: &str, line: i32, character: i32, length: i32, roles: i32) -> Occurrence {
    let mut value = Occurrence::new();
    value.symbol = id.into();
    value.symbol_roles = roles;
    let mut range = SingleLineRange::new();
    range.line = line;
    range.start_character = character;
    range.end_character = character + length;
    value.set_single_line_range(range);
    value
}

#[test]
fn nested_same_name_python_methods_join_distinct_scip_identities_and_require_every_definition() {
    let (root, file, index) = fixture();
    let files = [file];
    let join = join_methods(root.path(), &files, &index).unwrap();
    join.require_complete().unwrap();
    assert_eq!(join.resolved_count(), 5);
    let nested = join
        .bindings
        .values()
        .filter(|binding| binding.method.name == "same")
        .collect::<Vec<_>>();
    assert_eq!(nested.len(), 2);
    assert_ne!(nested[0].symbol, nested[1].symbol);
    let contexts = render_compiler_method_contexts(root.path(), &files, &index, &join).unwrap();
    assert_eq!(contexts.len(), 5);
    let mut missing = index.clone();
    missing
        .symbols
        .retain(|id, _| !id.0.ends_with("other().same()."));
    let incomplete = join_methods(root.path(), &files, &missing).unwrap();
    assert_eq!(incomplete.unresolved_count(), 1);
    assert!(incomplete.require_complete().unwrap_err().contains("same"));
}

#[test]
fn nested_body_and_defaults_keep_ambiguous_reference_ownership_until_compiler_caller_is_supplied() {
    let (root, file, mut index) = fixture();
    let files = [file];
    let join = join_methods(root.path(), &files, &index).unwrap();
    join.require_complete().unwrap();
    let references = compiler_method_references(root.path(), &files, &index, &join).unwrap();
    assert_eq!(references.len(), 1);
    assert_eq!(
        references[0].line, 4,
        "decorator executes in the outer scope"
    );
    assert!(references[0].source_method.ends_with("::outer:3"));
    // Both the default (parent execution) and nested body overlap in line spans.
    assert!(
        !references
            .iter()
            .any(|reference| [5, 6].contains(&reference.line))
    );
    let occurrence = index.documents[&RepositoryPath("example.py".into())]
        .occurrences
        .iter()
        .find(|occurrence| occurrence.range.start.line == 5)
        .unwrap();
    let resolved_symbol = |start_line| {
        let binding = join
            .bindings
            .values()
            .find(|binding| binding.method.start_line == start_line)
            .unwrap();
        let SemanticResolution::Resolved { value } = &binding.symbol else {
            panic!("fixture requires an ingested identity")
        };
        value.clone()
    };
    index.calls.insert(SemanticCallEdge {
        caller: resolved_symbol(5),
        callsite: SemanticLocation {
            document: RepositoryPath("example.py".into()),
            range: occurrence.range,
        },
        callee: SemanticResolution::Resolved {
            value: resolved_symbol(1),
        },
        dispatch: SemanticDispatch::Static,
    });
    let references = compiler_method_references(root.path(), &files, &index, &join).unwrap();
    assert_eq!(references.len(), 2);
    assert!(references.iter().any(|reference| reference.line == 6
        && reference.kind == CompilerRelationshipKind::Call
        && reference.source_method.ends_with("::same:5")));
}

#[test]
fn python_overloads_conditional_defs_and_properties_join_without_masking_normal_misses() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("compat.py");
    let source = concat!(
        "import sys\n",
        "from typing import TYPE_CHECKING, overload\n",
        "\n",
        "@overload\n",
        "def decode(value: str) -> str: ...\n",
        "@overload\n",
        "def decode(value: bytes) -> bytes: ...\n",
        "def decode(value):\n",
        "    return value\n",
        "\n",
        "if TYPE_CHECKING:\n",
        "    def typing_only() -> None:\n",
        "        pass\n",
        "\n",
        "if sys.version_info >= (3, 12):\n",
        "    def fast_path():\n",
        "        return 1\n",
        "else:\n",
        "    def fast_path():\n",
        "        return 2\n",
        "\n",
        "try:\n",
        "    from _native import native_helper\n",
        "except ImportError:\n",
        "    def native_helper():\n",
        "        return 0\n",
        "\n",
        "class Box:\n",
        "    @property\n",
        "    def label(self) -> str:\n",
        "        return 'box'\n",
        "\n",
        "def normal_missing():\n",
        "    return 42\n",
    );
    fs::write(&path, source).unwrap();
    let file = crate::parser::parse_file_for_review_checked(path.to_str().unwrap()).unwrap();

    let mut tool = ToolInfo::new();
    tool.name = "scip-python".into();
    let mut metadata = Metadata::new();
    metadata.tool_info = MessageField::some(tool);
    metadata.text_document_encoding = EnumOrUnknown::new(TextEncoding::UTF8);
    let mut document = Document::new();
    document.relative_path = "compat.py".into();
    document.language = "python".into();
    document.position_encoding =
        EnumOrUnknown::new(PositionEncoding::UTF8CodeUnitOffsetFromLineStart);

    // Emit SCIP definitions only for the concrete `decode` (line 8), the active `fast_path` (line 16),
    // and `@property label` with Kind::Property (line 30). Omit `@overload` stubs, `TYPE_CHECKING`,
    // the alternate `fast_path` branch, the `except ImportError` fallback, and `normal_missing`.
    for (name, line_1based, kind, identity) in [
        ("decode", 8usize, Kind::Function, "decode()."),
        ("fast_path", 16usize, Kind::Function, "fast_path()."),
        ("label", 30usize, Kind::Property, "Box#label."),
    ] {
        let id = format!("scip-python python demo 1 compat/{identity}");
        let mut symbol = SymbolInformation::new();
        symbol.symbol = id.clone();
        symbol.display_name = name.into();
        symbol.kind = EnumOrUnknown::new(kind);
        document.symbols.push(symbol);
        let line_text = source.lines().nth(line_1based - 1).unwrap();
        let character = line_text.find(name).unwrap() as i32;
        document.occurrences.push(occurrence(
            &id,
            line_1based as i32 - 1,
            character,
            name.len() as i32,
            1,
        ));
    }
    let mut input = Index::new();
    input.metadata = MessageField::some(metadata);
    input.documents.push(document);
    let index = crate::semantic_index_scip::ingest_scip_bytes(
        root.path(),
        &input.write_to_bytes().unwrap(),
    )
    .unwrap();

    let join = join_methods(root.path(), std::slice::from_ref(&file), &index).unwrap();
    // 3 resolved (`decode` impl, active `fast_path`, `@property label`),
    // 5 compiler-excluded (2 `@overload` stubs, `typing_only`, alt `fast_path`, `native_helper`),
    // 1 unresolved (`normal_missing` MUST still fail strict completeness!).
    assert_eq!(join.resolved_count(), 3);
    assert_eq!(join.compiler_excluded_count(), 5);
    assert_eq!(join.unresolved_count(), 1);
    let err = join.require_complete().unwrap_err();
    assert!(err.contains("normal_missing"), "{err}");
    assert!(!err.contains("decode"), "{err}");
    assert!(!err.contains("typing_only"), "{err}");
    assert!(!err.contains("fast_path"), "{err}");
    assert!(!err.contains("native_helper"), "{err}");
    assert!(!err.contains("label"), "{err}");
}

#[test]
fn python_overload_implementation_binds_to_sibling_overload_scip_symbol() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("auth.py");
    let source = concat!(
        "from typing import overload\n",
        "class Auth:\n",
        "    @overload\n",
        "    def __init__(self, username: str) -> None: ...\n",
        "    @overload\n",
        "    def __init__(self, username: bytes) -> None: ...\n",
        "    def __init__(self, username: str | bytes) -> None:\n",
        "        self.username = username\n",
    );
    fs::write(&path, source).unwrap();
    let file = crate::parser::parse_file_for_review_checked(path.to_str().unwrap()).unwrap();
    let mut tool = ToolInfo::new();
    tool.name = "scip-python".into();
    let mut metadata = Metadata::new();
    metadata.tool_info = MessageField::some(tool);
    metadata.text_document_encoding = EnumOrUnknown::new(TextEncoding::UTF8);
    let mut document = Document::new();
    document.relative_path = "auth.py".into();
    document.language = "python".into();
    document.position_encoding =
        EnumOrUnknown::new(PositionEncoding::UTF8CodeUnitOffsetFromLineStart);
    let id = "scip-python python demo 1 auth/Auth#__init__().".to_string();
    let mut symbol = SymbolInformation::new();
    symbol.symbol = id.clone();
    symbol.display_name = "__init__".into();
    symbol.kind = EnumOrUnknown::new(Kind::Method);
    document.symbols.push(symbol);
    // scip-python places the definition on the first @overload stub (line 4), omitting line 7.
    let overload_line_text = source.lines().nth(3).unwrap();
    let character = overload_line_text.find("__init__").unwrap() as i32;
    document
        .occurrences
        .push(occurrence(&id, 3, character, 8, 1));
    let mut input = Index::new();
    input.metadata = MessageField::some(metadata);
    input.documents.push(document);
    let index = crate::semantic_index_scip::ingest_scip_bytes(
        root.path(),
        &input.write_to_bytes().unwrap(),
    )
    .unwrap();

    let join = join_methods(root.path(), std::slice::from_ref(&file), &index).unwrap();
    join.require_complete().unwrap();
    let impl_binding = join
        .bindings
        .values()
        .find(|b| b.method.name == "__init__" && b.method.start_line == 7)
        .expect("implementation binding exists");
    assert!(
        matches!(impl_binding.symbol, SemanticResolution::Resolved { .. }),
        "expected implementation to bind to sibling overload SCIP symbol, got {impl_binding:?}"
    );
}
