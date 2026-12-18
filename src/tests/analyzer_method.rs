use super::{
    SemanticMethodReview, clean_prompt_dossier, enforce_boundary_requirements,
    enforce_dead_code_proof, missing_evidence_needs_history, numbered_method_source,
    render_verification_prompt, requires_verification_pass,
};
use crate::types::MethodRecord;

#[test]
fn history_expansion_requires_history_relevant_missing_evidence() {
    assert!(missing_evidence_needs_history(&[
        "commit history for the compatibility boundary".to_string()
    ]));
    assert!(missing_evidence_needs_history(&[
        "previous version behavior".to_string()
    ]));
    assert!(!missing_evidence_needs_history(&[
        "external framework registration".to_string()
    ]));
    assert!(!missing_evidence_needs_history(&[
        "runtime callback consumer".to_string()
    ]));
}

#[test]
fn clean_private_unused_candidates_are_not_forced_into_verification_or_slop() {
    let method = MethodRecord {
        name: "createResolutionCache".to_string(),
        file_path: "src/compiler/resolutionCache.ts".to_string(),
        source: "export function createResolutionCache() { return {}; }\n".to_string(),
        loc: 1,
        param_count: 0,
        start_line: 1,
        end_line: 1,
        is_exported: true,
        language: "typescript".to_string(),
        nesting_depth: 0,
        references: Vec::new(),
        real_ref_count: 0,
    };
    let mut review = SemanticMethodReview {
        tier: crate::types::FindingTier::Clean,
        pattern: crate::product_contract::SlopPattern::None,
        intent: "Constructs the stateful ResolutionCache implementation.".to_string(),
        reason: "Cohesive factory for an internal contract.".to_string(),
        evidence: Vec::new(),
        necessity_check: "Required factory.".to_string(),
        contract_status: "required".to_string(),
        contract_impact: "none".to_string(),
        dependency_impact: "none".to_string(),
        simplification: "none".to_string(),
        change_scope: "none".to_string(),
        behavior_status: "preserved".to_string(),
        missing_evidence: Vec::new(),
    };

    assert!(!requires_verification_pass(&method, &review, true, None));
    assert!(!requires_verification_pass(&method, &review, false, None));
    review.tier = crate::types::FindingTier::Slop;
    assert!(requires_verification_pass(&method, &review, true, None));
}

#[test]
fn verification_prompt_protects_intentional_boundaries() {
    let method = MethodRecord {
        name: "request_headers".to_string(),
        file_path: "src/orchestrator/court.py".to_string(),
        source:
            "def request_headers(token, endpoint):\n    return _request_headers(token, endpoint)\n"
                .to_string(),
        loc: 2,
        param_count: 2,
        start_line: 1,
        end_line: 2,
        is_exported: false,
        language: "python".to_string(),
        nesting_depth: 0,
        references: vec![],
        real_ref_count: 1,
    };
    let review = SemanticMethodReview {
        tier: crate::types::FindingTier::Slop,
        pattern: crate::product_contract::SlopPattern::NeedlessIndirection,
        intent: "Forward request headers.".to_string(),
        reason: "Pure forwarding wrapper.".to_string(),
        evidence: vec![],
        necessity_check: "Pure forwarding wrapper.".to_string(),
        contract_status: "unnecessary".to_string(),
        contract_impact: "Callers can call _request_headers directly.".to_string(),
        dependency_impact: "One internal caller.".to_string(),
        simplification: "Inline _request_headers at the caller.".to_string(),
        change_scope: "whole_method".to_string(),
        behavior_status: "preserved".to_string(),
        missing_evidence: vec![],
    };

    let prompt = render_verification_prompt(&method, "", &[], &[], &review);
    assert!(prompt.contains("dependency-injection seams"));
    assert!(prompt.contains("Scope a finding to the exact cited machinery"));
    assert!(prompt.contains("the signature can remain unchanged"));
    for pattern in crate::product_contract::SlopPattern::FINDING_PATTERNS {
        assert!(prompt.contains(pattern.as_str()));
    }
    assert!(!prompt.contains("intent_hidden"));
    assert!(!prompt.contains("duplicated_decision_paths"));
    assert!(!prompt.contains("unnecessarily_complicated"));
}

#[test]
fn adjudicator_source_does_not_carry_the_retired_wire_ontology() {
    let source = include_str!("../analyzer_method.rs");
    for retired in [
        "intent_hidden",
        "duplicated_decision_paths",
        "difficult_state_transition",
        "semantic_mismatch",
        "unnecessarily_complicated",
    ] {
        assert!(
            !source.contains(retired),
            "retired pattern remains: {retired}"
        );
    }
}

#[test]
fn clean_prompt_dossier_strips_empty_boilerplate_and_sha256_dimensions() {
    let raw = "Method dossier:\n\
- file role: core_library\n\
owner-qualified construction/invocation evidence: none established\n\
lexical call-site provenance chains:\n\
none established\n\
test usage and monkeypatch seams: test references in none established; seam references in none established\n\
explicit parameter-discard block present: false\n\
closed-world private-unused candidate for final AI adjudication: false\n\
compiler variant: qualified \"ts:app\"; dimensions: {\"config_sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}\n\
compiler symbol: resolved demo.helper\n";

    let cleaned = clean_prompt_dossier(raw, true);
    assert!(cleaned.contains("- file role: core_library"));
    assert!(cleaned.contains("compiler symbol: resolved demo.helper"));
    assert!(cleaned.contains("compiler variant: qualified \"ts:app\""));
    assert!(!cleaned.contains("none established"));
    assert!(!cleaned.contains("explicit parameter-discard block present: false"));
    assert!(!cleaned.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
}

#[test]
fn clean_methods_skip_the_second_verification_pass() {
    let method = MethodRecord {
        name: "normalize".to_string(),
        file_path: "src/demo.py".to_string(),
        source: "def normalize(v):\n    return v.strip()\n".to_string(),
        loc: 2,
        param_count: 1,
        start_line: 1,
        end_line: 2,
        is_exported: false,
        language: "python".to_string(),
        nesting_depth: 0,
        references: vec![],
        real_ref_count: 1,
    };
    let mut review = SemanticMethodReview {
        tier: crate::types::FindingTier::Clean,
        pattern: crate::product_contract::SlopPattern::None,
        intent: "Normalize input.".to_string(),
        reason: "Direct transformation.".to_string(),
        evidence: vec![],
        necessity_check: "Direct transformation.".to_string(),
        contract_status: "required".to_string(),
        contract_impact: "Required.".to_string(),
        dependency_impact: "Used.".to_string(),
        simplification: "none".to_string(),
        change_scope: "none".to_string(),
        behavior_status: "preserved".to_string(),
        missing_evidence: vec![],
    };
    assert!(!requires_verification_pass(&method, &review, false, None));
    review.tier = crate::types::FindingTier::Slop;
    assert!(requires_verification_pass(&method, &review, false, None));
}

#[test]
fn method_dossier_numbers_source_with_absolute_lines() {
    let method = MethodRecord {
        name: "demo".to_string(),
        file_path: "src/demo.py".to_string(),
        source: "def demo():\n    return 1\n".to_string(),
        loc: 2,
        param_count: 0,
        start_line: 41,
        end_line: 42,
        is_exported: true,
        language: "python".to_string(),
        nesting_depth: 0,
        references: vec![],
        real_ref_count: 0,
    };

    let source = numbered_method_source(&method);
    assert!(source.contains("    41 | def demo():"));
    assert!(source.contains("    42 |     return 1"));
}

#[test]
fn reference_context_keeps_every_resolved_call_site() {
    let references = (0..10)
        .map(|index| crate::types::Reference {
            file_path: format!("src/caller_{index}.py"),
            line: index + 1,
            snippet: "x".repeat(5_000),
        })
        .collect::<Vec<_>>();

    let rendered = super::render_reference_context(&references);
    assert!(rendered.contains("src/caller_0.py:1"));
    assert!(rendered.contains("src/caller_9.py:10"));
}

#[test]
fn high_fanout_reference_context_keeps_every_call_without_repeating_surrounding_noise() {
    let references = (0..30)
            .map(|index| {
                let line = 100 + index;
                crate::types::Reference {
                    file_path: format!("src/caller_{index}.kt"),
                    line,
                    snippet: format!(
                        "Caller Method: caller_{index} (lines 1-200)\nCall site at line {line}:\n    99 | {}\n{:>6} | target_{index}()\n{:>6} | {}",
                        "before".repeat(100),
                        line,
                        line + 1,
                        "after".repeat(100),
                    ),
                }
            })
            .collect::<Vec<_>>();

    let rendered = super::render_reference_context(&references);

    for index in 0..30 {
        assert!(rendered.contains(&format!("FILE: src/caller_{index}.kt")));
        assert!(rendered.contains(&format!("line {}", 100 + index)));
        assert!(rendered.contains(&format!("target_{index}()")));
    }
    assert!(rendered.contains("Representative surrounding caller contexts"));
    assert!(rendered.matches(&"before".repeat(100)).count() <= 8);
    assert!(rendered.len() < 20_000);
}

#[test]
fn unresolved_boundary_requirements_override_a_clean_model_verdict() {
    let review = SemanticMethodReview {
        tier: crate::types::FindingTier::Clean,
        pattern: crate::product_contract::SlopPattern::None,
        intent: "Expose an exported alias.".to_string(),
        reason: "clean".to_string(),
        evidence: vec![],
        necessity_check: "No repository caller is known.".to_string(),
        contract_status: "required".to_string(),
        contract_impact: "The exported alias may be externally stable.".to_string(),
        dependency_impact: "External callers cannot be resolved.".to_string(),
        simplification: "none".to_string(),
        change_scope: "none".to_string(),
        behavior_status: "preserved".to_string(),
        missing_evidence: vec![],
    };

    let review = enforce_boundary_requirements(review, &["external consumers".to_string()]);
    assert_eq!(review.tier, crate::types::FindingTier::Unresolved);
    assert_eq!(review.missing_evidence, vec!["external consumers"]);
    assert_eq!(review.contract_status, "unknown");
}

#[test]
fn exported_whole_method_removal_becomes_unresolved() {
    let review = SemanticMethodReview {
        tier: crate::types::FindingTier::Slop,
        pattern: crate::product_contract::SlopPattern::CeremonialLogic,
        intent: "Expose a helper.".to_string(),
        reason: "The helper appears unused.".to_string(),
        evidence: vec![],
        necessity_check: "No repository callers were found.".to_string(),
        contract_status: "unnecessary".to_string(),
        contract_impact: "Delete it.".to_string(),
        dependency_impact: "No repository callers.".to_string(),
        simplification: "Delete the method.".to_string(),
        change_scope: "whole_method".to_string(),
        behavior_status: "preserved".to_string(),
        missing_evidence: vec![],
    };

    let private_review = super::enforce_exported_change_scope(review.clone(), true, true, false);
    assert_eq!(private_review.tier, crate::types::FindingTier::Slop);
    assert_eq!(private_review.change_scope, "whole_method");

    let private_pkg_export =
        super::enforce_exported_change_scope(review.clone(), false, false, false);
    assert_eq!(private_pkg_export.tier, crate::types::FindingTier::Slop);
    assert_eq!(private_pkg_export.change_scope, "whole_method");

    let returned = super::enforce_exported_change_scope(review.clone(), false, false, true);
    assert_eq!(returned.tier, crate::types::FindingTier::Unresolved);
    assert!(
        returned
            .reason
            .contains("compiler-resolved returned callable")
    );
    let mut local_edit = review.clone();
    local_edit.change_scope = "local".to_string();
    assert_eq!(
        super::enforce_exported_change_scope(local_edit, false, false, true).tier,
        crate::types::FindingTier::Slop,
    );
    let public_review = super::enforce_exported_change_scope(review.clone(), true, false, false);
    assert_eq!(public_review.tier, crate::types::FindingTier::Unresolved);
    assert_eq!(public_review.change_scope, "none");
    assert!(public_review.missing_evidence[0].contains("external consumers"));

    let mut signature_edit = review;
    signature_edit.change_scope = "signature".to_string();
    signature_edit.simplification = "Remove the unused list_tags_fn parameter.".to_string();
    let public_signature =
        super::enforce_exported_change_scope(signature_edit.clone(), true, false, false);
    assert_eq!(public_signature.tier, crate::types::FindingTier::Slop);
    assert_eq!(public_signature.change_scope, "signature");
    assert!(
        public_signature
            .contract_impact
            .contains("verify external consumers")
    );
    let returned_signature =
        super::enforce_exported_change_scope(signature_edit, false, false, true);
    assert_eq!(
        returned_signature.tier,
        crate::types::FindingTier::Unresolved
    );
}

#[test]
fn dead_code_requires_the_closed_world_private_unused_proof() {
    let mut method = MethodRecord {
        name: "helper".to_string(),
        file_path: "src/helper.kt".to_string(),
        source: "private fun helper() = Unit".to_string(),
        loc: 1,
        param_count: 0,
        start_line: 1,
        end_line: 1,
        is_exported: false,
        language: "kotlin".to_string(),
        nesting_depth: 0,
        references: vec![],
        real_ref_count: 2,
    };
    let dead_review = SemanticMethodReview {
        tier: crate::types::FindingTier::Slop,
        pattern: crate::product_contract::SlopPattern::ResidualMachinery,
        intent: "Provide a helper.".to_string(),
        reason: "No callers exist.".to_string(),
        evidence: vec![],
        necessity_check: "No consumer exists.".to_string(),
        contract_status: "unnecessary".to_string(),
        contract_impact: "Delete the helper.".to_string(),
        dependency_impact: "No dependencies exist.".to_string(),
        simplification: "Delete the method.".to_string(),
        change_scope: "whole_method".to_string(),
        behavior_status: "preserved".to_string(),
        missing_evidence: vec![],
    };

    let called = enforce_dead_code_proof(dead_review.clone(), &method, false);
    assert_eq!(called.tier, crate::types::FindingTier::Clean);
    assert!(called.reason.contains("2 caller(s)"));

    method.real_ref_count = 0;
    method.is_exported = true;
    let public = enforce_dead_code_proof(dead_review.clone(), &method, false);
    assert_eq!(public.tier, crate::types::FindingTier::Clean);
    assert!(public.reason.contains("externally visible"));

    let proven = enforce_dead_code_proof(dead_review, &method, true);
    assert_eq!(proven.tier, crate::types::FindingTier::Slop);
}

#[test]
fn local_residual_machinery_does_not_require_whole_method_dead_code_proof() {
    let method = MethodRecord {
        name: "sample".to_string(),
        file_path: "src/sample.py".to_string(),
        source: "def sample():\n    noop()\n    return 1\n".to_string(),
        loc: 3,
        param_count: 0,
        start_line: 1,
        end_line: 3,
        is_exported: false,
        language: "python".to_string(),
        nesting_depth: 0,
        references: vec![],
        real_ref_count: 0,
    };
    let review = SemanticMethodReview {
        tier: crate::types::FindingTier::KindaSlop,
        pattern: crate::product_contract::SlopPattern::ResidualMachinery,
        intent: "Return one.".to_string(),
        reason: "The no-op call adds residual machinery.".to_string(),
        evidence: vec![],
        necessity_check: "The no-op has no contract purpose.".to_string(),
        contract_status: "unnecessary".to_string(),
        contract_impact: "Removing the no-op preserves the callable contract.".to_string(),
        dependency_impact: "No dependency observes the no-op.".to_string(),
        simplification: "Remove noop().".to_string(),
        change_scope: "local".to_string(),
        behavior_status: "preserved".to_string(),
        missing_evidence: vec![],
    };

    assert_eq!(
        enforce_dead_code_proof(review.clone(), &method, false),
        review
    );
}

#[test]
fn low_fanout_authoritative_call_sites_preserve_enclosing_wrapper_lines() {
    let reference = crate::types::Reference {
        file_path: "src/planning.py".to_string(),
        line: 264,
        snippet: [
            "Caller Method: prepare_release_plan",
            "262 |     if not pull_requests:",
            "263 |         skipped = replace(",
            "264 |             _build_skipped_scope_plan(",
            "265 |                 repository=normalized_repository,",
            "266 |             ),",
            "267 |             scope_coverage=getattr(client, \"scope_coverage\", None),",
            "268 |         )",
        ]
        .join("\n"),
    };
    let authoritative = std::collections::HashSet::from(["src/planning.py".to_string()]);
    let low_fanout = crate::analyzer::core::method_review::render_packet_reference_context(
        std::slice::from_ref(&reference),
        &authoritative,
    );
    assert!(
        low_fanout.contains("skipped = replace("),
        "single-caller context should include enclosing replace() line:\n{low_fanout}"
    );
    assert!(
        low_fanout.contains("scope_coverage=getattr"),
        "single-caller context should include trailing wrapper lines:\n{low_fanout}"
    );

    let many_refs = vec![reference; 5];
    let high_fanout = crate::analyzer::core::method_review::render_packet_reference_context(
        &many_refs,
        &authoritative,
    );
    assert!(
        !high_fanout.contains("skipped = replace("),
        "high-fanout callers should remain compact without surrounding lines:\n{high_fanout}"
    );
}
