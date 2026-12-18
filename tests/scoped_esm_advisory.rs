use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn read_http_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut request = Vec::new();
    let mut buffer = [0u8; 8192];
    let mut expected_total = None;
    while let Ok(read) = stream.read(&mut buffer) {
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if expected_total.is_none()
            && let Some(header_offset) = request.windows(4).position(|part| part == b"\r\n\r\n")
        {
            let header_end = header_offset + 4;
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            expected_total = Some(header_end + content_length);
        }
        if expected_total.is_some_and(|expected| request.len() >= expected) {
            break;
        }
    }
    String::from_utf8_lossy(&request).into_owned()
}

fn extract_prompt(request: &str) -> String {
    let Some((_, body)) = request.split_once("\r\n\r\n") else {
        return String::new();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body) else {
        return String::new();
    };
    json.pointer("/messages/0/content")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn openai_body(content: serde_json::Value) -> String {
    serde_json::json!({
        "choices": [{"message": {"content": content.to_string()}}],
        "usage": {"prompt_tokens": 50, "completion_tokens": 20}
    })
    .to_string()
}

#[test]
fn esm_private_ts_package_scoped_review_surfaces_advisory_finding_and_preserves_returned_surface() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("sniff-esm-advisory-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"private-esm-app","private":true,"type":"module"}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("tsconfig.json"),
        r#"{"compilerOptions":{"strict":true},"files":["src/matcher.ts","src/wrapper.ts","src/caller.ts"]}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("src/matcher.ts"),
        "export function matchesOrder(a: string, b: string): boolean {\n  return a.trim() === b.trim();\n}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/wrapper.ts"),
        "import { matchesOrder } from \"./matcher\";\n\nexport function isRequestedOrder(a: string, b: string): boolean {\n  return matchesOrder(a, b);\n}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/caller.ts"),
        "import { isRequestedOrder } from \"./wrapper\";\n\nexport function runCheck(): boolean {\n  return isRequestedOrder(\"a\", \"a\");\n}\n",
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let captured_prompts = Arc::new(Mutex::new(Vec::<String>::new()));
    let prompts_sink = Arc::clone(&captured_prompts);

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let request = read_http_request(&mut stream);
            let prompt = extract_prompt(&request);
            prompts_sink.lock().unwrap().push(prompt.clone());

            let content = if prompt.contains("counterfactual proof stage") {
                let case_id = prompt
                    .lines()
                    .find_map(|line| line.strip_prefix("CASE "))
                    .unwrap_or("unknown")
                    .trim()
                    .to_string();
                serde_json::json!({
                    "proofs": [{
                        "case_id": case_id,
                        "decision": "unresolved",
                        "reason": "Coordinated caller update across src/caller.ts requires manual verification.",
                        "edits": []
                    }]
                })
            } else {
                serde_json::json!({
                    "reviews": [{
                        "method_key": "m0",
                        "tier": "slop",
                        "pattern": "needless_indirection",
                        "reason": "Pure forwarding wrapper in a private package adds an unnecessary hop.",
                        "simplification": "Call matchesOrder directly in callers and remove isRequestedOrder.",
                        "change_scope": "whole_method",
                        "evidence": [{
                            "start_line": 3,
                            "end_line": 5,
                            "quote": "return matchesOrder(a, b);"
                        }]
                    }]
                })
            };
            let body = openai_body(content);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let output = Command::new(env!("CARGO_BIN_EXE_sniff"))
        .args([
            "--skip-dotenv",
            "--yes",
            "--only",
            "src/wrapper.ts",
            root.to_str().unwrap(),
        ])
        .env("SNIFF_API_KEY", "offline-test-key")
        .env("SNIFF_ENDPOINT", format!("http://{address}"))
        .env("SNIFF_MODEL", "offline-test-model")
        .env("SNIFF_LLM_MAX_ATTEMPTS", "1")
        .env("SNIFF_LLM_RETRY_BUDGET_SECS", "5")
        .env("SNIFF_LLM_MAX_CONCURRENCY", "1")
        .output()
        .expect("run sniff");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected finding exit code 1\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stderr.contains("Scoped review: reviewing 1 of 3 files (1 of 3 methods)"),
        "stderr={stderr}"
    );

    let report = std::fs::read_to_string(root.join("sniff-report.md"))
        .expect("sniff-report.md should be written");
    assert!(report.contains("## Slop Findings"), "{report}");
    assert!(report.contains("isRequestedOrder"), "{report}");
    assert!(
        report.contains("**Verification:** Advisory — manual verification needed"),
        "{report}"
    );
    assert!(
        report.contains(
            "Coordinated caller update across src/caller.ts requires manual verification."
        ),
        "{report}"
    );
    assert!(!report.contains("## Unresolved Reviews"), "{report}");

    let prompts = captured_prompts.lock().unwrap();
    let proof_prompt = prompts
        .iter()
        .find(|p| p.contains("counterfactual proof stage"))
        .expect("expected counterfactual proof request");
    assert!(
        !proof_prompt.contains("missing compiler context"),
        "proof prompt should resolve compiler facts by unit_id:\n{proof_prompt}"
    );
    assert!(
        prompts
            .iter()
            .filter(|p| p.contains("PRIMARY SEMANTIC REVIEW PASS"))
            .all(|p| !p.contains("Static signals:") && !p.contains("none established")),
        "primary prompt should strip static signals and empty boilerplate"
    );

    // Scoped run must not write the default full-repo journal filename.
    assert!(!root.join(".sniff-journal.jsonl").exists());

    let _ = std::fs::remove_dir_all(&root);
}
