//! Offline contract for the GSMIS term-list read.
//!
//! `buaa timetable-pg parse` parses an operator-supplied `kfdxnxqcx.do`
//! body, and `buaa timetable session` admits `read.operation = "terms"` as one
//! bounded session read. Every fixture here is synthetic and no request is
//! ever made: the online cases stop at a local refusal gate.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn invoke(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn run_ok(args: &[&str], input: &Value) -> Value {
    let output = invoke(args, input.to_string().as_bytes());
    assert!(
        output.status.success(),
        "command {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn run_refused(args: &[&str], input: &Value) -> (i32, Value) {
    let output = invoke(args, input.to_string().as_bytes());
    assert!(!output.status.success(), "command {args:?} succeeded");
    assert!(output.stdout.is_empty(), "refusal wrote stdout");
    let error = serde_json::from_slice::<Value>(&output.stderr).unwrap();
    (output.status.code().unwrap(), error)
}

/// A synthetic `kfdxnxqcx.do` term list: business code 0, a matching
/// `totalSize`, and two admissible terms.
fn term_list() -> Value {
    json!({
        "code": "0",
        "datas": {"kfdxnxqcx": {"totalSize": 2, "rows": [
            {"XNXQDM": "20261", "XNXQDM_DISPLAY": "synthetic newest term"},
            {"XNXQDM": "20253", "XNXQDM_DISPLAY": "synthetic older term"}
        ]}}
    })
}

fn parse_terms_input(body: &Value) -> Value {
    json!({"operation": "terms", "response": body.to_string()})
}

/// A session request with the terms read selected. It carries no XNXQDM and
/// no authorization to send a request, so every assertion below is local.
fn terms_session() -> Value {
    json!({
        "authorized": false,
        "username": "synthetic-operator-4b7",
        // Assembled from parts so the fixture holds no reusable credential
        // string; only its length and shape matter to the admission gate.
        "password": format!("{}-{}", "synthetic", "fixture"),
        "intent": "LOGIN synthetic-operator-4b7 timetable",
        "read": {"operation": "terms", "enabled": true}
    })
}

#[test]
fn term_list_fixture_parses_through_the_offline_command() {
    let output = run_ok(&["timetable-pg", "parse"], &parse_terms_input(&term_list()));
    assert_eq!(output["result"], "parsed");
    assert_eq!(output["type"], "timetable_pg_terms");
    assert_eq!(output["terms"][0]["code"], "20261");
    assert_eq!(output["terms"][0]["name"], "synthetic newest term");
    assert_eq!(output["terms"][0]["default"], true);
    assert_eq!(output["terms"][1]["code"], "20253");
    assert_eq!(output["terms"][1]["default"], false);
    // A term list is not a timetable: no schedule keys and no selected term.
    for key in [
        "calendar",
        "event_count",
        "ics",
        "normalized",
        "schedule_row_count",
        "semester_start",
        "term",
    ] {
        assert!(output.get(key).is_none(), "{key} emitted: {output}");
    }

    // The parser's canonical order is descending term code, independent of
    // the response row order.
    let mut reversed = term_list();
    reversed["datas"]["kfdxnxqcx"]["rows"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let output = run_ok(&["timetable-pg", "parse"], &parse_terms_input(&reversed));
    assert_eq!(output["terms"][0]["code"], "20261");
    assert_eq!(output["terms"][1]["code"], "20253");
}

#[test]
fn malformed_term_list_degrades_with_exact_evidence() {
    // Non-JSON: byte-exact evidence, no terms.
    let body = "<html><body>unexpected upstream page</body></html>";
    let input =
        json!({"operation": "terms", "response": body, "content_type": "text/html; charset=utf-8"});
    let output = run_ok(&["timetable-pg", "parse"], &input);
    assert_eq!(output["result"], "fallback");
    assert_eq!(output["type"], "timetable_pg_terms");
    assert_eq!(output["fallback_reason"], "invalid_json");
    assert_eq!(output["content_type"], "text/html; charset=utf-8");
    assert_eq!(output["raw_response_base64"], STANDARD.encode(body));
    assert_eq!(
        output["raw_response_sha256"],
        format!("{:x}", Sha256::digest(body.as_bytes()))
    );
    assert_eq!(output["body_byte_length"], body.len());
    assert!(output.get("terms").is_none());

    // A row-count disagreement is a degraded list, not a truncated one.
    let incomplete = term_list()
        .to_string()
        .replace("\"totalSize\":2", "\"totalSize\":3");
    let input = json!({"operation": "terms", "response": incomplete});
    let output = run_ok(&["timetable-pg", "parse"], &input);
    assert_eq!(output["result"], "fallback");
    assert_eq!(output["fallback_reason"], "incomplete_term_list");
    assert!(output.get("terms").is_none());

    // A missing success envelope is degraded, never an empty term list.
    let input = json!({"operation": "terms", "response": "{}"});
    let output = run_ok(&["timetable-pg", "parse"], &input);
    assert_eq!(output["result"], "fallback");
    assert!(output.get("terms").is_none());
}

#[test]
fn terms_session_read_is_admitted_and_unknown_operation_refused() {
    // `terms` deserializes and reaches the online gate: an authorized call
    // without --online is refused before any authentication work. A refusal
    // of the operation itself would be invalid_input (exit 2) instead.
    let mut authorized = terms_session();
    authorized["authorized"] = json!(true);
    let (code, error) = run_refused(&["timetable", "session"], &authorized);
    assert_eq!(code, 7, "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("explicit online permission"),
        "{error}"
    );

    // With --online but no authorization attestation, the operation is still
    // admitted and the call stops at the authorization gate (exit 5).
    let (code, error) = run_refused(&["timetable", "session", "--online"], &terms_session());
    assert_eq!(code, 5, "{error}");
    assert_eq!(error["error"], "permission");

    // An unknown operation is still refused at the object boundary.
    let mut unknown = terms_session();
    unknown["read"] = json!({"operation": "semester", "enabled": true});
    let (code, error) = run_refused(&["timetable", "session", "--online"], &unknown);
    assert_eq!(code, 2, "{error}");
    assert_eq!(error["error"], "invalid_input");

    // The xskb read still requires its term.
    let mut missing = terms_session();
    missing["read"] = json!({"operation": "xskb", "enabled": true});
    let (code, error) = run_refused(&["timetable", "session", "--online"], &missing);
    assert_eq!(code, 2, "{error}");
    assert_eq!(error["error"], "invalid_input");
}

#[test]
fn schema_declares_terms_as_a_session_read_operation() {
    let output = invoke(&["schema"], b"");
    assert!(output.status.success());
    let schema: Value = serde_json::from_slice(&output.stdout).unwrap();
    let read = &schema["commands"]["timetable"]["session"]["input"]["properties"]["read"];
    let operations = read["properties"]["operation"]["enum"]
        .as_array()
        .expect("read operation enum");
    assert!(
        operations.iter().any(|value| value == "terms"),
        "{operations:?}"
    );
    assert!(
        operations.iter().any(|value| value == "xskb"),
        "{operations:?}"
    );
    let required = read["required"].as_array().expect("required fields");
    assert!(required.iter().any(|value| value == "operation"));
    assert!(required.iter().any(|value| value == "enabled"));
    // The xskb term field stays declared for the shape it belongs to.
    assert!(read["properties"].get("xnxqdm").is_some());
}
