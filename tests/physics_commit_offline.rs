//! Offline contract for `buaa physics-experiment` commit admission.
//!
//! Every request here is synthetic. No network access is attempted: the module
//! has no transport, and the receipt must say so.

use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn invoke(input: &Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
        .arg("physics-experiment")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn value(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn stderr_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stderr).unwrap()
}

fn selection(direction: Option<&str>) -> Value {
    let mut selection = json!({
        "type": 0,
        "eid_prefix": "exp",
        "week": "01",
        "experiment": "1011",
        "weekday": "1",
        "period": "2",
    });
    if let Some(direction) = direction {
        selection["direction"] = json!(direction);
    }
    selection
}

fn preview(target: &Value) -> Value {
    value(&invoke(&json!({
        "operation": "physics-select",
        "action": "preview",
        "selection": target,
    })))["preview"]
        .clone()
}

/// The two members a caller persists from a preview and submits as the saved
/// binding.
fn binding(preview: &Value) -> Value {
    json!({
        "selection": preview["selection"].clone(),
        "preview_digest": preview["preview_digest"].clone(),
    })
}

fn commit(binding: &Value, target: &Value, ledger: &[String], reconfirm: bool) -> Output {
    invoke(&json!({
        "operation": "physics-select",
        "action": "commit",
        "preview": binding,
        "target": target,
        "previous_ledger": ledger,
        "reconfirm": reconfirm,
    }))
}

#[test]
fn commit_without_the_saved_preview_is_refused() {
    let target = selection(None);
    let output = invoke(&json!({
        "operation": "physics-select",
        "action": "commit",
        "target": target,
    }));
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = stderr_json(&output);
    assert_eq!(error["error"], "invalid_input");
}

#[test]
fn commit_returns_a_bounded_unverified_receipt() {
    let target = selection(None);
    let saved = preview(&target);
    let receipt = value(&commit(&binding(&saved), &target, &[], false));
    assert_eq!(receipt["result"], "commit_admitted");
    assert_eq!(
        receipt["commit_scope"],
        "caller_owned_ledger_admission_only"
    );
    assert_eq!(receipt["direction"], "select");
    assert_eq!(receipt["confirmed_digest"], saved["preview_digest"]);
    assert_eq!(receipt["remote_request"], false);
    assert!(receipt["commit_success"].is_null());
    assert_eq!(receipt["postcondition"], "unknown");
    assert_eq!(receipt["service_identity"], "unverified");
    assert_eq!(receipt["wire_shape"], "unverified");
    assert_eq!(receipt["network_request_performed"], false);
    assert_eq!(receipt["requests_sent"], 0);
    assert!(
        receipt["evidence_basis"]
            .as_str()
            .unwrap()
            .contains("no remote request")
    );
    let key = receipt["idempotency_key"].as_str().unwrap();
    assert_eq!(key.len(), 64);
    assert!(
        key.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
}

#[test]
fn commit_refuses_a_drifted_preview_digest() {
    let target = selection(None);
    let mut other = target.clone();
    other["experiment"] = json!("1021");
    let other_preview = preview(&other);
    // The binding names the confirmed target but carries a digest saved for a
    // different experiment, so the re-derivation cannot reproduce it.
    let drifted = json!({
        "selection": target,
        "preview_digest": other_preview["preview_digest"].clone(),
    });
    let output = commit(&drifted, &target, &[], false);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = stderr_json(&output);
    assert_eq!(error["error"], "invalid_input");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("digest_mismatch")
    );
}

#[test]
fn commit_ledger_duplicate_requires_explicit_reconfirmation() {
    let target = selection(None);
    let saved = binding(&preview(&target));
    let first = value(&commit(&saved, &target, &[], false));
    let key = first["idempotency_key"].as_str().unwrap().to_string();
    let duplicate = commit(&saved, &target, std::slice::from_ref(&key), false);
    assert_eq!(duplicate.status.code(), Some(9));
    assert!(duplicate.stdout.is_empty());
    let error = stderr_json(&duplicate);
    assert_eq!(error["error"], "conflict");
    let reconfirmed = value(&commit(&saved, &target, std::slice::from_ref(&key), true));
    assert_eq!(reconfirmed["idempotency_key"], key);
    assert_eq!(reconfirmed["reconfirmed"], true);
    assert_eq!(reconfirmed["result"], "commit_admitted");
    assert!(reconfirmed["commit_success"].is_null());
    assert_eq!(reconfirmed["remote_request"], false);
}

#[test]
fn drop_preview_declares_no_wire_body_and_has_distinct_identity() {
    let select = selection(None);
    let drop = selection(Some("drop"));
    let select_preview = preview(&select);
    let drop_preview = preview(&drop);
    assert_eq!(select_preview["direction"], "select");
    assert_eq!(drop_preview["direction"], "drop");
    assert_ne!(
        select_preview["preview_digest"],
        drop_preview["preview_digest"]
    );
    // A withdrawal has no admitted wire shape, so nothing is declared.
    assert!(drop_preview.get("method").is_none());
    assert!(drop_preview.get("relative_path").is_none());
    assert!(drop_preview.get("body").is_none());
    assert_eq!(drop_preview["executable"], false);
    assert_eq!(drop_preview["wire_shape"], "unverified");
    let drop_receipt = value(&commit(&binding(&drop_preview), &drop, &[], false));
    assert_eq!(drop_receipt["direction"], "drop");
    assert!(drop_receipt.get("method").is_none());
    assert!(drop_receipt.get("body").is_none());
    assert_eq!(drop_receipt["remote_request"], false);
    assert_eq!(drop_receipt["wire_shape"], "unverified");
}
