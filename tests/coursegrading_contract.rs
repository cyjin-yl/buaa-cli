use buaa_cli::coursegrading::{
    AssignmentIdentity, AuthoritativeVerdict, PostconditionEvidence, SubmissionPostcondition,
    SubmissionPreview, SubmissionVerdict, admit_submission, classify_postcondition, parse_status,
    preview, schema, submit_confirmed,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct FixtureDirectory(PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> (FixtureDirectory, SubmissionPreview) {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "buaa-coursegrading-contract-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed),
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let directory = FixtureDirectory(path);
    let file = directory.0.join("source");
    fs::write(&file, b"fixture").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let receipt = preview("course", "assignment", "problem", &file).unwrap();
    (directory, receipt)
}

fn commit_request(receipt: &SubmissionPreview) -> Value {
    json!({
        "preview": receipt,
        "target": {"course_id":"course", "assignment_id":"assignment", "problem_id":"problem"}
    })
}

#[test]
fn commit_refuses_each_changed_identity_before_reading_source() {
    let (directory, receipt) = fixture();
    drop(directory);
    for field in ["course_id", "assignment_id", "problem_id"] {
        let mut request = commit_request(&receipt);
        request["target"][field] = json!("different");
        assert_eq!(
            submit_confirmed(&request.to_string()).unwrap_err().code,
            "identity_mismatch"
        );
    }
}

#[test]
fn commit_rechecks_receipt_and_requires_duplicate_reconfirmation() {
    let (_directory, receipt) = fixture();
    let mut request = commit_request(&receipt);
    let admitted = submit_confirmed(&request.to_string()).unwrap();
    assert_eq!(admitted["submission_postcondition"], "not_submitted");
    assert_eq!(admitted["remote_request"], false);
    assert_eq!(admitted["submission_success"], Value::Null);
    request["previous_ledger"] = json!([admitted["idempotency_key"]]);
    assert_eq!(
        submit_confirmed(&request.to_string()).unwrap_err().code,
        "duplicate_submission"
    );
    request["reconfirm"] = json!(true);
    let reconfirmed = submit_confirmed(&request.to_string()).unwrap();
    assert_eq!(reconfirmed["idempotency_key"], admitted["idempotency_key"]);
    assert_eq!(reconfirmed["reconfirmed"], true);
    request["preview"]["byte_count"] = json!(0);
    assert_eq!(
        submit_confirmed(&request.to_string()).unwrap_err().code,
        "preview_mismatch"
    );
    request["preview"]["byte_count"] = json!(receipt.byte_count);
    fs::write(&receipt.local_file, b"changed").unwrap();
    assert_eq!(
        submit_confirmed(&request.to_string()).unwrap_err().code,
        "digest_mismatch"
    );
}

#[test]
fn commit_refuses_ambiguous_and_unknown_identity_fields() {
    let (_directory, receipt) = fixture();
    let request = format!(
        r#"{{"preview":{},"target":{{"course_id":"course","assignment_id":"first","assignment_id":"assignment","problem_id":"problem"}}}}"#,
        serde_json::to_string(&receipt).unwrap(),
    );
    assert_eq!(
        submit_confirmed(&request).unwrap_err().code,
        "invalid_input"
    );
    let mut request = commit_request(&receipt);
    request["target"]["other_id"] = json!("extra");
    assert_eq!(
        submit_confirmed(&request.to_string()).unwrap_err().code,
        "invalid_input"
    );
    let mut positional = commit_request(&receipt);
    positional["target"] = json!(["course", "assignment", "problem"]);
    assert_eq!(
        submit_confirmed(&positional.to_string()).unwrap_err().code,
        "invalid_input"
    );
    let trailing = format!("{} {{}}", commit_request(&receipt));
    assert_eq!(
        submit_confirmed(&trailing).unwrap_err().code,
        "invalid_input"
    );
    let legacy = json!({
        "course_id": receipt.course_id,
        "assignment_id": receipt.assignment_id,
        "problem_id": receipt.problem_id,
        "local_file": receipt.local_file,
        "confirmed_sha256": receipt.sha256,
    });
    assert_eq!(
        submit_confirmed(&legacy.to_string()).unwrap_err().code,
        "invalid_input"
    );
}

fn response<'a>(
    problem_id: &'a str,
    key: &'a str,
    attempt_id: &'a str,
    verdict: SubmissionVerdict,
) -> AuthoritativeVerdict<'a> {
    AuthoritativeVerdict {
        target: AssignmentIdentity {
            course_id: "course",
            assignment_id: "assignment",
            problem_id,
        },
        idempotency_key: key,
        attempt_id,
        verdict,
    }
}

#[test]
fn postcondition_requires_one_exact_authoritative_verdict() {
    use SubmissionPostcondition::*;
    let (_directory, receipt) = fixture();
    let key = admit_submission(&receipt, &BTreeSet::new(), false).unwrap();
    let classified = |evidence| classify_postcondition(&receipt, evidence);
    assert_eq!(classified(PostconditionEvidence::Unobserved), Unknown);
    assert_eq!(
        classified(PostconditionEvidence::NoRequestSent),
        NotSubmitted
    );
    assert_eq!(
        classified(PostconditionEvidence::RequestSentAwaitingVerdict),
        SubmittedUnconfirmed
    );
    let attempt = "current";
    let accepted = || response("problem", &key, attempt, SubmissionVerdict::Accepted);
    let rejected = || response("problem", &key, attempt, SubmissionVerdict::Rejected);
    let authoritative = |attempt_id: &str, verdicts: &[AuthoritativeVerdict<'_>]| {
        classify_postcondition(
            &receipt,
            PostconditionEvidence::Authoritative {
                attempt_id,
                verdicts,
            },
        )
    };
    assert_eq!(authoritative(attempt, &[accepted()]), Accepted);
    assert_eq!(authoritative(attempt, &[rejected()]), Rejected);
    assert_eq!(authoritative("", &[accepted()]), Unknown);
    for responses in [
        vec![],
        vec![response(
            "elsewhere",
            &key,
            attempt,
            SubmissionVerdict::Accepted,
        )],
        vec![response(
            "problem",
            "unmatched",
            attempt,
            SubmissionVerdict::Accepted,
        )],
        vec![response(
            "problem",
            &key,
            "earlier",
            SubmissionVerdict::Accepted,
        )],
        vec![accepted(), accepted()],
        vec![accepted(), rejected()],
    ] {
        assert_eq!(authoritative(attempt, &responses), Unknown);
    }
}

#[test]
fn status_never_promotes_an_unverified_submission() {
    let schema = schema();
    for (body, expected_result) in [
        (
            br#"[{"ret":"1"},{"content":"Accepted"}]"#.as_slice(),
            "judging_status",
        ),
        (
            br#"[{"ret":"1"},{"content":"Accepted"},{"content":"Rejected"}]"#.as_slice(),
            "judging_status",
        ),
        (
            br#"{"status":200,"submission_postcondition":"accepted"}"#.as_slice(),
            "fallback",
        ),
        (b"unparseable".as_slice(), "fallback"),
    ] {
        let result = parse_status(body, Some("application/json"));
        assert_eq!(result["result"], expected_result);
        assert_eq!(result["submission_postcondition"], "unknown");
        assert_eq!(result["submission_success"], Value::Null);
        let variant = schema["output"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["properties"]["result"]["const"] == expected_result)
            .unwrap();
        assert_eq!(
            variant["properties"]["submission_postcondition"]["const"],
            "unknown"
        );
    }
    assert_eq!(
        schema["operations"]["submit"]["stdin_request"],
        "submit_request"
    );
}

#[test]
fn saved_preview_schema_requires_observed_preview_evidence() {
    let (_directory, receipt) = fixture();
    let schema = schema();
    let basis = &schema["submit_request"]["properties"]["preview"]["properties"]["evidence_basis"]
        ["properties"];
    assert_eq!(
        basis["observation"]["const"],
        receipt.evidence_basis.observation.as_str()
    );
    assert_eq!(basis["requests_performed"]["const"], 0);
}

#[test]
fn submit_cli_classifies_invalid_receipts_and_duplicate_submissions() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let (_directory, receipt) = fixture();
    let submit = |request: &Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
            .args(["coursegrading", "submit"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(request.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let check_error = |request: &Value, exit, code: &str| {
        let output = submit(request);
        assert_eq!(output.status.code(), Some(exit));
        assert!(output.stdout.is_empty());
        let diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(diagnostic["error"], code);
        let message = diagnostic["message"].as_str().unwrap();
        assert!(!message.contains(receipt.local_file.as_str()));
        assert!(!message.contains("fixture"));
    };
    let mut request = commit_request(&receipt);
    let mut changed = request.clone();
    changed["target"]["course_id"] = json!("different");
    check_error(&changed, 2, "invalid_input");
    let mut changed = request.clone();
    changed["preview"]["byte_count"] = json!(0);
    check_error(&changed, 2, "invalid_input");
    let mut changed = request.clone();
    changed["preview"]["sha256"] = json!("0".repeat(64));
    check_error(&changed, 2, "invalid_input");
    let first = submit(&request);
    assert!(first.status.success());
    let admitted: Value = serde_json::from_slice(&first.stdout).unwrap();
    request["previous_ledger"] = json!([admitted["idempotency_key"].as_str().unwrap()]);
    check_error(&request, 9, "conflict");
}
