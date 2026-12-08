use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn enrol(input: &Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
        .arg("enrol")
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
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn withdrawal() -> Value {
    json!({
        "operation": "drop_preview",
        "session_ref": "synthetic-ieas-reference",
        "intent": {
            "term": "2026-2027-1",
            "page_xnxq": "20261",
            "course_id": "CS101",
            "serial": "3",
            "rwh": "2026-2027-1-CS101-3",
            "action": "withdraw",
            "category": "professional"
        }
    })
}

fn confirmed_withdrawal() -> Value {
    let mut request = withdrawal();
    let preview = enrol(&request);
    assert_eq!(preview["result"], "preview");
    assert_eq!(
        preview["preview"]["application_scope"],
        json!({
            "application": "ieas",
            "identifiers_interchangeable": false,
            "sessions_interchangeable": false
        })
    );
    request["operation"] = json!("commit");
    request["confirmation"] = json!(preview["preview"]["confirmation"].as_str().unwrap());
    request
}

#[test]
fn term_spelling_is_checked_before_preview_or_commit() {
    let confirmed = confirmed_withdrawal();
    for spelling in ["2026-20271", "20271", "20262"] {
        for mut request in [withdrawal(), confirmed.clone()] {
            request["intent"]["page_xnxq"] = json!(spelling);
            let output = enrol(&request);
            assert_eq!(output["result"], "blocked");
            assert!(
                output["reason"]
                    .as_str()
                    .unwrap()
                    .contains("start year and season")
            );
            assert!(output.get("idempotency_key").is_none());
        }
    }
}

#[test]
fn internally_valid_drift_cannot_reuse_a_confirmation() {
    let mut request = confirmed_withdrawal();
    request["intent"]["serial"] = json!("4");
    request["intent"]["rwh"] = json!("2026-2027-1-CS101-4");
    let output = enrol(&request);
    assert_eq!(output["result"], "blocked");
    assert!(
        output["reason"]
            .as_str()
            .unwrap()
            .starts_with("digest_mismatch")
    );
    assert!(output.get("idempotency_key").is_none());
}

#[test]
fn ieas_commit_refuses_yjsxk_identifiers_and_session_material() {
    let confirmed = confirmed_withdrawal();
    for (field, value, reason) in [
        ("xnxqdm", json!("20261"), "mixed provider fields"),
        (
            "BJDM",
            json!("synthetic-class"),
            "invalid enrol command JSON",
        ),
        (
            "session_cookie",
            json!("sid=synthetic-cookie"),
            "session_cookie is not accepted",
        ),
        ("application", json!("yjsxk"), "only operation=selected"),
    ] {
        let mut request = confirmed.clone();
        request[field] = value;
        let output = enrol(&request);
        assert_eq!(output["result"], "blocked");
        assert!(output["reason"].as_str().unwrap().contains(reason));
        assert!(output.get("idempotency_key").is_none());
    }
}

#[test]
fn commit_and_reconfirmation_report_only_an_unknown_postcondition() {
    fn check_receipt(receipt: &Value) -> &str {
        assert_eq!(receipt["result"], "enrol_commit_admitted");
        assert_eq!(receipt["application_scope"]["application"], "ieas");
        assert_eq!(receipt["postcondition"], "unknown");
        assert_eq!(receipt["remote_request"], false);
        assert_eq!(receipt.get("commit_success"), Some(&Value::Null));
        assert_eq!(receipt["enrol_postcondition_known"], false);
        receipt["idempotency_key"].as_str().unwrap()
    }

    let mut request = confirmed_withdrawal();
    let first = enrol(&request);
    let key = check_receipt(&first);
    request["previous_ledger"] = json!([key]);
    let duplicate = enrol(&request);
    assert_eq!(duplicate["result"], "blocked");
    assert!(
        duplicate["reason"]
            .as_str()
            .unwrap()
            .starts_with("duplicate_enrol_commit")
    );

    for blank in ["", " \t\n"] {
        request["reconfirmation"] = json!(blank);
        let duplicate = enrol(&request);
        assert_eq!(duplicate["result"], "blocked");
        assert!(
            duplicate["reason"]
                .as_str()
                .unwrap()
                .starts_with("duplicate_enrol_commit")
        );
        assert!(duplicate.get("idempotency_key").is_none());
    }
    request["reconfirmation"] = json!("synthetic-reconfirmation");
    assert_eq!(check_receipt(&enrol(&request)), key);

    request["postcondition"] = json!("observed");
    let forged = enrol(&request);
    assert_eq!(forged["result"], "blocked");
    assert_eq!(forged["reason"], "invalid enrol command JSON");
    assert!(forged.get("postcondition").is_none());
}

#[test]
fn commit_rejects_out_of_scope_base_even_with_matching_digest() {
    use sha2::{Digest, Sha256};
    let caller_digest = |request: &Value, base: &str| {
        let intent = &request["intent"];
        let fields = json!({"rwh":intent["rwh"], "pageXnxq":intent["page_xnxq"], "pageXklb":"xslbxk",
            "pageKcmc":"", "pageNj":"", "pageYxdm":"", "pageZydm":"", "pageBs":""});
        let encoded = serde_json::to_vec(
            &json!({"intent":intent,"fields":fields,"session":request["session_ref"],"base":base}),
        )
        .unwrap();
        format!("{:x}", Sha256::digest(encoded))
    };
    let mut request = withdrawal();
    assert_eq!(
        enrol(&request)["preview"]["confirmation"],
        caller_digest(&request, "https://jwxt.buaa.edu.cn:8080/ieas2.1/")
    );
    request["operation"] = json!("commit");
    for base in [
        "http://jwxt.buaa.edu.cn:8080/ieas2.1/",
        "https://jwxt.buaa.edu.cn/yjsxkapp/",
    ] {
        request["base"] = json!(base);
        request["confirmation"] = json!(caller_digest(&request, base));
        let receipt = enrol(&request);
        assert_eq!(receipt["result"], "blocked");
        assert!(
            receipt["reason"]
                .as_str()
                .unwrap()
                .contains("HTTPS endpoint required")
        );
        assert!(receipt.get("idempotency_key").is_none());
    }
}

#[test]
fn preview_result_schema_requires_scoped_preview() {
    let schema = buaa_cli::enrol::schema();
    let output = &schema["command_output"];
    let condition = output["allOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["if"]["properties"]["result"]["const"] == "preview")
        .unwrap();
    assert!(
        condition["then"]["required"]
            .as_array()
            .unwrap()
            .contains(&json!("preview"))
    );
    let preview = &output["properties"]["preview"];
    assert!(
        preview["required"]
            .as_array()
            .unwrap()
            .contains(&json!("application_scope"))
    );
    assert_eq!(
        preview["properties"]["application_scope"]["const"],
        enrol(&withdrawal())["preview"]["application_scope"]
    );
}
