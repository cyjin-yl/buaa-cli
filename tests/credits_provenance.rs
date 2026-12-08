use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

fn invoke(action: &str, input: &Value) -> Output {
    invoke_raw(action, &input.to_string())
}

fn invoke_raw(action: &str, input: &str) -> Output {
    use std::io::Write;

    let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
        .args(["credits", action])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn calculate(action: &str, input: &Value) -> Value {
    let output = invoke(action, input);
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn candidates<'a>(output: &'a Value, requirement: &str) -> &'a [Value] {
    let deficits = output["deficits"].as_array().unwrap();
    deficits
        .iter()
        .find(|deficit| deficit["requirement"] == requirement)
        .unwrap()["candidates"]
        .as_array()
        .unwrap()
}

#[test]
fn both_policies_report_three_sources_with_no_course_claims() {
    for (action, input, school, catalog_kind) in [
        (
            "school6",
            json!({"cohort":"2020","courses":[]}),
            6,
            "operator_supplied",
        ),
        (
            "calculate",
            json!({"major":"会计学","selected":[]}),
            8,
            "community_reference",
        ),
    ] {
        let output = calculate(action, &input);
        let sources = &output["provenance"];
        assert_eq!(sources["catalog_source"]["kind"], catalog_kind);
        assert_eq!(
            sources["catalog_source"]["scope"],
            json!({"school":school,"cohort":2020})
        );
        assert_eq!(sources["policy_source"]["kind"], "community_reference");
        assert_eq!(sources["policy_source"]["official_verification"], false);
        assert_eq!(sources["assertion_source"]["kind"], "operator_supplied");
    }
}

#[test]
fn school8_deficit_lists_only_usable_unselected_catalog_courses() {
    let output = calculate(
        "calculate",
        &json!({
            "major":"信息管理与信息系统","selected":["健康经济学"]
        }),
    );
    let options = candidates(&output, "general_major_credits");
    assert_eq!(output["remaining"], 23.0);
    assert!(options.iter().any(|option| option["name"] == "组织行为学"));
    assert!(
        options
            .iter()
            .all(|option| option["available_in_catalog"] == true)
    );
    assert!(
        options
            .iter()
            .all(|option| option["name"] != "健康经济学" && option["name"] != "运筹学（二）")
    );
}

#[test]
fn school6_deficit_names_an_operator_attested_candidate_with_unknown_catalog_availability() {
    let output = calculate(
        "school6",
        &json!({"cohort":"2020","courses":[
            {"id":"exchange","name":"Synthetic exchange","credits":2,"category":"math_modeling",
                "passed":false,"qualifications":{"english_exchange":true}},
            {"id":"local","name":"Synthetic local","credits":2,"category":"math_modeling",
                "passed":false,"qualifications":{"english":true}}
        ]}),
    );
    assert_eq!(output["qualifications"]["english"]["met"], false);
    assert_eq!(output["total_earned"], 0.0);
    let english = candidates(&output, "english");
    assert_eq!(
        english,
        &[json!({"id":"exchange","name":"Synthetic exchange",
        "credits":2.0,"available_in_catalog":null})]
    );
    assert_eq!(candidates(&output, "math_modeling").len(), 2);
    assert!(candidates(&output, "humanities_core").is_empty());
    let fields = output["provenance"]["assertion_source"]["fields"]
        .as_array()
        .unwrap();
    assert!(fields.contains(&json!("courses[].passed")));
    assert!(fields.contains(&json!("courses[].qualifications.english_exchange")));
}

#[test]
fn catalog_school_and_cohort_mismatches_refuse_before_calculation() {
    let embedded: Value =
        serde_json::from_str(include_str!("../src/credits_catalog.json")).unwrap();
    for (action, input) in [
        (
            "school6",
            json!({"cohort":"2020","catalog_scope":embedded["catalog_scope"],"courses":[]}),
        ),
        (
            "school6",
            json!({"cohort":"2020","catalog_scope":{"school":6,"cohort":2022},"courses":[]}),
        ),
        (
            "calculate",
            json!({"catalog_scope":{"school":6,"cohort":2020},"major":"会计学","selected":[]}),
        ),
        (
            "calculate",
            json!({"catalog_scope":{"school":8,"cohort":2022},"major":"会计学","selected":[]}),
        ),
    ] {
        let output = invoke(action, &input);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"], "invalid_input");
        assert_eq!(
            error["message"],
            "catalog school or cohort does not match this policy"
        );
    }
}

#[test]
fn both_calculators_require_named_unique_catalog_scope_members() {
    for (action, school, fields) in [
        ("calculate", 8, r#""major":"会计学","selected":[]"#),
        ("school6", 6, r#""cohort":"2020","courses":[]"#),
    ] {
        for scope in [
            format!("[{school},2020]"),
            format!(r#"{{"school":{school},"school":{school},"cohort":2020}}"#),
            format!(r#"{{"school":{school},"cohort":2020,"extra":true}}"#),
        ] {
            let output = invoke_raw(action, &format!(r#"{{"catalog_scope":{scope},{fields}}}"#));
            assert_eq!(output.status.code(), Some(2));
            assert!(output.stdout.is_empty());
            let error: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(error["error"], "invalid_input");
        }
        let scope = format!(r#"{{"school":{school},"cohort":2020}}"#);
        let output = invoke_raw(action, &format!(r#"{{"catalog_scope":{scope},{fields}}}"#));
        assert!(output.status.success());
    }
}

#[test]
fn assertion_fields_describe_supported_assertions_when_defaults_are_used() {
    for (action, input, optional_field) in [
        ("calculate", json!({"major":"会计学"}), "selected"),
        (
            "school6",
            json!({"cohort":"2020","courses":[{
                "id":"one","name":"Synthetic","credits":2,"category":"math_modeling","passed":true
            }]}),
            "courses[].qualifications.english",
        ),
    ] {
        let output = calculate(action, &input);
        let assertions = &output["provenance"]["assertion_source"];
        assert_eq!(assertions["field_scope"], "assertable_fields");
        assert!(
            assertions["fields"]
                .as_array()
                .unwrap()
                .contains(&json!(optional_field))
        );
    }
}

#[test]
fn output_schemas_bind_catalog_and_candidate_evidence_to_each_school() {
    let schema = buaa_cli::credits::schema();
    for (action, school, kind, available) in [
        ("school6", 6, "operator_supplied", Value::Null),
        ("calculate", 8, "community_reference", json!(true)),
    ] {
        let output = &schema[action]["output"]["properties"];
        let catalog = &output["provenance"]["properties"]["catalog_source"];
        assert_eq!(catalog["properties"]["kind"]["const"], kind);
        assert_eq!(
            catalog["properties"]["scope"]["const"],
            json!({"school":school,"cohort":2020})
        );
        assert_eq!(
            catalog["required"]
                .as_array()
                .unwrap()
                .contains(&json!("url")),
            school == 8
        );
        let candidate = &output["deficits"]["items"]["properties"]["candidates"]["items"];
        let required = candidate["required"].as_array().unwrap();
        assert_eq!(required.contains(&json!("id")), school == 6);
        assert!(required.contains(&json!("available_in_catalog")));
        assert_eq!(
            candidate["properties"]["available_in_catalog"].get("const"),
            Some(&available)
        );
    }
}
