use buaa_cli::checkin;

#[test]
fn postcondition_requires_online_permission() {
    let response = checkin::run(
        r#"{"operation":"postcondition","payload":{"course_id":"course-a","course_sched_id":"lesson-a"}}"#,
        false,
    )
    .unwrap();
    assert_eq!(response["result"], "blocked");
    assert_eq!(
        response["reason"],
        "online permission required; no request made"
    );
    assert!(response.get("postcondition").is_none());
}

#[test]
fn handoff_detail_is_exposed_in_public_schema() {
    let output = &checkin::schema()["output"];
    assert_eq!(
        output["if"],
        serde_json::json!({"required":["reason"],"properties":{"reason":{"const":"handoff_contract_mismatch"}}})
    );
    assert_eq!(
        output["then"],
        serde_json::json!({"required":["handoff_detail"]})
    );
    assert_eq!(
        output["else"],
        serde_json::json!({"not":{"required":["handoff_detail"]}})
    );
    assert_eq!(
        checkin::schema()["output"]["properties"]["handoff_detail"]["type"],
        "string"
    );
}
