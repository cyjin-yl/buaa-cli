use buaa_cli::marks::{baseline_save, baseline_show, monitor};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::DirBuilderExt;

fn observation(rows: &[(&str, u8)]) -> Value {
    let records: Vec<Value> = rows
        .iter()
        .map(|(name, score)| json!({"KCMC":name,"CJ":score,"XF":2,"XNXQDM":"20261"}))
        .collect();
    json!({
        "policy":{"kind":"table","id":"synthetic","source":"https://example.invalid/policy",
            "bands":[{"min":60,"max":84,"point":3},{"min":85,"max":100,"point":4}]},
        "marks_session":{"schema_version":1,"type":"marks_gsmis","result":"parsed",
            "requested_xnxqdm":"20261","records":records,"source_row_count":rows.len(),
            "requested_term_match_count":rows.len(),"other_term_count":0,
            "unscoped_term_row_count":0,"declared_total":rows.len(),
            "completeness":{"complete":true,"reasons":[]}}
    })
}

fn stored_baseline(case: &str, input: &str) -> Value {
    let dir =
        std::env::temp_dir().join(format!("buaa-marks-monitor-{}-{case}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("baseline.json");
    let path = path.to_str().unwrap();
    assert_eq!(baseline_save(input, path)["result"], "saved");
    let first = baseline_show(path);
    assert_eq!(baseline_save(input, path)["result"], "unchanged");
    assert_eq!(baseline_show(path), first);
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(first["type"], "gpa_baseline");
    assert_eq!(first["requested_xnxqdm"], "20261");
    first
}

fn monitor_input(rows: &[(&str, u8)], elapsed_ms: u64) -> Value {
    let mut input = observation(rows);
    input["baseline"] = json!({
        "schema_version":1,"type":"gpa_baseline","saved_at_unix_ms":1000,
        "requested_xnxqdm":"20261",
        "policy":{"id":"synthetic","source":"https://example.invalid/policy","policy":{
            "kind":"table","pass_min":60,"bands":[{"min":60,"max":84,"point":3.0},
            {"min":85,"max":100,"point":4.0}]}},
        "courses":[{"name":"Changed","score":80,"credit":2.0},{"name":"Removed","score":80,"credit":2.0}]
    });
    input["observed_at_unix_ms"] = json!(1000 + elapsed_ms);
    input
}

#[test]
fn stored_baseline_round_trips_and_reports_grade_and_gpa_changes() {
    let mut input = observation(&[("Added", 90), ("Changed", 90)]);
    let baseline = stored_baseline(
        "diff",
        &observation(&[("Changed", 80), ("Removed", 80)]).to_string(),
    );
    assert_eq!(baseline["gpa"], 3.0);
    input["observed_at_unix_ms"] = json!(baseline["saved_at_unix_ms"].as_u64().unwrap() + 900_000);
    input["baseline"] = baseline;
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["result"], "grade_changed");
    assert_eq!(out["observation"], "complete_nonempty");
    assert_eq!(
        out["diff"],
        json!({"added":["Added"],"removed":["Removed"],"changed":[{
        "name":"Changed","score":{"baseline":80,"current":90},
        "credit":{"baseline":2.0,"current":2.0}}],"gpa":{"baseline":3.0,"current":4.0,"delta":1.0}})
    );
}

#[test]
fn same_id_policy_content_change_has_no_grade_projection() {
    let mut input = monitor_input(&[("Changed", 80), ("Removed", 80)], 900_000);
    input["policy"]["bands"][0]["point"] = json!(2.0);
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["result"], "policy_changed");
    assert!(out.get("diff").is_none());
}

#[test]
fn reordered_equivalent_policy_under_same_id_is_unchanged() {
    let mut input = monitor_input(&[("Changed", 80), ("Removed", 80)], 900_000);
    input["policy"]["bands"].as_array_mut().unwrap().reverse();
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["result"], "unchanged");
    assert_eq!(out["diff"]["gpa"]["delta"], 0.0);
}

#[test]
fn incomplete_and_failed_empty_observations_are_refused() {
    let mut input = monitor_input(&[], 900_000);
    input["marks_session"]["completeness"]["complete"] = json!(false);
    assert_eq!(
        monitor(&input.to_string()).unwrap_err()["error"],
        "invalid_input"
    );
    input["marks_session"]["completeness"]["complete"] = json!(true);
    input["marks_session"]["result"] = json!("fallback");
    assert_eq!(
        monitor(&input.to_string()).unwrap_err()["error"],
        "invalid_input"
    );
}

#[test]
fn complete_empty_reports_the_observation_and_null_gpa_delta() {
    let input = monitor_input(&[], 900_000);
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["observation"], "complete_empty");
    assert_eq!(out["diff"]["removed"], json!(["Changed", "Removed"]));
    assert_eq!(
        out["diff"]["gpa"],
        json!({"baseline":3.0,"current":null,"delta":null})
    );
}

#[test]
fn polling_floor_reports_remaining_time_as_a_success() {
    let input = monitor_input(&[("Changed", 90)], 899_000);
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["result"], "too_soon");
    assert_eq!(out["poll_floor_ms"], 900_000);
    assert_eq!(out["remaining_ms"], 1_000);
    assert!(out.get("diff").is_none());
}

#[test]
fn earlier_timestamps_and_mismatched_scopes_are_refused() {
    let mut input = monitor_input(&[], 900_000);
    input["observed_at_unix_ms"] = json!(999);
    assert_eq!(
        monitor(&input.to_string()).unwrap_err()["error"],
        "invalid_input"
    );
    input["observed_at_unix_ms"] = json!(901_000);
    input["baseline"]["requested_xnxqdm"] = json!("20262");
    assert_eq!(
        monitor(&input.to_string()).unwrap_err()["error"],
        "invalid_input"
    );
}

#[test]
fn persisted_binary64_policy_remains_unchanged() {
    const POINT: &str = "1.0000000000000014";
    let mut input = observation(&[("Changed", 80)]);
    input["policy"]["bands"][0]["point"] = json!(POINT);
    let baseline = stored_baseline(
        "binary64",
        &input.to_string().replace(&format!("\"{POINT}\""), POINT),
    );
    assert_eq!(
        baseline
            .pointer("/policy/policy/bands/0/point")
            .and_then(Value::as_f64),
        Some(1.0000000000000014)
    );
    input["observed_at_unix_ms"] = json!(baseline["saved_at_unix_ms"].as_u64().unwrap() + 900_000);
    input["baseline"] = baseline;
    let out = monitor(&input.to_string().replace(&format!("\"{POINT}\""), POINT)).unwrap();
    assert_eq!(out["result"], "unchanged");
    assert_eq!(out["diff"]["changed"], json!([]));
}

#[test]
fn timestamp_spellings_use_exact_unsigned_integers() {
    let mut input = monitor_input(&[], 900_000);
    input["baseline"]["saved_at_unix_ms"] = json!("SAVED");
    input["observed_at_unix_ms"] = json!("OBSERVED");
    let template = input.to_string();
    let observe = |saved, observed| {
        monitor(
            &template
                .replace("\"SAVED\"", saved)
                .replace("\"OBSERVED\"", observed),
        )
    };
    for (saved, observed) in [("1e3", "901000.0"), ("1000.0", "901e3")] {
        assert_eq!(observe(saved, observed).unwrap()["result"], "grade_changed");
    }
    assert_eq!(
        observe("18446744073709551615", "18446744073709551615.0").unwrap()["result"],
        "too_soon"
    );
    for (saved, observed) in [
        ("1000", "901000.00000000000000001"),
        ("1000.00000000000000001", "901000"),
        ("1000", "18446744073709551616.0"),
        ("-1", "901000"),
        ("1000", "\"901000\""),
    ] {
        assert_eq!(
            observe(saved, observed).unwrap_err()["error"],
            "invalid_input"
        );
    }
}

#[test]
fn tiny_credit_change_reports_grade_change_and_gpa_delta() {
    let mut input = monitor_input(&[("Changed", 80), ("Removed", 90)], 900_000);
    input["baseline"]["courses"][0]["credit"] = json!(1e-10);
    input["baseline"]["courses"][1]["credit"] = json!(1e-10);
    input["baseline"]["courses"][1]["score"] = json!(90);
    input["marks_session"]["records"][0]["XF"] = json!(1e-10);
    input["marks_session"]["records"][1]["XF"] = json!(2e-10);
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["result"], "grade_changed");
    assert_eq!(
        out["diff"],
        json!({"added":[],"removed":[],"changed":[{
        "name":"Removed","score":{"baseline":90,"current":90},
        "credit":{"baseline":1e-10,"current":2e-10}
    }],"gpa":{"baseline":3.5,"current":3.6667,"delta":0.1667}})
    );
}

#[test]
fn contradictory_pagination_cannot_report_removals() {
    let mut input = monitor_input(&[], 900_000);
    input["marks_session"]["declared_page_size"] = json!(200);
    input["marks_session"]["pages_requested"] = json!(1);
    input["marks_session"]["page_facts"] = json!([{
        "page_number":1,"requested_page_size":200,"source_row_count":0,
        "declared_total":0,"declared_page_size":200,"accepted":true
    }]);
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["diff"]["removed"], json!(["Changed", "Removed"]));
    for (pointer, bad) in [
        ("/marks_session/declared_page_size", json!(199)),
        ("/marks_session/pages_requested", json!(2)),
        ("/marks_session/page_facts/0/declared_page_size", json!(199)),
        ("/marks_session/page_facts/0/source_row_count", json!(1)),
        ("/marks_session/page_facts/0/accepted", json!(false)),
    ] {
        let mut contradictory = input.clone();
        *contradictory.pointer_mut(pointer).unwrap() = bad;
        assert_eq!(
            monitor(&contradictory.to_string()).unwrap_err()["error"],
            "invalid_input",
            "{pointer}"
        );
    }
}

#[test]
fn session_baseline_rejects_more_than_512_courses() {
    let mut input = monitor_input(&[], 900_000);
    let courses = input["baseline"]["courses"].as_array_mut().unwrap();
    *courses = (0..512)
        .map(|i| json!({"name":format!("Course {i}"),"score":80,"credit":2}))
        .collect();
    let out = monitor(&input.to_string()).unwrap();
    assert_eq!(out["diff"]["removed"].as_array().unwrap().len(), 512);
    input["baseline"]["courses"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"Extra","score":80,"credit":2}));
    assert_eq!(
        monitor(&input.to_string()).unwrap_err()["error"],
        "invalid_input"
    );
}

#[test]
fn session_baseline_rejects_positional_policy_bands() {
    let mut input = monitor_input(&[], 900_000);
    input["baseline"]["policy"]["policy"]["bands"][0] = json!([60, 84, 3]);
    assert_eq!(
        monitor(&input.to_string()).unwrap_err()["error"],
        "invalid_input"
    );
}

#[test]
fn session_baseline_rejects_conflicting_inner_provenance() {
    let input = monitor_input(&[], 900_000);
    for field in ["id", "source"] {
        let mut conflicting = input.clone();
        conflicting["baseline"]["policy"]["policy"][field] = json!("different");
        assert_eq!(
            monitor(&conflicting.to_string()).unwrap_err()["error"],
            "invalid_input",
            "{field}"
        );
    }
}

#[test]
fn monitor_schema_describes_baseline_and_diff_members() {
    let schema = buaa_cli::marks::schema();
    let baseline = &schema["monitor"]["input"]["properties"]["baseline"]["properties"];
    assert_eq!(
        baseline["policy"]["required"],
        json!(["id", "source", "policy"])
    );
    assert_eq!(
        baseline["policy"]["properties"]["policy"]["required"],
        json!(["kind", "pass_min"])
    );
    assert_eq!(baseline["courses"]["maxItems"], 512);
    assert_eq!(
        baseline["courses"]["items"]["required"],
        json!(["name", "score", "credit"])
    );
    let diff = &schema["monitor"]["output"]["properties"]["diff"]["properties"];
    for field in ["added", "removed", "changed"] {
        assert_eq!(diff[field]["type"], "array");
    }
    assert_eq!(
        diff["changed"]["items"]["required"],
        json!(["name", "score", "credit"])
    );
    assert_eq!(diff["gpa"]["type"], "object");
    assert_eq!(
        diff["gpa"]["required"],
        json!(["baseline", "current", "delta"])
    );
}
