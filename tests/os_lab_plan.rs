use buaa_cli::os_lab::{connection_plan, schema, validate_plan, workflow};
use serde_json::{Value, json};

fn request() -> Value {
    let identity = json!({"host":"192.0.2.1", "port":22, "key_type":"ssh-rsa",
        "fingerprint":format!("SHA256:{}", "A".repeat(43))});
    json!({"host":"buaaos.studio", "target_ipv4":"192.0.2.1", "target_port":22,
        "repository":"synthetic-lab", "git":{"operation":"fetch", "repository":"synthetic-lab"},
        "known_host":identity, "peer_identity":identity, "authorization_scope":[1, 3, 7]})
}

fn validate(request: &Value) -> Value {
    let result = validate_plan(&request.to_string()).unwrap();
    assert_eq!(result["plan_usable_as_is"], false);
    assert_eq!(result["peer_verified"], false);
    assert_eq!(result["executed"], false);
    assert_eq!(result["network_access"], false);
    assert_eq!(result["requests_performed"], 0);
    assert_eq!(result["writes_performed"], 0);
    for key in [
        "websocket",
        "git_url",
        "smux_connect_bytes",
        "known_host",
        "peer_identity",
        "git",
    ] {
        assert!(result.get(key).is_none(), "unexpected output field {key}");
    }
    result
}

#[test]
fn validator_rejects_positional_peer_keys_and_git_intent() {
    let named = request();
    assert_eq!(validate(&named)["inputs_validated"], true);
    for field in ["known_host", "peer_identity", "git"] {
        let mut positional = named.clone();
        positional[field] = if field == "git" {
            json!([named[field]["operation"], named[field]["repository"]])
        } else {
            json!([
                named[field]["host"],
                named[field]["port"],
                named[field]["key_type"],
                named[field]["fingerprint"]
            ])
        };
        assert!(
            validate_plan(&positional.to_string()).is_err(),
            "accepted positional {field}"
        );
    }
}

#[test]
fn validation_schema_admits_host_and_git_operation_refusal_inputs() {
    let schema = schema();
    let properties = &schema["operations"]["validate"]["input"]["properties"];
    assert_eq!(properties["host"], json!({"type":"string"}));
    assert_eq!(
        properties["git"]["properties"]["operation"],
        json!({"type":"string"})
    );

    let mut input = request();
    input["host"] = json!("unpinned.example");
    assert_eq!(validate(&input)["reason"], "unpinned_jump_host");
    input["host"] = request()["host"].clone();
    input["git"]["operation"] = json!("push");
    assert_eq!(validate(&input)["reason"], "git_operation_not_allowlisted");
}

#[test]
fn peer_mismatch_precedes_git_validation() {
    for (field, value) in [
        ("host", json!("192.0.2.2")),
        ("port", json!(2222)),
        ("key_type", json!("ecdsa-sha2-nistp256")),
        ("fingerprint", json!(format!("SHA256:B{}", "A".repeat(42)))),
    ] {
        let mut input = request();
        input["peer_identity"][field] = value;
        input["git"]["operation"] = json!("push");
        let result = validate(&input);
        assert_eq!(result["reason"], "peer_identity_mismatch");
        assert_eq!(result["supplied_peer_matches_pin"], false);
        assert_eq!(result["inputs_validated"], false);
    }
}

#[test]
fn missing_ambiguous_and_malformed_host_bindings_are_refused() {
    let mut input = request();
    input.as_object_mut().unwrap().remove("known_host");
    assert_eq!(validate(&input)["reason"], "missing_host_key_pin");
    input["known_host"] = json!({});
    assert!(validate_plan(&input.to_string()).is_err());

    let mut input = request();
    input["host"] = json!("buaaos.studio,buaaos.example");
    let result = validate(&input);
    assert_eq!(result["reason"], "unpinned_jump_host");
    assert!(result["host_reachability"].is_null());

    let mut input = request();
    input["target_port"] = json!(2222);
    assert_eq!(validate(&input)["reason"], "invalid_host_key_pin");
    input["target_port"] = json!(22);
    // The final Base64 character has nonzero unused bits.
    input["known_host"]["fingerprint"] = json!(format!("SHA256:{}B", "A".repeat(42)));
    assert_eq!(validate(&input)["reason"], "invalid_host_key_fingerprint");
}

#[test]
fn git_permission_is_bounded_by_operation_and_repository() {
    for operation in ["push", "pull", "fetch --all", "git clone"] {
        let mut input = request();
        input["git"]["operation"] = json!(operation);
        assert_eq!(validate(&input)["reason"], "git_operation_not_allowlisted");
    }
    let mut input = request();
    input["git"]["repository"] = json!("separate-project");
    assert_eq!(validate(&input)["reason"], "git_repository_mismatch");
}

#[test]
fn recorded_route_blocks_matching_inputs_and_preserves_workflow_claims() {
    let input = request();
    let result = validate(&input);
    let workflow = workflow(r#"{"host":"buaaos.studio","authorization_scope":[1,3,7]}"#).unwrap();
    let plan = connection_plan(r#"{"host":"buaaos.studio","asset":"a","system_user":"u","local_port":2222,"target_ipv4":"192.0.2.1","target_port":22,"repository":"synthetic-lab","confirm":true}"#).unwrap();
    assert_eq!(result["inputs_validated"], true);
    assert_eq!(result["supplied_peer_matches_pin"], true);
    for report in [&result, &workflow, &plan] {
        assert_eq!(report["plan_usable_as_is"], false);
        assert_eq!(report["reason"], "pinned_jump_host_observed_nxdomain");
        assert_eq!(
            report["host_reachability"],
            json!({"outcome":"nxdomain",
            "observed_on":"2026-11-16", "source":"recorded_observation_not_probed"})
        );
    }
    assert_eq!(plan["smux_connect_bytes"], json!([0, 192, 0, 2, 1, 22, 0]));
    assert_eq!(result["decision_table"], workflow["decision_table"]);
    assert_eq!(result["authorization_source"], "caller_assertion");
    let table = result["decision_table"].as_array().unwrap();
    assert_eq!(table.len(), 7);
    for (index, row) in table.iter().enumerate() {
        let step = index + 1;
        let claimed = [1, 3, 7].contains(&step);
        assert_eq!(row["step"], json!(step));
        assert_eq!(row["claimed"], claimed);
        assert_eq!(row["authorized"], claimed);
        assert_eq!(row["verified"], false);
    }
    let schema = schema();
    for field in schema["operations"]["validate"]["output"]["required"]
        .as_array()
        .unwrap()
    {
        assert!(result.get(field.as_str().unwrap()).is_some());
    }
}
