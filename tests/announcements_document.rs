//! Offline contract for the declared-hint `announcements document` slice.
//! Every case runs with `CacheMode::Offline`; no campus request is made.

use buaa_cli::announcements;
use buaa_cli::net::CacheMode;
use serde_json::{Value, json};

const SCSE_ARTICLE: &str = "https://scse.buaa.edu.cn/info/1099/42.htm";
const SCE_ARTICLE: &str = "https://sce.buaa.edu.cn/info/1013/42.htm";

#[test]
fn document_schema_admits_a_bounded_attachment_ordinal() {
    let schema = announcements::schema();
    let input = &schema["document"]["input"];
    let ordinal = &input["properties"]["attachment_ordinal"];
    assert_eq!(ordinal["type"], "integer");
    assert_eq!(ordinal["minimum"], 1);
    assert_eq!(ordinal["maximum"], 32);
    let description = ordinal["description"].as_str().unwrap();
    assert!(!description.contains("Reserved"));
    assert!(description.contains("source-declared attachment hints"));
    // The former "reserved field" rejection must no longer be part of the
    // published input contract.
    let clauses = input["allOf"].as_array().unwrap();
    assert!(
        clauses
            .iter()
            .all(|clause| clause["not"]["required"] != json!(["attachment_ordinal"])),
        "{clauses:?}"
    );
    // The output contract now names the reviewed non-PDF byte shapes.
    let output = schema["document"]["output"]["description"]
        .as_str()
        .unwrap();
    for shape in ["ZIP", "application/ofd", "UTF-8", "compound-file"] {
        assert!(output.contains(shape), "missing {shape} in {output}");
    }
}

#[test]
fn document_ordinal_outside_the_shared_hint_budget_is_rejected_before_any_read() {
    for article in [SCSE_ARTICLE, SCE_ARTICLE] {
        for ordinal in [0, 33, -1] {
            let input = json!({"article_url":article,"attachment_ordinal":ordinal}).to_string();
            assert_eq!(
                announcements::document(CacheMode::Offline, &input)
                    .unwrap_err()
                    .code,
                "invalid_input",
                "{input}"
            );
        }
    }
}

#[test]
fn document_ordinal_keeps_the_strict_input_contract() {
    for input in [
        json!({"article_url":SCSE_ARTICLE,"attachment_ordinal":Value::Null}).to_string(),
        json!({"article_url":SCSE_ARTICLE,"attachment_ordinal":"1"}).to_string(),
        json!({"article_url":SCSE_ARTICLE,"attachment_ordinal":1.5}).to_string(),
        json!({"article_url":SCSE_ARTICLE,"attachment_ordinal":1,"extra":true}).to_string(),
        json!({"article_url":SCE_ARTICLE,"attachment_ordinal":Value::Null}).to_string(),
    ] {
        assert_eq!(
            announcements::document(CacheMode::Offline, &input)
                .unwrap_err()
                .code,
            "invalid_input",
            "{input}"
        );
    }
}

#[test]
fn document_ordinal_is_admitted_for_both_document_colleges() {
    for article in [SCSE_ARTICLE, SCE_ARTICLE] {
        for ordinal in [1, 2, 32] {
            let input = json!({"article_url":article,"attachment_ordinal":ordinal}).to_string();
            let error = announcements::document(CacheMode::Offline, &input).unwrap_err();
            // Admission now reaches the college/cache arm instead of failing
            // the input contract; an offline cache never fabricates a remote
            // document.
            assert_ne!(error.code, "invalid_input", "{input}: {}", error.message);
        }
    }
}

#[test]
fn document_without_an_ordinal_keeps_the_default_contract() {
    for article in [SCSE_ARTICLE, SCE_ARTICLE] {
        let input = json!({"article_url":article}).to_string();
        let error = announcements::document(CacheMode::Offline, &input).unwrap_err();
        assert_ne!(error.code, "invalid_input", "{input}: {}", error.message);
    }
}
