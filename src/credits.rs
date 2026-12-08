//! School-specific graduation credit calculation.
//!
//! The 2020-cohort general-major ("拟准出专业") policy for the School of
//! Economics and Management (school 8) is ported faithfully from the public
//! reference catalog. It is a deterministic, fully offline computation over
//! owner-supplied course selections: no campus read, no network, no state.
//!
//! Policy (general major, 25 required valid credits):
//!   - A course tagged 一般专业类 counts toward the 25 as "general".
//!   - A core-major course (tagged with one or more majors) that matches the
//!     student's major counts toward that major's requirement and is NOT part
//!     of the 25 ("core-major", 不计入).
//!   - A core-major course that does NOT match the student's major counts
//!     toward the 25 as "core-other".
//!   - remaining = 25 - (general + core-other).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub mod school6;

#[derive(Debug, PartialEq, Eq, Serialize)]
struct CatalogScope {
    school: u8,
    cohort: u16,
}

impl<'de> Deserialize<'de> for CatalogScope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            school: u8,
            cohort: u16,
        }

        let Fields { school, cohort } = crate::timetable::deserialize_object(deserializer)?;
        Ok(Self { school, cohort })
    }
}

fn school8_scope() -> CatalogScope {
    CatalogScope {
        school: 8,
        cohort: 2020,
    }
}

#[derive(Deserialize)]
struct Catalog {
    catalog_scope: CatalogScope,
    source: String,
    courses: Vec<Course>,
}

fn scope_mismatch() -> Value {
    json!({"error":"invalid_input","message":"catalog school or cohort does not match this policy","fallback_reason":"catalog_policy_mismatch"})
}

fn provenance(catalog: Value, policy_url: &str, fields: &[&str]) -> Value {
    json!({"catalog_source":catalog,
        "policy_source":{"kind":"community_reference","url":policy_url,"official_verification":false},
        "assertion_source":{"kind":"operator_supplied","field_scope":"assertable_fields","fields":fields}})
}

fn provenance_schema(scope: CatalogScope, catalog_kind: &str, has_url: bool) -> Value {
    // Keep these pins aligned with the producer receipts for each policy.
    let (policy_url, fields): (&str, &[&str]) = match (scope.school, scope.cohort) {
        (6, 2020) => (
            "https://github.com/TrickEye/can_I_Graduate/blob/5e0f0355455d7eb7e69f953a23ca405e5af7ebed/src/App.vue#L450-L461",
            &[
                "courses[].id",
                "courses[].name",
                "courses[].credits",
                "courses[].category",
                "courses[].passed",
                "courses[].qualifications.english",
                "courses[].qualifications.english_exchange",
                "courses[].qualifications.cross_major",
                "courses[].qualifications.humanities_core",
            ],
        ),
        (8, 2020) => (
            "https://github.com/HoBeedzc/CreditCount",
            &["major", "selected"],
        ),
        _ => unreachable!("no credits policy for {scope:?}"),
    };
    let mut catalog = json!({"type":"object","additionalProperties":false,"required":["kind","scope"],
        "properties":{"kind":{"const":catalog_kind},"scope":{"const":scope}}});
    if has_url {
        catalog["required"] = json!(["kind", "scope", "url"]);
        catalog["properties"]["url"] = json!({"type":"string"});
    }
    json!({"type":"object","additionalProperties":false,
    "required":["catalog_source","policy_source","assertion_source"],"properties":{
        "catalog_source":catalog,
        "policy_source":{"type":"object","additionalProperties":false,"required":["kind","url","official_verification"],
            "properties":{"kind":{"const":"community_reference"},"url":{"const":policy_url},"official_verification":{"const":false}}},
        "assertion_source":{"type":"object","additionalProperties":false,"required":["kind","field_scope","fields"],
            "properties":{"kind":{"const":"operator_supplied"},"field_scope":{"const":"assertable_fields"},"fields":{"const":fields}}}
    }})
}

fn deficit_schema(requires_id: bool, availability: Option<bool>) -> Value {
    let mut candidate = json!({"type":"object","additionalProperties":false,
        "required":["name","credits","available_in_catalog"],"properties":{"name":{"type":"string"},
        "credits":{"type":"number"},"available_in_catalog":{"const":availability}}});
    if requires_id {
        candidate["required"] = json!(["id", "name", "credits", "available_in_catalog"]);
        // Match Rust's Unicode whitespace set, which differs from ECMAScript's \s.
        candidate["properties"]["id"] = json!({"type":"string","minLength":1,
            "pattern":r"[^\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]"});
    }
    json!({"type":"array","items":{"type":"object","additionalProperties":false,
        "required":["requirement","candidates"],"properties":{"requirement":{"type":"string"},
        "candidates":{"type":"array","items":candidate}}}})
}

const REQUIRED_CREDITS: f64 = 25.0;
const GENERAL_TAG: &str = "一般专业类";
// Derived from non-general major tags in the sourced 2020 school-8 catalog.
const SUPPORTED_MAJORS: &[&str] = &[
    "会计学",
    "信息管理与信息系统",
    "工业工程",
    "工商管理",
    "工程管理",
    "经济统计",
    "能源经济",
    "金融工程",
];

fn invalid() -> Value {
    json!({"error":"invalid_input","message":"credits input is invalid"})
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Course {
    name: String,
    credit: f64,
    #[serde(default)]
    grade: Option<String>,
    #[serde(default)]
    term: Option<String>,
    majors: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CalculateInput {
    #[serde(default = "school8_scope")]
    catalog_scope: CatalogScope,
    #[serde(rename = "major")]
    major: String,
    #[serde(default)]
    selected: Vec<String>,
}

fn classify_course(course: &Course, major: &str) -> (&'static str, bool) {
    if course
        .majors
        .first()
        .is_some_and(|value| value == GENERAL_TAG)
    {
        ("general", true)
    } else if course.majors.iter().any(|value| value == major) {
        ("core_major", false)
    } else {
        ("core_other", true)
    }
}

#[derive(Debug, Serialize)]
struct CourseLine {
    name: String,
    credit: f64,
    category: &'static str,
    counts_toward_25: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    grade: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    term: Option<String>,
}

pub fn calculate(input: &str) -> Value {
    let request: CalculateInput = match serde_json::from_str(input) {
        Ok(value) => value,
        Err(_) => return invalid(),
    };
    if request.major.is_empty() || !SUPPORTED_MAJORS.contains(&request.major.as_str()) {
        return json!({
            "error":"invalid_input",
            "message":format!("unsupported 2020 school-8 major; expected one of: {}", SUPPORTED_MAJORS.join(", "))
        });
    }
    let catalog: Catalog = match serde_json::from_str(include_str!("credits_catalog.json")) {
        Ok(value) => value,
        Err(_) => return json!({"error":"unavailable","message":"credits catalog is unavailable"}),
    };
    if catalog.catalog_scope != school8_scope() || request.catalog_scope != catalog.catalog_scope {
        return scope_mismatch();
    }
    let courses = catalog.courses;

    // Build the selection set and detect source duplicates by name.
    let mut name_to_index = std::collections::BTreeMap::<&str, Vec<usize>>::new();
    for (index, course) in courses.iter().enumerate() {
        name_to_index.entry(&course.name).or_default().push(index);
    }

    let mut seen = std::collections::BTreeSet::new();
    let equivalent = |matches: &[usize]| {
        let first = &courses[matches[0]];
        matches.iter().skip(1).all(|index| {
            let candidate = &courses[*index];
            candidate.credit == first.credit
                && candidate.grade == first.grade
                && candidate.term == first.term
                && classify_course(candidate, &request.major)
                    == classify_course(first, &request.major)
        })
    };
    let mut lines: Vec<CourseLine> = Vec::new();
    let mut duplicate_names: Vec<String> = Vec::new();
    let mut general = 0.0;
    let mut core_major = 0.0;
    let mut core_other = 0.0;
    let mut total = 0.0;

    for name in request.selected.iter() {
        if !seen.insert(name.as_str()) {
            // Repeated selection of the same course is a no-op, not a re-add.
            continue;
        }
        let Some(matches) = name_to_index.get(name.as_str()) else {
            return json!({"error":"invalid_input","message":"unknown course in selection"});
        };
        let course = &courses[matches[0]];
        let (category, counts) = classify_course(course, &request.major);
        if matches.len() > 1 {
            if !equivalent(matches) {
                return invalid();
            }
            duplicate_names.push(name.clone());
        }
        let credit = course.credit;
        match category {
            "general" => general += credit,
            "core_major" => core_major += credit,
            _ => core_other += credit,
        }
        if counts {
            total += credit;
        }
        lines.push(CourseLine {
            name: name.clone(),
            credit,
            category,
            counts_toward_25: counts,
            grade: course.grade.clone(),
            term: course.term.clone(),
        });
    }

    let remaining = (REQUIRED_CREDITS - total).max(0.0);
    let satisfied = total >= REQUIRED_CREDITS - 1e-9;

    let mut warnings: Vec<String> = Vec::new();
    if !duplicate_names.is_empty() {
        warnings.push(format!(
            "equivalent duplicate course rows were collapsed: {}",
            duplicate_names.join(", ")
        ));
    }

    let mut deficits = Vec::new();
    if !satisfied {
        let candidates: Vec<_> = name_to_index
            .iter()
            .filter_map(|(&name, matches)| {
                let course = &courses[matches[0]];
                if seen.contains(name)
                    || !classify_course(course, &request.major).1
                    || !equivalent(matches)
                {
                    return None;
                }
                Some(json!({"name":name,"credits":course.credit,"available_in_catalog":true}))
            })
            .collect();
        deficits.push(json!({"requirement":"general_major_credits","candidates":candidates}));
    }
    json!({
        "schema_version": 1,
        "type": "credits_calculate",
        "provenance":provenance(json!({"kind":"community_reference","url":catalog.source,"scope":catalog.catalog_scope}), &catalog.source, &["major","selected"]),
        "deficits":deficits,
        "result": if satisfied { "satisfied" } else { "deficit" },
        "policy": {
            "school": "economics_management",
            "cohort": "2020",
            "track": "general_major",
            "required_credits": REQUIRED_CREDITS
        },
        "major": request.major,
        "categories": {
            "general": round2(general),
            "core_major_not_counted": round2(core_major),
            "core_other": round2(core_other)
        },
        "total_counted": round2(total),
        "remaining": round2(remaining),
        "satisfied": satisfied,
        "courses": lines,
        "warnings": warnings
    })
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

pub fn schema() -> Value {
    json!({"school6":school6::schema(),"calculate": {
        "input": {"type":"object","additionalProperties":false,"required":["major","selected"],
            "properties":{"catalog_scope":{"const":school8_scope()},"major":{"type":"string","enum":SUPPORTED_MAJORS,"description":"Exact supported 2020 school-8 major: 会计学、信息管理与信息系统、工业工程、工商管理、工程管理、经济统计、能源经济、金融工程. Other values are invalid_input (exit 2)."},
                "selected":{"type":"array","items":{"type":"string","minLength":1}}}},
        "output": {"type":"object","additionalProperties":false,
            "required":["schema_version","type","result","policy","major","categories","total_counted","remaining","satisfied","courses","warnings","provenance","deficits"],
            "properties":{"schema_version":{"const":1},"type":{"const":"credits_calculate"},
                "result":{"enum":["satisfied","deficit"]},
                "provenance":provenance_schema(school8_scope(), "community_reference", true),"deficits":deficit_schema(false, Some(true)),
                "policy":{"type":"object","additionalProperties":false,
                    "required":["school","cohort","track","required_credits"],
                    "properties":{"school":{"const":"economics_management"},
                        "cohort":{"const":"2020"},
                        "track":{"const":"general_major"},
                        "required_credits":{"const":25.0}}},
                "major":{"type":"string","minLength":1},
                "categories":{"type":"object","additionalProperties":false,
                    "required":["general","core_major_not_counted","core_other"],
                    "properties":{"general":{"type":"number","minimum":0},
                        "core_major_not_counted":{"type":"number","minimum":0},
                        "core_other":{"type":"number","minimum":0}}},
                "total_counted":{"type":"number","minimum":0},
                "remaining":{"type":"number","minimum":0},
                "satisfied":{"type":"boolean"},
                "courses":{"type":"array","items":{"type":"object","additionalProperties":false,
                    "required":["name","credit","category","counts_toward_25"],
                    "properties":{"name":{"type":"string","minLength":1},
                        "credit":{"type":"number"},
                        "category":{"enum":["general","core_major","core_other"]},
                        "counts_toward_25":{"type":"boolean"},
                        "grade":{"type":"string"},
                        "term":{"type":"string"}}}},
                "warnings":{"type":"array","items":{"type":"string"}}}}}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_schemas_reject_other_school_provenance() {
        let schema = schema();
        let school6 = school6::calculate(r#"{"cohort":"2020","courses":[]}"#);
        let school8 = calculate(r#"{"major":"会计学","selected":[]}"#);

        for (action, receipt, other) in [
            ("school6", &school6, &school8),
            ("calculate", &school8, &school6),
        ] {
            let contract = &schema[action]["output"]["properties"]["provenance"]["properties"];
            for (source, field) in [("policy_source", "url"), ("assertion_source", "fields")] {
                let expected = contract[source]["properties"][field].get("const").unwrap();
                assert_eq!(expected, &receipt["provenance"][source][field]);
                assert_ne!(expected, &other["provenance"][source][field]);
            }
        }
    }

    #[test]
    fn school6_output_schema_requires_nonblank_candidate_id() {
        let mut input = json!({"cohort":"2020","courses":[{
            "id":"modeling","name":"Synthetic modeling","credits":2,
            "category":"math_modeling","passed":false
        }]});
        let output = school6::calculate(&input.to_string());
        assert_eq!(output["deficits"][0]["requirement"], "total_credits");
        let candidate = &output["deficits"][0]["candidates"][0];
        assert_eq!(candidate["id"], "modeling");
        let schema = school6::schema();
        let deficit = &schema["output"]["properties"]["deficits"]["items"];
        let contract = &deficit["properties"]["candidates"]["items"]["properties"];
        assert_eq!(
            contract["available_in_catalog"].get("const"),
            candidate.get("available_in_catalog")
        );
        assert_eq!(candidate.get("available_in_catalog"), Some(&Value::Null));
        assert_eq!(
            contract["id"],
            json!({"type":"string","minLength":1,
            "pattern":r"[^\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]"})
        );

        for blank in ["", " \t", "\u{85}\u{3000}"] {
            input["courses"][0]["id"] = json!(blank);
            assert_eq!(
                school6::calculate(&input.to_string())["error"],
                "invalid_input"
            );
        }
    }

    #[test]
    fn general_and_matching_core_split_counts_only_general() {
        let out =
            calculate(r#"{"major":"信息管理与信息系统","selected":["运筹学（二）","健康经济学"]}"#);
        // 运筹学（二） matches the major → core_major (not counted); 健康经济学 is general (counted).
        assert_eq!(out["categories"]["general"], 2.0);
        assert_eq!(out["categories"]["core_major_not_counted"], 2.0);
        assert_eq!(out["total_counted"], 2.0);
        assert_eq!(out["remaining"], 23.0);
        assert_eq!(out["result"], "deficit");
    }

    #[test]
    fn unmatched_core_major_counts_as_core_other() {
        // 组织行为学 is 工商管理|会计学 core; major 工业工程 does not match → counted.
        let out = calculate(r#"{"major":"工业工程","selected":["组织行为学"]}"#);
        assert_eq!(out["categories"]["core_other"], 2.0);
        assert_eq!(out["categories"]["core_major_not_counted"], 0.0);
        assert_eq!(out["total_counted"], 2.0);
    }

    #[test]
    fn repeated_selection_is_not_double_counted() {
        let out = calculate(r#"{"major":"会计学","selected":["健康经济学","健康经济学"]}"#);
        assert_eq!(out["total_counted"], 2.0);
        assert_eq!(out["courses"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn unknown_course_is_invalid() {
        let out = calculate(r#"{"major":"会计学","selected":["不存在课程"]}"#);
        assert_eq!(out["error"], "invalid_input");
    }

    #[test]
    fn malformed_input_is_invalid() {
        let out = calculate(r#"{"major":""}"#);
        assert_eq!(out["error"], "invalid_input");
    }

    #[test]
    fn enough_general_credits_report_satisfied_with_zero_remaining() {
        let catalog: Value = serde_json::from_str(include_str!("credits_catalog.json")).unwrap();
        let mut names: Vec<String> = catalog["courses"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["majors"][0] == GENERAL_TAG)
            .map(|c| c["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names.dedup();
        let selected: Vec<String> = names.into_iter().take(14).collect();
        let input = json!({"major":"会计学","selected":selected});
        let out = calculate(&input.to_string());
        assert!(out["total_counted"].as_f64().unwrap() >= REQUIRED_CREDITS);
        assert_eq!(out["satisfied"], true);
        assert_eq!(out["remaining"], 0.0);
        assert_eq!(out["result"], "satisfied");
    }
    #[test]
    fn unknown_major_rejects_previously_satisfied_core_selection() {
        let selected = [
            "运筹学（二）",
            "管理信息系统",
            "生产与运作管理",
            "现代程序设计",
            "计量经济学",
            "国际经济学",
            "货币金融学",
            "应用随机过程",
            "组织行为学",
            "市场营销",
            "财务报表分析",
        ];
        let catalog: Value = serde_json::from_str(include_str!("credits_catalog.json")).unwrap();
        let courses = catalog["courses"].as_array().unwrap();
        let selected_credits: f64 = selected
            .iter()
            .map(|name| {
                let course = courses
                    .iter()
                    .find(|course| course["name"] == *name)
                    .unwrap();
                assert_ne!(course["majors"][0], GENERAL_TAG);
                course["credit"].as_f64().unwrap()
            })
            .sum();
        assert_eq!(selected_credits, 25.0);
        let input = json!({"major":"NOT_A_REAL_MAJOR","selected":selected});
        let out = calculate(&input.to_string());
        assert_eq!(out["error"], "invalid_input");
        assert!(out.get("satisfied").is_none());
    }

    #[test]
    fn conflicting_duplicate_course_identity_is_rejected() {
        let out = calculate(r#"{"major":"经济统计","selected":["非参数统计"]}"#);
        assert_eq!(out["error"], "invalid_input");
        assert!(out.get("result").is_none());
    }

    #[test]
    fn equivalent_duplicate_catalog_rows_are_deduplicated_with_warning() {
        let out = calculate(r#"{"major":"会计学","selected":["健康经济学"]}"#);
        assert_eq!(out["total_counted"], 2.0);
        assert_eq!(out["courses"].as_array().unwrap().len(), 1);
        assert!(out["warnings"][0].as_str().unwrap().contains("健康经济学"));
    }
}
