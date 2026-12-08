use buaa_cli::evaluation;
use serde_json::json;

#[test]
fn relying_party_error_envelope_cannot_become_an_empty_task_inventory() {
    let envelope = json!({"code":200,"content":{"status":500,"error":"Internal Server Error"}});
    let command = json!({"operation":"tasks","student":"fixture","page":1,"source":envelope});
    let output = evaluation::run(&command.to_string(), false).unwrap();
    assert_eq!(
        output,
        json!({"status":"blocked","reason":"missing result"})
    );
}
