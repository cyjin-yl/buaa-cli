use serde_json::{Value, json};
use std::fs::{self, DirBuilder};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "buaa-recording-export-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed),
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("private export test fixture: {error}"),
            }
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn request(parent: &Path) -> Value {
    json!({
        "authorized":true,
        "output":parent.join("output"),
        "python":"/this-interpreter-must-not-start",
        "source":{"kind":"local","path":parent.join("camera.mp4")},
        "transcript":{"kind":"segments","segments":[
            {"start_ms":0,"end_ms":1000,"text":"course fixture"}
        ]}
    })
}

fn invoke(input: &str, arguments: &[&str]) -> Output {
    invoke_recordings(input, "export", arguments)
}

fn invoke_recordings(input: &str, operation: &str, arguments: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
        .args(["recordings", operation])
        .args(arguments)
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

fn rejected(output: Output, error: &str, exit: i32) {
    assert_eq!(output.status.code(), Some(exit));
    assert!(output.stdout.is_empty());
    let payload: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(payload["error"], error);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("course fixture"));
}

#[test]
fn refuses_ambiguous_request_and_cross_role_selection_before_acquisition() {
    let dir = Fixture::new();
    let mut input = request(&dir.0);
    let serialized = input.to_string();
    rejected(invoke("[true]", &[]), "invalid_input", 2);
    rejected(
        invoke(&format!("{{\"authorized\":false,{}", &serialized[1..]), &[]),
        "invalid_input",
        2,
    );
    rejected(
        invoke(&format!("{serialized} {{}}"), &[]),
        "invalid_input",
        2,
    );
    rejected(invoke(&serialized, &["--online"]), "invalid_input", 2);
    input["presentation"] = json!({"kind":"embedded","video_stream":0});
    rejected(invoke(&input.to_string(), &[]), "invalid_input", 2);
    input["presentation"] = json!({"kind":"replay","video_stream":1});
    rejected(invoke(&input.to_string(), &[]), "invalid_input", 2);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn existing_destination_or_recovery_directory_is_preserved() {
    for reserved in ["output", ".buaa-export-output"] {
        let dir = Fixture::new();
        let original = dir.0.join("camera.mp4");
        fs::write(&original, b"source must remain untouched").unwrap();
        let target = dir.0.join(reserved);
        fs::create_dir(&target).unwrap();
        fs::write(target.join("prior"), b"prior artifact").unwrap();
        let input = request(&dir.0);
        rejected(invoke(&input.to_string(), &[]), "invalid_input", 2);
        assert_eq!(fs::read(target.join("prior")).unwrap(), b"prior artifact");
        assert_eq!(fs::read(original).unwrap(), b"source must remain untouched");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }
}

#[test]
fn local_recording_symlink_is_refused_before_staging() {
    let dir = Fixture::new();
    let other = dir.0.join("other.mp4");
    fs::write(&other, b"unselected bytes").unwrap();
    symlink(&other, dir.0.join("camera.mp4")).unwrap();
    rejected(
        invoke(&request(&dir.0).to_string(), &[]),
        "invalid_input",
        2,
    );
    assert!(!dir.0.join("output").exists());
    assert!(!dir.0.join(".buaa-export-output").exists());
}

#[test]
fn native_presentation_requires_classroom_online_and_rejects_extra_fields() {
    let dir = Fixture::new();
    fs::write(dir.0.join("camera.mp4"), b"local fixture").unwrap();
    fs::create_dir(dir.0.join("output")).unwrap();
    for kind in ["classroom_ppt", "classroom_slides"] {
        let mut input = request(&dir.0);
        input["presentation"] = json!({"kind":kind});
        let output = invoke(&input.to_string(), &[]);
        assert!(!String::from_utf8_lossy(&output.stderr).contains("already exists"));
        rejected(output, "invalid_input", 2);
        input["source"] = json!({
            "kind":"classroom","course_id":"7","sub_id":"42","session_ref":"1".repeat(64)
        });
        rejected(invoke(&input.to_string(), &[]), "invalid_input", 2);
        let output = invoke(&input.to_string(), &["--online"]);
        assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));
        rejected(output, "invalid_input", 2);
        input["presentation"]["video_stream"] = json!(1);
        let output = invoke(&input.to_string(), &["--online"]);
        assert!(!String::from_utf8_lossy(&output.stderr).contains("already exists"));
        rejected(output, "invalid_input", 2);
    }
}

#[test]
fn native_slides_cli_needs_online_authorization_and_refuses_caller_urls() {
    let dir = Fixture::new();
    let mut input = json!({
        "authorized":false,"selection":{"course_id":"7","sub_id":"42"},
        "session_ref":"1".repeat(64),"private_dir":dir.0
    });
    rejected(
        invoke_recordings(&input.to_string(), "slides", &[]),
        "invalid_input",
        2,
    );
    rejected(
        invoke_recordings(&input.to_string(), "slides", &["--online"]),
        "permission",
        5,
    );
    input["authorized"] = json!(true);
    input["url"] = json!("https://example.invalid/slide.jpg");
    rejected(
        invoke_recordings(&input.to_string(), "slides", &["--online"]),
        "invalid_input",
        2,
    );
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
}
