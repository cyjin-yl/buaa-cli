use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, OsStr};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn poll(input: &str, online: bool) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_buaa"));
    command.arg("electricity");
    if online {
        command.arg("--online");
    }
    let mut child = command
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
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn online_poll_returns_the_explicit_blocker() {
    let response = poll(
        r#"{"operation":"poll","binding":{"building":"Synthetic","room":"101","meter_no":"Test"},"authorization_confirmed":true,"balance_kwh":12,"threshold_kwh":10,"observed_at_unix_ms":1000000}"#,
        true,
    );
    assert_eq!(response["operation"], "poll");
    assert_eq!(response["result"], "blocked");
    assert_eq!(response["online_requested"], true);
    assert_eq!(response["network_requests"], 0);
    assert_eq!(
        response["reason"],
        "directory_authorization_and_raw_evidence_disclosure_conflict"
    );
}

struct PollFiles([PathBuf; 2]);

impl Drop for PollFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[test]
fn identical_binary64_threshold_crosses_after_persistence() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let meter = format!("Test-{}-{nonce}", std::process::id());
    let key = serde_json::to_vec(&["Synthetic", "101", &meter]).unwrap();
    let hash = format!("{:x}", Sha256::digest(key));
    // The CLI resolves its storage from the effective account rather than HOME.
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = [0; 16 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: the writable storage remains live until the home is copied.
    let account = unsafe {
        assert_eq!(
            libc::getpwuid_r(
                libc::geteuid(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found
            ),
            0
        );
        assert!(!found.is_null());
        CStr::from_ptr((*found).pw_dir)
    };
    let directory =
        std::path::Path::new(OsStr::from_bytes(account.to_bytes())).join(".buaa-cli-electricity");
    let _files = PollFiles(
        ["json", "lock"].map(|extension| directory.join(format!("state-{hash}.{extension}"))),
    );

    let binding = json!({"building":"Synthetic", "room":"101", "meter_no":meter});
    let request = |balance, timestamp| {
        format!(
            r#"{{"operation":"poll","binding":{binding},"authorization_confirmed":true,"balance_kwh":{balance},"threshold_kwh":1.0000000000000014,"observed_at_unix_ms":{timestamp}}}"#
        )
    };
    let baseline = poll(&request(2, 1_000_000), false);
    assert!(baseline["alert"]["transition"].is_null());
    let crossing = poll(&request(0, 1_900_000), false);
    assert_eq!(crossing["alert"]["previous_balance_kwh"], 2.0);
    assert_eq!(crossing["alert"]["transition"], "below_threshold");
    assert_eq!(crossing["alert"]["notified"], true);
}
