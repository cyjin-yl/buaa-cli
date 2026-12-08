use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    catalog: PathBuf,
    blob: PathBuf,
}

impl Fixture {
    fn new(body: &[u8]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "buaa-recordings-verify-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed),
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = Self {
            catalog: root.join("catalog.sqlite"),
            blob: root.join("operator-private-blob.bin"),
            root,
        };
        let db = Connection::open(&fixture.catalog).unwrap();
        db.execute_batch(include_str!("fixtures/life-catalog.sql"))
            .unwrap();
        db.execute(
            "INSERT INTO asset(id, kind, bucket, object_key, sha256, bytes, ingested_at, privacy, metadata_json)
             VALUES('recording', 'video', 'synthetic', 'fixture/recording', ?1, ?2, '2024-01-01', 'private', '{}'),
                   ('transcript', 'transcript', 'synthetic', 'fixture/transcript', ?3, 0, '2024-01-01', 'private', '{}')",
            params![format!("{:x}", Sha256::digest(body)), body.len() as i64, "0".repeat(64)],
        ).unwrap();
        db.execute_batch(
            "INSERT INTO asset_relation VALUES('transcript', 'recording', 'transcript_of', '2024-01-01');
             INSERT INTO transcript_segment(asset_id, segment_index, text) VALUES('transcript', 0, 'synthetic lecture');",
        ).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&fixture.blob)
            .unwrap()
            .write_all(body)
            .unwrap();
        fixture
    }

    fn request(&self, path: &Path) -> Value {
        json!({"catalog":self.catalog,"local_path":path,"authorized":true,"asset_id":"recording"})
    }

    fn reject(&self, path: &Path, code: &str, exit: i32, reason: &str) {
        let output = run(&["recordings", "verify"], &self.request(path));
        assert_eq!(output.status.code(), Some(exit));
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"], code);
        let diagnostic = String::from_utf8(output.stderr).unwrap();
        assert!(diagnostic.contains(reason), "{diagnostic}");
        assert!(!diagnostic.contains(self.root.to_str().unwrap()));
        assert!(!diagnostic.contains("operator-private-blob"));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run(args: &[&str], input: &Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
        .args(args)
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
    child.wait_with_output().unwrap()
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn cli_verifies_a_supplied_asset_without_upgrading_search_provenance() {
    let body = vec![b'a'; 128 * 1024 + 1];
    let f = Fixture::new(&body);
    let mut request = f.request(&f.blob);
    let report = success(run(&["recordings", "verify"], &request));
    assert_eq!(report["type"], "recording_local_object_verification");
    assert_eq!(report["network_access"], false);
    assert_eq!(
        report["asset"],
        json!({"asset_id":"recording","bytes":body.len(),
        "sha256":format!("{:x}", Sha256::digest(&body)),
        "hash_verification":"supplied_local_object_blob_verified","source_objects_fetched":false})
    );
    assert!(!report.to_string().contains(f.blob.to_str().unwrap()));
    request.as_object_mut().unwrap().remove("asset_id");
    request["bucket"] = json!("synthetic");
    request["object_key"] = json!("fixture/recording");
    assert_eq!(success(run(&["recordings", "verify"], &request)), report);

    let search = success(run(
        &["recordings", "search"],
        &json!({"catalog":f.catalog,
        "authorized":true,"query":"synthetic lecture"}),
    ));
    assert_eq!(
        report["catalog_identity_binding"],
        search["catalog"]["identity_binding"]
    );
    assert_eq!(search["source_objects_fetched"], false);
    assert_eq!(
        search["provenance"]["transcript"]["hash_verification"],
        "catalog_declared_not_blob_verified"
    );
}

#[test]
fn cli_refuses_missing_wrong_length_and_wrong_digest() {
    let f = Fixture::new(b"abc");
    f.reject(
        &f.root.join("missing"),
        "unavailable",
        7,
        "could not be read",
    );
    fs::write(&f.blob, b"abcd").unwrap();
    f.reject(&f.blob, "invalid_input", 2, "byte length");
    fs::write(&f.blob, b"ABC").unwrap();
    f.reject(&f.blob, "invalid_input", 2, "SHA-256");
}

#[test]
fn cli_refuses_symlinks_hardlinks_and_group_or_world_readability() {
    let f = Fixture::new(b"abc");
    let alias = f.root.join("alias");
    symlink(&f.blob, &alias).unwrap();
    f.reject(&alias, "invalid_input", 2, "symbolic link");
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&f.blob, &alias).unwrap();
    f.reject(&f.blob, "invalid_input", 2, "exactly one link");
    fs::remove_file(&alias).unwrap();
    for mode in [0o640, 0o604] {
        fs::set_permissions(&f.blob, fs::Permissions::from_mode(mode)).unwrap();
        f.reject(&f.blob, "permission", 5, "owner-only");
    }
    fs::set_permissions(&f.blob, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o750)).unwrap();
    f.reject(&f.blob, "permission", 5, "owner-only");
}
