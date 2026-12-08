#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// One private fixture root with a controlled player directory. The stub
/// records its argv and copies the descriptor-backed subtitle file, so the
/// real spawn path is exercised without a display, audio device or media
/// decoder.
struct Fixture {
    root: PathBuf,
    bin: PathBuf,
    media: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "buaa-subtitle-serve-cli-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("fixture root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("root mode");
        let bin = root.join("bin");
        fs::create_dir(&bin).expect("stub directory");
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).expect("bin mode");
        let media = root.join("media.mp4");
        fs::write(&media, b"synthetic local media fixture").expect("media fixture");
        fs::set_permissions(&media, fs::Permissions::from_mode(0o600)).expect("media mode");
        let fixture = Self { root, bin, media };
        fixture.install_player("mpv");
        fixture.install_player("vlc");
        fixture
    }

    fn install_player(&self, name: &str) {
        // The stub records every argument, copies the descriptor-backed
        // subtitle file while the inherited descriptor is live, and exits
        // cleanly. Only shell builtins are used while PATH is controlled; the
        // bounded-run case execs an absolute sleep path.
        let sleep = if Path::new("/bin/sleep").exists() {
            "/bin/sleep"
        } else {
            "/usr/bin/sleep"
        };
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$@\" > \"$BUAA_SUBTITLE_STUB_DIR/{name}.argv\"\n\
             for arg in \"$@\"; do\n\
             case \"$arg\" in\n\
             --sub-file=*)\n\
               sub=\"${{arg#--sub-file=}}\"\n\
               while IFS= read -r line || [ -n \"$line\" ]; do\n\
                 printf '%s\\n' \"$line\"\n\
               done < \"$sub\" > \"$BUAA_SUBTITLE_STUB_DIR/{name}.subtitle\"\n\
               ;;\n\
             esac\n\
             done\n\
             if [ -f \"$BUAA_SUBTITLE_STUB_DIR/{name}.sleep\" ]; then exec {sleep} 5; fi\n\
             exit 0\n",
        );
        let path = self.bin.join(name);
        fs::write(&path, script).expect("stub player");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("stub mode");
    }

    fn argv(&self, name: &str) -> Option<Vec<String>> {
        let text = fs::read_to_string(self.bin.join(format!("{name}.argv"))).ok()?;
        Some(text.lines().map(str::to_owned).collect())
    }

    fn subtitle(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(self.bin.join(format!("{name}.subtitle"))).ok()
    }

    fn run(&self, input: &Value, path: &Path) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_buaa"))
            .args(["recordings", "subtitles", "serve"])
            .env("PATH", path)
            .env("BUAA_SUBTITLE_STUB_DIR", &self.bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("buaa binary");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.to_string().as_bytes())
            .expect("request stdin");
        child.wait_with_output().expect("serve output")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn segments() -> Value {
    json!([
        {"source_order":1,"start_ms":1000,"end_ms":2000,"text":"synthetic cue","translation":""}
    ])
}

fn stderr_error(output: &Output) -> Value {
    assert!(output.stdout.is_empty(), "unexpected stdout");
    serde_json::from_slice(&output.stderr).expect("JSON error on stderr")
}

#[test]
fn generated_subtitle_is_materialized_and_launched_through_the_stub_player() {
    let f = Fixture::new();
    let input = json!({
        "authorized": true,
        "player": "mpv",
        "headless": true,
        "media": {"path": &f.media},
        "private_dir": &f.root,
        "seek_seconds": 3,
        "max_seconds": 5,
        "segments": segments()
    });
    let output = f.run(&input, &f.bin);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: Value = serde_json::from_slice(&output.stdout).expect("serve reply");
    assert_eq!(reply["type"], "recording_subtitle_service");
    assert_eq!(reply["result"], "track_served");
    assert_eq!(reply["player"], "mpv");
    assert_eq!(reply["track"]["format"], "srt");
    assert_eq!(reply["track"]["language_invented"], false);
    assert_eq!(reply["track"]["speaker_invented"], false);
    assert_eq!(reply["track"]["missing_timing_invented"], false);
    assert_eq!(
        reply["synchronization"]["live_updates"],
        "caller_responsibility"
    );
    assert_eq!(reply["synchronization"]["rendering_verified"], false);
    assert_eq!(
        reply["subtitle"]["materialization"],
        "generated_private_directory_file"
    );
    assert_eq!(reply["subtitle"]["format"], "srt");
    assert_eq!(reply["subtitle"]["submitted"], true);
    assert_eq!(reply["media"]["kind"], "local_file");
    assert_eq!(reply["media"]["binding"], "operator_asserted");
    assert_eq!(reply["bounded_run"]["process_launch"], true);
    assert_eq!(reply["bounded_run"]["max_seconds"], 5);
    assert_eq!(reply["bounded_run"]["stopped_by_bound"], false);
    assert_eq!(reply["observed_exit"]["status"]["success"], true);
    assert_eq!(reply["network_access"], false);
    assert_eq!(reply["catalog_modified"], false);
    assert_eq!(reply["unverified"]["subtitle_rendering"], true);
    // The argv proves the real player path: both descriptor arguments, the
    // explicit subtitle demuxer, headless sinks and the requested seek.
    let argv = f.argv("mpv").expect("stub recorded argv");
    assert!(
        argv.iter().any(|arg| arg == "--sub-demuxer=srt"),
        "{argv:?}"
    );
    assert!(
        argv.iter()
            .any(|arg| arg.starts_with("--sub-file=/proc/self/fd/")),
        "{argv:?}"
    );
    assert!(argv.iter().any(|arg| arg == "--start=+3"), "{argv:?}");
    assert!(argv.iter().any(|arg| arg == "--vo=null"), "{argv:?}");
    assert!(
        argv.last()
            .is_some_and(|arg| arg.starts_with("/proc/self/fd/")),
        "{argv:?}"
    );
    // The stub copied the descriptor-backed file while it was live: the cue is
    // the caller-supplied text and no invented text appears.
    let subtitle = String::from_utf8(f.subtitle("mpv").expect("copied subtitle")).unwrap();
    assert!(subtitle.contains("synthetic cue"), "{subtitle}");
    assert!(!subtitle.contains('\u{fffd}'), "{subtitle}");
    // The generated file was cleaned up after the bounded run.
    let leftovers: Vec<_> = fs::read_dir(&f.root)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .filter(|name| name.to_string_lossy().starts_with(".buaa-replay-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn supplied_vtt_is_bound_to_vlc_without_rewriting() {
    let f = Fixture::new();
    let subtitle_path = f.root.join("track.vtt");
    let body = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nsynthetic cue\n";
    fs::write(&subtitle_path, body).unwrap();
    fs::set_permissions(&subtitle_path, fs::Permissions::from_mode(0o600)).unwrap();
    let input = json!({
        "authorized": true,
        "player": "vlc",
        "headless": true,
        "subtitle_path": &subtitle_path,
        "media": {"path": &f.media},
        "max_seconds": 5,
        "segments": segments()
    });
    let output = f.run(&input, &f.bin);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["track"]["format"], "vtt");
    assert_eq!(
        reply["subtitle"]["materialization"],
        "caller_supplied_existing_file"
    );
    assert_eq!(reply["subtitle"]["format"], "vtt");
    let argv = f.argv("vlc").expect("stub recorded argv");
    assert!(argv.iter().any(|arg| arg == "--sub-type=auto"), "{argv:?}");
    assert!(
        argv.iter()
            .any(|arg| arg.starts_with("--sub-file=/proc/self/fd/")),
        "{argv:?}"
    );
    assert_eq!(fs::read(&subtitle_path).unwrap(), body);
}

#[test]
fn unauthorized_and_invalid_inputs_exit_before_any_player_launch() {
    let f = Fixture::new();
    let unauthorized = json!({
        "authorized": false,
        "player": "mpv",
        "media": {"path": &f.media},
        "private_dir": &f.root,
        "segments": segments()
    });
    let output = f.run(&unauthorized, &f.bin);
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(stderr_error(&output)["error"], "permission");
    assert!(
        f.argv("mpv").is_none(),
        "player launched without authorization"
    );

    let no_media = json!({
        "authorized": true,
        "player": "mpv",
        "private_dir": &f.root,
        "segments": segments()
    });
    let output = f.run(&no_media, &f.bin);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stderr_error(&output)["error"], "invalid_input");

    let remote = json!({
        "authorized": true,
        "player": "mpv",
        "media": {"url": "https://resource.msa.buaa.edu.cn/play/synthetic.mp4"},
        "private_dir": &f.root,
        "segments": segments()
    });
    let output = f.run(&remote, &f.bin);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(stderr_error(&output)["error"], "unsupported");

    let missing_private_dir = json!({
        "authorized": true,
        "player": "mpv",
        "media": {"path": &f.media},
        "segments": segments()
    });
    let output = f.run(&missing_private_dir, &f.bin);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stderr_error(&output)["error"], "invalid_input");
    assert!(f.argv("mpv").is_none(), "player launched for invalid input");
}

#[test]
fn a_missing_player_reports_unavailable_after_admission() {
    let f = Fixture::new();
    let empty = f.root.join("empty-path");
    fs::create_dir(&empty).unwrap();
    let input = json!({
        "authorized": true,
        "player": "mpv",
        "headless": true,
        "media": {"path": &f.media},
        "private_dir": &f.root,
        "max_seconds": 5,
        "segments": segments()
    });
    let output = f.run(&input, &empty);
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(stderr_error(&output)["error"], "unavailable");
}

#[test]
fn the_bounded_run_stops_a_player_that_outlives_max_seconds() {
    let f = Fixture::new();
    fs::write(f.bin.join("mpv.sleep"), b"1").unwrap();
    let input = json!({
        "authorized": true,
        "player": "mpv",
        "headless": true,
        "media": {"path": &f.media},
        "private_dir": &f.root,
        "max_seconds": 1,
        "segments": segments()
    });
    let output = f.run(&input, &f.bin);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["bounded_run"]["stopped_by_bound"], true);
    assert_eq!(reply["observed_exit"]["stopped_by_bound"], true);
    assert_eq!(reply["observed_exit"]["status"]["success"], false);
}
