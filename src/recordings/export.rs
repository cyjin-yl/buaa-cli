//! Private, source-bound export of a selected lesson recording and its derivatives.

mod transcript;

use super::{media, session::SessionCredentials, slides};
use crate::{governor, net::Error};
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use transcript::Transcript;

const MEDIA_SCRIPT: &str = include_str!("export/media.py");
const MAX_INPUT: usize = 8 * 1024 * 1024;
const MAX_MEDIA: u64 = 8 * 1024 * 1024 * 1024;
const MAX_AUDIO: u64 = 12 * 3600 * 16_000 * 2 + 4096;
const STAGE_DEADLINE: u64 = 6 * 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    authorized: bool,
    output: PathBuf,
    python: PathBuf,
    source: Source,
    presentation: Option<Presentation>,
    transcript: Transcript,
    #[serde(default = "default_interval")]
    frame_interval_seconds: u32,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Source {
    Local {
        path: PathBuf,
        #[serde(default)]
        video_stream: u32,
    },
    Classroom {
        course_id: String,
        sub_id: String,
        session_ref: String,
        byte_budget: Option<u64>,
        #[serde(default)]
        video_stream: u32,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Presentation {
    Local {
        path: PathBuf,
        #[serde(default)]
        video_stream: u32,
    },
    Embedded {
        video_stream: u32,
    },
    Replay {},
    ClassroomPpt {},
    ClassroomSlides {},
}

#[derive(Serialize)]
struct Original {
    file: String,
    bytes: u64,
    sha256: String,
    receipt: Option<String>,
    basis: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivedMedia {
    audio: Option<Value>,
    frames: Option<Vec<Value>>,
    presentation: Option<Value>,
    failures: Vec<Value>,
}

struct RequestVisitor;

impl<'de> Visitor<'de> for RequestVisitor {
    type Value = Request;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("one recording export object")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Request, M::Error> {
        Request::deserialize(MapAccessDeserializer::new(map))
    }
}

fn invalid() -> Error {
    Error::new("invalid_input", "recording export input is invalid")
}

fn unavailable() -> Error {
    Error::new(
        "unavailable",
        "recording export artifact could not be produced",
    )
}

fn target_exists() -> Error {
    Error::new(
        "invalid_input",
        "recording export target or its private staging directory already exists",
    )
}

fn default_interval() -> u32 {
    60
}

fn checked_path(path: &Path) -> Result<(), Error> {
    let text = path.to_str().ok_or_else(invalid)?;
    if !path.is_absolute()
        || text.len() > 4096
        || text.chars().any(char::is_control)
        || !path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid());
    }
    Ok(())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_id(value: &str) -> bool {
    value.len() <= 20
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok_and(|id| id != 0)
}

fn parse(input: &str, online: bool) -> Result<Request, Error> {
    if input.len() > MAX_INPUT {
        return Err(invalid());
    }
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let request = deserializer
        .deserialize_map(RequestVisitor)
        .map_err(|_| invalid())?;
    deserializer.end().map_err(|_| invalid())?;
    if !request.authorized {
        return Err(Error::new(
            "permission",
            "explicit operator authorization is required",
        ));
    }
    if !(1..=3600).contains(&request.frame_interval_seconds) {
        return Err(invalid());
    }
    checked_path(&request.output)?;
    checked_path(&request.python)?;
    let camera = match &request.source {
        Source::Local { path, video_stream } if !online => {
            checked_path(path)?;
            *video_stream
        }
        Source::Classroom {
            course_id,
            sub_id,
            session_ref,
            byte_budget,
            video_stream,
        } if online
            && valid_id(course_id)
            && valid_id(sub_id)
            && valid_sha256(session_ref)
            && byte_budget.is_none_or(|budget| (1..=MAX_MEDIA).contains(&budget)) =>
        {
            *video_stream
        }
        _ => return Err(invalid()),
    };
    if camera >= 32 {
        return Err(invalid());
    }
    match &request.presentation {
        Some(Presentation::Local { path, video_stream }) if *video_stream < 32 => {
            checked_path(path)?
        }
        Some(Presentation::Embedded { video_stream })
            if *video_stream < 32 && *video_stream != camera => {}
        Some(Presentation::ClassroomPpt {} | Presentation::ClassroomSlides {}) if online => {}
        Some(Presentation::Replay {}) | None => {}
        _ => return Err(invalid()),
    }
    request.transcript.validate()?;
    Ok(request)
}

fn checked_regular(file: &File, max: u64) -> Result<Metadata, Error> {
    let meta = file.metadata().map_err(|_| unavailable())?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o022 != 0
        || meta.nlink() != 1
        || meta.len() == 0
        || meta.len() > max
    {
        return Err(invalid());
    }
    Ok(meta)
}

fn open_original(path: &Path) -> Result<File, Error> {
    let parent = path.parent().ok_or_else(invalid)?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(invalid)?;
    let dir = governor::open_directory(parent, false, false).map_err(|_| invalid())?;
    let file = governor::open_child(&dir, name, libc::O_RDONLY).map_err(|_| invalid())?;
    checked_regular(&file, MAX_MEDIA)?;
    Ok(file)
}

fn create_private(dir: &File, name: &str) -> Result<File, Error> {
    governor::open_child(dir, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
        .map_err(|_| unavailable())
}

fn write_private(dir: &File, name: &str, bytes: &[u8]) -> Result<(), Error> {
    let mut file = create_private(dir, name)?;
    if file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .is_err()
    {
        let name = CString::new(name).map_err(|_| invalid())?;
        // SAFETY: this component was exclusively created in the pinned stage.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        return Err(unavailable());
    }
    Ok(())
}

fn copy_original(mut file: File, dir: &File, name: &str) -> Result<Original, Error> {
    let before = checked_regular(&file, MAX_MEDIA)?;
    let mut target = create_private(dir, name)?;
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut buffer = [0; 64 * 1024];
    let mut bounded = (&mut file).take(before.len() + 1);
    loop {
        let n = bounded.read(&mut buffer).map_err(|_| unavailable())?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        if bytes > before.len() {
            return Err(unavailable());
        }
        hash.update(&buffer[..n]);
        target.write_all(&buffer[..n]).map_err(|_| unavailable())?;
    }
    let after = checked_regular(&file, MAX_MEDIA)?;
    if bytes != before.len()
        || bytes != after.len()
        || (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        )
    {
        return Err(unavailable());
    }
    target.sync_all().map_err(|_| unavailable())?;
    Ok(Original {
        file: name.to_owned(),
        bytes,
        sha256: format!("{:x}", hash.finalize()),
        receipt: None,
        basis: "operator_selected_local_file",
    })
}

struct Stage {
    parent: File,
    dir: File,
    path: PathBuf,
    temporary: CString,
    output: CString,
}

fn refuse_existing(parent: &File, name: &str) -> Result<(), Error> {
    match governor::open_child(parent, name, libc::O_PATH) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err(target_exists()),
    }
}

impl Stage {
    fn create(output: &Path, python: &Path) -> Result<Self, Error> {
        let parent_path = output.parent().ok_or_else(invalid)?;
        let output_name = output
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| name.len() <= 200)
            .ok_or_else(invalid)?;
        let temporary_name = format!(".buaa-export-{output_name}");
        let parent = governor::open_directory(parent_path, false, true).map_err(|_| invalid())?;
        refuse_existing(&parent, output_name)?;
        refuse_existing(&parent, &temporary_name)?;
        // Check the selected interpreter before starting an acquisition.
        run_child(
            Command::new(python).args(["-I", "-B", "-c", MEDIA_SCRIPT, "--check"]),
            &parent,
            60,
        )
        .map_err(|_| {
            Error::new(
                "unavailable",
                "the selected Python needs PyAV, NumPy and MJPEG encoding",
            )
        })?;
        let temporary = CString::new(temporary_name.as_bytes()).map_err(|_| invalid())?;
        // SAFETY: the parent is pinned, and the temporary name is a single component.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), temporary.as_ptr(), 0o700) } != 0 {
            return Err(target_exists());
        }
        refuse_existing(&parent, output_name)?;
        let dir =
            governor::open_child(&parent, &temporary_name, libc::O_RDONLY | libc::O_DIRECTORY)
                .map_err(|_| unavailable())?;
        parent.sync_all().map_err(|_| unavailable())?;
        Ok(Self {
            parent,
            dir,
            path: parent_path.join(temporary_name),
            temporary,
            output: CString::new(output_name).map_err(|_| invalid())?,
        })
    }

    fn publish(&self) -> Result<(), Error> {
        self.dir.sync_all().map_err(|_| unavailable())?;
        let parent = self.parent.as_raw_fd();
        // SAFETY: both names belong to the same open parent directory. The
        // no-replace rename keeps any concurrently created target intact.
        if unsafe {
            libc::renameat2(
                parent,
                self.temporary.as_ptr(),
                parent,
                self.output.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(unavailable());
        }
        self.parent.sync_all().map_err(|_| unavailable())
    }
}

fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn run_child(command: &mut Command, dir: &File, max_seconds: u64) -> Result<(), Error> {
    command
        .env_clear()
        .env("LANG", "C.UTF-8")
        .env("OPENBLAS_NUM_THREADS", "1")
        .env("OMP_NUM_THREADS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = super::replay::spawn_sandboxed_player(command, dir.as_raw_fd(), None)?;
    let observed = super::replay::run_player_bounded(child, max_seconds, &AtomicBool::new(false))?;
    if observed.status.success() && !observed.stopped_by_bound && !observed.stopped_by_stop {
        Ok(())
    } else {
        Err(unavailable())
    }
}

fn acquire_classroom(
    selection: &media::Selection<'_>,
    credentials: &SessionCredentials<'_>,
    stream: media::Stream,
    byte_budget: Option<u64>,
    stage: &Stage,
) -> Result<(Original, bool), Error> {
    let acquisition = media::download_selected(
        selection,
        credentials,
        stream,
        &stage.dir,
        &stage.path,
        byte_budget,
    )?;
    let bytes_receipt = &acquisition["media"]["bytes"];
    let path = bytes_receipt["stored_path"]
        .as_str()
        .map(Path::new)
        .ok_or_else(unavailable)?;
    let name = path
        .file_name()
        .and_then(|part| part.to_str())
        .ok_or_else(unavailable)?;
    let name_digest = name
        .strip_prefix("recording-")
        .and_then(|part| part.strip_suffix(".mp4"));
    if path.parent() != Some(stage.path.as_path())
        || !name_digest.is_some_and(valid_sha256)
        || bytes_receipt["complete_body"] != true
        || bytes_receipt["media_bytes_verified"] != true
    {
        return Err(unavailable());
    }
    let bytes = bytes_receipt["bytes_read"]
        .as_u64()
        .ok_or_else(unavailable)?;
    let file = governor::open_child(&stage.dir, name, libc::O_RDONLY).map_err(|_| unavailable())?;
    if checked_regular(&file, MAX_MEDIA)?.len() != bytes {
        return Err(unavailable());
    }
    let sha256 = bytes_receipt["sha256"]
        .as_str()
        .filter(|digest| valid_sha256(digest))
        .ok_or_else(unavailable)?;
    let receipt = format!(
        "{}.receipt.json",
        name.strip_suffix(".mp4").ok_or_else(unavailable)?
    );
    media::verify_replay_receipt(&stage.dir, &receipt, name, bytes, sha256, MAX_MEDIA)?;
    Ok((
        Original {
            file: name.to_owned(),
            bytes,
            sha256: sha256.to_owned(),
            receipt: Some(receipt),
            basis: match stream {
                media::Stream::Default => "classroom_declared_media",
                media::Stream::Ppt => "classroom_declared_ppt",
            },
        },
        acquisition["network_access"]
            .as_bool()
            .ok_or_else(unavailable)?,
    ))
}

fn derive(
    request: &Request,
    stage: &Stage,
    original: &Original,
    camera: u32,
    projection: Value,
) -> Result<DerivedMedia, Error> {
    let options = json!({"directory":fd_path(&stage.dir),"original":original.file,
        "camera_video":camera,"frame_interval_seconds":request.frame_interval_seconds,
        "presentation":projection});
    run_child(
        Command::new(&request.python).args(["-I", "-B", "-c", MEDIA_SCRIPT, &options.to_string()]),
        &stage.dir,
        STAGE_DEADLINE,
    )?;
    let file = governor::open_child(&stage.dir, "media.json", libc::O_RDONLY)
        .map_err(|_| unavailable())?;
    let limit = 2 * 1024 * 1024;
    checked_regular(&file, limit)?;
    serde_json::from_reader(file.take(limit + 1)).map_err(|_| unavailable())
}

fn bind_audio(dir: &File, audio: &Value) -> Result<(String, u64), Error> {
    let samples = audio["samples"]
        .as_u64()
        .filter(|samples| *samples > 0)
        .ok_or_else(unavailable)?;
    let mut file =
        governor::open_child(dir, "audio.wav", libc::O_RDONLY).map_err(|_| unavailable())?;
    let bytes = checked_regular(&file, MAX_AUDIO)?.len();
    let mut hash = Sha256::new();
    let length =
        std::io::copy(&mut (&mut file).take(bytes + 1), &mut hash).map_err(|_| unavailable())?;
    if length != bytes {
        return Err(unavailable());
    }
    Ok((format!("{:x}", hash.finalize()), samples))
}

/// Export one operator-selected replay into a new private directory.
pub fn export(input: &str, online: bool) -> Result<Value, Error> {
    let request = parse(input, online)?;
    let (local, camera) = match &request.source {
        Source::Local { path, video_stream } => (Some(open_original(path)?), *video_stream),
        Source::Classroom { video_stream, .. } => (None, *video_stream),
    };
    let screen = match &request.presentation {
        Some(Presentation::Local { path, video_stream }) => {
            let file = open_original(path)?;
            if let Some(local) = &local {
                let (local, screen) = (
                    local.metadata().map_err(|_| unavailable())?,
                    file.metadata().map_err(|_| unavailable())?,
                );
                if (local.dev(), local.ino()) == (screen.dev(), screen.ino()) {
                    return Err(invalid());
                }
            }
            let name = if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("ts"))
            {
                "presentation.ts"
            } else {
                "presentation.mp4"
            };
            Some((file, name, *video_stream))
        }
        _ => None,
    };
    let stage = Stage::create(&request.output, &request.python)?;
    let classroom = match &request.source {
        Source::Classroom {
            course_id,
            sub_id,
            session_ref,
            byte_budget,
            ..
        } => Some((
            media::Selection {
                course_id: Cow::Borrowed(course_id),
                sub_id: Cow::Borrowed(sub_id),
                tenant_code: None,
            },
            SessionCredentials::load(None, Some(session_ref))?,
            *byte_budget,
        )),
        Source::Local { .. } => None,
    };
    let (original, mut network_access) = match local {
        Some(file) => (copy_original(file, &stage.dir, "recording.mp4")?, false),
        None => {
            let (selection, credentials, budget) = classroom.as_ref().ok_or_else(invalid)?;
            acquire_classroom(
                selection,
                credentials,
                media::Stream::Default,
                *budget,
                &stage,
            )?
        }
    };
    let mut presentation_failure = None;
    let (projection, screen_original) = match screen {
        Some((file, name, video_stream)) => (
            json!({"file":name,"video_stream":video_stream}),
            Some(copy_original(file, &stage.dir, name)?),
        ),
        None => match &request.presentation {
            Some(Presentation::Embedded { video_stream }) => (
                json!({"file":original.file,"video_stream":video_stream}),
                None,
            ),
            Some(Presentation::Replay {}) => (
                json!({"file":original.file,"video_stream":camera,"same_replay_track":true}),
                None,
            ),
            Some(Presentation::ClassroomPpt {}) => {
                let (selection, credentials, budget) = classroom.as_ref().ok_or_else(invalid)?;
                match acquire_classroom(selection, credentials, media::Stream::Ppt, *budget, &stage)
                {
                    Ok((screen, accessed)) => {
                        network_access |= accessed;
                        if screen.file == original.file {
                            presentation_failure = Some("ppt_stream_is_default_replay".to_owned());
                            (Value::Null, None)
                        } else {
                            (json!({"file":screen.file,"video_stream":0}), Some(screen))
                        }
                    }
                    Err(error) => {
                        presentation_failure = Some(error.code.to_owned());
                        (Value::Null, None)
                    }
                }
            }
            Some(Presentation::ClassroomSlides {}) => {
                let (selection, credentials, _) = classroom.as_ref().ok_or_else(invalid)?;
                match slides::acquire(selection, credentials, &stage.dir) {
                    Ok(acquisition) => {
                        let receipt = acquisition.receipt;
                        network_access |= receipt["network_access"] == true;
                        presentation_failure =
                            receipt["fallback_reason"].as_str().map(str::to_owned);
                        let have_slides = receipt["slides"]
                            .as_array()
                            .is_some_and(|rows| !rows.is_empty());
                        let projection =
                            match (receipt["manifest"].as_str(), acquisition.manifest_sha256) {
                                (Some(manifest), Some(digest)) if have_slides => {
                                    json!({"native_slides":manifest,"index_sha256":digest})
                                }
                                _ => Value::Null,
                            };
                        (projection, None)
                    }
                    Err(error) => {
                        presentation_failure = Some(error.code.to_owned());
                        (Value::Null, None)
                    }
                }
            }
            _ => (Value::Null, None),
        },
    };
    let mut media =
        derive(&request, &stage, &original, camera, projection.clone()).unwrap_or_else(|_| {
            DerivedMedia {
                audio: None,
                frames: None,
                presentation: None,
                failures: vec![json!({"stage":"media","reason":"media_derivation_failed"})],
            }
        });
    if let Some(reason) = presentation_failure {
        media
            .failures
            .push(json!({"stage":"presentation","reason":reason}));
    }
    let audio_identity = if let Some(audio) = &mut media.audio {
        match bind_audio(&stage.dir, audio) {
            Ok((sha256, samples)) => {
                audio["sha256"] = json!(sha256);
                Some((sha256, samples))
            }
            Err(_) => {
                media.audio = None;
                media
                    .failures
                    .push(json!({"stage":"audio","reason":"audio_binding_failed"}));
                None
            }
        }
    } else {
        None
    };
    let transcript = match request.transcript.export(
        &request.python,
        &stage.dir,
        audio_identity
            .as_ref()
            .map(|(sha, samples)| (sha.as_str(), *samples)),
    ) {
        Ok(receipt) => {
            if receipt["cues"] == 0 {
                media
                    .failures
                    .push(json!({"stage":"transcript","reason":"no_transcript_text"}));
            }
            if let Some(reason) = receipt["srt_failure"].as_str() {
                media
                    .failures
                    .push(json!({"stage":"transcript","reason":reason}));
            }
            Some(receipt)
        }
        Err(_) => {
            media
                .failures
                .push(json!({"stage":"transcript","reason":"transcript_unavailable"}));
            None
        }
    };
    let mut result = json!({
        "schema_version":1,"type":"recording_export",
        "result":if media.failures.is_empty() {"exported"} else {"partial"},
        "manifest":"export.json","network_access":network_access,
        "original":original,"camera_video_stream":camera,"presentation_source":projection,
        "presentation_original":screen_original,"audio":media.audio,"frames":media.frames,
        "presentation":media.presentation,"transcript":transcript,"fallback_reason":media.failures,
    });
    if let Source::Classroom {
        course_id, sub_id, ..
    } = &request.source
    {
        result["selection"] = json!({"course_id":course_id,"sub_id":sub_id,"tenant_code":"21"});
    }
    let mut bytes = serde_json::to_vec_pretty(&result).map_err(|_| unavailable())?;
    bytes.push(b'\n');
    write_private(&stage.dir, "export.json", &bytes)?;
    stage.publish()?;
    if let Value::Object(fields) = &mut result {
        fields.remove("selection");
    }
    Ok(result)
}

/// Input/output contract for `recordings export`.
pub fn schema() -> Value {
    let path = json!({"type":"string","pattern":"^/","maxLength":4096});
    let video = json!({"type":"integer","minimum":0,"maximum":31,"default":0});
    json!({
        "input":{"type":"object","additionalProperties":false,"allOf":[{
            "if":{"type":"object","required":["presentation"],"properties":{"presentation":{
                "type":"object","required":["kind"],"properties":{"kind":{"enum":["classroom_ppt","classroom_slides"]}}}}},
            "then":{"type":"object","properties":{"source":{"type":"object","properties":{"kind":{"const":"classroom"}}}}}
        }],
            "required":["authorized","output","python","source","transcript"],"properties":{
            "authorized":{"const":true},"output":path,"python":path,
            "frame_interval_seconds":{"type":"integer","minimum":1,"maximum":3600,"default":60},
            "source":{"oneOf":[
                {"type":"object","additionalProperties":false,"required":["kind","path"],
                 "properties":{"kind":{"const":"local"},"path":path,"video_stream":video}},
                {"type":"object","additionalProperties":false,"required":["kind","course_id","sub_id","session_ref"],
                 "properties":{"kind":{"const":"classroom"},"course_id":{"type":"string","pattern":"^[0-9]+$","maxLength":20},
                 "sub_id":{"type":"string","pattern":"^[0-9]+$","maxLength":20},"session_ref":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                 "byte_budget":{"type":["integer","null"],"minimum":1,"maximum":MAX_MEDIA},"video_stream":video}}]},
            "presentation":{"oneOf":[{"type":"null"},
                {"type":"object","additionalProperties":false,"required":["kind","path"],
                 "properties":{"kind":{"const":"local"},"path":path,"video_stream":video}},
                {"type":"object","additionalProperties":false,"required":["kind","video_stream"],
                 "properties":{"kind":{"const":"embedded"},"video_stream":video}},
                {"type":"object","additionalProperties":false,"required":["kind"],
                 "properties":{"kind":{"const":"replay"}},
                 "description":"Select the primary replay video as projection. Use when the replay itself is a screen recording."},
                {"type":"object","additionalProperties":false,"required":["kind"],
                 "properties":{"kind":{"const":"classroom_ppt"}},
                 "description":"Download the selected lesson's independent native PPT video and sample it for the slide PDF."},
                {"type":"object","additionalProperties":false,"required":["kind"],
                 "properties":{"kind":{"const":"classroom_slides"}},
                 "description":"Download the selected lesson's native PPT images and create a PDF in native timestamp order."}]},
            "transcript":{"oneOf":[
                {"type":"object","additionalProperties":false,"required":["kind","segments"],
                 "properties":{"kind":{"const":"segments"},"segments":{"type":"array","minItems":1,"maxItems":20000,
                    "items":{"type":"object","required":["start_ms","end_ms","text"],"properties":{
                        "start_ms":{"type":"integer","minimum":0},"end_ms":{"type":"integer","minimum":0},"text":{"type":"string"}}}}}},
                {"type":"object","additionalProperties":false,"required":["kind","runner","model_dir","model_manifest"],
                 "properties":{"kind":{"const":"openvino"},"runner":path,"model_dir":path,"model_manifest":path}}]}
        }},
        "options":{"--online":"Required for source.kind classroom. Reuse a stored session without login."},
        "output":{"type":"object","additionalProperties":false,
            "required":["schema_version","type","result","manifest","network_access","original","camera_video_stream",
                "presentation_source","presentation_original","audio","frames","presentation","transcript","fallback_reason"],
            "properties":{
                "schema_version":{"const":1},"type":{"const":"recording_export"},"result":{"enum":["exported","partial"]},
                "manifest":{"const":"export.json"},"network_access":{"type":"boolean"},
                "original":{"type":"object"},"camera_video_stream":video,
                "presentation_source":{"type":["object","null"]},"presentation_original":{"type":["object","null"]},
                "audio":{"type":["object","null"]},"frames":{"type":["array","null"],"items":{"type":"object"}},
                "presentation":{"type":["object","null"]},"transcript":{"type":["object","null"]},
                "fallback_reason":{"type":"array","items":{"type":"object","additionalProperties":false,
                    "required":["stage","reason"],"properties":{"stage":{"type":"string"},"reason":{"type":"string"}}}}
            }}
    })
}
