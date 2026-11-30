//! Explicit native classroom subtitle selection, with separate supplied and
//! fixed-origin governed HTTP originals. Neither path fetches recording media.
use super::digest;
use super::replay::{
    Player, ReplayInput, SubtitleFormat, SubtitleInput, bind_media_receipt, build_argv,
    descriptor_path, duplicate_for_child, exit_status_json, prepare_generated_subtitle,
    prepare_media, prepare_subtitle, run_player, subtitle_format as player_subtitle_format,
};
use crate::governor;
use crate::net::{
    CLASSROOM_ORIGIN, CLASSROOM_TRANSCRIPT_PATH, CacheMode, CacheStatus, ClassroomClient, Error,
    Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::ffi::CString;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;
use zeroize::Zeroizing;

pub(crate) const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_INPUT: usize = MAX_BODY.div_ceil(3) * 4 + 8 * 1024;
const MAX_TRACKS: usize = 256;
const MAX_SEGMENTS: usize = 20_000;
const MAX_TEXT: usize = 8 * 1024;
const MAX_ID: usize = 256;
const MAX_SECONDS: u64 = i64::MAX as u64 / 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input<'a> {
    #[serde(default)]
    authorized: bool,
    format: Cow<'a, str>,
    #[serde(borrow)]
    body_base64: Cow<'a, str>,
    source_sha256: Cow<'a, str>,
    selection: Selection<'a>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection<'a> {
    #[serde(borrow)]
    sub_id: Cow<'a, str>,
    #[serde(borrow)]
    resource_guid: Cow<'a, str>,
}

#[derive(Deserialize)]
struct NativeResponse<'a> {
    status: u16,
    #[serde(borrow)]
    data: NativeData<'a>,
}

#[derive(Deserialize)]
struct NativeData<'a> {
    code: i64,
    #[serde(borrow, default)]
    list: Option<&'a RawValue>,
    #[serde(default)]
    total: Option<i64>,
    #[serde(borrow, default)]
    msg: Option<Cow<'a, str>>,
}

/// The upstream business code that reports a lesson without a native
/// transcript, together with its own `total:0` and empty list. It is an
/// observed application reply, not an authentication refusal, and it is only
/// admitted when the reply itself says there is no data.
const NO_NATIVE_TRACK_CODE: i64 = 10002;

/// Whether the reply states that the lesson carries no native transcript.
/// The code, the zero total and the literal empty list must all agree, so an
/// unrelated failure is never reported as an empty lesson.
fn reports_no_native_track(data: &NativeData<'_>) -> bool {
    data.code == NO_NATIVE_TRACK_CODE
        && data.total == Some(0)
        && data.msg.as_deref() == Some("未查询到语音数据")
        // The source must literally supply an empty array, not an object that
        // a lenient decoder could reinterpret as one. Deserialize to a real
        // sequence type so an object member cannot masquerade as an empty
        // list, even when raw-value decoding is enabled.
        && data.list.is_some_and(|list| {
            serde_json::from_str::<[serde::de::IgnoredAny; 0]>(list.get()).is_ok()
        })
}

#[derive(Deserialize)]
struct Track<'a> {
    #[serde(borrow)]
    sub_id: Cow<'a, str>,
    #[serde(borrow)]
    resource_guid: Cow<'a, str>,
    #[serde(borrow)]
    all_content: &'a RawValue,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cue<'a> {
    #[serde(skip_deserializing)]
    source_order: usize,
    #[serde(rename(deserialize = "BeginSec"), deserialize_with = "milliseconds")]
    start_ms: u64,
    #[serde(rename(deserialize = "EndSec"), deserialize_with = "milliseconds")]
    end_ms: u64,
    #[serde(borrow, rename(deserialize = "Text"))]
    text: Cow<'a, str>,
    #[serde(borrow, rename(deserialize = "TransText"))]
    translation: Cow<'a, str>,
}

fn milliseconds<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let seconds = u64::deserialize(deserializer)?;
    if seconds > MAX_SECONDS {
        return Err(serde::de::Error::custom("unsupported subtitle time"));
    }
    Ok(seconds * 1000)
}

fn invalid() -> Error {
    Error::new(
        "invalid_input",
        "Native subtitle input or selected track is invalid.",
    )
}

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_ID && !value.chars().any(char::is_control)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OnlineInput<'a> {
    #[serde(default)]
    authorized: bool,
    #[serde(borrow)]
    selection: Selection<'a>,
    #[serde(default, deserialize_with = "deserialize_optional_cookie")]
    cookie: Option<Zeroizing<String>>,
    #[serde(borrow, default)]
    session_ref: Option<Cow<'a, str>>,
}

fn deserialize_cookie<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

fn deserialize_optional_cookie<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    deserialize_cookie(deserializer).map(Some)
}

struct DigestWriter(Sha256);
impl Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Import a supplied native response, never a URL, catalog path or login token.
/// Authorization is attested by the caller, not a proof of media rights.
pub fn import(input: &str) -> Result<Value, Error> {
    if input.len() > MAX_INPUT {
        return Err(invalid());
    }
    let request: Input<'_> = serde_json::from_str(input).map_err(|_| invalid())?;
    if !request.authorized {
        return Err(Error::new(
            "permission",
            "Explicit authorization for the supplied subtitles is required.",
        ));
    }
    if request.format != "classroom-native-v1"
        || request.body_base64.len() > MAX_BODY.div_ceil(3) * 4
        || !valid_id(&request.selection.sub_id)
        || request.selection.resource_guid.len() > MAX_ID
        || request
            .selection
            .resource_guid
            .chars()
            .any(char::is_control)
        || request.source_sha256.len() != 64
        || !request
            .source_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(invalid());
    }
    let bytes = STANDARD
        .decode(request.body_base64.as_bytes())
        .map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > MAX_BODY || digest(&bytes) != request.source_sha256 {
        return Err(invalid());
    }
    let response: NativeResponse<'_> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if response.status != 200 || response.data.code != 0 {
        return Err(Error::new(
            "unavailable",
            "Supplied native subtitle response was not successful.",
        ));
    }
    let (segments, derived_sha256) = normalize_track(response.data, &request.selection)?;
    Ok(json!({
        "schema_version":1,"type":"recording_subtitles","result":"selected_track_imported",
        "authorization":{"basis":"operator_attestation","media_rights_verified":false},
        "selection":request.selection,
        "original":{"sha256":request.source_sha256,"bytes":bytes.len(),"hash_scope":"entire_supplied_response_bytes","storage":"caller_owned_input_not_persisted"},
        "provenance":{"status":"operator_asserted","format":"classroom-native-v1","capture_timestamp":null,"media_bytes_verified":false,"resource_guid_status":if request.selection.resource_guid.is_empty() { "absent_in_native_track" } else { "native_declared_not_media_verified" }},
        "derivation":{"sha256":derived_sha256,"hash_scope":"compact_utf8_segments_json_in_output_field_order","time_conversion":"exact_integer_seconds_to_milliseconds","text_normalization":"none"},
        "segments":segments,
        "completeness":{"scope":"selected_track_in_supplied_response","complete_history":false,"source_order_preserved":true,"unsegmented_trans_content_used":false},
        "network_access":false,"source_objects_fetched":false,"catalog_modified":false,
    }))
}

fn normalize_track(
    data: NativeData<'_>,
    selection: &Selection<'_>,
) -> Result<(Value, String), Error> {
    let list = data.list.ok_or_else(invalid)?;
    let tracks: Vec<Track<'_>> = serde_json::from_str(list.get()).map_err(|_| invalid())?;
    if tracks.len() > MAX_TRACKS {
        return Err(invalid());
    }
    let mut tracks = tracks.iter().filter(|track| {
        track.sub_id == selection.sub_id && track.resource_guid == selection.resource_guid
    });
    let track = tracks
        .next()
        .filter(|_| tracks.next().is_none())
        .ok_or_else(invalid)?;
    let mut segments: Vec<Cue<'_>> =
        serde_json::from_str(track.all_content.get()).map_err(|_| invalid())?;
    if segments.is_empty() || segments.len() > MAX_SEGMENTS {
        return Err(invalid());
    }
    for (index, cue) in segments.iter_mut().enumerate() {
        if cue.start_ms > cue.end_ms
            || cue.text.len() > MAX_TEXT
            || cue.translation.len() > MAX_TEXT
        {
            return Err(invalid());
        }
        cue.source_order = index + 1;
    }
    let segments = serde_json::to_value(segments).map_err(|_| invalid())?;
    let mut writer = DigestWriter(Sha256::new());
    serde_json::to_writer(&mut writer, &segments).map_err(|_| invalid())?;
    let derived_sha256 = format!("{:x}", writer.0.finalize());
    Ok((segments, derived_sha256))
}

/// Export an already normalized segment array without changing its JSON form.
/// The formatter is the single owner of cue validation and serialization; it
/// refuses text that cannot be represented literally in bounded (16 MiB) SRT
/// output.
pub fn export_srt(segments: &Value) -> Result<String, Error> {
    let segments = segments.as_array().ok_or_else(invalid)?;
    crate::recordings::subtitle_export::srt(segments)
}

/// Export an already normalized segment array without changing its JSON form.
/// The formatter is the single owner of cue validation and serialization; it
/// refuses text that cannot be represented literally in bounded (16 MiB)
/// WebVTT output.
pub fn export_vtt(segments: &Value) -> Result<String, Error> {
    let segments = segments.as_array().ok_or_else(invalid)?;
    crate::recordings::subtitle_export::vtt(segments)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportInput {
    #[serde(default)]
    authorized: bool,
    format: String,
    output: String,
    segments: Value,
}

static EXPORT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct ExportStaging<'a> {
    directory: &'a std::fs::File,
    name: CString,
    file: std::fs::File,
    id: (u64, u64),
}

impl Drop for ExportStaging<'_> {
    fn drop(&mut self) {
        if export_name_is_ours(self.directory, &self.name, self.id) {
            // SAFETY: this pinned directory/name still identify our inode.
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) };
        }
    }
}

fn create_export_staging<'a>(
    directory: &'a std::fs::File,
    destination: &str,
) -> Result<ExportStaging<'a>, Error> {
    for _ in 0..128 {
        let name = format!(
            ".subtitle-export-{}-{}.part",
            std::process::id(),
            EXPORT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        if name == destination {
            continue;
        }
        let file = match governor::open_child(
            directory,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(Error::new(
                    "unavailable",
                    "Cannot create subtitle staging file.",
                ));
            }
        };
        let metadata = file
            .metadata()
            .map_err(|_| Error::new("unavailable", "Cannot inspect subtitle staging file."))?;
        return Ok(ExportStaging {
            directory,
            name: CString::new(name).map_err(|_| invalid())?,
            file,
            id: (metadata.dev(), metadata.ino()),
        });
    }
    Err(Error::new(
        "unavailable",
        "Cannot create subtitle staging file.",
    ))
}

/// Write a caller-authorized derived subtitle file, without fetching a source.
pub fn export(input: &str) -> Result<Value, Error> {
    if input.len() > 8 * 1024 * 1024 {
        return Err(invalid());
    }
    let request: ExportInput = serde_json::from_str(input).map_err(|_| invalid())?;
    if !request.authorized {
        return Err(Error::new(
            "permission",
            "Explicit authorization for the supplied subtitles is required.",
        ));
    }
    let path = Path::new(&request.output);
    if request.output.len() > 4096 || request.output.contains('\0') || !path.is_absolute() {
        return Err(invalid());
    }
    let parent = path.parent().ok_or_else(invalid)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(invalid)?;
    let name_c = CString::new(name).map_err(|_| invalid())?;
    if request
        .segments
        .as_array()
        .is_none_or(|segments| segments.is_empty())
    {
        return Err(invalid());
    }
    let body = match request.format.as_str() {
        "srt" => export_srt(&request.segments)?,
        "vtt" => export_vtt(&request.segments)?,
        _ => return Err(invalid()),
    };
    let directory = governor::open_directory(parent, false, true).map_err(|_| {
        Error::new("permission", "Output parent must be an existing owner-controlled 0700 directory without symlink components.")
    })?;
    let mut staging = create_export_staging(&directory, name)?;
    // SAFETY: staging.file is our exclusively created live descriptor.
    if unsafe { libc::fchmod(staging.file.as_raw_fd(), 0o600) } != 0 {
        return Err(Error::new("unavailable", "Cannot secure subtitle output."));
    }
    governor::validate_private_file(&staging.file).map_err(|_| {
        Error::new(
            "permission",
            "Subtitle output is not a private regular file.",
        )
    })?;
    staging
        .file
        .write_all(body.as_bytes())
        .map_err(|_| Error::new("unavailable", "Cannot write subtitle output."))?;
    staging
        .file
        .sync_all()
        .map_err(|_| Error::new("unavailable", "Cannot synchronize subtitle output."))?;
    governor::validate_private_file(&staging.file).map_err(|_| {
        Error::new(
            "permission",
            "Subtitle output is not a private regular file.",
        )
    })?;
    if !export_name_is_ours(&directory, &staging.name, staging.id) {
        return Err(Error::new(
            "conflict",
            "Subtitle staging file changed during writing.",
        ));
    }
    // SAFETY: both names are single components in the same pinned directory.
    // RENAME_NOREPLACE atomically publishes only if the destination is absent.
    if unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            staging.name.as_ptr(),
            directory.as_raw_fd(),
            name_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(
            if io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists {
                Error::new("conflict", "Subtitle output already exists.")
            } else {
                Error::new("unavailable", "Cannot publish subtitle output atomically.")
            },
        );
    }
    let result = if !export_name_is_ours(&directory, &name_c, staging.id) {
        Err(Error::new(
            "conflict",
            "Subtitle output changed during publication.",
        ))
    } else {
        directory
            .sync_all()
            .map_err(|_| Error::new("unavailable", "Cannot synchronize subtitle directory."))
    };
    if result.is_err() && export_name_is_ours(&directory, &name_c, staging.id) {
        // SAFETY: the final name still identifies the inode we published.
        unsafe { libc::unlinkat(directory.as_raw_fd(), name_c.as_ptr(), 0) };
    }
    result?;
    Ok(
        json!({"schema_version":1,"type":"recording_subtitle_export","result":"written_new_file",
        "format":request.format,"bytes":body.len(),"sha256":digest(body.as_bytes()),
        "derivation":"derived-from-caller-supplied-segments","source_verified":false,
        "rights_verified":false,"native_track_association_verified":false,"network_access":false}),
    )
}

fn export_name_is_ours(directory: &std::fs::File, name: &CString, id: (u64, u64)) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: name and directory are live; successful fstatat initializes stat.
    unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        ) == 0
            && {
                let stat = stat.assume_init();
                (stat.st_dev, stat.st_ino) == id
            }
    }
}

fn rejected_session() -> Error {
    Error::new(
        "auth_latched",
        "Native classroom session was rejected or indeterminate; deliberate review is required.",
    )
}

/// Preserve typed duplicate-field rejection without accepting Serde's
/// positional-array representation of a struct as an HTTP object envelope.
fn native_http_data(body: &[u8]) -> Result<NativeData<'_>, Error> {
    struct ObjectOnly;

    impl<'de> serde::de::Visitor<'de> for ObjectOnly {
        type Value = NativeData<'de>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an object-shaped native subtitle response")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            NativeData::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let data = serde::Deserializer::deserialize_map(&mut deserializer, ObjectOnly)
        .map_err(|_| rejected_session())?;
    deserializer.end().map_err(|_| rejected_session())?;
    Ok(data)
}

/// A fresh body can be an expired-session reply even when an immutable original
/// exists. Admit its application status before comparing or retaining old bytes.
pub(crate) fn validate_http_application(body: &[u8]) -> Result<(), Error> {
    let data = native_http_data(body)?;
    if reports_no_native_track(&data) {
        // A lesson without a native transcript is an observed application
        // fact, not a rejected session: let the response reach the selection
        // layer, which publishes it as `no_native_track` rather than latching
        // the session. Any other non-zero code still refuses here.
        return Ok(());
    }
    if data.code != 0 {
        return Err(rejected_session());
    }
    Ok(())
}

pub(crate) fn validate_http_metadata(
    status: u16,
    content_type: Option<&str>,
    bytes: usize,
) -> Result<(), Error> {
    if status != 200 || bytes > MAX_BODY {
        return Err(Error::new(
            "unavailable",
            "Native subtitle response metadata is unsupported.",
        ));
    }
    if bytes == 0 {
        return Err(rejected_session());
    }
    // The observed platform labels its JSON response as text/html. Admit only
    // the reviewed JSON/HTML labels, then independently validate the JSON
    // application envelope; a label alone never confirms a session.
    if !crate::net::classroom_json_mime(content_type) {
        return Err(rejected_session());
    }
    Ok(())
}

/// How a bounded transcript redirect body classifies the session. Only the
/// reviewed application envelope's non-zero code is a real refusal; ordinary
/// redirect prose is admitted, and bytes that cannot be reviewed stay
/// indeterminate rather than being fabricated as a challenge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RedirectBodyReview {
    Empty,
    Admitted,
    SessionRefused,
    Indeterminate,
}

pub(crate) fn review_redirect_body(body: &[u8]) -> RedirectBodyReview {
    if body.is_empty() {
        return RedirectBodyReview::Empty;
    }
    match native_http_data(body) {
        Ok(data) if reports_no_native_track(&data) || data.code == 0 => {
            RedirectBodyReview::Admitted
        }
        Ok(_) => RedirectBodyReview::SessionRefused,
        Err(_) => RedirectBodyReview::Indeterminate,
    }
}

pub(crate) fn process_http(
    response: &Response,
    sub_id: &str,
    resource_guid: &str,
) -> Result<Result<Value, Error>, Error> {
    let selection = Selection {
        sub_id: Cow::Borrowed(sub_id),
        resource_guid: Cow::Borrowed(resource_guid),
    };
    validate_http_metadata(
        response.status,
        response.headers.get("content-type").map(String::as_str),
        response.body.len(),
    )?;
    let data = native_http_data(&response.body)?;
    if reports_no_native_track(&data) {
        // The application itself reported that this lesson carries no native
        // transcript. That is a business fact about the lesson, not a
        // rejected session, so it is published as such with the observed
        // response provenance.
        let content_type = response
            .headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");
        let fetched = response.cache_status != CacheStatus::Hit;
        let body_fetched = fetched && response.revalidation_status != Some(304);
        return Ok(Ok(json!({
            "schema_version":1,"type":"recording_subtitles","result":"no_native_track",
            "authorization":{"basis":"operator_attestation","media_rights_verified":false},
            "selection":selection,
            "original":{"sha256":response.sha256,"bytes":response.body.len(),"hash_scope":"entire_http_response_body","storage":"private_immutable_byte_cache"},
            // No native track was returned, so no caller-supplied resource
            // identifier can be matched against an upstream track. Preserve
            // the requested selection, but report the unobserved status
            // rather than claiming a native declaration.
            "provenance":{"status":"governed_read","format":"classroom-native-v1","capture_timestamp":null,"media_bytes_verified":false,"resource_guid_status":"no_native_track_observed"},
            "derivation":{"sha256":null,"hash_scope":null,"time_conversion":"exact_integer_seconds_to_milliseconds","text_normalization":"none"},
            "segments":[],
            "upstream":{"code":data.code,"total":data.total,"message":data.msg},
            "retrieval":{"source_url":response.url,"fetched_at_unix_ms":response.fetched_at_unix_ms,"cache_status":response.cache_status,"revalidated_at_unix_ms":response.revalidated_at_unix_ms,"revalidation_status":response.revalidation_status},
            "response":{"http_status":response.status,"content_type":content_type,"mime_label_matches_json":content_type.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"),"envelope":"flat","admission":"response_body_shape"},
            "completeness":{"scope":"observed_empty_native_transcript_response","complete_history":false,"source_order_preserved":true,"unsegmented_trans_content_used":false},
            "network_access":fetched,"source_objects_fetched":body_fetched,"source_object_scope":"native_subtitle_response_only_not_recording_media","catalog_modified":false,
        })));
    }
    if data.code != 0 {
        return Err(rejected_session());
    }
    // Valid authenticated source bytes survive layout/selection failure for a
    // cache-only correction; unsuccessful application replies never enter cache.
    let normalized = normalize_track(data, &selection);
    let content_type = response
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    let mime_label_matches_json = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/json");
    Ok(normalized.map(|(segments, derived_sha256)| {
        let fetched = response.cache_status != CacheStatus::Hit;
        let body_fetched = fetched && response.revalidation_status != Some(304);
        json!({
            "schema_version":1,"type":"recording_subtitles","result":"selected_track_observed",
            "authorization":{"basis":"operator_attestation","media_rights_verified":false},
            "selection":selection,
            "original":{"sha256":response.sha256,"bytes":response.body.len(),"hash_scope":"entire_http_response_body","storage":"private_immutable_byte_cache"},
            "provenance":{"status":"governed_read","format":"classroom-native-v1","capture_timestamp":null,"media_bytes_verified":false,"resource_guid_status":if selection.resource_guid.is_empty() { "absent_in_native_track" } else { "native_declared_not_media_verified" }},
            "derivation":{"sha256":derived_sha256,"hash_scope":"compact_utf8_segments_json_in_output_field_order","time_conversion":"exact_integer_seconds_to_milliseconds","text_normalization":"none"},
            "segments":segments,
            "retrieval":{"source_url":response.url,"fetched_at_unix_ms":response.fetched_at_unix_ms,"cache_status":response.cache_status,"revalidated_at_unix_ms":response.revalidated_at_unix_ms,"revalidation_status":response.revalidation_status},
            "response":{"http_status":response.status,"content_type":content_type,"mime_label_matches_json":mime_label_matches_json,"envelope":"flat","admission":"response_body_shape"},
            "completeness":{"scope":"selected_track_in_observed_response","complete_history":false,"source_order_preserved":true,"unsegmented_trans_content_used":false},
            "network_access":fetched,"source_objects_fetched":body_fetched,"source_object_scope":"native_subtitle_response_only_not_recording_media","catalog_modified":false,
        })
    }))
}

/// Read exactly one source-bound native subtitle response with an explicitly
/// supplied session. A bounded number of server-directed same-origin redirect
/// hops is followed only while each target stays inside the reviewed
/// transcript URL scope and keeps the selected lesson identity. Every hop's
/// headers and bounded body are reviewed first; a real challenge, an
/// application-level authentication refusal, a robots denial or a credential
/// echo ends the chain without another request, while indeterminate bytes
/// are refused with an unknown classification rather than a fabricated
/// challenge. Cookies issued anywhere in the chain are retained only in a
/// bounded zeroizing guard that screens the terminal body, decoded JSON and
/// retained headers before output or cache. The cookie is replayed only to a
/// reviewed same-lesson target; no anonymous landing, login, cross-origin
/// redirect, cookie adoption, authentication refresh or retry exists.
pub fn online(mode: CacheMode, input: &str) -> Result<Value, Error> {
    if input.len() > 32 * 1024 {
        return Err(invalid());
    }
    let request: OnlineInput<'_> = serde_json::from_str(input).map_err(|_| invalid())?;
    if !request.authorized {
        return Err(Error::new(
            "permission",
            "Explicit authorization for the selected native subtitles is required.",
        ));
    }
    if request.selection.sub_id.is_empty()
        || request.selection.sub_id.len() > 20
        || !request
            .selection
            .sub_id
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        || request.selection.resource_guid.len() > MAX_ID
        || request
            .selection
            .resource_guid
            .chars()
            .any(char::is_control)
    {
        return Err(invalid());
    }
    // Exactly one session source: an operator-supplied cookie or a stored
    // session reference. The credential itself never leaves its private file.
    let credentials = crate::recordings::session::SessionCredentials::load(
        request.cookie.as_ref().map(|cookie| cookie.as_str()),
        request.session_ref.as_deref(),
    )?;
    let mut url = Url::parse(CLASSROOM_ORIGIN).map_err(|_| invalid())?;
    url.set_path(CLASSROOM_TRANSCRIPT_PATH);
    url.query_pairs_mut()
        .append_pair("format", "json")
        .append_pair("sub_id", &request.selection.sub_id);
    credentials.with_header(&url, |cookie, expires| {
        let client = ClassroomClient::open(mode, cookie, expires)?;
        client.get(&url, |response| {
            process_http(
                response,
                &request.selection.sub_id,
                &request.selection.resource_guid,
            )
        })
    })?
}

pub fn online_schema() -> Value {
    let offline = schema();
    let mut output = offline["output"].clone();
    output["properties"]["result"] = json!({"enum":["selected_track_observed","no_native_track"]});
    // A lesson without a native transcript is an observed application fact.
    // The two output variants are described separately, because an observed
    // track has nonempty object cues and a compact digest, while an empty
    // lesson has no cues and no digest at all.
    let track_segments = output["properties"]["segments"].clone();
    let track_derivation = output["properties"]["derivation"].clone();
    output["properties"]["segments"] = json!({"type":"array","maxItems":MAX_SEGMENTS});
    output["properties"]["derivation"] = json!({
        "type":"object","required":["sha256","hash_scope","time_conversion","text_normalization"]
    });
    let empty_segments = json!({"type":"array","maxItems":0});
    let empty_derivation = json!({
        "type":"object","required":["sha256","hash_scope","time_conversion","text_normalization"],"properties":{
            "sha256":{"type":"null"},"hash_scope":{"type":"null"},
            "time_conversion":track_derivation["properties"]["time_conversion"].clone(),
            "text_normalization":track_derivation["properties"]["text_normalization"].clone()
        }
    });
    output["oneOf"] = json!([
        {"properties":{
            "result":{"const":"selected_track_observed"},
            "segments":track_segments,
            "derivation":track_derivation,
            "provenance":{"properties":{"resource_guid_status":{"enum":["absent_in_native_track","native_declared_not_media_verified"]}}},
            "completeness":{"properties":{"scope":{"const":"selected_track_in_observed_response"}}},
        }},
        {"required":["upstream"],"properties":{
            "result":{"const":"no_native_track"},
            "segments":empty_segments,
            "derivation":empty_derivation,
            "upstream":{"properties":{"code":{"const":NO_NATIVE_TRACK_CODE},"total":{"const":0},"message":{"const":"未查询到语音数据"}}},
            "provenance":{"properties":{"resource_guid_status":{"const":"no_native_track_observed"}}},
            "completeness":{"properties":{"scope":{"const":"observed_empty_native_transcript_response"}}},
        }}
    ]);
    output["properties"]["upstream"] = json!({"type":"object","required":["code","total","message"],"properties":{
        "code":{"type":"integer"},"total":{"type":["integer","null"]},"message":{"type":["string","null"]}
    }});
    output["properties"]["original"]["properties"]["hash_scope"] =
        json!({"const":"entire_http_response_body"});
    output["properties"]["original"]["properties"]["storage"] =
        json!({"const":"private_immutable_byte_cache"});
    output["properties"]["provenance"]["properties"]["status"] = json!({"const":"governed_read"});
    output["properties"]["provenance"]["properties"]["resource_guid_status"] = json!({"enum":["absent_in_native_track","native_declared_not_media_verified","no_native_track_observed"]});
    output["properties"]["completeness"]["properties"]["scope"] = json!({"enum":["selected_track_in_observed_response","observed_empty_native_transcript_response"]});
    output["properties"]["network_access"] = json!({"type":"boolean"});
    output["properties"]["source_objects_fetched"] = json!({"type":"boolean"});
    output["properties"]["source_object_scope"] =
        json!({"const":"native_subtitle_response_only_not_recording_media"});
    output["properties"]["retrieval"] = json!({"type":"object","properties":{
        "source_url":{"type":"string"},"fetched_at_unix_ms":{"type":"integer","minimum":0},
        "cache_status":{"enum":["hit","miss","revalidated"]},"revalidated_at_unix_ms":{"type":["integer","null"]},"revalidation_status":{"type":["integer","null"]}
    }});
    output["properties"]["response"] = json!({"type":"object","additionalProperties":false,
        "required":["http_status","content_type","mime_label_matches_json","envelope","admission"],
        "properties":{
            "http_status":{"const":200},"content_type":{"type":"string"},
            "mime_label_matches_json":{"type":"boolean"},"envelope":{"const":"flat"},
            "admission":{"const":"response_body_shape"}
        }
    });
    output["description"] = json!(
        "Fixed-origin session-bound native subtitle GET/cache only. Credentials remain on stdin/in memory and are never sent to robots, a cross-origin redirect or another origin; a bounded same-origin redirect is followed only inside the reviewed transcript scope with the same selected sub_id, and every hop's headers/body and robots admission are reviewed before the next send. Real challenge or application authentication refusal ends the chain without a follow-up; indeterminate bytes keep an unknown classification. Cookies issued anywhere in the chain are retained only in a bounded zeroizing guard that screens the terminal body, decoded JSON and retained headers before output or cache; issued cookies are never adopted or retransmitted. No session/credential is included in cache or output. Body hash covers raw HTTP bytes, not a constructed wrapper. No login, media retrieval, catalog write, publisher/rights proof or course completion."
    );
    json!({
        "input":{"type":"object","additionalProperties":false,"required":["authorized","selection"],"oneOf":[{"required":["cookie"]},{"required":["session_ref"]}],"properties":{
            "authorized":{"const":true},"cookie":{"type":"string","minLength":1,"maxLength":16384,"writeOnly":true,"description":"Explicit existing native session Cookie value via protected stdin only; never a master key/password or an arbitrary header map."},
            "session_ref":{"type":"string","pattern":"^[0-9a-f]{64}$","description":"Non-secret reference to one stored governed classroom session. Exactly one of cookie or session_ref is required; the credential itself stays in its private owner-only file."},
            "selection":{"type":"object","additionalProperties":false,"required":["sub_id","resource_guid"],"properties":{"sub_id":{"type":"string","pattern":"^[0-9]{1,20}$"},"resource_guid":offline["input"]["properties"]["selection"]["properties"]["resource_guid"]}}
        }},
        "output":output,"network_policy":{"origin":CLASSROOM_ORIGIN,"path":CLASSROOM_TRANSCRIPT_PATH,"method":"GET","cache_first":true,"redirect_follow":"same_origin_bounded","automatic_authentication_retry":false,"shared_governor":true,"robots_authenticated":false}
    })
}

pub fn schema() -> Value {
    let hash = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let id = json!({"type":"string","minLength":1,"maxLength":MAX_ID,"description":"Exact native identifier; UTF-8 byte bound applies, no control characters."});
    let resource_id = json!({"type":"string","maxLength":MAX_ID,"description":"Exact native resource_guid, including an empty string when the original track has no resource link; never inferred from another response. UTF-8 byte bound applies, no control characters."});
    json!({
        "export":{
            "command":"recordings subtitles export",
            "input":{"type":"object","additionalProperties":false,"required":["authorized","format","output","segments"],"properties":{
                "authorized":{"const":true,"description":"Caller attests authorization; rights are not verified."},
                "format":{"enum":["srt","vtt"]},
                "output":{"type":"string","minLength":2,"maxLength":4096,"pattern":"^/","description":"New file in an existing owner-controlled 0700 directory with no symlink path components."},
                "segments":{"type":"array","minItems":1,"maxItems":MAX_SEGMENTS,"items":{"type":"object","required":["start_ms","end_ms","text"],"properties":{"start_ms":{"type":"integer","minimum":0},"end_ms":{"type":"integer","minimum":0},"text":{"type":"string","description":"Nonempty representable text, bounded to 8192 UTF-8 bytes; markup and control syntax are rejected."}}},"description":"Caller-supplied normalized cues; end must exceed start. Translation and other fields are not rendered."}
            }},
            "output":{"type":"object","additionalProperties":false,"required":["schema_version","type","result","format","bytes","sha256","derivation","source_verified","rights_verified","native_track_association_verified","network_access"],"properties":{
                "schema_version":{"const":1},"type":{"const":"recording_subtitle_export"},"result":{"const":"written_new_file"},"format":{"enum":["srt","vtt"]},"bytes":{"type":"integer","minimum":1,"maximum":16777216},"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},"derivation":{"const":"derived-from-caller-supplied-segments"},"source_verified":{"const":false},"rights_verified":{"const":false},"native_track_association_verified":{"const":false},"network_access":{"const":false}
            }},"stdin_max_bytes":8388608
        },
        "input":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,
            "required":["authorized","format","body_base64","source_sha256","selection"],
            "properties":{
                "authorized":{"const":true,"description":"Operator permission for these supplied private subtitles, not verified media rights."},
                "format":{"const":"classroom-native-v1"},
                "body_base64":{"type":"string","maxLength":MAX_BODY.div_ceil(3)*4,"description":"Exact original native response JSON encoded as Base64, at most4MiB decoded; retain the original separately. Envelope and synthetic body example: docs/RECORDINGS.md#classroom-native-body-structure. Selected track requires all_content rows with integer BeginSec/EndSec and string Text/TransText. Fractional or string times are unsupported, never rounded."},
                "source_sha256":hash,
                "selection":{"type":"object","additionalProperties":false,"required":["sub_id","resource_guid"],"properties":{"sub_id":id,"resource_guid":resource_id}},
            }},
        "output":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",
            "required":["schema_version","type","result","authorization","selection","original","provenance","derivation","segments","completeness","network_access","source_objects_fetched","catalog_modified"],
            "properties":{
                "schema_version":{"const":1},"type":{"const":"recording_subtitles"},"result":{"const":"selected_track_imported"},
                "authorization":{"type":"object","properties":{"basis":{"const":"operator_attestation"},"media_rights_verified":{"const":false}}},
                "selection":{"type":"object","properties":{"sub_id":id,"resource_guid":resource_id}},
                "original":{"type":"object","properties":{"sha256":hash,"bytes":{"type":"integer","minimum":1,"maximum":MAX_BODY},"hash_scope":{"const":"entire_supplied_response_bytes"},"storage":{"const":"caller_owned_input_not_persisted"}}},
                "provenance":{"type":"object","properties":{"status":{"const":"operator_asserted"},"format":{"const":"classroom-native-v1"},"capture_timestamp":{"type":"null"},"media_bytes_verified":{"const":false},"resource_guid_status":{"enum":["absent_in_native_track","native_declared_not_media_verified"]}}},
                "derivation":{"type":"object","properties":{"sha256":hash,"hash_scope":{"const":"compact_utf8_segments_json_in_output_field_order"},"time_conversion":{"const":"exact_integer_seconds_to_milliseconds"},"text_normalization":{"const":"none"}}},
                "segments":{"type":"array","minItems":1,"maxItems":MAX_SEGMENTS,"items":{"type":"object","additionalProperties":false,"required":["source_order","start_ms","end_ms","text","translation"],"properties":{
                    "source_order":{"type":"integer","minimum":1,"maximum":MAX_SEGMENTS},
                    "start_ms":{"type":"integer","minimum":0,"maximum":MAX_SECONDS*1000},"end_ms":{"type":"integer","minimum":0,"maximum":MAX_SECONDS*1000},
                    "text":{"type":"string","maxLength":MAX_TEXT},"translation":{"type":"string","maxLength":MAX_TEXT}
                }}},
                "completeness":{"type":"object","properties":{"scope":{"const":"selected_track_in_supplied_response"},"complete_history":{"const":false},"source_order_preserved":{"const":true},"unsegmented_trans_content_used":{"const":false}}},
                "network_access":{"const":false},"source_objects_fetched":{"const":false},"catalog_modified":{"const":false},
            },
            "description":"Exact source text/translation and original ordering, including blank text, repeated or overlapping cues. No whitespace normalization, deduplication, speaker/language inference, media download or catalog write. Original response and derived segment hashes are distinct; neither establishes remote authenticity or course completion. Outputs may contain private text and identifiers, never forward them to public logs."
        }
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServeTrackInput {
    #[serde(default)]
    authorized: bool,
    /// The normalized segment array already produced by import or export; the
    /// same cue shape the replay player accepts, so no new timing format is
    /// invented and no language, speaker or missing timing is fabricated.
    segments: Value,
    /// The reviewed player to bind. A player-synchronized subtitle service is
    /// meaningless without a player, so this is required.
    player: Player,
    #[serde(default)]
    headless: bool,
    /// An existing SRT/WebVTT file to submit after its extension selects the
    /// format. When absent the segments are materialized into `private_dir`
    /// through replay's reviewed temporary-subtitle path and removed again
    /// after the bounded player run.
    #[serde(default)]
    subtitle_path: Option<String>,
    /// Text format for a generated subtitle. Only valid when `subtitle_path`
    /// is absent; a supplied path selects its own format from its extension.
    #[serde(default)]
    format: Option<SubtitleFormat>,
    /// The local media to play, with replay's media semantics: one absolute
    /// owner-controlled local path, an optional acquisition receipt for that
    /// path, and no remote URL.
    media: super::replay::MediaInput,
    /// Owner-controlled 0700 absolute directory that receives a generated
    /// subtitle. Required exactly when `subtitle_path` is absent.
    #[serde(default)]
    private_dir: Option<String>,
    #[serde(default)]
    seek_seconds: u64,
    #[serde(default = "default_serve_max_seconds")]
    max_seconds: u64,
}

fn default_serve_max_seconds() -> u64 {
    120
}

/// Build the player argv for an admitted media descriptor and the subtitle
/// file materialized or supplied for it. Both arguments are proc-fd names of
/// descriptors this process keeps open, so a pathname replacement cannot
/// change what the player opens.
fn serve_argv(
    player: Player,
    media_descriptor: &str,
    subtitle_descriptor: &str,
    format: SubtitleFormat,
    seek_seconds: u64,
    headless: bool,
) -> Vec<String> {
    build_argv(
        player,
        media_descriptor,
        Some(subtitle_descriptor),
        Some(format),
        seek_seconds,
        headless,
    )
}

/// Materialize a caller-supplied normalized track into a local subtitle file
/// and launch the reviewed player against caller-supplied local media.
///
/// The cues, their source and time provenance, and the per-player subtitle
/// argv are admitted without inventing a language, speaker or missing timing.
/// The segments are the already-normalized cue array from import; the
/// derivation digest and selection carried in their provenance are reported,
/// not re-invented. Synchronization metadata is the exact
/// integer-second-to-millisecond conversion import already applied; live
/// updates remain the caller's responsibility. Whether the player rendered
/// the cues, synchronized them, or produced audio is not observable here.
pub fn serve_track(input: &str) -> Result<Value, Error> {
    if input.len() > MAX_INPUT {
        return Err(invalid());
    }
    let request: ServeTrackInput = serde_json::from_str(input).map_err(|_| invalid())?;
    if !request.authorized {
        return Err(Error::new(
            "permission",
            "Explicit authorization for the subtitle service is required.",
        ));
    }
    if request.max_seconds == 0 || request.max_seconds > 3600 {
        return Err(invalid());
    }
    // Replay admits exactly one local path or one (refused) remote URL, and a
    // receipt only describes a local path.
    let media_sources =
        usize::from(request.media.path.is_some()) + usize::from(request.media.url.is_some());
    if media_sources != 1
        || (request.media.receipt_path.is_some() && request.media.path.is_none())
    {
        return Err(invalid());
    }
    let segments = request.segments.as_array().ok_or_else(invalid)?.clone();
    if segments.is_empty() {
        return Err(invalid());
    }
    let segment_count = segments.len();
    // The track must be representable in a bounded SRT or WebVTT file, the
    // same review the replay player's subtitle path applies. A segment that
    // cannot be written literally is refused here rather than smuggled to the
    // player.
    let supplied = request.subtitle_path.is_some();
    if supplied && request.format.is_some() {
        // A supplied file owns its format; a second, potentially disagreeing
        // selector is refused instead of guessed.
        return Err(invalid());
    }
    let format = match request.subtitle_path.as_deref() {
        Some(path) => player_subtitle_format(Path::new(path))?,
        None => request.format.unwrap_or(SubtitleFormat::Srt),
    };
    let _ = match format {
        SubtitleFormat::Srt => export_srt(&request.segments),
        SubtitleFormat::Vtt => export_vtt(&request.segments),
    }?;
    let replay_request = ReplayInput {
        authorized: true,
        media: request.media,
        player: request.player,
        headless: request.headless,
        subtitles: request.subtitle_path.map(|path| SubtitleInput {
            path: Some(path),
            segments: None,
        }),
        seek_seconds: request.seek_seconds,
        max_seconds: request.max_seconds,
        private_dir: request.private_dir.clone(),
    };
    // Media admission and its optional local receipt binding are replay's,
    // unchanged. The subtitle file is either the supplied file or is written
    // into the caller's own private directory through replay's temporary
    // subtitle path; its identity is re-checked against the created inode
    // before launch so a pathname replacement cannot redirect the player.
    let media = prepare_media(&replay_request)?;
    let binding = bind_media_receipt(&replay_request, &media)?;
    let subtitle = if supplied {
        prepare_subtitle(&replay_request)?.ok_or_else(invalid)?
    } else {
        prepare_generated_subtitle(
            request.private_dir.as_deref().ok_or_else(invalid)?,
            &segments,
            format,
        )?
    };
    if !subtitle.verify_path_identity() {
        return Err(Error::new(
            "conflict",
            "Materialized subtitle changed before playback.",
        ));
    }
    // The player receives proc-fd paths backed by the descriptors admitted
    // and hashed above. The duplicates stay alive through the whole bounded
    // child lifetime, so a pathname replacement cannot change what is opened.
    let media_for_child = duplicate_for_child(&media.file)?;
    let subtitle_for_child = duplicate_for_child(subtitle.file())?;
    let media_descriptor = descriptor_path(&media_for_child);
    let subtitle_descriptor = descriptor_path(&subtitle_for_child);
    let argv = serve_argv(
        request.player,
        &media_descriptor,
        &subtitle_descriptor,
        subtitle.format(),
        request.seek_seconds,
        request.headless,
    );
    let observation = run_player(
        request.player,
        &argv,
        request.max_seconds,
        &media_for_child,
        Some(&subtitle_for_child),
    )?;
    let materialization = if supplied {
        "caller_supplied_existing_file"
    } else {
        "generated_private_directory_file"
    };
    Ok(json!({
        "schema_version":1,"type":"recording_subtitle_service","result":"track_served",
        "player":request.player.as_str(),"headless":request.headless,
        "track":{
            "format":format.as_str(),
            "segments":segment_count,
            "source_provenance":"caller_supplied_normalized_track",
            "time_provenance":"exact_integer_seconds_to_milliseconds",
            "language_invented":false,"speaker_invented":false,"missing_timing_invented":false
        },
        "subtitle":{
            "submitted":true,
            "format":subtitle.format().as_str(),
            "materialization":materialization,
            "byte_length":subtitle.identity().byte_length,
            "sha256":subtitle.identity().sha256,
        },
        "media":{
            "kind":"local_file",
            "byte_length":media.identity.byte_length,
            "sha256":media.identity.sha256,
            "binding":binding,
        },
        "synchronization":{"conversion":"exact_integer_seconds_to_milliseconds","live_updates":"caller_responsibility","rendering_verified":false},
        "submitted":{
            "player_argv":true,
            "media_descriptor":true,
            "subtitle_argv":argv.iter().any(|arg| arg.starts_with("--sub")),
            "seek_seconds":request.seek_seconds,
            "max_seconds":request.max_seconds,
        },
        "bounded_run":{
            "process_launch":true,
            "max_seconds":request.max_seconds,
            "stopped_by_bound":observation.stopped_by_bound,
            "stopped_by_stop":observation.stopped_by_stop,
        },
        "observed_exit":{
            "process_launch":true,
            "status":exit_status_json(&observation.status),
            "stopped_by_bound":observation.stopped_by_bound,
        },
        "network_access":false,"source_objects_fetched":false,"catalog_modified":false,
        "unverified":{
            "subtitle_rendering":true,
            "subtitle_synchronization":true,
            "physical_audio_output":true,
            "live_playback":true,
            "native_track_media_binding":true,
            "media_rights":true,
            "media_immutability":true
        }
    }))
}

/// Return the standalone input/output schema for `recordings subtitles serve`.
pub fn serve_schema() -> Value {
    let hash = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let segment = json!({
        "type":"object",
        "required":["start_ms","end_ms","text"],
        "properties":{
            "start_ms":{"type":"integer","minimum":0},
            "end_ms":{"type":"integer","minimum":0},
            "text":{"type":"string","maxLength":MAX_TEXT},
        },
        "additionalProperties":true,
    });
    json!({
        "command":"recordings subtitles serve",
        "input":{
            "$schema":"https://json-schema.org/draft/2020-12/schema",
            "type":"object",
            "additionalProperties":false,
            "required":["authorized","segments","player","media"],
            "properties":{
                "authorized":{"const":true,"description":"Caller attests authorization for the supplied track and media; rights are not verified."},
                "segments":{"type":"array","minItems":1,"maxItems":MAX_SEGMENTS,"items":segment,"description":"Caller-supplied normalized cues; end must be at least start. Text and translation are rendered only as supplied."},
                "player":{"enum":["mpv","vlc"]},
                "headless":{"type":"boolean","default":false,"description":"Use null/dummy audio/video sinks only when explicitly true."},
                "subtitle_path":{"type":["string","null"],"minLength":1,"maxLength":4096,"description":"Existing SRT/WebVTT file; its extension selects the format. Omit to materialize the segments into private_dir."},
                "format":{"type":["string","null"],"enum":["srt","vtt",null],"description":"Text format for a generated subtitle; refused when a subtitle_path is supplied."},
                "media":{
                    "type":"object",
                    "additionalProperties":false,
                    "required":["path"],
                    "properties":{
                        "path":{"type":"string","minLength":1,"maxLength":4096,"description":"Absolute owner-controlled local media path; remote media is refused."},
                        "url":{"type":"null","description":"Remote media is refused because no generic governed media-origin profile exists."},
                        "receipt_path":{"type":["string","null"],"minLength":1,"maxLength":4096,"description":"Optional private local acquisition receipt for the media path; a mismatch is rejected before launch."}
                    }
                },
                "private_dir":{"type":["string","null"],"minLength":1,"maxLength":4096,"description":"Required exactly when subtitle_path is absent: an existing owner-controlled 0700 absolute directory with no symlink components."},
                "seek_seconds":{"type":"integer","minimum":0,"default":0},
                "max_seconds":{"type":"integer","minimum":1,"maximum":3600,"default":120}
            }
        },
        "output":{
            "$schema":"https://json-schema.org/draft/2020-12/schema",
            "type":"object",
            "additionalProperties":false,
            "required":["schema_version","type","result","player","headless","track","subtitle","media","synchronization","submitted","bounded_run","observed_exit","network_access","source_objects_fetched","catalog_modified","unverified"],
            "properties":{
                "schema_version":{"const":1},
                "type":{"const":"recording_subtitle_service"},
                "result":{"const":"track_served"},
                "player":{"enum":["mpv","vlc"]},
                "headless":{"type":"boolean"},
                "track":{"type":"object","additionalProperties":false,"required":["format","segments","source_provenance","time_provenance","language_invented","speaker_invented","missing_timing_invented"],"properties":{
                    "format":{"enum":["srt","vtt"]},
                    "segments":{"type":"integer","minimum":1},
                    "source_provenance":{"const":"caller_supplied_normalized_track"},
                    "time_provenance":{"const":"exact_integer_seconds_to_milliseconds"},
                    "language_invented":{"const":false},
                    "speaker_invented":{"const":false},
                    "missing_timing_invented":{"const":false}
                }},
                "subtitle":{"type":"object","additionalProperties":false,"required":["submitted","format","materialization","byte_length","sha256"],"properties":{
                    "submitted":{"const":true},
                    "format":{"enum":["srt","vtt"]},
                    "materialization":{"enum":["caller_supplied_existing_file","generated_private_directory_file"]},
                    "byte_length":{"type":"integer","minimum":0},
                    "sha256":hash
                }},
                "media":{"type":"object","additionalProperties":false,"required":["kind","byte_length","sha256","binding"],"properties":{
                    "kind":{"const":"local_file"},
                    "byte_length":{"type":"integer","minimum":0},
                    "sha256":hash,
                    "binding":{"enum":["operator_asserted","local_receipt_match"]}
                }},
                "synchronization":{"type":"object","additionalProperties":false,"required":["conversion","live_updates","rendering_verified"],"properties":{
                    "conversion":{"const":"exact_integer_seconds_to_milliseconds"},
                    "live_updates":{"const":"caller_responsibility"},
                    "rendering_verified":{"const":false}
                }},
                "submitted":{"type":"object","additionalProperties":false,"required":["player_argv","media_descriptor","subtitle_argv","seek_seconds","max_seconds"],"properties":{
                    "player_argv":{"const":true},
                    "media_descriptor":{"const":true},
                    "subtitle_argv":{"type":"boolean"},
                    "seek_seconds":{"type":"integer","minimum":0},
                    "max_seconds":{"type":"integer","minimum":1,"maximum":3600}
                }},
                "bounded_run":{"type":"object","additionalProperties":false,"required":["process_launch","max_seconds","stopped_by_bound","stopped_by_stop"],"properties":{
                    "process_launch":{"const":true},
                    "max_seconds":{"type":"integer","minimum":1,"maximum":3600},
                    "stopped_by_bound":{"type":"boolean"},
                    "stopped_by_stop":{"type":"boolean"}
                }},
                "observed_exit":{"type":"object","additionalProperties":false,"required":["process_launch","status","stopped_by_bound"],"properties":{
                    "process_launch":{"const":true},
                    "status":{"type":"object","additionalProperties":false,"required":["code","signal","success"],"properties":{
                        "code":{"type":["integer","null"]},
                        "signal":{"type":["integer","null"]},
                        "success":{"type":"boolean"}
                    }},
                    "stopped_by_bound":{"type":"boolean"}
                }},
                "network_access":{"const":false},
                "source_objects_fetched":{"const":false},
                "catalog_modified":{"const":false},
                "unverified":{"type":"object","additionalProperties":false,"required":["subtitle_rendering","subtitle_synchronization","physical_audio_output","live_playback","native_track_media_binding","media_rights","media_immutability"],"properties":{
                    "subtitle_rendering":{"const":true},
                    "subtitle_synchronization":{"const":true},
                    "physical_audio_output":{"const":true},
                    "live_playback":{"const":true},
                    "native_track_media_binding":{"const":true},
                    "media_rights":{"const":true},
                    "media_immutability":{"const":true}
                }}
            }
        },
        "limits":{"max_input_bytes":MAX_INPUT,"max_segments":MAX_SEGMENTS,"max_segment_text_bytes":MAX_TEXT,"max_seconds":3600},
        "network_policy":{"media":"local file only; remote media is refused","subtitle_file":"existing supplied file or generated in a caller-owned private directory","player":"mpv/VLC child runs under the replay seccomp/fd-isolation sandbox"}
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    struct ServeTestRoot(std::path::PathBuf);

    impl ServeTestRoot {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "buaa-subtitle-serve-{}-{}",
                std::process::id(),
                EXPORT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("test permissions");
            Self(path)
        }
    }

    impl Drop for ServeTestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn serve_request(segments: &Value, private_dir: &ServeTestRoot) -> ReplayInput {
        ReplayInput {
            authorized: true,
            media: serde_json::from_value(json!({"path": "/tmp/serve-media.mp4"}))
                .expect("media input"),
            player: Player::Mpv,
            headless: true,
            subtitles: Some(SubtitleInput {
                path: None,
                segments: Some(segments.as_array().cloned().expect("segment array")),
            }),
            seek_seconds: 0,
            max_seconds: 5,
            private_dir: Some(private_dir.0.to_str().unwrap().to_owned()),
        }
    }

    #[test]
    fn serve_argv_binds_media_subtitle_demuxer_and_seek() {
        // The launch argv names both admitted descriptors, selects the
        // subtitle demuxer/type explicitly, and carries the requested seek.
        let argv = serve_argv(
            Player::Mpv,
            "/proc/self/fd/9",
            "/proc/self/fd/10",
            SubtitleFormat::Srt,
            7,
            true,
        );
        assert_eq!(argv.last().unwrap(), "/proc/self/fd/9");
        assert!(argv.iter().any(|arg| arg == "--sub-file=/proc/self/fd/10"));
        assert!(argv.iter().any(|arg| arg == "--sub-demuxer=srt"));
        assert!(argv.iter().any(|arg| arg == "--start=+7"));
        assert!(argv.iter().any(|arg| arg == "--vo=null"));
        let vlc = serve_argv(
            Player::Vlc,
            "/proc/self/fd/9",
            "/proc/self/fd/10",
            SubtitleFormat::Vtt,
            0,
            false,
        );
        assert_eq!(vlc.last().unwrap(), "/proc/self/fd/9");
        assert!(vlc.iter().any(|arg| arg == "--sub-file=/proc/self/fd/10"));
        assert!(vlc.iter().any(|arg| arg == "--sub-type=auto"));
    }

    #[test]
    fn generated_segments_are_materialized_and_removed_after_use() {
        // Without subtitle_path the segments are written through the reviewed
        // formatter into the caller's private directory, identity-checked
        // against the created inode, and removed when the prepared track drops.
        let root = ServeTestRoot::new();
        let segments = json!([
            {"source_order":1,"start_ms":1000,"end_ms":2000,"text":"cue","translation":""}
        ]);
        let request = serve_request(&segments, &root);
        let prepared = prepare_subtitle(&request)
            .expect("generated subtitle")
            .expect("prepared track");
        assert_eq!(prepared.format(), SubtitleFormat::Srt);
        let expected = export_srt(&segments).unwrap();
        assert_eq!(prepared.identity().byte_length, expected.len() as u64);
        assert_eq!(prepared.identity().sha256, digest(expected.as_bytes()));
        assert!(prepared.verify_path_identity());
        let names: Vec<_> = fs::read_dir(&root.0)
            .expect("private directory")
            .map(|entry| entry.unwrap().file_name())
            .collect();
        let subtitle_name = names
            .iter()
            .find(|name| name.to_string_lossy().starts_with(".buaa-replay-"))
            .expect("materialized subtitle name");
        let path = root.0.join(subtitle_name);
        assert_eq!(fs::read(&path).unwrap(), expected.as_bytes());
        drop(prepared);
        assert!(!path.exists(), "materialized subtitle outlived its use");
    }

    #[test]
    fn generated_vtt_uses_the_requested_text_format() {
        let root = ServeTestRoot::new();
        let segments_value = json!([
            {"source_order":1,"start_ms":1000,"end_ms":2000,"text":"cue","translation":""}
        ]);
        let segments = segments_value.as_array().unwrap();
        let prepared = prepare_generated_subtitle(
            root.0.to_str().unwrap(),
            segments,
            SubtitleFormat::Vtt,
        )
        .expect("generated vtt");
        assert_eq!(prepared.format(), SubtitleFormat::Vtt);
        let expected = export_vtt(&segments_value).unwrap();
        assert_eq!(prepared.identity().byte_length, expected.len() as u64);
        let names: Vec<_> = fs::read_dir(&root.0)
            .expect("private directory")
            .map(|entry| entry.unwrap().file_name())
            .collect();
        let name = names
            .iter()
            .find(|name| name.to_string_lossy().starts_with(".buaa-replay-"))
            .expect("materialized subtitle name");
        assert!(name.to_string_lossy().ends_with(".vtt"), "{name:?}");
        assert_eq!(fs::read(root.0.join(name)).unwrap(), expected.as_bytes());
    }

    #[test]
    fn supplied_subtitle_path_selects_format_without_rewriting() {
        let root = ServeTestRoot::new();
        let path = root.0.join("track.vtt");
        let body = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\ncue\n";
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let request = ReplayInput {
            authorized: true,
            media: serde_json::from_value(json!({"path": "/tmp/serve-media.mp4"}))
                .expect("media input"),
            player: Player::Vlc,
            headless: true,
            subtitles: Some(SubtitleInput {
                path: Some(path.to_str().unwrap().to_owned()),
                segments: None,
            }),
            seek_seconds: 0,
            max_seconds: 5,
            private_dir: None,
        };
        let prepared = prepare_subtitle(&request)
            .expect("supplied subtitle")
            .expect("prepared track");
        assert_eq!(prepared.format(), SubtitleFormat::Vtt);
        assert_eq!(prepared.identity().byte_length, body.len() as u64);
        assert!(prepared.verify_path_identity());
        assert_eq!(fs::read(&path).unwrap(), body);
    }

    #[test]
    fn serve_track_refuses_an_unauthorized_call() {
        let input = r#"{
            "authorized": false,
            "player": "mpv",
            "media": {"path": "/tmp/media.mp4"},
            "segments": [{"source_order":1,"start_ms":0,"end_ms":1000,"text":"x","translation":""}]
        }"#;
        let err = serve_track(input).unwrap_err();
        assert_eq!(err.code, "permission");
    }

    #[test]
    fn serve_track_refuses_an_empty_track() {
        let input = r#"{
            "authorized": true,
            "player": "vlc",
            "media": {"path": "/tmp/media.mp4"},
            "segments": []
        }"#;
        assert_eq!(serve_track(input).unwrap_err().code, "invalid_input");
    }

    #[test]
    fn serve_track_refuses_a_missing_player_or_media() {
        // A subtitle service without a player, and a launch without media, are
        // both meaningless: serde refuses the omitted required object.
        let no_player = r#"{
            "authorized": true,
            "media": {"path": "/tmp/media.mp4"},
            "segments": [{"source_order":1,"start_ms":0,"end_ms":1000,"text":"x","translation":""}]
        }"#;
        assert_eq!(serve_track(no_player).unwrap_err().code, "invalid_input");
        let no_media = r#"{
            "authorized": true,
            "player": "mpv",
            "segments": [{"source_order":1,"start_ms":0,"end_ms":1000,"text":"x","translation":""}]
        }"#;
        assert_eq!(serve_track(no_media).unwrap_err().code, "invalid_input");
    }

    #[test]
    fn serve_track_refuses_a_remote_media_url_and_unbounded_run() {
        let remote = r#"{
            "authorized": true,
            "player": "mpv",
            "media": {"url": "https://resource.msa.buaa.edu.cn/play/synthetic.mp4"},
            "segments": [{"source_order":1,"start_ms":0,"end_ms":1000,"text":"x","translation":""}]
        }"#;
        assert_eq!(serve_track(remote).unwrap_err().code, "unsupported");
        let unbounded = r#"{
            "authorized": true,
            "player": "mpv",
            "media": {"path": "/tmp/media.mp4"},
            "max_seconds": 0,
            "segments": [{"source_order":1,"start_ms":0,"end_ms":1000,"text":"x","translation":""}]
        }"#;
        assert_eq!(serve_track(unbounded).unwrap_err().code, "invalid_input");
    }

    #[test]
    fn serve_track_refuses_a_generated_track_without_private_directory() {
        // With a real local media file admitted first, a generated track still
        // requires private_dir; the refusal happens before any player launch.
        let root = ServeTestRoot::new();
        let media = root.0.join("media.mp4");
        fs::write(&media, b"synthetic media").unwrap();
        fs::set_permissions(&media, fs::Permissions::from_mode(0o600)).unwrap();
        let input = json!({
            "authorized": true,
            "player": "mpv",
            "media": {"path": media},
            "segments": [{"source_order":1,"start_ms":0,"end_ms":1000,"text":"x","translation":""}]
        });
        assert_eq!(
            serve_track(&input.to_string()).unwrap_err().code,
            "invalid_input"
        );
    }

    #[test]
    fn serve_schema_requires_media_and_documents_unverified_rendering() {
        let schema = serve_schema();
        let required = schema["input"]["required"]
            .as_array()
            .expect("required list");
        assert!(required.iter().any(|value| value == "media"));
        assert!(required.iter().any(|value| value == "player"));
        assert_eq!(
            schema["output"]["properties"]["unverified"]["properties"]["subtitle_rendering"]
                ["const"],
            true
        );
        assert_eq!(
            schema["output"]["properties"]["synchronization"]["properties"]["live_updates"]
                ["const"],
            "caller_responsibility"
        );
        assert_eq!(
            schema["output"]["properties"]["type"]["const"],
            "recording_subtitle_service"
        );
    }

    use super::*;
    use std::collections::BTreeMap;

    fn native(cues: &str) -> String {
        format!(
            r#"{{"status":200,"data":{{"code":0,"list":[{{"sub_id":"lesson","resource_guid":"resource","all_content":{cues},"trans_content":"not a timed transcript"}}]}}}}"#
        )
    }

    fn input(source: &str) -> Value {
        json!({"authorized":true,"format":"classroom-native-v1","body_base64":STANDARD.encode(source),"source_sha256":digest(source.as_bytes()),"selection":{"sub_id":"lesson","resource_guid":"resource"}})
    }

    #[test]
    fn selected_track_preserves_source_text_order_translation_and_exact_times() {
        let source = native(
            r#"[{"BeginSec":3,"EndSec":5,"Text":"  一\n二  ","TransText":"first"},{"BeginSec":1,"EndSec":4,"Text":"same","TransText":"second"},{"BeginSec":4,"EndSec":4,"Text":"same","TransText":""}]"#,
        );
        let output = import(&input(&source).to_string()).unwrap();
        assert_eq!(
            output["segments"],
            json!([
                {"source_order":1,"start_ms":3000,"end_ms":5000,"text":"  一\n二  ","translation":"first"},
                {"source_order":2,"start_ms":1000,"end_ms":4000,"text":"same","translation":"second"},
                {"source_order":3,"start_ms":4000,"end_ms":4000,"text":"same","translation":""}
            ])
        );
        assert_eq!(output["original"]["sha256"], digest(source.as_bytes()));
        assert_eq!(
            output["derivation"]["sha256"],
            "7473e3ecf4486ea26d9703b1d7b6c9b88ae0a7c84edf3d317be78ee7fd5284ac"
        );
        assert_eq!(output["provenance"]["capture_timestamp"], Value::Null);
        assert_eq!(output["source_objects_fetched"], false);
    }

    #[test]
    fn selection_requires_both_identifiers_and_one_unambiguous_track() {
        let source = native(r#"[{"BeginSec":0,"EndSec":1,"Text":"selected","TransText":""}]"#);
        let mut request = input(&source);
        request["selection"]["resource_guid"] = json!("other");
        assert_eq!(
            import(&request.to_string()).unwrap_err().code,
            "invalid_input"
        );
        let mut response: Value = serde_json::from_str(&source).unwrap();
        let track = response["data"]["list"][0].clone();
        response["data"]["list"].as_array_mut().unwrap().push(track);
        assert_eq!(
            import(&input(&response.to_string()).to_string())
                .unwrap_err()
                .code,
            "invalid_input"
        );
        response["data"]["list"][0]["resource_guid"] = json!("unselected");
        response["data"]["list"][0]["all_content"] = json!("not timed cues");
        assert_eq!(
            import(&input(&response.to_string()).to_string()).unwrap()["segments"][0]["text"],
            "selected"
        );
    }

    #[test]
    fn authorization_original_digest_and_successful_response_are_required() {
        let source =
            native(r#"[{"BeginSec":0,"EndSec":1,"Text":"private sentinel","TransText":""}]"#);
        let mut request = input(&source);
        request["authorized"] = json!(false);
        request["body_base64"] = json!("not base64");
        assert_eq!(import(&request.to_string()).unwrap_err().code, "permission");
        request = input(&source);
        request["source_sha256"] = json!("0".repeat(64));
        assert_eq!(
            import(&request.to_string()).unwrap_err().code,
            "invalid_input"
        );
        let failed = source.replace("\"code\":0", "\"code\":401");
        let error = import(&input(&failed).to_string()).unwrap_err();
        assert_eq!(error.code, "unavailable");
        assert!(!error.message.contains("private sentinel"));
    }

    #[test]
    fn absent_native_resource_guid_is_preserved_without_fabricated_media_link() {
        let source = native(r#"[{"BeginSec":0,"EndSec":3,"Text":"source text","TransText":""}]"#)
            .replace("\"resource_guid\":\"resource\"", "\"resource_guid\":\"\"");
        let mut request = input(&source);
        request["selection"]["resource_guid"] = json!("");
        let output = import(&request.to_string()).unwrap();
        assert_eq!(output["selection"]["resource_guid"], "");
        assert_eq!(
            output["provenance"]["resource_guid_status"],
            "absent_in_native_track"
        );
        assert_eq!(output["provenance"]["media_bytes_verified"], false);
        request["selection"]["resource_guid"] = json!("inferred-from-another-response");
        assert_eq!(
            import(&request.to_string()).unwrap_err().code,
            "invalid_input"
        );
    }

    #[test]
    fn json_escaped_nul_text_survives_in_both_subtitle_fields() {
        let source = native(
            r#"[{"BeginSec":0,"EndSec":1,"Text":"before\u0000after","TransText":"translated\u0000text"}]"#,
        );
        let output = import(&input(&source).to_string()).unwrap();
        assert_eq!(output["segments"][0]["text"], "before\0after");
        assert_eq!(output["segments"][0]["translation"], "translated\0text");
        assert_eq!(
            output["derivation"]["sha256"],
            digest(&serde_json::to_vec(&output["segments"]).unwrap())
        );
    }

    #[test]
    fn derived_digest_binds_the_emitted_segment_value_not_input_key_order() {
        // The same two cues supplied with different JSON key orders must
        // normalize to one Value and therefore one derived digest.
        let ordered = r#"[{"BeginSec":1,"EndSec":2,"Text":"一","TransText":"first"},{"BeginSec":3,"EndSec":4,"Text":"two","TransText":""}]"#;
        let reordered = r#"[{"TransText":"first","Text":"一","EndSec":2,"BeginSec":1},{"Text":"two","TransText":"","BeginSec":3,"EndSec":4}]"#;
        let first = import(&input(&native(ordered)).to_string()).unwrap();
        let second = import(&input(&native(reordered)).to_string()).unwrap();
        assert_eq!(first["segments"], second["segments"]);
        assert_eq!(
            second["derivation"]["sha256"],
            first["derivation"]["sha256"]
        );
        // The published hash is SHA-256 over the compact JSON of exactly the
        // Value that leaves in `segments`, so those bytes are also present
        // verbatim inside a compact rendering of the emitted document.
        let segments = serde_json::to_vec(&first["segments"]).unwrap();
        assert_eq!(first["derivation"]["sha256"], digest(&segments));
        let document = String::from_utf8(serde_json::to_vec(&first).unwrap()).unwrap();
        assert!(document.contains(std::str::from_utf8(&segments).unwrap()));
        // Hashing a struct vector before the Value conversion would bind the
        // module field order instead, which cannot match the emitted document.
        #[derive(Serialize)]
        struct PreConversion<'a> {
            text: &'a str,
            translation: &'a str,
            start_ms: u64,
            end_ms: u64,
            source_order: usize,
        }
        let unconverted = serde_json::to_vec(&vec![
            PreConversion {
                text: "一",
                translation: "first",
                start_ms: 1000,
                end_ms: 2000,
                source_order: 1,
            },
            PreConversion {
                text: "two",
                translation: "",
                start_ms: 3000,
                end_ms: 4000,
                source_order: 2,
            },
        ])
        .unwrap();
        assert_ne!(first["derivation"]["sha256"], digest(&unconverted));
    }

    #[test]
    fn malformed_timing_and_oversized_text_do_not_become_partial_success() {
        for cues in [
            r#"[{"BeginSec":-1,"EndSec":1,"Text":"x","TransText":""}]"#.to_owned(),
            r#"[{"BeginSec":0.5,"EndSec":1,"Text":"x","TransText":""}]"#.to_owned(),
            r#"[{"BeginSec":"0","EndSec":1,"Text":"x","TransText":""}]"#.to_owned(),
            r#"[{"BeginSec":2,"EndSec":1,"Text":"x","TransText":""}]"#.to_owned(),
            format!(
                r#"[{{"BeginSec":{},"EndSec":{},"Text":"x","TransText":""}}]"#,
                MAX_SECONDS + 1,
                MAX_SECONDS + 1
            ),
            format!(
                r#"[{{"BeginSec":0,"EndSec":1,"Text":"{}","TransText":""}}]"#,
                "x".repeat(MAX_TEXT + 1)
            ),
            "[]".to_owned(),
        ] {
            assert_eq!(
                import(&input(&native(&cues)).to_string()).unwrap_err().code,
                "invalid_input"
            );
        }
    }

    #[test]
    fn an_online_read_needs_exactly_one_session_source() {
        let mut request = json!({"authorized":true,"selection":{"sub_id":"42","resource_guid":""}});
        assert_eq!(
            online(crate::net::CacheMode::Offline, &request.to_string())
                .unwrap_err()
                .code,
            "invalid_input"
        );
        request["cookie"] = json!("a=b");
        request["session_ref"] = json!("0".repeat(64));
        assert_eq!(
            online(crate::net::CacheMode::Offline, &request.to_string())
                .unwrap_err()
                .code,
            "invalid_input"
        );
    }

    fn live_body(shape: &str) -> String {
        let track = r#"{"sub_id":"42","resource_guid":"","all_content":[{"BeginSec":2,"EndSec":3,"Text":"x","TransText":""}]}"#;
        match shape {
            "flat" => format!(r#"{{"code":0,"msg":"ok","total":1,"list":[{track}]}}"#),
            _ => format!(r#"{{"code":1,"msg":"failed","list":[{track}]}}"#),
        }
    }

    #[test]
    fn a_login_page_or_failed_application_is_not_admitted() {
        assert_eq!(
            validate_http_application(b"<html><body>please sign in</body></html>")
                .expect_err("html page")
                .code,
            "auth_latched"
        );
        assert_eq!(
            validate_http_application(live_body("failed").as_bytes())
                .expect_err("failed application")
                .code,
            "auth_latched"
        );
    }

    #[test]
    fn a_mime_label_mismatch_is_recorded_rather_than_hidden() {
        let body = live_body("flat").into_bytes();
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_string(),
            "text/html; charset=UTF-8".to_string(),
        );
        let body_digest = digest(&body);
        let response = crate::net::Response {
            url: "https://classroom.msa.buaa.edu.cn/courseapi".to_string(),
            status: 200,
            headers,
            body,
            sha256: body_digest,
            fetched_at_unix_ms: 1,
            cache_status: crate::net::CacheStatus::Miss,
            revalidated_at_unix_ms: None,
            revalidation_status: None,
        };
        let output = process_http(&response, "42", "")
            .expect("outer")
            .expect("selected track");
        assert_eq!(output["response"]["mime_label_matches_json"], false);
        assert_eq!(output["response"]["envelope"], "flat");
        assert_eq!(output["response"]["admission"], "response_body_shape");
        assert_eq!(
            output["response"]["content_type"],
            "text/html; charset=UTF-8"
        );
        assert_eq!(
            output["segments"],
            json!([{
                "source_order":1,"start_ms":2000,"end_ms":3000,"text":"x","translation":""
            }])
        );
    }

    #[test]
    fn a_lesson_without_a_native_transcript_is_not_a_rejected_session() {
        let body = r#"{"code":10002,"msg":"未查询到语音数据","total":0,"list":[]}"#
            .as_bytes()
            .to_vec();
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let response = crate::net::Response {
            url: "https://classroom.msa.buaa.edu.cn/courseapi".to_string(),
            status: 200,
            headers,
            sha256: digest(&body),
            body,
            fetched_at_unix_ms: 1,
            cache_status: crate::net::CacheStatus::Miss,
            revalidated_at_unix_ms: None,
            revalidation_status: None,
        };
        let output = process_http(&response, "42", "")
            .expect("outer")
            .expect("observed lesson fact");
        assert_eq!(output["result"], "no_native_track");
        assert_eq!(output["upstream"]["code"], 10002);
        assert_eq!(output["upstream"]["total"], 0);
        assert_eq!(output["segments"], json!([]));
        assert_eq!(output["response"]["http_status"], 200);
        validate_http_application(&response.body).unwrap();
    }

    #[test]
    fn an_unrelated_failure_code_still_refuses_the_session() {
        // Only the reply that itself states an empty lesson is admitted as
        // an observed fact. Any other non-zero code stays fail-closed.
        for body in [
            r#"{"code":10002,"msg":"未查询到语音数据","total":5,"list":[]}"#.as_bytes(),
            r#"{"code":10002,"msg":"未查询到语音数据","total":0}"#.as_bytes(),
            r#"{"code":50000,"msg":"未查询到语音数据","total":0,"list":[]}"#.as_bytes(),
            br#"{"code":10002,"msg":"session expired","total":0,"list":[]}"#.as_slice(),
            r#"{"code":10002,"msg":"未查询到语音数据","total":0,"list":[{}]}"#.as_bytes(),
        ] {
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_string(), "application/json".to_string());
            let response = crate::net::Response {
                url: "https://classroom.msa.buaa.edu.cn/courseapi".to_string(),
                status: 200,
                headers,
                sha256: digest(body),
                body: body.to_vec(),
                fetched_at_unix_ms: 1,
                cache_status: crate::net::CacheStatus::Miss,
                revalidated_at_unix_ms: None,
                revalidation_status: None,
            };
            let error = process_http(&response, "42", "")
                .expect_err("a refused session is the outer error");
            assert_eq!(error.code, "auth_latched");
            assert!(validate_http_application(&response.body).is_err());
        }
    }

    #[test]
    fn an_object_shaped_list_is_not_an_empty_lesson() {
        // A lenient raw-value decoder could read an object member as a JSON
        // array. The no-track predicate must only admit a literal empty
        // array, so this stays a refused session.
        let body = r#"{"code":10002,"msg":"未查询到语音数据","total":0,"list":{"$serde_json::private::RawValue":"[]"}}"#.as_bytes();
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let response = crate::net::Response {
            url: "https://classroom.msa.buaa.edu.cn/courseapi".to_string(),
            status: 200,
            headers,
            sha256: digest(body),
            body: body.to_vec(),
            fetched_at_unix_ms: 1,
            cache_status: crate::net::CacheStatus::Miss,
            revalidated_at_unix_ms: None,
            revalidation_status: None,
        };
        let error = process_http(&response, "42", "")
            .expect_err("an object-shaped list is not an empty lesson");
        assert_eq!(error.code, "auth_latched");
    }

    #[test]
    fn native_http_envelopes_reject_arrays_duplicates_and_trailing_documents() {
        for body in [
            r#"[10002,[],0,"未查询到语音数据"]"#.as_bytes(),
            br#"[0,[]]"#.as_slice(),
            r#"{"code":-1,"code":10002,"list":[],"total":0,"msg":"未查询到语音数据"}"#.as_bytes(),
            r#"{"code":10002,"list":[],"total":0,"msg":"未查询到语音数据"}{}"#.as_bytes(),
        ] {
            let response = crate::net::Response {
                url: "https://classroom.msa.buaa.edu.cn/courseapi".to_string(),
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
                sha256: digest(body),
                body: body.to_vec(),
                fetched_at_unix_ms: 1,
                cache_status: crate::net::CacheStatus::Hit,
                revalidated_at_unix_ms: None,
                revalidation_status: None,
            };
            assert_eq!(
                validate_http_application(body).unwrap_err().code,
                "auth_latched"
            );
            assert_eq!(
                process_http(&response, "42", "").unwrap_err().code,
                "auth_latched"
            );
        }
    }

    #[test]
    fn a_caller_supplied_guid_is_not_promoted_to_a_native_declaration() {
        let body = r#"{"code":10002,"msg":"未查询到语音数据","total":0,"list":[]}"#.as_bytes();
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let response = crate::net::Response {
            url: "https://classroom.msa.buaa.edu.cn/courseapi".to_string(),
            status: 200,
            headers,
            sha256: digest(body),
            body: body.to_vec(),
            fetched_at_unix_ms: 1,
            cache_status: crate::net::CacheStatus::Miss,
            revalidated_at_unix_ms: None,
            revalidation_status: None,
        };
        let output = process_http(&response, "42", "caller-supplied-guid")
            .expect("outer")
            .expect("observed lesson fact");
        assert_eq!(
            output["provenance"]["resource_guid_status"],
            "no_native_track_observed"
        );
    }
}
