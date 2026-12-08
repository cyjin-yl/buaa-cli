//! Acquire the selected lesson's native PPT sidebar images and their original timing.

use super::media;
use super::session::{SessionCredentials, http_client};
use crate::governor::{self, Governor};
use crate::net::{
    self, CLASSROOM_ORIGIN, CLASSROOM_PPT_PATH, CacheMode, CacheStatus, ClassroomClient, Error,
};
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::header;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use url::Url;

const DIRECTORY: &str = "native-slides";
const MANIFEST: &str = "native-slides/index.json";
const PER_PAGE: usize = 100;
const MAX_SLIDES: usize = 512;
const MAX_INDEX_BYTES: usize = 2 * 1024 * 1024;
const MAX_IMAGE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_DECK_BYTES: u64 = 512 * 1024 * 1024;
const MAX_IMAGE_WIDTH: u32 = 8192;
const MAX_IMAGE_HEIGHT: u32 = 4320;
const JPEG_LIMITS: libjpeg_turbo_rs::DecodeLimits = libjpeg_turbo_rs::DecodeLimits {
    max_width: MAX_IMAGE_WIDTH as usize,
    max_height: MAX_IMAGE_HEIGHT as usize,
    max_pixels: MAX_IMAGE_WIDTH as u64 * MAX_IMAGE_HEIGHT as u64,
    max_scans: 100,
    max_memory: Some(256 * 1024 * 1024),
};

fn invalid() -> Error {
    Error::new("invalid_input", "Native classroom slide input is invalid.")
}

fn layout() -> Error {
    Error::new(
        "slide_index_layout",
        "The native slide index has unsupported fields.",
    )
}

fn binding() -> Error {
    Error::new(
        "slide_index_binding",
        "The native slide index does not match the selected lesson or page.",
    )
}

fn continuity() -> Error {
    Error::new(
        "slide_index_continuity",
        "The native slide index has inconsistent totals or repeats a row.",
    )
}

fn image_url_error() -> Error {
    Error::new(
        "slide_image_url",
        "The index did not declare an admitted native slide image URL.",
    )
}

fn image_error() -> Error {
    Error::new(
        "slide_image_invalid",
        "The native image response is incomplete or has unsupported framing.",
    )
}

fn storage() -> Error {
    Error::new(
        "slide_storage_error",
        "Cannot publish the private native slide output.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input<'a> {
    authorized: bool,
    #[serde(borrow, deserialize_with = "crate::timetable::deserialize_object")]
    selection: media::Selection<'a>,
    #[serde(borrow, default, deserialize_with = "present")]
    cookie: Option<Cow<'a, str>>,
    #[serde(borrow, default, deserialize_with = "present")]
    session_ref: Option<Cow<'a, str>>,
    #[serde(borrow)]
    private_dir: Cow<'a, str>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

fn object<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, serde_json::Error> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let value = crate::timetable::deserialize_object(&mut decoder)?;
    decoder.end()?;
    Ok(value)
}

/// Only explicitly authorized stdin selects the lesson. No URL or resource GUID is caller input.
pub fn online(input: &str) -> Result<Value, Error> {
    if input.len() > 32 * 1024 {
        return Err(invalid());
    }
    let input: Input<'_> = object(input.as_bytes()).map_err(|_| invalid())?;
    if !input.authorized {
        return Err(Error::new(
            "permission",
            "Explicit authorization is required for classroom slide acquisition.",
        ));
    }
    input.selection.validate()?;
    if input.cookie.is_some() == input.session_ref.is_some()
        || input
            .cookie
            .as_deref()
            .is_some_and(|cookie| !net::valid_session_cookie(cookie))
        || input.session_ref.as_deref().is_some_and(|value| {
            value.len() != 64
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        || input.private_dir.len() > 4096
        || input.private_dir.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let parent = governor::open_directory(Path::new(input.private_dir.as_ref()), false, true)
        .map_err(|_| invalid())?;
    let credentials =
        SessionCredentials::load(input.cookie.as_deref(), input.session_ref.as_deref())?;
    Ok(acquire(&input.selection, &credentials, &parent)?.receipt)
}

fn private_directory(dir: &File) -> Result<(), Error> {
    let meta = dir.metadata().map_err(|_| storage())?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
        return Err(invalid());
    }
    Ok(())
}

fn reserve_directory(parent: &File) -> Result<File, Error> {
    private_directory(parent)?;
    // SAFETY: a fixed component in a pinned, owner-only directory.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), c"native-slides".as_ptr(), 0o700) } != 0 {
        return Err(
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::AlreadyExists {
                Error::new("conflict", "The native-slides destination already exists.")
            } else {
                storage()
            },
        );
    }
    let directory = governor::open_child(parent, DIRECTORY, libc::O_RDONLY | libc::O_DIRECTORY)
        .map_err(|_| storage())?;
    private_directory(&directory)?;
    parent.sync_all().map_err(|_| storage())?;
    Ok(directory)
}

/// A failed network or governor operation can lack a response. Only claim zero network access
/// after a confirmed cache hit (or before any request), and never erase a known remote read.
struct NetworkAccess(Cell<Option<bool>>);

impl NetworkAccess {
    fn track<T>(&self, read: impl FnOnce(&dyn Fn(bool)) -> Result<T, Error>) -> Result<T, Error> {
        let already_remote = self.0.get() == Some(true);
        if !already_remote {
            self.0.set(None);
        }
        read(&|remote| self.0.set(Some(already_remote || remote)))
    }
}

pub(super) struct Acquisition {
    pub(super) receipt: Value,
    pub(super) manifest_sha256: Option<String>,
}

fn credential_echo() -> Error {
    Error::new(
        "sensitive_response_withheld",
        "The native slide source echoes a session credential.",
    )
}

pub(super) fn acquire(
    selection: &media::Selection<'_>,
    credentials: &SessionCredentials<'_>,
    directory: &File,
) -> Result<Acquisition, Error> {
    selection.validate()?;
    let output = reserve_directory(directory)?;
    let access = NetworkAccess(Cell::new(Some(false)));
    let mut slides = Vec::new();
    let result = (|| {
        let guid = access.track(|observed| {
            media::get_lesson(selection, credentials, |response, data| {
                observed(response.cache_status != CacheStatus::Hit);
                let guid = data
                    .get("resource_guid")
                    .and_then(Value::as_str)
                    .filter(|guid| net::classroom_ppt_guid(guid))
                    .ok_or_else(|| {
                        Error::new(
                            "slide_resource_guid_missing_or_invalid",
                            "The selected lesson did not identify a native slide resource.",
                        )
                    })?;
                if credentials.contains_secret_bytes(guid.as_bytes()) {
                    return Err(credential_echo());
                }
                Ok(guid.to_owned())
            })
        })?;
        let mut transport = None;
        collect(
            &mut slides,
            |page, cursor| {
                let url = index_url(selection, &guid, page)?;
                credentials.with_header(&url, |cookie, expires| {
                    let client = ClassroomClient::open(CacheMode::PreferCache, cookie, expires)?;
                    access.track(|observed| {
                        client.get_ppt_index(
                            &url,
                            |batch: &Batch| batch.error.is_none(),
                            |response| {
                                observed(response.cache_status != CacheStatus::Hit);
                                if response.url != url.as_str() || response.status != 200 {
                                    return Err(binding());
                                }
                                if !net::classroom_json_mime(
                                    response.headers.get("content-type").map(String::as_str),
                                ) || response.headers.iter().any(|(name, value)| {
                                    net::challenge_header(name, value.as_bytes())
                                }) {
                                    return Err(Error::new(
                                        "slide_index_response",
                                        "The classroom did not return a native slide index.",
                                    ));
                                }
                                if credentials.source_contains_secret(response, cookie) {
                                    return Err(credential_echo());
                                }
                                let mut batch =
                                    cursor.page(&response.body, selection, &guid, page)?;
                                if let Some(index) = batch.slides.iter().position(|slide| {
                                    let url = slide.url.as_str().as_bytes();
                                    credentials.contains_secret_bytes(url)
                                        || net::carries_secret(url, cookie)
                                }) {
                                    batch.slides.truncate(index);
                                    batch.error = Some(credential_echo());
                                    batch.last = false;
                                }
                                Ok(batch)
                            },
                        )
                    })
                })
            },
            |slide, ordinal, budget| {
                let (client, governor) = match &mut transport {
                    Some(pair) => pair,
                    empty => empty.insert((
                        http_client()?,
                        Governor::open().map_err(|_| {
                            Error::new("unavailable", "Cannot open the shared classroom governor.")
                        })?,
                    )),
                };
                let image = access.track(|observed| {
                    media::read_resource(
                        governor,
                        image_request(client, &slide.url),
                        || observed(true),
                        |response| read_image(slide, budget, response),
                    )
                })?;
                // A failed governor finish cannot leave a published file missing its receipt.
                image.save(&output, slide.elapsed_ms, ordinal)
            },
        )
    })();
    Ok(finish(&output, slides, access.0.get(), result))
}

fn index_url(selection: &media::Selection<'_>, guid: &str, page: usize) -> Result<Url, Error> {
    let mut url = Url::parse(CLASSROOM_ORIGIN).map_err(|_| invalid())?;
    url.set_path(CLASSROOM_PPT_PATH);
    url.query_pairs_mut()
        .append_pair("course_id", &selection.course_id)
        .append_pair("sub_id", &selection.sub_id)
        .append_pair("resource_guid", guid)
        .append_pair("page", &page.to_string())
        .append_pair("per_page", &PER_PAGE.to_string());
    Ok(url)
}

#[derive(Deserialize)]
struct Page<'a> {
    code: i64,
    total: Option<Value>,
    page: Option<Value>,
    per_page: Option<Value>,
    course_id: Option<Value>,
    sub_id: Option<Value>,
    resource_guid: Option<Value>,
    #[serde(borrow)]
    list: Option<Vec<&'a RawValue>>,
}

#[derive(Deserialize)]
struct Row<'a> {
    id: Option<Value>,
    course_id: Option<Value>,
    sub_id: Option<Value>,
    resource_guid: Option<Value>,
    #[serde(borrow)]
    created_sec: &'a RawValue,
    #[serde(borrow)]
    content: Cow<'a, str>,
}

#[derive(Deserialize)]
struct NativeContent<'a> {
    #[serde(borrow)]
    pptimgurl: Cow<'a, str>,
}

fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        let text = value.as_str()?;
        text.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| text.parse().ok())
            .flatten()
    })
}

fn check_lesson(
    selection: &media::Selection<'_>,
    guid: &str,
    course: Option<&Value>,
    lesson: Option<&Value>,
    resource: Option<&Value>,
) -> Result<(), Error> {
    if course.is_some_and(|value| number(value) != selection.course_id.parse().ok())
        || lesson.is_some_and(|value| number(value) != selection.sub_id.parse().ok())
        || resource.is_some_and(|value| value.as_str() != Some(guid))
    {
        return Err(binding());
    }
    Ok(())
}

fn elapsed_ms(value: &RawValue) -> Option<u64> {
    let raw = value.get();
    let text = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw);
    let (seconds, fraction) = text
        .split_once('.')
        .map_or((text, None), |(s, f)| (s, Some(f)));
    if seconds.is_empty() || !seconds.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut ms = seconds.parse::<u64>().ok()?.checked_mul(1000)?;
    if let Some(fraction) = fraction {
        if fraction.is_empty()
            || !fraction.bytes().all(|byte| byte.is_ascii_digit())
            || fraction.bytes().skip(3).any(|byte| byte != b'0')
        {
            return None;
        }
        for (digit, place) in fraction.bytes().zip([100, 10, 1]) {
            ms = ms.checked_add(u64::from(digit - b'0') * place)?;
        }
    }
    Some(ms)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Format {
    Jpeg,
    Png,
}

impl Format {
    fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Jpeg => "jpg",
            Self::Png => "png",
        }
    }
}

struct Slide {
    url: Url,
    suffix: Option<Format>,
    elapsed_ms: u64,
}

fn image_url(text: &str) -> Result<(Url, Option<Format>), Error> {
    if text.len() > 4096
        || text
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
    {
        return Err(image_url_error());
    }
    let url = Url::parse(text).map_err(|_| image_url_error())?;
    if url.as_str() != text
        || url.scheme() != "https"
        || url.host_str() != Some("resource.msa.buaa.edu.cn")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path().contains("//")
        || url.path().ends_with('/')
    {
        return Err(image_url_error());
    }
    // Encoded separators, dot segments, control bytes or a second escape layer can change
    // the resource identity after server-side decoding. Check before using the declaration.
    let mut decoded = Vec::with_capacity(url.path().len());
    for segment in url.path()[1..].split('/') {
        decoded.clear();
        net::percent_decode_into(segment.as_bytes(), false, &mut decoded);
        if decoded.is_empty()
            || decoded == b"."
            || decoded == b".."
            || decoded
                .iter()
                .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b'%'))
        {
            return Err(image_url_error());
        }
    }
    let suffix = if let Some(index) = decoded.iter().rposition(|&byte| byte == b'.') {
        let suffix = &decoded[index + 1..];
        if suffix.eq_ignore_ascii_case(b"jpg") || suffix.eq_ignore_ascii_case(b"jpeg") {
            Some(Format::Jpeg)
        } else if suffix.eq_ignore_ascii_case(b"png") {
            Some(Format::Png)
        } else {
            return Err(image_url_error());
        }
    } else {
        None
    };
    Ok((url, suffix))
}

#[derive(Hash, PartialEq, Eq)]
enum RowKey {
    Native(String),
    Timed(u64, Url),
}

fn declaration(
    raw: &RawValue,
    selection: &media::Selection<'_>,
    guid: &str,
) -> Result<(RowKey, Slide), Error> {
    let row: Row<'_> = object(raw.get().as_bytes()).map_err(|_| layout())?;
    check_lesson(
        selection,
        guid,
        row.course_id.as_ref(),
        row.sub_id.as_ref(),
        row.resource_guid.as_ref(),
    )?;
    let elapsed_ms = elapsed_ms(row.created_sec).ok_or_else(|| {
        Error::new(
            "slide_timestamp_invalid",
            "The native slide does not have an exact nonnegative millisecond timestamp.",
        )
    })?;
    let content: NativeContent<'_> = object(row.content.as_bytes()).map_err(|_| layout())?;
    let (url, suffix) = image_url(&content.pptimgurl)?;
    let key = match row.id {
        Some(id) => {
            let id = if let Some(number) = number(&id) {
                number.to_string()
            } else if let Value::String(text) = id {
                if text.is_empty() || text.len() > 256 || text.chars().any(char::is_control) {
                    return Err(layout());
                }
                text
            } else {
                return Err(layout());
            };
            RowKey::Native(id)
        }
        None => RowKey::Timed(elapsed_ms, url.clone()),
    };
    Ok((
        key,
        Slide {
            url,
            suffix,
            elapsed_ms,
        },
    ))
}

#[derive(Default)]
struct Cursor {
    total: Option<u64>,
    seen: HashSet<RowKey>,
}

struct Batch {
    slides: Vec<Slide>,
    last: bool,
    error: Option<Error>,
}

impl Cursor {
    fn page(
        &mut self,
        bytes: &[u8],
        selection: &media::Selection<'_>,
        guid: &str,
        requested: usize,
    ) -> Result<Batch, Error> {
        if bytes.len() > MAX_INDEX_BYTES {
            return Err(layout());
        }
        let page: Page<'_> = object(bytes).map_err(|_| layout())?;
        if page.code != 0 {
            return Err(Error::new(
                "slide_index_application_rejected",
                "The classroom did not accept the native slide index request.",
            ));
        }
        check_lesson(
            selection,
            guid,
            page.course_id.as_ref(),
            page.sub_id.as_ref(),
            page.resource_guid.as_ref(),
        )?;
        if page
            .page
            .as_ref()
            .is_some_and(|value| number(value) != Some(requested as u64))
            || page
                .per_page
                .as_ref()
                .is_some_and(|value| number(value) != Some(PER_PAGE as u64))
        {
            return Err(binding());
        }
        let total = page.total.as_ref().and_then(number).ok_or_else(layout)?;
        let rows = page.list.ok_or_else(layout)?;
        let count = self.seen.len();
        if self.total.is_some_and(|previous| previous != total)
            || count as u64 + rows.len() as u64 > total
            || rows.len() > PER_PAGE
            || (rows.is_empty() && count as u64 != total)
        {
            return Err(continuity());
        }
        self.total = Some(total);
        let mut slides = Vec::with_capacity(rows.len().min(MAX_SLIDES - count));
        let mut error = None;
        for raw in rows.into_iter().take(MAX_SLIDES - count) {
            let parsed = declaration(raw, selection, guid).and_then(|(key, slide)| {
                if self.seen.insert(key) {
                    Ok(slide)
                } else {
                    Err(continuity())
                }
            });
            match parsed {
                Ok(slide) => slides.push(slide),
                Err(reason) => {
                    error = Some(reason);
                    break;
                }
            }
        }
        let last = self.seen.len() as u64 == total;
        if !last && self.seen.len() == MAX_SLIDES && error.is_none() {
            error = Some(Error::new(
                "slide_count_limit",
                "The native deck exceeds the 512-image limit.",
            ));
        }
        Ok(Batch {
            slides,
            last,
            error,
        })
    }
}

#[derive(Serialize)]
struct Receipt {
    file: String,
    elapsed_ms: u64,
    bytes: u64,
    sha256: String,
    content_type: &'static str,
}

/// A page is acquired only once its predecessors' verified images have been saved. A later
/// interruption therefore retains the earlier files, including a valid prefix of a malformed page.
fn collect(
    receipts: &mut Vec<Receipt>,
    mut page: impl FnMut(usize, &mut Cursor) -> Result<Batch, Error>,
    mut image: impl FnMut(&Slide, usize, u64) -> Result<Receipt, Error>,
) -> Result<(), Error> {
    let mut cursor = Cursor::default();
    let mut remaining = MAX_DECK_BYTES;
    for number in 1..=MAX_SLIDES {
        let batch = page(number, &mut cursor)?;
        for slide in batch.slides {
            if remaining == 0 {
                return Err(image_limit());
            }
            let receipt = image(&slide, receipts.len() + 1, remaining.min(MAX_IMAGE_BYTES))?;
            remaining -= receipt.bytes;
            receipts.push(receipt);
        }
        if let Some(error) = batch.error {
            return Err(error);
        }
        if batch.last {
            return Ok(());
        }
    }
    Err(continuity())
}

fn image_limit() -> Error {
    Error::new(
        "slide_byte_limit",
        "The native image or deck exceeds the permitted byte budget.",
    )
}

fn image_request(client: &Client, url: &Url) -> RequestBuilder {
    client
        .get(url.clone())
        .header(header::ACCEPT, "image/jpeg,image/png")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::REFERER, "https://classroom.msa.buaa.edu.cn/")
}

struct Image {
    body: Vec<u8>,
    format: Format,
    sha256: String,
}

impl Image {
    fn save(self, directory: &File, elapsed_ms: u64, ordinal: usize) -> Result<Receipt, Error> {
        let name = format!("slide-{ordinal:04}.{}", self.format.extension());
        let receipt = Receipt {
            file: format!("{DIRECTORY}/{name}"),
            elapsed_ms,
            bytes: self.body.len() as u64,
            sha256: self.sha256,
            content_type: self.format.mime(),
        };
        let bytes = serde_json::to_vec(&receipt).map_err(|_| storage())?;
        publish(directory, &format!("{name}.receipt.json"), &bytes)?;
        // An interruption may leave an orphan receipt. A final-named image
        // always has a durable receipt to check against its length and digest.
        publish(directory, &name, &self.body)?;
        Ok(receipt)
    }
}

fn read_image(slide: &Slide, budget: u64, response: Response) -> Result<Image, Error> {
    if response.url() != &slide.url
        || response.status().as_u16() != 200
        || response.headers().contains_key(header::CONTENT_RANGE)
        || media::has_transfer_encoding(&response).map_err(|_| image_error())?
        || !media::identity_encoding(&response).map_err(|_| image_error())?
    {
        return Err(image_error());
    }
    let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
    let mime = types
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or_else(image_error)?
        .trim();
    let format = if mime.eq_ignore_ascii_case("image/jpeg") {
        Format::Jpeg
    } else if mime.eq_ignore_ascii_case("image/png") {
        Format::Png
    } else {
        return Err(image_error());
    };
    if types.next().is_some() || slide.suffix.is_some_and(|suffix| suffix != format) {
        return Err(image_error());
    }
    let length = media::content_length(&response).map_err(|_| image_error())?;
    if length == 0 {
        return Err(image_error());
    }
    if length > budget {
        return Err(image_limit());
    }
    let mut body = Vec::with_capacity(length as usize + 1);
    response
        .take(length + 1)
        .read_to_end(&mut body)
        .map_err(|_| image_error())?;
    if body.len() as u64 != length || !valid_image(&body, format) {
        return Err(image_error());
    }
    let sha256 = super::digest(&body);
    Ok(Image {
        body,
        format,
        sha256,
    })
}

fn finish(
    dir: &File,
    mut slides: Vec<Receipt>,
    network: Option<bool>,
    result: Result<(), Error>,
) -> Acquisition {
    // Filenames preserve server row order. The manifest is chronological with equal times stable.
    slides.sort_by_key(|slide| slide.elapsed_ms);
    let (state, reason) = match result {
        Err(error) => ("partial", Some(error.code)),
        Ok(()) if slides.is_empty() => ("no_native_slides", Some("no_native_slides")),
        Ok(()) => ("downloaded", None),
    };
    let mut receipt = json!({"schema_version":1,"type":"recording_slides",
        "result":state,"network_access":network,"manifest":MANIFEST,"slides":slides,"fallback_reason":reason});
    let written = serde_json::to_vec_pretty(&receipt)
        .map_err(|_| storage())
        .and_then(|bytes| {
            publish(dir, "index.json", &bytes)?;
            Ok(super::digest(&bytes))
        });
    let manifest_sha256 = match written {
        Ok(digest) => Some(digest),
        Err(error) => {
            receipt["result"] = json!("partial");
            receipt["manifest"] = Value::Null;
            receipt["fallback_reason"] = json!(error.code);
            None
        }
    };
    Acquisition {
        receipt,
        manifest_sha256,
    }
}

fn publish(dir: &File, name: &str, bytes: &[u8]) -> Result<(), Error> {
    let target = CString::new(name).map_err(|_| storage())?;
    let (temporary, file) = governor::create_temporary(dir).map_err(|_| storage())?;
    let same_file = |name: &str| {
        let Ok(ours) = file.metadata() else {
            return false;
        };
        governor::open_child(dir, name, libc::O_PATH)
            .and_then(|entry| entry.metadata())
            .is_ok_and(|entry| (entry.dev(), entry.ino()) == (ours.dev(), ours.ino()))
    };
    let temporary_name = temporary.to_str().map_err(|_| storage())?;
    let mut renamed = false;
    let result = (|| {
        governor::validate_private_file(&file).map_err(|_| storage())?;
        (&file)
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| storage())?;
        if !same_file(temporary_name) {
            return Err(storage());
        }
        // SAFETY: both single components live in the same pinned directory. A concurrent
        // destination is never replaced, even if it is a symlink or another writer's file.
        if unsafe {
            libc::renameat2(
                dir.as_raw_fd(),
                temporary.as_ptr(),
                dir.as_raw_fd(),
                target.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(storage());
        }
        renamed = true;
        if !same_file(name) {
            return Err(storage());
        }
        dir.sync_all().map_err(|_| storage())
    })();
    if result.is_err() {
        let (entry, path) = if renamed {
            (name, &target)
        } else {
            (temporary_name, &temporary)
        };
        if same_file(entry) {
            // SAFETY: this single component still refers to the file exclusively created above.
            unsafe { libc::unlinkat(dir.as_raw_fd(), path.as_ptr(), 0) };
        }
    }
    result
}

fn dimensions(width: u32, height: u32) -> bool {
    (1..=MAX_IMAGE_WIDTH).contains(&width) && (1..=MAX_IMAGE_HEIGHT).contains(&height)
}

fn valid_image(body: &[u8], format: Format) -> bool {
    match format {
        Format::Jpeg => {
            jpeg_envelope(body).is_some()
                && libjpeg_turbo_rs::Decoder::new_with_limits(body, JPEG_LIMITS)
                    .and_then(|decoder| decoder.decode_image())
                    .is_ok()
        }
        Format::Png => png_envelope(body).is_some(),
    }
}

/// Walk segments through all scans and require the actual EOI at EOF. A marker inside a
/// length-delimited segment, or a stuffed FF in entropy-coded data, is not an image boundary.
fn jpeg_envelope(body: &[u8]) -> Option<()> {
    let mut rest = body.strip_prefix(b"\xff\xd8")?;
    let mut components = 0;
    let mut scanning = false;
    let mut saw_scan = false;
    let mut entropy = false;
    loop {
        if scanning {
            let offset = rest.iter().position(|&byte| byte == 0xff)?;
            entropy |= offset != 0;
            rest = &rest[offset..];
        }
        if rest.first() != Some(&0xff) {
            return None;
        }
        let marker_at = rest.iter().position(|&byte| byte != 0xff)?;
        let marker = rest[marker_at];
        rest = &rest[marker_at + 1..];
        if scanning {
            match marker {
                0x00 => {
                    entropy = true;
                    continue;
                }
                0xd0..=0xd7 => continue,
                _ if !entropy => return None,
                _ => scanning = false,
            }
        }
        match marker {
            0xd9 => return (saw_scan && rest.is_empty()).then_some(()),
            0x01 => continue,
            0xc0..=0xcf | 0xda..=0xfe => {}
            _ => return None,
        }
        let length = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?) as usize;
        let payload = rest.get(2..length)?;
        rest = &rest[length..];
        match marker {
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                // The native JPEG path admits 8-bit sequential and progressive Huffman frames.
                if !matches!(marker, 0xc0..=0xc2) || components != 0 || payload.len() < 6 {
                    return None;
                }
                let height = u16::from_be_bytes([payload[1], payload[2]]);
                let width = u16::from_be_bytes([payload[3], payload[4]]);
                components = usize::from(payload[5]);
                if !dimensions(width.into(), height.into())
                    || payload[0] != 8
                    || !(1..=4).contains(&components)
                    || payload.len() != 6 + 3 * components
                {
                    return None;
                }
            }
            0xda => {
                let channels = usize::from(*payload.first()?);
                if channels == 0 || channels > components || payload.len() != 4 + 2 * channels {
                    return None;
                }
                scanning = true;
                saw_scan = true;
                entropy = false;
            }
            _ => {}
        }
    }
}

// PNG stores the CRC-32 of the chunk type and payload after each chunk.
const PNG_CRC: [u32; 256] = {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 0 {
                value >> 1
            } else {
                (value >> 1) ^ 0xedb8_8320
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
};

fn png_crc(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |value, &byte| {
        (value >> 8) ^ PNG_CRC[((value as u8) ^ byte) as usize]
    })
}

struct PngRaster {
    decoder: Box<miniz_oxide::inflate::stream::InflateState>,
    passes: [(usize, usize); 7],
    pass: usize,
    consumed: usize,
    ended: bool,
}

impl PngRaster {
    fn new(width: usize, height: usize, depth: u8, color: u8, interlace: u8) -> Self {
        let channels = match color {
            2 => 3,
            4 => 2,
            6 => 4,
            _ => 1,
        };
        let row_bytes = |width: usize| 1 + (width * usize::from(depth) * channels).div_ceil(8);
        let mut passes = [(1, 0); 7];
        if interlace == 0 {
            passes[0] = (row_bytes(width), height);
        } else {
            // Adam7 passes: origin x/y and horizontal/vertical strides.
            for (pass, (x, y, dx, dy)) in passes.iter_mut().zip([
                (0, 0, 8, 8),
                (4, 0, 8, 8),
                (0, 4, 4, 8),
                (2, 0, 4, 4),
                (0, 2, 2, 4),
                (1, 0, 2, 2),
                (0, 1, 1, 2),
            ]) {
                if width > x && height > y {
                    *pass = (
                        row_bytes((width - x).div_ceil(dx)),
                        (height - y).div_ceil(dy),
                    );
                }
            }
        }
        Self {
            decoder: miniz_oxide::inflate::stream::InflateState::new_boxed(
                miniz_oxide::DataFormat::Zlib,
            ),
            passes,
            pass: 0,
            consumed: 0,
            ended: false,
        }
    }

    fn accept(&mut self, mut decoded: &[u8]) -> Option<()> {
        while !decoded.is_empty() {
            let &(row_bytes, rows) = self.passes.get(self.pass)?;
            let left = row_bytes * rows - self.consumed;
            if left == 0 {
                self.pass += 1;
                self.consumed = 0;
                continue;
            }
            let length = left.min(decoded.len());
            let first_filter = (row_bytes - self.consumed % row_bytes) % row_bytes;
            if decoded[..length]
                .iter()
                .skip(first_filter)
                .step_by(row_bytes)
                .any(|&byte| byte > 4)
            {
                return None;
            }
            decoded = &decoded[length..];
            self.consumed += length;
        }
        Some(())
    }

    fn feed(&mut self, mut input: &[u8]) -> Option<()> {
        use miniz_oxide::{MZError, MZFlush, MZStatus, inflate::stream::inflate};
        if self.ended || input.is_empty() {
            return input.is_empty().then_some(());
        }
        let mut buffer = [0; 16 * 1024];
        loop {
            let step = inflate(&mut self.decoder, input, &mut buffer, MZFlush::None);
            self.accept(&buffer[..step.bytes_written])?;
            input = &input[step.bytes_consumed..];
            match step.status {
                Ok(MZStatus::StreamEnd) => {
                    self.ended = true;
                    return input.is_empty().then_some(());
                }
                Ok(MZStatus::Ok) | Err(MZError::Buf)
                    if input.is_empty() && step.bytes_written < buffer.len() =>
                {
                    return Some(());
                }
                Ok(MZStatus::Ok) if step.bytes_consumed > 0 || step.bytes_written > 0 => {}
                _ => return None,
            }
        }
    }

    fn complete(&self) -> bool {
        self.ended
            && self.passes[self.pass..]
                .iter()
                .enumerate()
                .all(|(offset, (row_bytes, rows))| {
                    row_bytes * rows == if offset == 0 { self.consumed } else { 0 }
                })
    }
}

fn png_envelope(body: &[u8]) -> Option<()> {
    let mut rest = body.strip_prefix(b"\x89PNG\r\n\x1a\n")?;
    let mut header = None;
    let mut raster = None;
    let mut palette = false;
    let mut saw_data = false;
    let mut data_ended = false;
    loop {
        let size = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let end = 8usize.checked_add(size)?;
        let kind = rest.get(4..8)?;
        let data = rest.get(8..end)?;
        let crc_end = end.checked_add(4)?;
        let crc = u32::from_be_bytes(rest.get(end..crc_end)?.try_into().ok()?);
        let calculated = png_crc(&rest[4..end]);
        if crc != calculated
            || !kind.iter().all(u8::is_ascii_alphabetic)
            || !kind[2].is_ascii_uppercase()
        {
            return None;
        }
        rest = &rest[crc_end..];
        if header.is_none() && kind != b"IHDR" {
            return None;
        }
        data_ended |= saw_data && kind != b"IDAT";
        match kind {
            b"IHDR" => {
                if header.is_some() || data.len() != 13 {
                    return None;
                }
                let width = u32::from_be_bytes(data[..4].try_into().ok()?);
                let height = u32::from_be_bytes(data[4..8].try_into().ok()?);
                let (depth, color) = (data[8], data[9]);
                let valid_depth = match color {
                    0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
                    3 => matches!(depth, 1 | 2 | 4 | 8),
                    2 | 4 | 6 => matches!(depth, 8 | 16),
                    _ => false,
                };
                if !dimensions(width, height)
                    || !valid_depth
                    || data[10] != 0
                    || data[11] != 0
                    || data[12] > 1
                {
                    return None;
                }
                header = Some((depth, color));
                raster = Some(PngRaster::new(
                    width as usize,
                    height as usize,
                    depth,
                    color,
                    data[12],
                ));
            }
            b"PLTE" => {
                let (depth, color) = header?;
                if palette
                    || saw_data
                    || matches!(color, 0 | 4)
                    || !(3..=768).contains(&size)
                    || !size.is_multiple_of(3)
                    || (color == 3 && size / 3 > 1 << depth)
                {
                    return None;
                }
                palette = true;
            }
            b"IDAT" => {
                if data_ended || (header?.1 == 3 && !palette) {
                    return None;
                }
                saw_data = true;
                raster.as_mut()?.feed(data)?;
            }
            b"IEND" => return (size == 0 && rest.is_empty() && raster?.complete()).then_some(()),
            _ if kind[0].is_ascii_uppercase() => return None,
            _ => {}
        }
    }
}

/// Input and receipt contract for `recordings slides --online`.
pub fn schema() -> Value {
    json!({
        "input": {
            "type":"object","additionalProperties":false,
            "required":["authorized","selection","private_dir"],
            "oneOf":[{"required":["cookie"]},{"required":["session_ref"]}],
            "properties":{
                "authorized":{"const":true},
                "selection":{"type":"object","additionalProperties":false,"required":["course_id","sub_id"],
                    "properties":{"course_id":{"type":"string","pattern":"^[0-9]{1,20}$"},
                    "sub_id":{"type":"string","pattern":"^[0-9]{1,20}$"},"tenant_code":{"const":"21"}}},
                "cookie":{"type":"string","minLength":1,"maxLength":16384,"writeOnly":true},
                "session_ref":{"type":"string","pattern":"^[0-9a-f]{64}$","writeOnly":true},
                "private_dir":{"type":"string","pattern":"^/","maxLength":4096,
                    "description":"Existing owner-only 0700 directory. The native-slides child must be absent."}
            }
        },
        "output":{
            "type":"object","additionalProperties":false,
            "required":["schema_version","type","result","network_access","manifest","slides","fallback_reason"],
            "properties":{
                "schema_version":{"const":1},"type":{"const":"recording_slides"},
                "result":{"enum":["downloaded","partial","no_native_slides"]},"network_access":{"type":["boolean","null"]},
                "manifest":{"enum":[MANIFEST,null]},"fallback_reason":{"type":["string","null"]},
                "slides":{"type":"array","maxItems":MAX_SLIDES,"items":{"type":"object","additionalProperties":false,
                    "required":["file","elapsed_ms","bytes","sha256","content_type"],"properties":{
                        "file":{"type":"string","pattern":"^native-slides/slide-[0-9]{4}\\.(jpg|png)$"},
                        "elapsed_ms":{"type":"integer","minimum":0},"bytes":{"type":"integer","minimum":1,"maximum":MAX_IMAGE_BYTES},
                        "sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},"content_type":{"enum":["image/jpeg","image/png"]}
                    }
                }}
            }
        },
        "description":"The selected lesson supplies its resource GUID. The session-scoped PPT index declares original image URLs and elapsed seconds. Resource requests use HTTPS without credentials. The chronological manifest retains equal timestamps in source order and reports incomplete acquisition with a fallback reason. Images are bounded to 8192 by 4320, 8 MiB each and 512 MiB per deck."
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recordings::test_support::Fixture;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::time::Duration;

    const GUID: &str = "0123456789abcdef0123456789abcdef";
    // Complete 2x2 grayscale images made from synthetic pixels.
    const JPEG: &str = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAACAAIBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAAAP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AP//Z";
    const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAAAAABX3VL4AAAADklEQVR42mNsYGBiYAAAApIAhOoU7S4AAAAASUVORK5CYII=";

    fn selection() -> media::Selection<'static> {
        media::Selection {
            course_id: "7".into(),
            sub_id: "42".into(),
            tenant_code: None,
        }
    }

    fn row(name: &str, sec: Value) -> Value {
        let content =
            json!({"pptimgurl": format!("https://resource.msa.buaa.edu.cn/fixture/{name}")});
        json!({"content": content.to_string(), "created_sec": sec})
    }

    fn page(cursor: &mut Cursor, number: usize, value: Value) -> Result<Batch, Error> {
        cursor.page(
            &serde_json::to_vec(&value).unwrap(),
            &selection(),
            GUID,
            number,
        )
    }

    fn error<T>(value: Result<T, Error>) -> &'static str {
        value.err().expect("must return an error").code
    }

    #[test]
    fn explicit_empty_deck_stops_after_its_first_page_and_writes_the_same_manifest() {
        let fixture = Fixture::new();
        let root = fixture.path.parent().unwrap();
        let parent = governor::open_directory(root, false, true).unwrap();
        let output = reserve_directory(&parent).unwrap();
        let mut receipts = Vec::new();
        let result = collect(
            &mut receipts,
            |n, cursor| {
                assert_eq!(n, 1);
                page(cursor, n, json!({"code":0,"total":0,"list":[]}))
            },
            |_, _, _| panic!("empty deck requested an image"),
        );
        let report = finish(&output, receipts, Some(false), result).receipt;
        assert_eq!(
            report,
            json!({"schema_version":1,"type":"recording_slides",
            "result":"no_native_slides","fallback_reason":"no_native_slides",
            "slides":[],"manifest":MANIFEST,"network_access":false})
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&std::fs::read(root.join(MANIFEST)).unwrap()).unwrap(),
            report
        );
        assert_eq!(output.metadata().unwrap().mode() & 0o7777, 0o700);
        assert_eq!(
            std::fs::metadata(root.join(MANIFEST)).unwrap().mode() & 0o7777,
            0o600
        );
    }

    #[test]
    fn incomplete_or_rejected_index_cannot_report_no_native_slides() {
        for (value, expected) in [
            (json!({"code":0,"list":[]}), "slide_index_layout"),
            (json!({"code":0,"total":0}), "slide_index_layout"),
            (json!({"code":0,"total":0,"list":{}}), "slide_index_layout"),
            (
                json!({"code":3,"total":0,"list":[]}),
                "slide_index_application_rejected",
            ),
            (
                json!({"code":0,"total":1,"list":[]}),
                "slide_index_continuity",
            ),
            (
                json!({"code":0,"total":0,"page":2,"list":[]}),
                "slide_index_binding",
            ),
            (
                json!({"code":0,"total":0,"per_page":20,"list":[]}),
                "slide_index_binding",
            ),
            (
                json!({"code":0,"total":0,"course_id":8,"list":[]}),
                "slide_index_binding",
            ),
        ] {
            let mut receipts = Vec::new();
            let result = collect(
                &mut receipts,
                |n, cursor| {
                    assert_eq!(n, 1);
                    page(cursor, n, value.clone())
                },
                |_, _, _| panic!("refused index requested an image"),
            );
            assert_eq!(error(result), expected);
            assert!(receipts.is_empty());
        }
        let mut cursor = Cursor::default();
        assert_eq!(
            error(cursor.page(
                br#"{"code":1,"code":0,"total":0,"list":[]}"#,
                &selection(),
                GUID,
                1
            )),
            "slide_index_layout"
        );
    }

    #[test]
    fn short_pages_preserve_timestamp_ties_and_revisits_and_detect_repeated_rows() {
        let a = row("a.jpg", json!(2));
        let b = row("b.png", json!(2));
        let again = row("a.jpg", json!("2.1250"));
        let mut cursor = Cursor::default();
        let first = page(&mut cursor, 1, json!({"code":0,"total":"3","list":[a,b]})).unwrap();
        assert!(!first.last);
        assert!(first.error.is_none());
        assert_eq!(
            first
                .slides
                .iter()
                .map(|s| s.elapsed_ms)
                .collect::<Vec<_>>(),
            [2000, 2000]
        );
        let last = page(
            &mut cursor,
            2,
            json!({"code":0,"total":3,"page":"2","per_page":100,"list":[again]}),
        )
        .unwrap();
        assert!(last.last && last.error.is_none());
        assert_eq!(last.slides[0].elapsed_ms, 2125);

        let mut cursor = Cursor::default();
        page(&mut cursor, 1, json!({"code":0,"total":4,"list":[a,b]})).unwrap();
        assert_eq!(
            error(page(
                &mut cursor,
                2,
                json!({"code":0,"total":3,"list":[again]})
            )),
            "slide_index_continuity"
        );
        let repeated = page(&mut cursor, 2, json!({"code":0,"total":4,"list":[a,b]})).unwrap();
        assert_eq!(repeated.error.unwrap().code, "slide_index_continuity");
        assert!(repeated.slides.is_empty());

        let mut identified = a.clone();
        identified["id"] = json!(12);
        let mut changed = b.clone();
        changed["id"] = json!("12");
        let mut cursor = Cursor::default();
        let rows = page(
            &mut cursor,
            1,
            json!({"code":0,"total":2,"list":[identified,changed]}),
        )
        .unwrap();
        assert_eq!(rows.slides.len(), 1);
        assert_eq!(rows.error.unwrap().code, "slide_index_continuity");
    }

    #[test]
    fn row_binding_and_count_limit_preserve_the_verified_index_prefix() {
        let mut bad_binding = row("b.jpg", json!(0));
        bad_binding["resource_guid"] = json!("other");
        for (bad, expected) in [
            (bad_binding, "slide_index_binding"),
            (row("b.jpg", json!("1.0001")), "slide_timestamp_invalid"),
            (
                row("b.jpg", json!("18446744073709551615")),
                "slide_timestamp_invalid",
            ),
            (
                json!({"created_sec":1,"content":{"pptimgurl":"x"}}),
                "slide_index_layout",
            ),
            (
                json!({"created_sec":1,"content":"{}"}),
                "slide_index_layout",
            ),
        ] {
            let batch = page(
                &mut Cursor::default(),
                1,
                json!({"code":0,"total":2,"list":[row("a.jpg",json!(0)),bad]}),
            )
            .unwrap();
            assert_eq!(batch.slides.len(), 1);
            assert_eq!(batch.error.unwrap().code, expected);
            assert!(!batch.last);
        }
        let mut cursor = Cursor::default();
        let mut accepted = 0;
        for n in 1..=6 {
            let begin = (n - 1) * PER_PAGE;
            let rows = (begin..(begin + PER_PAGE).min(513))
                .map(|time| row("revisit.jpg", json!(time)))
                .collect::<Vec<_>>();
            let batch = page(&mut cursor, n, json!({"code":0,"total":513,"list":rows})).unwrap();
            accepted += batch.slides.len();
            assert!(!batch.last);
            assert_eq!(
                batch.error.map(|err| err.code),
                (n == 6).then_some("slide_count_limit")
            );
        }
        assert_eq!(accepted, MAX_SLIDES);
    }

    #[test]
    fn image_urls_are_canonical_resource_declarations_only() {
        let base = "https://resource.msa.buaa.edu.cn";
        for (path, suffix) in [
            ("/a.jpg", Some(Format::Jpeg)),
            ("/images/b.JPEG", Some(Format::Jpeg)),
            ("/c.png", Some(Format::Png)),
            ("/image/opaque", None),
        ] {
            let text = format!("{base}{path}");
            let (url, actual) = image_url(&text).unwrap();
            assert_eq!(url.as_str(), text);
            assert_eq!(actual, suffix);
        }
        for text in [
            "http://resource.msa.buaa.edu.cn/a.jpg",
            "https://example.invalid/a.jpg",
            "https://resource.msa.buaa.edu.cn:443/a.jpg",
            "https://user@resource.msa.buaa.edu.cn/a.jpg",
            "https://resource.msa.buaa.edu.cn/a.jpg?x=1",
            "https://resource.msa.buaa.edu.cn/a.jpg#x",
            "https://resource.msa.buaa.edu.cn/a/../b.jpg",
            "https://resource.msa.buaa.edu.cn/a%2Fb.jpg",
            "https://resource.msa.buaa.edu.cn/a%255Cb.jpg",
            "https://resource.msa.buaa.edu.cn/a.mp4",
        ] {
            assert_eq!(error(image_url(text)), "slide_image_url");
        }
    }

    #[test]
    fn envelopes_check_image_dimensions_complete_scans_png_checksums_and_exact_eof() {
        let jpeg = STANDARD.decode(JPEG).unwrap();
        let png = STANDARD.decode(PNG).unwrap();
        assert!(valid_image(&jpeg, Format::Jpeg));
        assert!(valid_image(&png, Format::Png));
        for (body, format) in [(&jpeg, Format::Jpeg), (&png, Format::Png)] {
            assert!(!valid_image(&body[..body.len() - 1], format));
            let mut extra = body.clone();
            extra.push(0);
            assert!(!valid_image(&extra, format));
        }
        assert!(!valid_image(&jpeg, Format::Png));
        assert!(!valid_image(&png, Format::Jpeg));
        assert!(!valid_image(b"\xff\xd8not an image\xff\xd9", Format::Jpeg));
        let frame = jpeg
            .windows(2)
            .position(|pair| pair == b"\xff\xc0")
            .unwrap();
        let mut too_wide = jpeg;
        too_wide[frame + 7..frame + 9].copy_from_slice(&8193u16.to_be_bytes());
        assert!(!valid_image(&too_wide, Format::Jpeg));
        let mut damaged = png;
        let idat = damaged
            .windows(4)
            .position(|bytes| bytes == b"IDAT")
            .unwrap();
        damaged[idat + 4] ^= 1;
        assert!(!valid_image(&damaged, Format::Png));
    }

    #[test]
    fn png_needs_an_exact_decodable_raster_even_with_valid_chunk_checksums() {
        fn chunk(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
            png.extend_from_slice(&(data.len() as u32).to_be_bytes());
            let start = png.len();
            png.extend_from_slice(kind);
            png.extend_from_slice(data);
            png.extend_from_slice(&png_crc(&png[start..]).to_be_bytes());
        }
        fn one_pixel(compressed: &[u8], split: bool) -> Vec<u8> {
            let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
            chunk(&mut png, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
            if split {
                for byte in compressed {
                    chunk(&mut png, b"IDAT", std::slice::from_ref(byte));
                }
            } else {
                chunk(&mut png, b"IDAT", compressed);
            }
            chunk(&mut png, b"IEND", b"");
            png
        }
        let deflate = miniz_oxide::deflate::compress_to_vec_zlib;
        let good = deflate(&[0, 100, 120, 140], 6);
        assert!(valid_image(&one_pixel(&good, true), Format::Png));
        for invalid in [
            vec![0x78],
            good[..good.len() - 1].to_vec(),
            deflate(&[5, 100, 120, 140], 6),
            deflate(&[0, 100, 120, 140, 0], 6),
        ] {
            assert!(!valid_image(&one_pixel(&invalid, false), Format::Png));
        }
    }

    #[test]
    fn jpeg_needs_complete_entropy_even_when_it_ends_with_eoi() {
        let jpeg = STANDARD.decode(JPEG).unwrap();
        let frame = jpeg
            .windows(2)
            .position(|pair| pair == b"\xff\xc0")
            .unwrap();
        let scan = jpeg
            .windows(2)
            .position(|pair| pair == b"\xff\xda")
            .unwrap();
        let scan_length = u16::from_be_bytes([jpeg[scan + 2], jpeg[scan + 3]]) as usize;
        let mut header = jpeg[..scan + 2 + scan_length].to_vec();
        // Five blocks require ten bits from this fixture's Huffman tables.
        header[frame + 7..frame + 9].copy_from_slice(&40_u16.to_be_bytes());
        for (entropy_and_eoi, expected) in [
            (&b"\x00\x3f\xff\xd9"[..], true),
            (&b"\x00\xff\xd9"[..], false),
        ] {
            let mut body = header.clone();
            body.extend_from_slice(entropy_and_eoi);
            let (slide, response) = reply(
                200,
                &format!(
                    "Content-Type: image/jpeg\r\nContent-Length: {}\r\n",
                    body.len()
                ),
                &body,
            );
            assert_eq!(
                read_image(&slide, MAX_IMAGE_BYTES, response).is_ok(),
                expected
            );
        }
    }

    // Only this fixture creates a loopback HTTP client. The production image client is HTTPS-only.
    fn reply(status: u16, headers: &str, body: &[u8]) -> (Slide, Response) {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!(
            "http://{}/fixture.jpg",
            server.local_addr().unwrap()
        ))
        .unwrap();
        let mut wire =
            format!("HTTP/1.1 {status} Fixture\r\nConnection: close\r\n{headers}\r\n").into_bytes();
        wire.extend_from_slice(body);
        let worker = std::thread::spawn(move || {
            let (mut connection, _) = server.accept().unwrap();
            connection
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = String::new();
            let mut reader = BufReader::new(&connection);
            while !request.ends_with("\r\n\r\n") {
                assert!(request.len() < 8192 && reader.read_line(&mut request).unwrap() > 0);
            }
            let request = request.to_ascii_lowercase();
            assert!(request.starts_with("get /fixture.jpg http/1.1\r\n"));
            assert!(request.contains("\r\naccept-encoding: identity\r\n"));
            assert!(request.contains("\r\nreferer: https://classroom.msa.buaa.edu.cn/\r\n"));
            for forbidden in ["cookie", "authorization", "proxy-authorization", "range"] {
                assert!(!request.contains(&format!("\r\n{forbidden}:")));
            }
            connection.write_all(&wire).unwrap();
        });
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let response = image_request(&client, &url).send().unwrap();
        worker.join().unwrap();
        (
            Slide {
                url,
                suffix: Some(Format::Jpeg),
                elapsed_ms: 0,
            },
            response,
        )
    }

    #[test]
    fn full_image_read_rejects_ranges_encoding_framing_mime_disagreement_and_oversize() {
        let jpeg = STANDARD.decode(JPEG).unwrap();
        let length = jpeg.len();
        for (status, content_type, extra, declared, budget, expected) in [
            (
                206,
                "image/jpeg",
                "Content-Range: bytes 0-158/159\r\n",
                length,
                MAX_IMAGE_BYTES,
                "slide_image_invalid",
            ),
            (
                200,
                "image/jpeg",
                "Content-Range: bytes 0-158/159\r\n",
                length,
                MAX_IMAGE_BYTES,
                "slide_image_invalid",
            ),
            (
                200,
                "image/jpeg",
                "Content-Encoding: gzip\r\n",
                length,
                MAX_IMAGE_BYTES,
                "slide_image_invalid",
            ),
            (
                200,
                "image/png",
                "",
                length,
                MAX_IMAGE_BYTES,
                "slide_image_invalid",
            ),
            (
                200,
                "text/html",
                "",
                length,
                MAX_IMAGE_BYTES,
                "slide_image_invalid",
            ),
            (
                200,
                "image/jpeg",
                "",
                length + 1,
                MAX_IMAGE_BYTES,
                "slide_image_invalid",
            ),
            (
                200,
                "image/jpeg",
                "",
                length,
                length as u64 - 1,
                "slide_byte_limit",
            ),
        ] {
            let (slide, response) = reply(
                status,
                &format!("Content-Type: {content_type}\r\nContent-Length: {declared}\r\n{extra}"),
                &jpeg,
            );
            assert_eq!(error(read_image(&slide, budget, response)), expected);
        }
        let (slide, response) = reply(
            200,
            "Content-Type: image/jpeg\r\nTransfer-Encoding: chunked\r\n",
            b"0\r\n\r\n",
        );
        assert_eq!(
            error(read_image(&slide, MAX_IMAGE_BYTES, response)),
            "slide_image_invalid"
        );
    }

    #[test]
    fn interrupted_acquisition_keeps_exact_files_and_stable_timestamp_order_in_receipt() {
        let fixture = Fixture::new();
        let root = fixture.path.parent().unwrap();
        let parent = governor::open_directory(root, false, true).unwrap();
        let directory = reserve_directory(&parent).unwrap();
        let jpeg = STANDARD.decode(JPEG).unwrap();
        let mut receipts = Vec::new();
        let result = collect(
            &mut receipts,
            |n, cursor| {
                assert_eq!(n, 1, "a failed image must stop before the next index page");
                let rows = vec![
                    row("a.jpg", json!(9)),
                    row("b.jpg", json!(1)),
                    row("c.jpg", json!(1)),
                    row("d.jpg", json!(11)),
                ];
                page(cursor, n, json!({"code":0,"total":5,"list":rows}))
            },
            |declared, ordinal, budget| {
                let body = if ordinal == 4 {
                    &jpeg[..jpeg.len() - 2]
                } else {
                    &jpeg
                };
                let (slide, response) = reply(
                    200,
                    &format!(
                        "Content-Type: image/jpeg\r\nContent-Length: {}\r\n",
                        body.len()
                    ),
                    body,
                );
                read_image(&slide, budget, response)?.save(&directory, declared.elapsed_ms, ordinal)
            },
        );
        assert_eq!(result.unwrap_err().code, "slide_image_invalid");
        let acquisition = finish(&directory, receipts, Some(true), result);
        let report = acquisition.receipt;
        assert_eq!(report["result"], "partial");
        assert_eq!(report["fallback_reason"], "slide_image_invalid");
        let saved = report["slides"].as_array().unwrap();
        assert_eq!(saved.len(), 3);
        for (index, (ordinal, elapsed)) in [(2, 1000), (3, 1000), (1, 9000)].into_iter().enumerate()
        {
            let file = format!("native-slides/slide-{ordinal:04}.jpg");
            assert_eq!(
                saved[index],
                json!({"file":file,"elapsed_ms":elapsed,"bytes":jpeg.len(),
                "sha256":super::super::digest(&jpeg),"content_type":"image/jpeg"})
            );
            assert_eq!(std::fs::read(root.join(&file)).unwrap(), jpeg);
            let row_receipt = std::fs::read(root.join(format!("{file}.receipt.json"))).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&row_receipt).unwrap(),
                saved[index]
            );
            assert_eq!(
                std::fs::metadata(root.join(file)).unwrap().mode() & 0o7777,
                0o600
            );
        }
        assert!(!root.join("native-slides/slide-0004.jpg").exists());
        let stored = std::fs::read(root.join(MANIFEST)).unwrap();
        assert_eq!(
            acquisition.manifest_sha256,
            Some(super::super::digest(&stored))
        );
        assert_eq!(serde_json::from_slice::<Value>(&stored).unwrap(), report);
        assert!(!String::from_utf8(stored).unwrap().contains("://"));
    }

    #[test]
    fn preflight_refuses_caller_urls_ambiguous_credentials_and_existing_output() {
        let fixture = Fixture::new();
        let root = fixture.path.parent().unwrap();
        std::fs::write(root.join(DIRECTORY), b"other output").unwrap();
        let request = json!({"authorized":true,"selection":{"course_id":"7","sub_id":"42"},
            "private_dir":root,"cookie":"session=synthetic"});
        assert_eq!(error(online(&request.to_string())), "conflict");
        for (field, value) in [
            ("session_ref", json!("a".repeat(64))),
            ("session_ref", Value::Null),
            ("url", json!("https://example.invalid")),
            ("selection", json!(["7", "42"])),
            ("private_dir", json!("relative")),
        ] {
            let mut bad = request.clone();
            bad[field] = value;
            assert_eq!(error(online(&bad.to_string())), "invalid_input");
        }
        assert_eq!(
            error(online(
                r#"[true,{"course_id":"7","sub_id":"42"},"session=synthetic",null,"/tmp"]"#
            )),
            "invalid_input"
        );
        assert_eq!(
            std::fs::read(root.join(DIRECTORY)).unwrap(),
            b"other output"
        );
    }
}
