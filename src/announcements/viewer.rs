//! Recognizes only complete, supported top-level viewer declarations.
//! No execution, expression evaluation or interpretation of inactive text.
use super::{MAX_HREF, MAX_TEXT, failed_contract, inert_element, retrieval, unavailable};
use crate::html::{MAX_SCRIPT_BYTES, MAX_SCRIPT_DEPTH, script_quoted_end, script_trivia};
use crate::net::{Error, Response};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use scraper::{ElementRef, Selector};
use serde_json::{Value, json};
use url::Url;

const MAX_CALLS: usize = 32;

fn identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}

fn argument(script: &str, offset: &mut usize, first: bool) -> Result<Option<String>, Error> {
    script_trivia(script.as_bytes(), offset).ok_or_else(unavailable)?;
    if !first && script[*offset..].starts_with("vsb_pdf_image_data") {
        let end = *offset + "vsb_pdf_image_data".len();
        if script
            .as_bytes()
            .get(end)
            .is_some_and(|byte| identifier_byte(*byte))
        {
            return Err(unavailable());
        }
        *offset = end;
        return Ok(None);
    }
    // The observed contract uses JSON string literals, not single-quoted,
    // interpolated, concatenated or executable argument expressions.
    if script.as_bytes().get(*offset) != Some(&b'"') {
        return Err(unavailable());
    }
    let mut stream = serde_json::Deserializer::from_str(&script[*offset..]).into_iter::<String>();
    let value = stream
        .next()
        .ok_or_else(unavailable)?
        .map_err(|_| unavailable())?;
    *offset += stream.byte_offset();
    Ok(Some(value))
}

fn call(script: &str, offset: &mut usize) -> Result<String, Error> {
    script_trivia(script.as_bytes(), offset).ok_or_else(unavailable)?;
    if script.as_bytes().get(*offset) != Some(&b'(') {
        return Err(unavailable());
    }
    *offset += 1;
    let path = argument(script, offset, true)?.ok_or_else(unavailable)?;
    let mut count = 1;
    loop {
        script_trivia(script.as_bytes(), offset).ok_or_else(unavailable)?;
        match script.as_bytes().get(*offset) {
            Some(b')') => {
                *offset += 1;
                break;
            }
            Some(b',') if count < 8 => {
                *offset += 1;
                argument(script, offset, false)?;
                count += 1;
            }
            _ => return Err(unavailable()),
        }
    }
    script_trivia(script.as_bytes(), offset).ok_or_else(unavailable)?;
    match script.as_bytes().get(*offset) {
        Some(b';') => *offset += 1,
        None => {}
        _ => return Err(unavailable()),
    }
    Ok(path)
}

pub(crate) fn declarations(script: &str) -> Result<Vec<String>, Error> {
    if !script.contains("showVsbpdfIframe") {
        return Ok(Vec::new());
    }
    if script.len() > MAX_SCRIPT_BYTES {
        return Err(unavailable());
    }
    let bytes = script.as_bytes();
    let mut offset = 0;
    let mut stack = Vec::new();
    let mut statement_start = true;
    let mut paths = Vec::new();
    loop {
        script_trivia(bytes, &mut offset).ok_or_else(unavailable)?;
        let Some(byte) = bytes.get(offset).copied() else {
            break;
        };
        match byte {
            b'"' | b'\'' | b'`' => {
                script_quoted_end(bytes, &mut offset).ok_or_else(unavailable)?;
                statement_start = false;
            }
            b'(' | b'[' | b'{' => {
                if stack.len() == MAX_SCRIPT_DEPTH {
                    return Err(unavailable());
                }
                stack.push(byte);
                offset += 1;
                statement_start = false;
            }
            b')' | b']' | b'}' => {
                let expected = match byte {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.pop() != Some(expected) {
                    return Err(unavailable());
                }
                offset += 1;
                statement_start = false;
            }
            b';' => {
                offset += 1;
                statement_start = stack.is_empty();
            }
            b'/' => return Err(unavailable()), // unsupported regex/division syntax
            _ if byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$') => {
                let start = offset;
                while bytes.get(offset).is_some_and(|byte| identifier_byte(*byte)) {
                    offset += 1;
                }
                if &script[start..offset] == "showVsbpdfIframe" {
                    if !stack.is_empty() || !statement_start || paths.len() == MAX_CALLS {
                        return Err(unavailable());
                    }
                    paths.push(call(script, &mut offset)?);
                    statement_start = true;
                } else {
                    statement_start = false;
                }
            }
            _ => {
                offset += 1;
                statement_start = false;
            }
        }
    }
    if !stack.is_empty() {
        return Err(unavailable());
    }
    Ok(paths)
}

pub(crate) fn validate_pdf(response: &Response) -> Result<DocumentValidation, Error> {
    validate_document_mime(response.headers.get("content-type").map(String::as_str))?;
    validate_document_body(&response.body)?;
    Ok(DocumentValidation {
        kind: DocumentKind::Pdf,
        byte_shape: json!({"pdf_header":true,"pdf_eof_marker":true}),
    })
}

/// Reviewed document byte-shape families. A kind names only the container
/// framing a declared attachment is admitted under; it never claims content
/// correctness, parsed text, preview equivalence or publisher authenticity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DocumentKind {
    Pdf,
    Docx,
    Xlsx,
    Pptx,
    Zip,
    Txt,
    Doc,
    Xls,
    Ppt,
    Ofd,
}

impl DocumentKind {
    /// Map a source-declared file name (or URL path) to a reviewed kind.
    /// Unknown and unvalidated container names stay `None`; the caller refuses
    /// them instead of guessing a byte shape.
    pub(crate) fn from_declared_name(name: &str) -> Option<Self> {
        let name = name
            .split(['?', '#'])
            .next()
            .unwrap_or(name)
            .trim()
            .to_ascii_lowercase();
        let kind = if name.ends_with(".pdf") {
            Self::Pdf
        } else if name.ends_with(".docx") {
            Self::Docx
        } else if name.ends_with(".xlsx") {
            Self::Xlsx
        } else if name.ends_with(".pptx") {
            Self::Pptx
        } else if name.ends_with(".zip") {
            Self::Zip
        } else if name.ends_with(".txt") {
            Self::Txt
        } else if name.ends_with(".doc") {
            Self::Doc
        } else if name.ends_with(".xls") {
            Self::Xls
        } else if name.ends_with(".ppt") {
            Self::Ppt
        } else if name.ends_with(".ofd") {
            Self::Ofd
        } else {
            return None;
        };
        Some(kind)
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Zip => "zip",
            Self::Txt => "txt",
            Self::Doc => "doc",
            Self::Xls => "xls",
            Self::Ppt => "ppt",
            Self::Ofd => "ofd",
        }
    }

    pub(crate) fn media_type(self) -> &'static str {
        match self {
            Self::Pdf => "application/pdf",
            Self::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
            Self::Zip => "application/zip",
            Self::Txt => "text/plain",
            Self::Doc => "application/msword",
            Self::Xls => "application/vnd.ms-excel",
            Self::Ppt => "application/vnd.ms-powerpoint",
            Self::Ofd => "application/ofd",
        }
    }
}

/// Byte-shape evidence admitted for one declared document response.
#[derive(Debug)]
pub(crate) struct DocumentValidation {
    pub kind: DocumentKind,
    pub byte_shape: Value,
}

/// MIME admission for a declared non-PDF document. Missing and generic
/// `application/octet-stream` headers remain admissible, mirroring the PDF
/// contract; a contradictory or malformed media type refuses the read.
fn declared_media(
    response: &Response,
    allowed: &[&str],
    invariant: &'static str,
) -> Result<(), Error> {
    let media_ok = response.headers.get("content-type").is_none_or(|value| {
        let media = value.split(';').next().unwrap_or_default().trim();
        media.eq_ignore_ascii_case("application/octet-stream")
            || allowed
                .iter()
                .any(|allowed| media.eq_ignore_ascii_case(allowed))
    });
    if !media_ok {
        return Err(failed_contract(invariant, file!(), line!()));
    }
    Ok(())
}

/// ZIP local header at offset zero plus an end-of-central-directory record in
/// the reviewed tail window (comment length <= 65535). Container framing only.
fn validate_zip_body(body: &[u8]) -> Result<(), Error> {
    let central_directory = body
        .get(body.len().saturating_sub(65_557)..)
        .is_some_and(|tail| tail.windows(4).any(|window| window == b"PK\x05\x06"));
    if body.len() < 26 || !body.starts_with(b"PK\x03\x04") || !central_directory {
        return Err(failed_contract(
            "declared document lacks reviewed ZIP local-header/central-directory framing",
            file!(),
            line!(),
        ));
    }
    Ok(())
}

/// ZIP-family admission for one declared `docx`/`xlsx`/`pptx`/`zip`/`ofd`
/// response. Reports only container framing, never parsed content.
pub(crate) fn validate_zip_document(
    kind: DocumentKind,
    response: &Response,
) -> Result<DocumentValidation, Error> {
    let media: &[&str] = match kind {
        DocumentKind::Docx => &[
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/zip",
            "application/x-zip-compressed",
        ],
        DocumentKind::Xlsx => &[
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "application/zip",
            "application/x-zip-compressed",
        ],
        DocumentKind::Pptx => &[
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "application/zip",
            "application/x-zip-compressed",
        ],
        DocumentKind::Zip => &["application/zip", "application/x-zip-compressed"],
        DocumentKind::Ofd => &["application/ofd"],
        _ => return Err(unavailable()),
    };
    declared_media(
        response,
        media,
        "declared ZIP-family document lacks reviewed MIME",
    )?;
    validate_zip_body(&response.body)?;
    Ok(DocumentValidation {
        kind,
        byte_shape: json!({
            "zip_local_header":true,
            "zip_central_directory_end":true,
        }),
    })
}

/// Declared `.ofd` admission. OFD is a ZIP-shaped container; this checks only
/// that shape and the declared `application/ofd` media family, never the
/// standard's XML entries.
pub(crate) fn validate_ofd_document(response: &Response) -> Result<DocumentValidation, Error> {
    validate_zip_document(DocumentKind::Ofd, response)
}

/// Declared `.txt` admission: valid UTF-8 without NUL bytes, optional BOM.
pub(crate) fn validate_text_document(response: &Response) -> Result<DocumentValidation, Error> {
    declared_media(
        response,
        &["text/plain"],
        "declared text document lacks reviewed plain-text MIME",
    )?;
    let text = std::str::from_utf8(&response.body).map_err(|_| {
        failed_contract(
            "declared text document is not valid UTF-8",
            file!(),
            line!(),
        )
    })?;
    if response.body.contains(&0) {
        return Err(failed_contract(
            "declared text document contains NUL bytes",
            file!(),
            line!(),
        ));
    }
    Ok(DocumentValidation {
        kind: DocumentKind::Txt,
        byte_shape: json!({
            "utf8_valid":true,
            "nul_bytes":false,
            "bom":text.starts_with('\u{feff}'),
        }),
    })
}

/// Compound-file (OLE2) admission for one declared `.doc`/`.xls`/`.ppt`
/// response: the 8-byte header magic, a 512-byte minimum header and a major
/// version of 3 or 4. Never directory/stream content.
pub(crate) fn validate_cfb_document(
    kind: DocumentKind,
    response: &Response,
) -> Result<DocumentValidation, Error> {
    let media: &[&str] = match kind {
        DocumentKind::Doc => &["application/msword"],
        DocumentKind::Xls => &["application/vnd.ms-excel"],
        DocumentKind::Ppt => &["application/vnd.ms-powerpoint"],
        _ => return Err(unavailable()),
    };
    declared_media(
        response,
        media,
        "declared compound-file document lacks reviewed MIME",
    )?;
    const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    let header_ok = response.body.len() >= 512
        && response.body.starts_with(&MAGIC)
        && response.body.get(27).copied() == Some(0)
        && matches!(response.body.get(26).copied(), Some(3 | 4))
        && response.body.get(28..30) == Some([0xFE, 0xFF].as_slice());
    if !header_ok {
        return Err(failed_contract(
            "declared document lacks reviewed compound-file header framing",
            file!(),
            line!(),
        ));
    }
    Ok(DocumentValidation {
        kind,
        byte_shape: json!({
            "cfb_header_magic":true,
            "cfb_header_bytes":512,
            "cfb_major_version":response.body[26],
        }),
    })
}

/// Dispatch one declared document kind to its reviewed byte-shape validator.
pub(crate) fn validate_declared_document(
    kind: DocumentKind,
    response: &Response,
) -> Result<DocumentValidation, Error> {
    match kind {
        DocumentKind::Pdf => validate_pdf(response),
        DocumentKind::Docx | DocumentKind::Xlsx | DocumentKind::Pptx | DocumentKind::Zip => {
            validate_zip_document(kind, response)
        }
        DocumentKind::Ofd => validate_ofd_document(response),
        DocumentKind::Txt => validate_text_document(response),
        DocumentKind::Doc | DocumentKind::Xls | DocumentKind::Ppt => {
            validate_cfb_document(kind, response)
        }
    }
}

/// Resolve one retained source-declared hint to its exact document target.
/// Only a link the article itself declared is admitted: same reviewed host,
/// HTTPS, no credentials/port/fragment, a reviewed document extension or the
/// CMS `/system/_content/download.jsp` download link. A hint that does not
/// resolve to such a link refuses; no path is inferred or rewritten.
pub(crate) fn declared_hint_target(
    hint: &Value,
    article: &Url,
) -> Result<(Url, DocumentKind), Error> {
    let href = hint
        .get("href")
        .and_then(Value::as_str)
        .filter(|href| !href.is_empty())
        .ok_or_else(|| {
            failed_contract(
                "declared attachment hint lacks a literal href",
                file!(),
                line!(),
            )
        })?;
    let text = hint.get("text").and_then(Value::as_str).unwrap_or_default();
    if href.len() > MAX_HREF
        || text.len() > MAX_TEXT
        || href.chars().any(char::is_control)
        || href.contains(['\\', '%'])
    {
        return Err(unavailable());
    }
    let url = article.join(href).map_err(|_| {
        failed_contract(
            "declared attachment hint is not a resolvable link",
            file!(),
            line!(),
        )
    })?;
    let same_origin = url.scheme() == "https"
        && url.host_str() == article.host_str()
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none();
    if !same_origin {
        return Err(failed_contract(
            "declared attachment hint must resolve to an https link on the article host",
            file!(),
            line!(),
        ));
    }
    let download = url.path() == "/system/_content/download.jsp" && url.query().is_some();
    if !download && url.query().is_some() {
        return Err(failed_contract(
            "declared attachment hint must not add an undeclared query",
            file!(),
            line!(),
        ));
    }
    if !download && !super::is_document_href(url.path()) {
        return Err(failed_contract(
            "declared attachment hint does not resolve to a reviewed document link",
            file!(),
            line!(),
        ));
    }
    let href_kind = DocumentKind::from_declared_name(url.path());
    let text_kind = DocumentKind::from_declared_name(text);
    let kind = match (href_kind, text_kind) {
        (Some(left), Some(right)) if left != right => {
            return Err(failed_contract(
                "declared attachment hint declares conflicting document kinds",
                file!(),
                line!(),
            ));
        }
        (Some(kind), _) => kind,
        (None, Some(kind)) if download => kind,
        _ => {
            return Err(Error::new(
                "unsupported",
                "declared attachment kind has no reviewed byte-shape validator",
            ));
        }
    };
    Ok((url, kind))
}

/// Shared receipt fields for one retrieved source-declared document. Callers
/// add the college-specific article/listing attribution around this block.
pub(crate) fn document_receipt(validation: &DocumentValidation, response: &Response) -> Value {
    json!({
        "document":{
            "media_type":validation.kind.media_type(),
            "kind":validation.kind.as_str(),
            "byte_length":response.body.len(),
            "sha256":response.sha256,
            "content_base64":STANDARD.encode(&response.body),
            "byte_shape":validation.byte_shape.clone(),
        },
        "retrieval":retrieval(response),
        "verification":{
            "hash_scope":"retrieved_document_bytes",
            "byte_shape_checked":true,
            "pdf_framing_checked":validation.kind == DocumentKind::Pdf,
            "external_published_checksum_verified":false,
            "publisher_signature_verified":false,
            "document_safety_scan_performed":false,
            "content_correctness_verified":false,
        },
        "completeness":{
            "scope":"single_source_declared_document",
            "other_attachments_fetched":false,
            "preview_images_fetched":false,
            "text_extracted":false,
            "ocr_performed":false,
        },
    })
}

/// Fresh-response body framing for reviewed original-PDF reads. Runs at the
/// transport admission arm (before immutable-cache equality) so bytes that
/// are not actually PDFs can never be persisted under a `__local` PDF path,
/// regardless of which command fetched them; consumers still re-validate
/// MIME and framing on every read.
pub(crate) fn validate_document_body(body: &[u8]) -> Result<(), Error> {
    let tail = &body[body.len().saturating_sub(1024)..];
    if !body.starts_with(b"%PDF-") || !tail.windows(5).any(|window| window == b"%%EOF") {
        return Err(failed_contract(
            "source document lacks reviewed PDF framing; bytes are not cached as a PDF",
            file!(),
            line!(),
        ));
    }
    Ok(())
}

/// Fresh-response MIME admission for reviewed original-PDF reads. Runs before
/// immutable-cache equality so a wrong MIME cannot hide behind identical
/// retained bytes; consumers still re-validate MIME and framing on every read.
pub(crate) fn validate_document_mime(content_type: Option<&str>) -> Result<(), Error> {
    let mime_ok = content_type.is_none_or(|value| {
        let media = value.split(';').next().unwrap_or_default().trim();
        media.eq_ignore_ascii_case("application/pdf")
            || media.eq_ignore_ascii_case("application/octet-stream")
    });
    if !mime_ok {
        return Err(failed_contract(
            "source document lacks reviewed PDF MIME",
            file!(),
            line!(),
        ));
    }
    Ok(())
}

/// Derived preview-image paths declared by a `vsb_pdf_image_data` array inside
/// the reviewed `div.v_news_content script` body of `scope`. Inert ancestors
/// (template/noscript/svg-style/script/style payloads) are excluded. The JSON
/// array is never evaluated; declaration order and bounds are preserved.
pub(crate) fn preview_paths(scope: ElementRef<'_>) -> Result<(bool, Vec<String>), Error> {
    let selector = Selector::parse("div.v_news_content script").map_err(|_| unavailable())?;
    for node in scope.select(&selector).filter(|node| !inert_element(*node)) {
        // Inspect a bounded JSON string array declared by this observed CMS;
        // never evaluate the script or treat its contents as article prose.
        for text in node.text() {
            let Some(marker) = text.find("vsb_pdf_image_data") else {
                continue;
            };
            let Some(tail) = text[marker..]
                .split_once('=')
                .map(|(_, tail)| tail.trim_start())
            else {
                continue;
            };
            if !tail.starts_with('[') {
                continue;
            }
            let Some(end) = tail.find(']') else {
                continue;
            };
            if end + 1 > 64 * 1024 {
                return Err(unavailable());
            }
            let paths: Vec<String> =
                serde_json::from_str(&tail[..=end]).map_err(|_| unavailable())?;
            if paths.len() > 128
                || paths.iter().any(|path| {
                    path.len() > MAX_HREF
                        || !path.starts_with("/__local/")
                        || path.chars().any(char::is_control)
                })
            {
                return Err(unavailable());
            }
            return Ok((true, paths));
        }
    }
    Ok((false, Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::CacheStatus;
    use serde_json::json;

    fn response(body: &[u8], content_type: Option<&str>) -> Response {
        Response {
            url: "https://scse.buaa.edu.cn/__local/C/C7/70/AAAAAAAAAAAAAAAAAAAAAAAAAAA_BBBBBBBB_123.pdf".into(),
            status: 200,
            headers: content_type
                .map(|value| ("content-type".into(), value.into()))
                .into_iter()
                .collect(),
            body: body.to_vec(),
            sha256: "a".repeat(64),
            fetched_at_unix_ms: 0,
            cache_status: CacheStatus::Hit,
            revalidated_at_unix_ms: None,
            revalidation_status: None,
        }
    }

    #[test]
    fn declarations_keep_original_path_distinct_from_derived_images_and_inert_text() {
        let script = r#"var vsb_pdf_image_data=["/__local/preview.jpg"];showVsbpdfIframe("/__local/original.pdf","100%",vsb_pdf_image_data);"#;
        assert_eq!(
            declarations(script).unwrap(),
            vec!["/__local/original.pdf".to_owned()]
        );
        let inert = r#"var inert = 'showVsbpdfIframe("/__local/hidden.pdf");';"#;
        assert!(declarations(inert).unwrap().is_empty());
        assert!(declarations("showVsbpdfIframe(vsb_pdf_image_data);").is_err());
    }

    #[test]
    fn declarations_keep_existing_byte_depth_and_call_limits() {
        let call = r#"showVsbpdfIframe("/__local/original.pdf");"#;
        assert_eq!(
            declarations(&call.repeat(MAX_CALLS)).unwrap().len(),
            MAX_CALLS
        );
        assert!(declarations(&call.repeat(MAX_CALLS + 1)).is_err());
        let bounded = format!("{}{call}", " ".repeat(MAX_SCRIPT_BYTES - call.len()));
        assert_eq!(declarations(&bounded).unwrap().len(), 1);
        assert!(declarations(&format!(" {bounded}")).is_err());
        let bounded = format!(
            "{}0{};{call}",
            "(".repeat(MAX_SCRIPT_DEPTH),
            ")".repeat(MAX_SCRIPT_DEPTH)
        );
        assert_eq!(declarations(&bounded).unwrap().len(), 1);
        let excessive = format!(
            "{}0{};{call}",
            "(".repeat(MAX_SCRIPT_DEPTH + 1),
            ")".repeat(MAX_SCRIPT_DEPTH + 1)
        );
        assert!(declarations(&excessive).is_err());
    }

    #[test]
    fn pdf_validation_keeps_existing_mime_and_framing_requirements() {
        let pdf = b"%PDF-1.7\n%%EOF\n";
        for media in [
            None,
            Some("application/pdf"),
            Some("Application/PDF; fixture=synthetic"),
            Some("application/octet-stream"),
        ] {
            assert!(validate_pdf(&response(pdf, media)).is_ok());
        }
        for media in ["text/html", "image/png", ""] {
            assert_eq!(
                validate_pdf(&response(pdf, Some(media))).unwrap_err().code,
                "unavailable"
            );
        }
        for body in [
            "<html>Not a document</html>",
            "%PDF-1.7\ntruncated",
            "%%EOF",
        ] {
            assert_eq!(
                validate_pdf(&response(body.as_bytes(), Some("application/pdf")))
                    .unwrap_err()
                    .code,
                "unavailable"
            );
        }
        let stale_eof = format!("%PDF-1.7\n%%EOF{}", "x".repeat(1024));
        assert_eq!(
            validate_pdf(&response(stale_eof.as_bytes(), None))
                .unwrap_err()
                .code,
            "unavailable"
        );
    }

    fn zip_body() -> Vec<u8> {
        let mut body = b"PK\x03\x04".to_vec();
        body.extend_from_slice(&[0u8; 22]);
        body.extend_from_slice(b"PK\x05\x06");
        body.extend_from_slice(&[0u8; 18]);
        body
    }

    fn cfb_body() -> Vec<u8> {
        let mut body = vec![0u8; 512];
        body[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
        // MS-CFB header: minor version at 24, major version at 26, and the
        // 0xFFFE byte-order mark at 28. A fixture that writes the version at
        // 28 would encode the same offset mistake the validator had.
        body[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
        body[26..28].copy_from_slice(&3u16.to_le_bytes());
        body[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        body
    }

    #[test]
    fn declared_document_kinds_map_only_reviewed_container_names() {
        for (name, kind) in [
            ("/__local/a.pdf", DocumentKind::Pdf),
            ("附件1：notice.DOCX", DocumentKind::Docx),
            ("sheet.xlsx?download=1", DocumentKind::Xlsx),
            ("slides.pptx", DocumentKind::Pptx),
            ("bundle.zip", DocumentKind::Zip),
            ("notes.txt", DocumentKind::Txt),
            ("old.doc", DocumentKind::Doc),
            ("old.xls", DocumentKind::Xls),
            ("old.ppt", DocumentKind::Ppt),
            ("standard.ofd", DocumentKind::Ofd),
        ] {
            assert_eq!(DocumentKind::from_declared_name(name), Some(kind), "{name}");
        }
        for name in ["notice.rar", "notice.wps", "page.htm", ""] {
            assert_eq!(DocumentKind::from_declared_name(name), None, "{name}");
        }
    }

    #[test]
    fn non_pdf_document_validators_accept_synthetic_shapes_and_reject_garbage() {
        let zip = zip_body();
        let cfb = cfb_body();
        for (kind, media) in [
            (
                DocumentKind::Docx,
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ),
            (
                DocumentKind::Xlsx,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
            (
                DocumentKind::Pptx,
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            ),
            (DocumentKind::Zip, "application/zip"),
        ] {
            let admitted = validate_zip_document(kind, &response(&zip, Some(media))).unwrap();
            assert_eq!(admitted.kind, kind);
            assert_eq!(admitted.byte_shape["zip_local_header"], true);
            assert_eq!(admitted.byte_shape["zip_central_directory_end"], true);
            assert_eq!(
                validate_zip_document(kind, &response(&zip, None))
                    .unwrap()
                    .kind,
                kind
            );
            assert_eq!(
                validate_zip_document(kind, &response(&zip, Some("application/octet-stream")))
                    .unwrap()
                    .kind,
                kind
            );
            for garbage in [
                &b"<html>login</html>"[..],
                &b"PK\x03\x04truncated"[..],
                &b"PK\x03\x04"[..],
                &b"not a container"[..],
            ] {
                assert_eq!(
                    validate_zip_document(kind, &response(garbage, None))
                        .unwrap_err()
                        .code,
                    "unavailable",
                    "{kind:?} garbage {garbage:?}"
                );
            }
            assert!(validate_zip_document(kind, &response(&zip, Some("text/html"))).is_err());
        }
        let ofd = validate_ofd_document(&response(&zip, Some("application/ofd"))).unwrap();
        assert_eq!(ofd.kind, DocumentKind::Ofd);
        assert_eq!(ofd.byte_shape["zip_local_header"], true);
        assert!(
            validate_ofd_document(&response(b"not a container", Some("application/ofd"))).is_err()
        );
        assert!(validate_ofd_document(&response(&zip, Some("application/zip"))).is_err());

        for (kind, media) in [
            (DocumentKind::Doc, "application/msword"),
            (DocumentKind::Xls, "application/vnd.ms-excel"),
            (DocumentKind::Ppt, "application/vnd.ms-powerpoint"),
        ] {
            let admitted = validate_cfb_document(kind, &response(&cfb, Some(media))).unwrap();
            assert_eq!(admitted.kind, kind);
            assert_eq!(admitted.byte_shape["cfb_major_version"], 3);
            assert_eq!(
                validate_cfb_document(kind, &response(&cfb, None))
                    .unwrap()
                    .kind,
                kind
            );
            assert_eq!(
                validate_cfb_document(kind, &response(&cfb[..256], Some(media)))
                    .unwrap_err()
                    .code,
                "unavailable"
            );
            assert_eq!(
                validate_cfb_document(kind, &response(&zip, Some(media)))
                    .unwrap_err()
                    .code,
                "unavailable"
            );
            assert!(validate_cfb_document(kind, &response(&cfb, Some("text/html"))).is_err());
        }

        let text = validate_text_document(&response(
            "source text\n".as_bytes(),
            Some("text/plain; charset=utf-8"),
        ))
        .unwrap();
        assert_eq!(text.kind, DocumentKind::Txt);
        assert_eq!(text.byte_shape["utf8_valid"], true);
        assert_eq!(
            validate_text_document(&response(&[0xff, 0xfe], Some("text/plain")))
                .unwrap_err()
                .code,
            "unavailable"
        );
        assert_eq!(
            validate_text_document(&response(b"a\0b", Some("text/plain")))
                .unwrap_err()
                .code,
            "unavailable"
        );
    }

    #[test]
    fn declared_document_dispatch_matches_each_reviewed_family() {
        let zip = zip_body();
        let cfb = cfb_body();
        for (kind, body) in [
            (DocumentKind::Pdf, &b"%PDF-1.7\n%%EOF\n"[..]),
            (DocumentKind::Docx, zip.as_slice()),
            (DocumentKind::Xlsx, zip.as_slice()),
            (DocumentKind::Pptx, zip.as_slice()),
            (DocumentKind::Zip, zip.as_slice()),
            (DocumentKind::Ofd, zip.as_slice()),
            (DocumentKind::Txt, &b"source text\n"[..]),
            (DocumentKind::Doc, cfb.as_slice()),
            (DocumentKind::Xls, cfb.as_slice()),
            (DocumentKind::Ppt, cfb.as_slice()),
        ] {
            let admitted = validate_declared_document(kind, &response(body, None)).unwrap();
            assert_eq!(admitted.kind, kind);
        }
    }

    #[test]
    fn compound_file_header_reads_the_major_version_and_byte_order_offsets() {
        let admitted = validate_cfb_document(DocumentKind::Doc, &response(&cfb_body(), None))
            .expect("real-shaped compound-file header must be admitted");
        assert_eq!(admitted.byte_shape["cfb_major_version"], json!(3));

        // A header whose major version sits where the byte-order mark belongs
        // (the offset mistake this check once made) is not a compound file.
        let mut shifted = cfb_body();
        shifted[26..28].copy_from_slice(&0u16.to_le_bytes());
        shifted[28] = 3;
        shifted[29] = 0;
        assert_eq!(
            validate_cfb_document(DocumentKind::Doc, &response(&shifted, None))
                .unwrap_err()
                .code,
            "unavailable"
        );

        // A missing byte-order mark is refused even with a plausible version.
        let mut no_mark = cfb_body();
        no_mark[28..30].copy_from_slice(&0u16.to_le_bytes());
        assert!(validate_cfb_document(DocumentKind::Doc, &response(&no_mark, None)).is_err());

        // An unsupported major version is refused.
        let mut version_five = cfb_body();
        version_five[26..28].copy_from_slice(&5u16.to_le_bytes());
        assert!(validate_cfb_document(DocumentKind::Doc, &response(&version_five, None)).is_err());
    }

    #[test]
    fn declared_hint_target_admits_only_declared_document_links() {
        let article = Url::parse("https://scse.buaa.edu.cn/info/1099/42.htm").unwrap();
        let hint = |href: &str, text: &str| json!({"href":href,"text":text});

        let (target, kind) = declared_hint_target(
            &hint(
                "/system/_content/download.jsp?urltype=news.DownloadAttachUrl&owner=1&wbfileid=one",
                "Form.docx",
            ),
            &article,
        )
        .unwrap();
        assert_eq!(kind, DocumentKind::Docx);
        assert_eq!(target.path(), "/system/_content/download.jsp");

        let (target, kind) =
            declared_hint_target(&hint("files/notice.pdf", "Notice"), &article).unwrap();
        assert_eq!(kind, DocumentKind::Pdf);
        assert_eq!(
            target.as_str(),
            "https://scse.buaa.edu.cn/info/1099/files/notice.pdf"
        );

        for (href, text) in [
            ("https://evil.example/a.pdf", "a.pdf"),
            ("/system/_content/download.jsp?wbfileid=one", "page.htm"),
            ("/info/1099/43.htm", "page"),
            ("files/a.pdf?session=fixture", "a.pdf"),
            ("/__local/a.pdf#fragment", "a.pdf"),
            ("files/%61.pdf", "a.pdf"),
        ] {
            assert!(
                declared_hint_target(&hint(href, text), &article).is_err(),
                "{href}"
            );
        }
        assert_eq!(
            declared_hint_target(&hint("files/a.rar", "a.rar"), &article)
                .unwrap_err()
                .code,
            "unsupported"
        );
        assert!(declared_hint_target(&hint("files/a.pdf", "b.docx"), &article).is_err());
        assert!(declared_hint_target(&json!({"text":"a.pdf"}), &article).is_err());
        assert!(declared_hint_target(&json!({"href":""}), &article).is_err());
    }
}
