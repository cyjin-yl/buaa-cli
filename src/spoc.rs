//! Read-only SPOC public surface observation.
//!
//! This is contract-evidence tooling for the SPOC acceptance item, not an
//! authenticated adapter. It fetches fixed public pages and source-declared
//! public scripts through the shared process governor (robots policy first).
//! A script observation is bound to the declaration found in the entry bytes
//! observed for that same request: the declared bundle changes over time, so a
//! retired reference is refused instead of being replayed as if it were
//! current.
//! Only sanitized structural and retrieval facts leave the private cache;
//! bodies, input names and values are never output, logged or published.
//! Scripts are not executed. No authentication is attempted.
//!
//! `inventory` is an offline intent ledger only. `preview` reconstructs the
//! public app's generic inco request wrapper for a caller-supplied dynamic
//! form operation, including its AES-CBC/ZeroPadding body, but never sends it.
use crate::html::{ScriptKind, script_kind};
use crate::net::{
    ArchiveClient, CacheMode, Error, Response, SPOC_ENTRY_URL, SPOC_ROOT_URL,
    spoc_script_url_allowed,
};
use crate::preview::{credential_field, js_number, scalar_json};
use scraper::{ElementRef, Html, Selector};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

#[path = "spoc_endpoints.rs"]
mod endpoint_table;

const MAX_HTML: usize = 2 * 1024 * 1024;
const MAX_TITLE: usize = 512;
const MAX_FORMS: usize = 16;
const MAX_ACTION: usize = 4096;
const MAX_SCRIPTS: usize = 32;
const MAX_DEPTH: usize = 128;
const MAX_SCRIPT: usize = 8 * 1024 * 1024;
const MAX_REFERENCE: usize = 512;
const HTML_MIMES: [&str; 1] = ["text/html"];
const SCRIPT_MIMES: [&str; 2] = ["text/javascript", "application/javascript"];
const REFERENCE_POLICY: &str = "declaration_is_rebound_to_the_entry_bytes_observed_for_this_request; --refresh revalidates that declaration before any retained immutable script bytes are replayed; offline_replay_reports_a_retained_snapshot_without_claiming_currency";

const SURFACE_PAGES: [(&str, &str); 2] = [(SPOC_ROOT_URL, "root"), (SPOC_ENTRY_URL, "entry")];
const INVENTORY_KEY_DOMAIN: &str = "spoc-inventory-v1";
const MAX_INVENTORY_INPUT: usize = 16 * 1024;
const MAX_INVENTORY_IDENTITY: usize = 200;
const MAX_INVENTORY_LEDGER: usize = 1024;
const LEDGER_KEY_LEN: usize = 64;
const INVENTORY_GATE: &str = "authorized_spoc_session_contract";
const INVENTORY_EVIDENCE: &str = "caller_assertion_offline_ledger_admission_only";
const INVENTORY_NOT_CLAIMED: [&str; 8] = [
    "authenticated_spoc_session",
    "course_inventory_read",
    "course_list",
    "material_download",
    "attendance",
    "course_completion",
    "remote_postcondition",
    "credential_delivery",
];

fn unavailable() -> Error {
    Error::new(
        "unavailable",
        "SPOC public surface could not be interpreted safely",
    )
}

fn normalized_text<'a>(parts: impl Iterator<Item = &'a str>) -> String {
    parts
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

fn active_html(element: ElementRef<'_>) -> Result<bool, Error> {
    if !crate::html::is_html_element(element) {
        return Ok(false);
    }
    for (depth, node) in element.ancestors().enumerate() {
        if depth == MAX_DEPTH {
            return Err(unavailable());
        }
        if node
            .value()
            .as_element()
            .is_some_and(|value| matches!(value.name(), "template" | "noscript"))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn safe_reference(raw: &str) -> bool {
    raw.len() <= MAX_REFERENCE && !raw.chars().any(char::is_control) && !raw.contains(['%', '\\'])
}

fn script_hints(document: &Html, source: &Url) -> Result<Vec<Value>, Error> {
    let base_selector = Selector::parse("base[href]").map_err(|_| unavailable())?;
    let mut base = source.clone();
    for (index, element) in document.select(&base_selector).enumerate() {
        if index == MAX_SCRIPTS {
            return Err(unavailable());
        }
        if !active_html(element)? {
            continue;
        }
        let raw = element.value().attr("href").unwrap_or_default();
        if !safe_reference(raw) {
            return Err(unavailable());
        }
        base = source.join(raw).map_err(|_| unavailable())?;
        if base.scheme() != "https"
            || base.host_str() != Some("spoc.buaa.edu.cn")
            || !base.username().is_empty()
            || base.password().is_some()
            || base.port().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || !matches!(base.path(), "/" | "/spocnew/" | "/spocnew/js/")
        {
            return Err(unavailable());
        }
        // HTML resolves URLs against the first active base[href], not the last.
        break;
    }
    let script_selector = Selector::parse("script[src]").map_err(|_| unavailable())?;
    let mut hints = Vec::new();
    for (index, element) in document.select(&script_selector).enumerate() {
        if index == MAX_SCRIPTS {
            return Err(unavailable());
        }
        if !active_html(element)? {
            continue;
        }
        let Some(kind) = script_kind(element) else {
            continue;
        };
        if kind == ScriptKind::Classic && element.value().attr("nomodule").is_some() {
            continue;
        }
        let raw = element.value().attr("src").unwrap_or_default();
        if !safe_reference(raw) || raw.is_empty() {
            continue;
        }
        let Ok(url) = base.join(raw) else {
            continue;
        };
        if !spoc_script_url_allowed(&url) {
            continue;
        }
        hints.push(json!({
            "listed_src":raw, "url":url.as_str(),
            "script_kind":match kind { ScriptKind::Classic => "classic", ScriptKind::Module => "module" }
        }));
    }
    Ok(hints)
}

fn response_facts(response: &Response) -> Value {
    json!({
        "url":response.url, "status":response.status,
        "content_type":response.headers.get("content-type"),
        "body_byte_length":response.body.len(), "body_sha256":response.sha256,
        "retrieval":retrieval_facts(response)
    })
}

fn retrieval_facts(response: &Response) -> Value {
    json!({
        "fetched_at_unix_ms":response.fetched_at_unix_ms,
        "cache_status":response.cache_status,
        "revalidated_at_unix_ms":response.revalidated_at_unix_ms,
        "revalidation_status":response.revalidation_status
    })
}

fn media_type(value: &str) -> &str {
    value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim_matches([' ', '\t'])
}

/// Media-type admission for one observed response. A vanished header and a
/// changed media type are different degradations, so they never collapse into
/// one refusal.
#[derive(Clone, Copy, Eq, PartialEq)]
enum MimeClass {
    Supported,
    Missing,
    Unsupported,
}

fn mime_class(content_type: Option<&str>, allowed: &[&str]) -> MimeClass {
    let Some(value) = content_type else {
        return MimeClass::Missing;
    };
    let essence = media_type(value);
    if essence.is_empty() {
        return MimeClass::Missing;
    }
    if allowed
        .iter()
        .any(|allowed| essence.eq_ignore_ascii_case(allowed))
    {
        MimeClass::Supported
    } else {
        MimeClass::Unsupported
    }
}

fn entry_mime_fallback(content_type: Option<&str>) -> Option<&'static str> {
    match mime_class(content_type, &HTML_MIMES) {
        MimeClass::Supported => None,
        MimeClass::Missing => Some("entry_mime_missing"),
        MimeClass::Unsupported => Some("entry_mime_changed"),
    }
}

fn script_mime_fallback(content_type: Option<&str>) -> Option<&'static str> {
    match mime_class(content_type, &SCRIPT_MIMES) {
        MimeClass::Supported => None,
        MimeClass::Missing => Some("script_mime_missing"),
        MimeClass::Unsupported => Some("script_mime_changed"),
    }
}

/// An entry observed in this request is the declaration authority only when the
/// read reached the source (a miss or a revalidation). A plain cache hit is a
/// retained snapshot and is reported as such: it never claims currency.
fn declaration_source(response: &Response) -> &'static str {
    if response.cache_status == crate::net::CacheStatus::Hit {
        "retained_entry_snapshot"
    } else {
        "current_entry_bytes"
    }
}

fn envelope(result: &str, hash_scope: &str) -> Value {
    json!({
        "schema_version":1,"type":"spoc_public_script","result":result,
        "fallback_reason":Value::Null,
        "source_entry":Value::Null,"declaration":Value::Null,"binding":Value::Null,
        "script":Value::Null,"raw_evidence":Value::Null,
        "verification":{
            "hash_scope":hash_scope,"filename_fingerprint_is_checksum":false,
            "external_published_checksum_verified":false,"script_executed":false,
            "script_syntax_validated":false,"authentication_attempted":false
        },
        "reference_policy":REFERENCE_POLICY
    })
}

/// Exact observed facts for bytes that are never exported. Public-source entry
/// and script bodies stay in the private cache, so the digest and the original
/// retrieval timestamps are the evidence.
fn withheld_evidence(scope: &str, response: &Response) -> Value {
    json!({
        "scope":scope,
        "url":response.url,
        "content_type":response.headers.get("content-type"),
        "byte_length":response.body.len(),
        "sha256":response.sha256,
        "data":Value::Null,
        "raw_withheld":true,
        "raw_withheld_reason":"private_public_source_bytes",
        "retrieval":retrieval_facts(response)
    })
}

fn bound_binding(declaration: &Value, declaration_source: &str) -> Value {
    json!({
        "declared_url":declaration["url"],
        "declaration_source":declaration_source,
        "selected_script_declared":true
    })
}

fn unverified_binding(target: &Url) -> Value {
    json!({
        "declared_url":target.as_str(),
        "declaration_source":"unverified",
        "selected_script_declared":Value::Null
    })
}

/// Describe one fetched public page as sanitized structural facts. The body
/// itself is never included in the returned value.
pub fn describe_page(response: &Response, label: &str) -> Result<Value, Error> {
    if response.status != 200 {
        return Err(unavailable());
    }
    if response
        .headers
        .get("content-type")
        .is_some_and(|value| !media_type(value).eq_ignore_ascii_case("text/html"))
    {
        return Err(unavailable());
    }
    if response.body.len() > MAX_HTML {
        return Err(unavailable());
    }
    let input = std::str::from_utf8(&response.body).map_err(|_| unavailable())?;
    let document = Html::parse_document(input);
    let title_selector = Selector::parse("title").map_err(|_| unavailable())?;
    let form_selector = Selector::parse("form").map_err(|_| unavailable())?;
    let field_selector = Selector::parse("input, select, textarea").map_err(|_| unavailable())?;
    let title = match document
        .select(&title_selector)
        .next()
        .map(|element| normalized_text(element.text()))
    {
        Some(value) if value.is_empty() => None,
        Some(value) if value.len() <= MAX_TITLE => Some(value),
        Some(_) => return Err(unavailable()),
        None => None,
    };
    let mut forms = Vec::new();
    for element in document.select(&form_selector) {
        if forms.len() == MAX_FORMS {
            return Err(unavailable());
        }
        let action = element
            .value()
            .attr("action")
            .map(str::trim)
            .unwrap_or_default();
        if action.len() > MAX_ACTION || action.chars().any(char::is_control) {
            return Err(unavailable());
        }
        forms.push(json!({
            "action": if action.is_empty() { None } else { Some(action) },
            "field_count": element.select(&field_selector).count(),
        }));
    }
    let source = Url::parse(&response.url).map_err(|_| unavailable())?;
    if !matches!(source.as_str(), SPOC_ROOT_URL | SPOC_ENTRY_URL) {
        return Err(unavailable());
    }
    let hints = script_hints(&document, &source)?;
    let mut page = response_facts(response);
    page["label"] = json!(label);
    page["title"] = title.map(Value::String).unwrap_or(Value::Null);
    page["forms"] = Value::Array(forms);
    page["script_hints"] = Value::Array(hints);
    Ok(page)
}

pub fn surface(mode: CacheMode, page: Option<&str>) -> Result<Value, Error> {
    let sources = match page {
        None => SURFACE_PAGES.as_slice(),
        Some("root") => &SURFACE_PAGES[..1],
        Some("entry") => &SURFACE_PAGES[1..],
        Some(_) => {
            return Err(Error::new(
                "invalid_input",
                "expected SPOC root or entry page",
            ));
        }
    };
    let client = ArchiveClient::open_spoc(mode)?;
    let mut pages = Vec::new();
    for &(url_str, label) in sources {
        let url = Url::parse(url_str).map_err(|_| unavailable())?;
        pages.push(client.get(&url, false, |response| describe_page(response, label))?);
    }
    Ok(json!({
        "schema_version": 1,
        "type": "spoc_public_surface",
        "result": "surface_snapshot",
        "authority": {
            "publisher": "北京航空航天大学",
            "source_urls": sources.iter().map(|(url, _)| *url).collect::<Vec<_>>(),
            "scope": "public surface only; no authentication, no private content, no mutation"
        },
        "pages": pages
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptInput {
    url: String,
}

fn invalid_script() -> Error {
    Error::new(
        "invalid_input",
        "expected a canonical source-declared HTTPS SPOC public script URL",
    )
}

fn script_url(input: &str) -> Result<Url, Error> {
    if input.len() > 4096 {
        return Err(invalid_script());
    }
    let query: ScriptInput = serde_json::from_str(input).map_err(|_| invalid_script())?;
    if !safe_reference(&query.url) {
        return Err(invalid_script());
    }
    let url = Url::parse(&query.url).map_err(|_| invalid_script())?;
    if query.url != url.as_str() || !spoc_script_url_allowed(&url) {
        return Err(invalid_script());
    }
    Ok(url)
}

pub(crate) fn validate_script(
    status: u16,
    content_type: Option<&str>,
    byte_length: usize,
) -> Result<(), Error> {
    // Transport admission stays strict: a fresh response whose bytes are not
    // provably JavaScript is never captured. Retained evidence that fails this
    // gate is reported as a degraded observation instead (see `script`).
    let mime_ok = mime_class(content_type, &SCRIPT_MIMES) == MimeClass::Supported;
    if status != 200 || !mime_ok || byte_length == 0 || byte_length > MAX_SCRIPT {
        return Err(Error::new(
            "unavailable",
            "source-declared script lacks supported HTTP status, JavaScript MIME or byte bounds",
        ));
    }
    Ok(())
}

/// Entry discovery outcome for one script observation.
enum EntryBinding {
    /// The selected URL is declared by the entry bytes observed here.
    Bound {
        source: Value,
        declaration: Value,
        declaration_source: &'static str,
    },
    /// The entry cannot authorize a script fetch; the exact observed facts are
    /// returned instead of a bare refusal.
    Degraded(Value),
}

/// Observe one source-declared public script without executing or disclosing it.
pub fn script(mode: CacheMode, input: &str) -> Result<Value, Error> {
    let target = script_url(input)?;
    let client = ArchiveClient::open_spoc(mode)?;
    script_with_client(client, mode, &target)
}

pub(crate) fn script_with_client(
    client: ArchiveClient,
    mode: CacheMode,
    target: &Url,
) -> Result<Value, Error> {
    // The binding must be re-derived from the entry bytes observed for this
    // request. A cache-first discovery downgrade is exactly the stale-reference
    // acceptance that lets a retired bundle keep binding, so the entry follows
    // the observation policy instead.
    let client = client.with_cache_mode(mode);
    let entry = Url::parse(SPOC_ENTRY_URL).map_err(|_| unavailable())?;
    let binding = client.get(&entry, false, |response| {
        // A missing or changed entry media type cannot authorize a script
        // fetch, but the fact itself is evidence: report the exact bytes,
        // digest and original retrieval timestamps instead of a bare refusal.
        let mime_fallback = if response.status == 200 {
            entry_mime_fallback(response.headers.get("content-type").map(String::as_str))
        } else {
            None
        };
        if let Some(reason) = mime_fallback {
            let mut snapshot = envelope("script_unverified", "retrieved_entry_bytes");
            snapshot["fallback_reason"] = json!(reason);
            snapshot["binding"] = unverified_binding(target);
            snapshot["raw_evidence"] = withheld_evidence("entry", response);
            return Ok(EntryBinding::Degraded(snapshot));
        }
        let source = describe_page(response, "entry")?;
        let declared = source["script_hints"]
            .as_array()
            .and_then(|hints| {
                hints
                    .iter()
                    .find(|hint| hint["url"].as_str() == Some(target.as_str()))
            })
            .cloned()
            .ok_or_else(|| {
                Error::new(
                    "unsupported",
                    "the entry bytes observed for this request do not declare the selected script; a changed bundle declaration retires the previous reference",
                )
            })?;
        Ok(EntryBinding::Bound {
            source,
            declaration: declared,
            declaration_source: declaration_source(response),
        })
    })?;
    let (source, declaration, declaration_source) = match binding {
        EntryBinding::Bound {
            source,
            declaration,
            declaration_source,
        } => (source, declaration, declaration_source),
        EntryBinding::Degraded(snapshot) => return Ok(snapshot),
    };
    // Script bytes are immutable at their URL, so a refresh revalidates the
    // only mutable fact first: the entry declaration above. The retained bytes
    // are then replayed and can never be re-bound to a retired reference; a
    // script that is not retained yet needs its own governed request.
    let script_mode = match mode {
        CacheMode::Revalidate => CacheMode::PreferCache,
        other => other,
    };
    client
        .with_cache_mode(script_mode)
        .get(target, true, move |response| {
            // A retained capture whose media type vanished or drifted is degraded
            // evidence, not a fabricated JavaScript snapshot. Fresh responses are
            // already refused by transport admission before they reach this point.
            let mime_fallback = if response.status == 200 {
                script_mime_fallback(response.headers.get("content-type").map(String::as_str))
            } else {
                None
            };
            if let Some(reason) = mime_fallback {
                let mut snapshot = envelope("script_unverified", "retrieved_script_bytes");
                snapshot["fallback_reason"] = json!(reason);
                snapshot["source_entry"] = source;
                snapshot["binding"] = bound_binding(&declaration, declaration_source);
                snapshot["declaration"] = declaration;
                snapshot["script"] = response_facts(response);
                snapshot["raw_evidence"] = withheld_evidence("script", response);
                return Ok(snapshot);
            }
            validate_script(
                response.status,
                response.headers.get("content-type").map(String::as_str),
                response.body.len(),
            )?;
            let mut snapshot = envelope("script_snapshot", "retrieved_script_bytes");
            snapshot["source_entry"] = source;
            snapshot["binding"] = bound_binding(&declaration, declaration_source);
            snapshot["declaration"] = declaration;
            snapshot["script"] = response_facts(response);
            Ok(snapshot)
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryInput {
    course_id: String,
    #[serde(default, deserialize_with = "present_or_none")]
    sub_id: Option<String>,
    #[serde(default, deserialize_with = "present_or_none")]
    term: Option<String>,
    #[serde(default)]
    previous_ledger: Vec<String>,
    #[serde(default)]
    reconfirm: bool,
}

/// An absent optional identity and an explicit `null` name the same fact, so
/// they must hash to the same key.
fn present_or_none<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.filter(|text| !text.is_empty()))
}

fn valid_inventory_identity(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_INVENTORY_IDENTITY
        && !value.chars().any(char::is_control)
}

fn valid_inventory_ledger_key(value: &str) -> bool {
    value.len() == LEDGER_KEY_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn invalid_inventory() -> Error {
    Error::new(
        "invalid_input",
        "invalid spoc inventory stdin JSON: expected an object with course_id, optional sub_id, optional term (four ASCII digits then 1, 2 or 3), previous_ledger of at most 1024 64-hex keys and reconfirm; no credential is accepted",
    )
}

fn inventory_key(input: &InventoryInput) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        INVENTORY_KEY_DOMAIN.as_bytes(),
        input.course_id.as_bytes(),
        input.sub_id.as_deref().unwrap_or("").as_bytes(),
        input.term.as_deref().unwrap_or("").as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    format!("{:x}", hasher.finalize())
}

/// Admit one caller-asserted course-inventory intent into a caller-owned
/// idempotency ledger.
///
/// No session, endpoint or payload is established by any source, so nothing
/// here reaches a transport. `online` is accepted for command-shape
/// compatibility and changes nothing: the receipt is identical for either
/// value. The caller owns ledger persistence.
pub fn inventory(input: &str, online: bool) -> Result<Value, Error> {
    if input.len() > MAX_INVENTORY_INPUT {
        return Err(invalid_inventory());
    }
    let value: Value = match serde_json::from_str::<Value>(input) {
        Ok(value) if value.is_object() => value,
        _ => return Err(invalid_inventory()),
    };
    let request: InventoryInput = serde_json::from_value(value).map_err(|_| invalid_inventory())?;
    if !valid_inventory_identity(&request.course_id)
        || request
            .sub_id
            .as_deref()
            .is_some_and(|sub_id| !valid_inventory_identity(sub_id))
        || request
            .term
            .as_deref()
            .is_some_and(|term| !crate::timetable::valid_term_code(term))
        || request.previous_ledger.len() > MAX_INVENTORY_LEDGER
        || !request
            .previous_ledger
            .iter()
            .all(|key| valid_inventory_ledger_key(key))
    {
        return Err(invalid_inventory());
    }
    let key = inventory_key(&request);
    let duplicate = request.previous_ledger.iter().any(|entry| entry == &key);
    let mut ledger = request.previous_ledger.clone();
    if !ledger.iter().any(|entry| entry == &key) {
        ledger.push(key.clone());
    }
    let _ = online;
    Ok(json!({
        "schema_version": 1,
        "type": "spoc_inventory_intent",
        "result": "inventory_intent_admitted",
        "course_id": request.course_id,
        "sub_id": request.sub_id,
        "term": request.term,
        "idempotency_key": key,
        "admitted": !duplicate || request.reconfirm,
        "reconfirmed": request.reconfirm && duplicate,
        "lifecycle_ledger": ledger,
        "required_gate": INVENTORY_GATE,
        "remote_request": false,
        "network_requests_performed": false,
        "write_operations_performed": false,
        "remote_postcondition": "unknown",
        "evidence_basis": INVENTORY_EVIDENCE,
        "not_claimed": INVENTORY_NOT_CLAIMED,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncoPreviewInput {
    operation: String,
    sqlid: String,
    #[serde(default)]
    data: serde_json::Map<String, Value>,
    #[serde(default)]
    fields: Option<Vec<(String, Value)>>,
}

fn inco_operation_path(operation: &str) -> Option<&'static str> {
    match operation {
        "insert" => Some("/inco/ht/add"),
        "update" => Some("/inco/ht/upd"),
        "delete" => Some("/inco/ht/del"),
        "queryOne" => Some("/inco/ht/queryOne"),
        "queryList" => Some("/inco/ht/queryList"),
        "queryByPage" => Some("/inco/ht/queryListByPage"),
        _ => None,
    }
}

/// CryptoJS AES-128-CBC with the public app's fixed key/IV and ZeroPadding.
fn inco_aes_param(plain: &[u8]) -> Result<String, Error> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use openssl::symm::{Cipher, Crypter, Mode};

    let mut padded = plain.to_vec();
    // CryptoJS ZeroPadding always appends 1..16 zero bytes, including when
    // the plaintext already ends on a block boundary.
    padded.extend(std::iter::repeat_n(0, 16 - padded.len() % 16));
    let mut crypter = Crypter::new(
        Cipher::aes_128_cbc(),
        Mode::Encrypt,
        b"inco12345678ocni",
        Some(b"ocni12345678inco"),
    )
    .map_err(|_| Error::new("crypto_error", "SPOC preview encryption failed"))?;
    crypter.pad(false);
    let mut output = vec![0; padded.len() + Cipher::aes_128_cbc().block_size()];
    let count = crypter
        .update(&padded, &mut output)
        .map_err(|_| Error::new("crypto_error", "SPOC preview encryption failed"))?;
    let final_count = crypter
        .finalize(&mut output[count..])
        .map_err(|_| Error::new("crypto_error", "SPOC preview encryption failed"))?;
    output.truncate(count + final_count);
    Ok(STANDARD.encode(output))
}

fn urlencode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => encoded.push(byte as char),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectPreviewInput {
    path: String,
    method: String,
    #[serde(default)]
    fields: Option<Vec<(String, Value)>>,
    #[serde(default)]
    data: serde_json::Map<String, Value>,
}

fn direct_endpoint(path: &str, method: &str) -> Option<u8> {
    for (candidate, candidate_method, wrapper) in endpoint_table::ENDPOINTS {
        if *candidate == path && *candidate_method == method {
            return Some(*wrapper);
        }
    }
    for (candidate, candidate_method, wrapper) in endpoint_table::ENDPOINTS {
        if *candidate_method == method
            && (candidate.ends_with('/') || candidate.contains('?'))
            && path.starts_with(candidate)
            && path.len() > candidate.len()
        {
            return Some(*wrapper);
        }
    }
    None
}

fn ordered_object(fields: &[(String, Value)]) -> Result<String, Error> {
    let mut object = String::from("{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            object.push(',');
        }
        object.push_str(&serde_json::to_string(key).map_err(|_| invalid_inventory())?);
        object.push(':');
        object.push_str(&scalar_json(value).ok_or_else(invalid_inventory)?);
    }
    object.push('}');
    Ok(object)
}

fn scalar_wire(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(js_number(number)),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn direct_preview(input: &str) -> Result<Value, Error> {
    let request: DirectPreviewInput =
        serde_json::from_str(input).map_err(|_| invalid_inventory())?;
    let method = request.method.to_ascii_uppercase();
    if method != "GET" && method != "POST" {
        return Err(invalid_inventory());
    }
    let wrapper = direct_endpoint(&request.path, &method).ok_or_else(|| {
        Error::new(
            "unsupported",
            "the selected path and method are not in the recovered SPOC endpoint allowlist",
        )
    })?;
    if wrapper == 2 {
        return Err(Error::new(
            "unsupported",
            "inco endpoints use the operation/sqlid preview form",
        ));
    }
    if request.data.len() > 32
        || request
            .fields
            .as_ref()
            .is_some_and(|fields| fields.len() > 32)
    {
        return Err(invalid_inventory());
    }
    if request.fields.is_some() && !request.data.is_empty() {
        return Err(invalid_inventory());
    }
    let fields = match request.fields {
        Some(fields) => fields,
        None if request.data.is_empty() => Vec::new(),
        None => {
            return Err(Error::new(
                "invalid_input",
                "direct previews require ordered fields; data objects are accepted only when empty",
            ));
        }
    };
    let mut validated = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for (key, value) in fields {
        if credential_field(&key)
            || !names.insert(key.clone())
            || key.is_empty()
            || key.chars().count() > MAX_INVENTORY_IDENTITY
            || key.chars().any(char::is_control)
            || !matches!(
                value,
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
            )
        {
            return Err(invalid_inventory());
        }
        if let Value::String(text) = &value
            && (text.chars().count() > 2000 || text.chars().any(char::is_control))
        {
            return Err(invalid_inventory());
        }
        validated.push((key, value));
    }
    let mut headers = json!({
        "Token": "Inco-<caller-supplied-token>",
        "RoleCode": "<caller-supplied-role-code>",
        "X-Requested-With": "XMLHttpRequest",
    });
    let (url, body, content_type) = if wrapper == 1 {
        let mut form = String::new();
        for (key, value) in &validated {
            let Some(text) = scalar_wire(value) else {
                continue;
            };
            if !form.is_empty() {
                form.push('&');
            }
            form.push_str(&urlencode(key));
            form.push('=');
            form.push_str(&urlencode(&text));
        }
        headers["Content-Type"] = json!("application/x-www-form-urlencoded");
        (
            format!("https://spoc.buaa.edu.cn/spocnewht{}", request.path),
            form,
            "form",
        )
    } else if method == "GET" {
        let url = if request.path == "/kczxdhl/queryZdylmInfo?sslmid=" {
            if validated.len() != 1 || validated[0].0 != "sslmid" {
                return Err(invalid_inventory());
            }
            let Some(text) = scalar_wire(&validated[0].1) else {
                return Err(invalid_inventory());
            };
            if text.is_empty()
                || text.chars().count() > 2000
                || !text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            {
                return Err(invalid_inventory());
            }
            format!(
                "https://spoc.buaa.edu.cn/spocnewht/kczxdhl/queryZdylmInfo?sslmid={}",
                urlencode(&text)
            )
        } else {
            let mut query = String::new();
            for (key, value) in &validated {
                let Some(text) = scalar_wire(value) else {
                    continue;
                };
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(&urlencode(key));
                query.push('=');
                query.push_str(&urlencode(&text));
            }
            let separator = if request.path.contains('?') { '&' } else { '?' };
            if query.is_empty() {
                format!("https://spoc.buaa.edu.cn/spocnewht{}", request.path)
            } else {
                format!(
                    "https://spoc.buaa.edu.cn/spocnewht{}{separator}{query}",
                    request.path
                )
            }
        };
        headers["Content-Type"] = json!("application/x-www-form-urlencoded");
        (url, String::new(), "query")
    } else {
        let body = ordered_object(&validated)?;
        headers["Content-Type"] = json!("application/json");
        (
            format!("https://spoc.buaa.edu.cn/spocnewht{}", request.path),
            body,
            "json",
        )
    };
    let body_sha256 = format!("{:x}", Sha256::digest(body.as_bytes()));
    Ok(json!({
        "schema_version": 1,
        "type": "spoc_direct_request_preview",
        "path": request.path,
        "method": method,
        "wrapper": if wrapper == 1 { "selfRequest" } else { "direct" },
        "request_preview": {
            "method": method,
            "url": url,
            "headers": headers,
            "body": body,
            "body_sha256": body_sha256,
            "body_kind": content_type,
            "sent": false,
        },
        "remote_request": false,
        "network_requests_performed": false,
        "write_operations_performed": false,
        "remote_postcondition": "unknown",
        "evidence_basis": "public_frontend_request_config_reconstruction",
        "not_claimed": ["remote_success", "remote_postcondition", "authorized_session"],
    }))
}

/// Reconstruct one public-frontend inco or direct request without performing it.
pub fn preview(input: &str) -> Result<Value, Error> {
    if input.len() > MAX_INVENTORY_INPUT {
        return Err(invalid_inventory());
    }
    let value: Value = serde_json::from_str(input).map_err(|_| invalid_inventory())?;
    if value.get("path").is_some() {
        return direct_preview(input);
    }
    inco_preview(input)
}

/// Reconstruct one public-frontend inco request without performing it.
fn inco_preview(input: &str) -> Result<Value, Error> {
    if input.len() > MAX_INVENTORY_INPUT {
        return Err(invalid_inventory());
    }
    let value: Value = serde_json::from_str(input).map_err(|_| invalid_inventory())?;
    let request: IncoPreviewInput =
        serde_json::from_value(value).map_err(|_| invalid_inventory())?;
    let path = inco_operation_path(&request.operation).ok_or_else(|| {
        Error::new(
            "invalid_input",
            "SPOC preview operation must be insert, update, delete, queryOne, queryList or queryByPage",
        )
    })?;
    if request.sqlid.is_empty()
        || request.sqlid.chars().count() > MAX_INVENTORY_IDENTITY
        || request.sqlid.chars().any(char::is_control)
    {
        return Err(invalid_inventory());
    }
    if request.fields.is_some() && !request.data.is_empty() {
        return Err(invalid_inventory());
    }
    if request.fields.is_none() && request.data.len() > 1 {
        return Err(Error::new(
            "invalid_input",
            "multi-field inco previews require ordered fields; data objects are accepted only with one member",
        ));
    }
    let fields = match request.fields {
        Some(fields) => fields,
        None => request.data.into_iter().collect(),
    };
    if fields.len() > 32 {
        return Err(invalid_inventory());
    }
    let mut names = std::collections::BTreeSet::new();
    let mut plain = format!(
        "{{\"sqlid\":{}",
        serde_json::to_string(&request.sqlid).unwrap()
    );
    for (key, value) in fields {
        if credential_field(&key)
            || !names.insert(key.clone())
            || key.is_empty()
            || key.chars().count() > MAX_INVENTORY_IDENTITY
            || key.chars().any(char::is_control)
            || scalar_json(&value).is_none()
        {
            return Err(invalid_inventory());
        }
        if let Value::String(text) = &value
            && (text.chars().count() > 2000 || text.chars().any(char::is_control))
        {
            return Err(invalid_inventory());
        }
        plain.push(',');
        plain.push_str(&serde_json::to_string(&key).unwrap());
        plain.push(':');
        plain.push_str(&scalar_json(&value).ok_or_else(invalid_inventory)?);
    }
    plain.push('}');
    let body = json!({"param": inco_aes_param(plain.as_bytes())?});
    let bytes = serde_json::to_vec(&body).unwrap();
    Ok(json!({
        "schema_version": 1,
        "type": "spoc_inco_request_preview",
        "operation": request.operation,
        "sqlid": request.sqlid,
        "request_preview": {
            "method": "POST",
            "url": format!("https://spoc.buaa.edu.cn/spocnewht{path}"),
            "headers": {
                "Token": "Inco-<caller-supplied-token>",
                "RoleCode": "<caller-supplied-role-code>",
                "Content-Type": "application/json",
                "X-Requested-With": "XMLHttpRequest",
            },
            "body": body,
            "body_sha256": format!("{:x}", Sha256::digest(bytes)),
            "encryption": {
                "cipher": "AES-128-CBC",
                "padding": "ZeroPadding",
                "key": "inco12345678ocni",
                "iv": "ocni12345678inco",
            },
            "sent": false,
        },
        "remote_request": false,
        "network_requests_performed": false,
        "write_operations_performed": false,
        "remote_postcondition": "unknown",
        "evidence_basis": "public_frontend_request_wrapper_reconstruction",
        "not_claimed": ["remote_success", "remote_postcondition", "authorized_session"],
    }))
}

fn form_schema() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["action","field_count"],
        "properties":{"action":{"type":["string","null"]},"field_count":{"type":"integer","minimum":0}}
    })
}

fn script_hint_schema() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["listed_src","url","script_kind"],
        "properties":{"listed_src":{"type":"string","maxLength":MAX_REFERENCE},"url":{"type":"string"},"script_kind":{"enum":["classic","module"]}}
    })
}

fn retrieval_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["fetched_at_unix_ms","cache_status","revalidated_at_unix_ms","revalidation_status"],"properties":{"fetched_at_unix_ms":{"type":"integer","minimum":0},"cache_status":{"enum":["hit","miss","revalidated"]},"revalidated_at_unix_ms":{"type":["integer","null"],"minimum":0},"revalidation_status":{"type":["integer","null"]}}})
}

fn page_schema() -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["label","url","status","content_type","body_byte_length","body_sha256","title","forms","script_hints","retrieval"],
        "properties":{
            "label":{"enum":["root","entry"]},
            "url":{"type":"string"},
            "status":{"const":200},
            "content_type":{"type":["string","null"]},
            "body_byte_length":{"type":"integer","minimum":0},
            "body_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
            "title":{"type":["string","null"]},
            "forms":{"type":"array","maxItems":MAX_FORMS,"items":form_schema()},
            "script_hints":{"type":"array","maxItems":MAX_SCRIPTS,"items":script_hint_schema()},
            "retrieval":retrieval_schema()
        }
    })
}

fn script_facts_schema(strict: bool) -> Value {
    let content_type = if strict {
        json!({"type":"string"})
    } else {
        json!({"type":["string","null"]})
    };
    let minimum = if strict { 1 } else { 0 };
    json!({
        "type":"object","additionalProperties":false,
        "required":["url","status","content_type","body_byte_length","body_sha256","retrieval"],
        "properties":{
            "url":{"type":"string"},"status":{"const":200},
            "content_type":content_type,
            "body_byte_length":{"type":"integer","minimum":minimum,"maximum":MAX_SCRIPT},
            "body_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
            "retrieval":retrieval_schema()
        },
        "description":"Only retrieval metadata; raw bytes stay in the private immutable cache."
    })
}

fn evidence_schema(scope: &str) -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["scope","url","content_type","byte_length","sha256","data","raw_withheld","raw_withheld_reason","retrieval"],
        "properties":{
            "scope":{"const":scope},
            "url":{"type":"string"},
            "content_type":{"type":["string","null"]},
            "byte_length":{"type":"integer","minimum":0},
            "sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
            "data":{"type":"null"},
            "raw_withheld":{"const":true},
            "raw_withheld_reason":{"const":"private_public_source_bytes"},
            "retrieval":retrieval_schema()
        }
    })
}

fn binding_schema(declaration_source: Value, selected_script_declared: Value) -> Value {
    json!({
        "type":"object","additionalProperties":false,
        "required":["declared_url","declaration_source","selected_script_declared"],
        "properties":{
            "declared_url":{"type":"string"},
            "declaration_source":declaration_source,
            "selected_script_declared":selected_script_declared
        }
    })
}

pub fn schema() -> Value {
    json!({
        "script": {
            "input":{"type":"object","additionalProperties":false,"required":["url"],"properties":{"url":{"type":"string","maxLength":MAX_REFERENCE,"pattern":"^https://spoc[.]buaa[.]edu[.]cn/spocnew/js/[A-Za-z0-9_-]{1,64}[.][0-9a-f]{8}[.]js$","description":"Canonical HTTPS spoc.buaa.edu.cn/spocnew/js/<name>.<8 lowercase hex>.js URL that the entry bytes observed for this same request still declare; no query/fragment/credentials/custom port. A retired reference fails binding."}}},
            "output":{
                "type":"object","additionalProperties":false,
                "required":["schema_version","type","result","fallback_reason","source_entry","declaration","binding","script","raw_evidence","verification","reference_policy"],
                "properties":{
                    "schema_version":{"const":1},"type":{"const":"spoc_public_script"},
                    "result":{"enum":["script_snapshot","script_unverified"]},
                    "fallback_reason":{"type":["string","null"],"enum":[null,"entry_mime_missing","entry_mime_changed","script_mime_missing","script_mime_changed"]},
                    "source_entry":{"type":["object","null"]},
                    "declaration":{"type":["object","null"]},
                    "binding":{"type":["object","null"]},
                    "script":{"type":["object","null"]},
                    "raw_evidence":{"type":["object","null"]},
                    "reference_policy":{"const":REFERENCE_POLICY},
                    "verification":{"type":"object","additionalProperties":false,"required":["hash_scope","filename_fingerprint_is_checksum","external_published_checksum_verified","script_executed","script_syntax_validated","authentication_attempted"],"properties":{"hash_scope":{"enum":["retrieved_script_bytes","retrieved_entry_bytes"]},"filename_fingerprint_is_checksum":{"const":false},"external_published_checksum_verified":{"const":false},"script_executed":{"const":false},"script_syntax_validated":{"const":false},"authentication_attempted":{"const":false}}}
                },
                "allOf":[
                    {
                        "if":{"required":["result"],"properties":{"result":{"const":"script_snapshot"}}},
                        "then":{"required":["source_entry","declaration","binding","script"],"properties":{
                            "fallback_reason":{"type":"null"},
                            "source_entry":page_schema(),
                            "declaration":script_hint_schema(),
                            "binding":binding_schema(json!({"enum":["current_entry_bytes","retained_entry_snapshot"]}),json!({"const":true})),
                            "script":script_facts_schema(true),
                            "raw_evidence":{"type":"null"}
                        }},
                        "else":{"required":["fallback_reason"],"properties":{
                            "result":{"const":"script_unverified"},
                            "fallback_reason":{"enum":["entry_mime_missing","entry_mime_changed","script_mime_missing","script_mime_changed"]}
                        }}
                    },
                    {
                        "if":{"required":["fallback_reason"],"properties":{"fallback_reason":{"enum":["entry_mime_missing","entry_mime_changed"]}}},
                        "then":{"required":["source_entry","declaration","binding","script","raw_evidence"],"properties":{
                            "result":{"const":"script_unverified"},
                            "source_entry":{"type":"null"},
                            "declaration":{"type":"null"},
                            "binding":binding_schema(json!({"const":"unverified"}),json!({"type":"null"})),
                            "script":{"type":"null"},
                            "raw_evidence":evidence_schema("entry")
                        }}
                    },
                    {
                        "if":{"required":["fallback_reason"],"properties":{"fallback_reason":{"enum":["script_mime_missing","script_mime_changed"]}}},
                        "then":{"required":["source_entry","declaration","binding","script","raw_evidence"],"properties":{
                            "result":{"const":"script_unverified"},
                            "source_entry":page_schema(),
                            "declaration":script_hint_schema(),
                            "binding":binding_schema(json!({"enum":["current_entry_bytes","retained_entry_snapshot"]}),json!({"const":true})),
                            "script":script_facts_schema(false),
                            "raw_evidence":evidence_schema("script")
                        }}
                    }
                ]
            },
            "network":"Offline by default. --online admits governed cache misses for the entry and the selected script. --refresh revalidates the entry declaration first, then replays the retained immutable script bytes; a script that is not retained needs a second governed request and may therefore exceed the bounded wait. A declaration that no longer lists the requested URL fails binding, and a changed or missing media type yields degraded evidence with the exact digest and retrieval timestamps. Raw scripts/configuration are never output."
        },
        "surface": {
            "input": {"type":"null","description":"No stdin. spoc surface [root|entry] [--online|--refresh]; omit the page to observe both fixed pages. Default is private cache only. Select entry explicitly to refresh declarations in one governed request."},
            "output": {
                "$schema":"https://json-schema.org/draft/2020-12/schema",
                "type":"object","additionalProperties":false,
                "required":["schema_version","type","result","authority","pages"],
                "properties":{
                    "schema_version":{"const":1},"type":{"const":"spoc_public_surface"},"result":{"const":"surface_snapshot"},
                    "authority":{"type":"object","additionalProperties":false,"required":["publisher","source_urls","scope"],"properties":{"publisher":{"const":"北京航空航天大学"},"source_urls":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"string"}},"scope":{"const":"public surface only; no authentication, no private content, no mutation"}}},
                    "pages":{"type":"array","minItems":1,"maxItems":2,"items":page_schema()}
                }
            }
        },
        "inventory": {
            "input":{
                "type":"object","additionalProperties":false,"required":["course_id"],
                "description":"Offline intent ledger only. Exactly one JSON object on stdin; --online is accepted and performs no request.",
                "properties":{
                    "course_id":{"type":"string","minLength":1,"maxLength":MAX_INVENTORY_IDENTITY,"description":"Caller-asserted course identity. Opaque text without control characters; its meaning on SPOC is not established."},
                    "sub_id":{"type":["string","null"],"maxLength":MAX_INVENTORY_IDENTITY,"description":"Optional caller-asserted teaching-class identity; absent and null are the same key input."},
                    "term":{"type":["string","null"],"pattern":"^[0-9]{4}[123]$","description":"Optional term code: four ASCII digits then 1, 2 or 3."},
                    "previous_ledger":{"type":"array","maxItems":MAX_INVENTORY_LEDGER,"items":{"type":"string","pattern":"^[0-9a-f]{64}$"},"description":"Caller-prior idempotency keys. A matching key is refused unless reconfirm is true. The caller owns ledger persistence."},
                    "reconfirm":{"type":"boolean","description":"Required to re-admit a key already present in previous_ledger. Default false."}
                }
            },
            "output":{
                "$schema":"https://json-schema.org/draft/2020-12/schema",
                "type":"object","additionalProperties":false,
                "required":["schema_version","type","result","course_id","sub_id","term","idempotency_key","admitted","reconfirmed","lifecycle_ledger","required_gate","remote_request","network_requests_performed","write_operations_performed","remote_postcondition","evidence_basis","not_claimed"],
                "properties":{
                    "schema_version":{"const":1},
                    "type":{"const":"spoc_inventory_intent"},
                    "result":{"const":"inventory_intent_admitted"},
                    "course_id":{"type":"string"},
                    "sub_id":{"type":["string","null"]},
                    "term":{"type":["string","null"]},
                    "idempotency_key":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                    "admitted":{"type":"boolean","description":"False when the key was already in previous_ledger and reconfirm was not supplied."},
                    "reconfirmed":{"type":"boolean"},
                    "lifecycle_ledger":{"type":"array","minItems":1,"maxItems":MAX_INVENTORY_LEDGER,"items":{"type":"string","pattern":"^[0-9a-f]{64}$"}},
                    "required_gate":{"const":INVENTORY_GATE},
                    "remote_request":{"const":false},
                    "network_requests_performed":{"const":false},
                    "write_operations_performed":{"const":false},
                    "remote_postcondition":{"const":"unknown"},
                    "evidence_basis":{"const":INVENTORY_EVIDENCE},
                    "not_claimed":{"type":"array","items":{"type":"string"}}
                }
            },
            "network":"None. Offline intent ledger; --online changes nothing and no session, endpoint or payload is established."
        },
        "preview": {
            "input": {
                "type":"object","additionalProperties":false,"required":["operation","sqlid"],
                "description":"Reconstruct one public-frontend inco request. No credential is accepted and no request is sent.",
                "properties":{
                    "operation":{"enum":["insert","update","delete","queryOne","queryList","queryByPage"]},
                    "sqlid":{"type":"string","minLength":1,"maxLength":MAX_INVENTORY_IDENTITY},
                    "data":{"type":"object","additionalProperties":true,"default":{},"description":"Single-member compatibility form; multi-member input requires ordered fields."},
                    "fields":{"type":["array","null"],"maxItems":32,"items":{"type":"array","minItems":2,"maxItems":2}}
                }
            },
            "direct_input": {
                "type":"object","additionalProperties":false,"required":["path","method"],
                "description":"Reconstruct a direct JSON or selfRequest form endpoint. No credential is accepted and no request is sent.",
                "properties":{
                    "path":{"type":"string"},"method":{"type":"string","pattern":"^([Gg][Ee][Tt]|[Pp][Oo][Ss][Tt])$"},
                    "fields":{"type":["array","null"],"maxItems":32,"items":{"type":"array","minItems":2,"maxItems":2}},
                    "data":{"type":"object","additionalProperties":true,"maxProperties":0,"default":{}}
                }
            },
            "endpoints":endpoint_table::ENDPOINTS.iter().map(|(path,method,wrapper)| json!({"path":path,"method":method,"wrapper":match *wrapper {0=>"direct",1=>"selfRequest",_=>"inco"}})).collect::<Vec<_>>(),
            "output": {
                "$schema":"https://json-schema.org/draft/2020-12/schema",
                "type":"object","additionalProperties":false,
                "required":["schema_version","type","operation","sqlid","request_preview","remote_request","network_requests_performed","write_operations_performed","remote_postcondition","evidence_basis","not_claimed"],
                "properties":{
                    "schema_version":{"const":1},"type":{"const":"spoc_inco_request_preview"},
                    "operation":{"enum":["insert","update","delete","queryOne","queryList","queryByPage"]},
                    "sqlid":{"type":"string"},
                    "request_preview":{"type":"object","additionalProperties":false,
                        "required":["method","url","headers","body","body_sha256","encryption","sent"],
                        "properties":{"method":{"const":"POST"},"url":{"type":"string"},
                            "headers":{"type":"object"},"body":{"type":"object"},
                            "body_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                            "encryption":{"type":"object"},"sent":{"const":false}}},
                    "remote_request":{"const":false},"network_requests_performed":{"const":false},
                    "write_operations_performed":{"const":false},
                    "remote_postcondition":{"const":"unknown"},
                    "evidence_basis":{"const":"public_frontend_request_wrapper_reconstruction"},
                    "not_claimed":{"type":"array","items":{"type":"string"}}
                }
            },
            "direct_output": {
                "$schema":"https://json-schema.org/draft/2020-12/schema",
                "type":"object","additionalProperties":false,
                "required":["schema_version","type","path","method","wrapper","request_preview","remote_request","network_requests_performed","write_operations_performed","remote_postcondition","evidence_basis","not_claimed"],
                "properties":{
                    "schema_version":{"const":1},"type":{"const":"spoc_direct_request_preview"},
                    "path":{"type":"string"},"method":{"enum":["GET","POST"]},
                    "wrapper":{"enum":["direct","selfRequest"]},
                    "request_preview":{"type":"object","additionalProperties":false,
                        "required":["method","url","headers","body","body_sha256","body_kind","sent"],
                        "properties":{"method":{"enum":["GET","POST"]},"url":{"type":"string"},
                            "headers":{"type":"object"},"body":{"type":"string"},
                            "body_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                            "body_kind":{"enum":["json","form","query"]},"sent":{"const":false}}},
                    "remote_request":{"const":false},"network_requests_performed":{"const":false},
                    "write_operations_performed":{"const":false},"remote_postcondition":{"const":"unknown"},
                    "evidence_basis":{"const":"public_frontend_request_config_reconstruction"},
                    "not_claimed":{"type":"array","items":{"type":"string"}}
                }
            },
            "network":"None. The preview reproduces the app's AES-128-CBC/ZeroPadding param wrapper and headers; it never authenticates or transmits."
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::CacheStatus;
    use sha2::{Digest, Sha256};

    #[test]
    fn inco_aes_param_matches_the_frontend_zero_padding_vector() {
        assert_eq!(
            inco_aes_param(br#"{"sqlid":"sql-1","id":"abc"}"#).unwrap(),
            "fL51kt6VIqnXnqqEzcyKPVIEuDNNnLKc9GHd7wt8qbI="
        );
    }

    #[test]
    fn inco_preview_reconstructs_the_public_request_without_sending() {
        let output =
            preview(r#"{"operation":"insert","sqlid":"sql-1","data":{"id":"abc"}}"#).unwrap();
        assert_eq!(output["type"], "spoc_inco_request_preview");
        assert_eq!(
            output["request_preview"]["url"],
            "https://spoc.buaa.edu.cn/spocnewht/inco/ht/add"
        );
        assert_eq!(
            output["request_preview"]["body"]["param"],
            "fL51kt6VIqnXnqqEzcyKPVIEuDNNnLKc9GHd7wt8qbI="
        );
        assert_eq!(output["request_preview"]["sent"], false);
        assert_eq!(output["network_requests_performed"], false);
        assert_eq!(output["write_operations_performed"], false);
        let ordered =
            preview(r#"{"operation":"insert","sqlid":"sql-1","fields":[["a",1],["b","x"]]}"#)
                .unwrap();
        assert_eq!(
            ordered["request_preview"]["body"]["param"],
            [
                "fL51", "kt6V", "IqnX", "nqqE", "zcyK", "PSkV", "PahH", "MHHR", "FLUi", "Yi8a",
                "7HE="
            ]
            .concat()
        );
        assert!(
            preview(r#"{"operation":"insert","sqlid":"sql-1","data":{"a":1,"b":"x"}}"#,).is_err()
        );
        assert!(
            preview(r#"{"operation":"insert","sqlid":"sql-1","fields":[["Password","secret"]]}"#,)
                .is_err()
        );
        let fields = (0..33)
            .map(|index| json!([format!("k{index}"), index]))
            .collect::<Vec<_>>();
        assert!(
            preview(&json!({"operation":"insert","sqlid":"sql-1","fields":fields}).to_string())
                .is_err()
        );
    }

    #[test]
    fn inco_preview_rejects_unknown_operations_and_credentials() {
        for input in [
            r#"{"operation":"save","sqlid":"sql-1"}"#,
            r#"{"operation":"insert","sqlid":"sql-1","token":"secret"}"#,
            r#"{"operation":"insert","sqlid":""}"#,
        ] {
            assert!(preview(input).is_err(), "{input}");
        }
    }

    #[test]
    fn direct_preview_covers_the_recovered_endpoint_table() {
        assert_eq!(endpoint_table::ENDPOINTS.len(), 371);
        let post = preview(r#"{"path":"/sys/logout","method":"POST","fields":[]}"#).unwrap();
        assert_eq!(post["type"], "spoc_direct_request_preview");
        assert_eq!(post["wrapper"], "direct");
        assert_eq!(post["request_preview"]["body"], "{}");
        assert_eq!(post["request_preview"]["sent"], false);
        let multi =
            preview(r#"{"path":"/sys/logout","method":"POST","fields":[["b",2],["a",1.0]]}"#)
                .unwrap();
        assert_eq!(multi["request_preview"]["body"], r#"{"b":2,"a":1}"#);
        let emitted = multi["request_preview"]["body"]
            .as_str()
            .unwrap()
            .as_bytes();
        assert_eq!(
            multi["request_preview"]["body_sha256"],
            format!("{:x}", Sha256::digest(emitted))
        );
        let large = preview(
            r#"{"path":"/sys/logout","method":"POST","fields":[["n",18446744073709551615]]}"#,
        )
        .unwrap();
        assert_eq!(
            large["request_preview"]["body"],
            r#"{"n":18446744073709552000}"#
        );
        let get =
            preview(r#"{"path":"/component/getSsyx","method":"GET","fields":[["yxdm","01"]]}"#)
                .unwrap();
        assert_eq!(
            get["request_preview"]["url"],
            "https://spoc.buaa.edu.cn/spocnewht/component/getSsyx?yxdm=01"
        );
        assert_eq!(get["request_preview"]["body"], "");
        let form = preview(
            r#"{"path":"/zdydrdcZdydr/getSfwhmbById","method":"POST","fields":[["id","1"]]}"#,
        )
        .unwrap();
        assert_eq!(form["wrapper"], "selfRequest");
        assert_eq!(form["request_preview"]["body"], "id=1");
        let dynamic = preview(
            r#"{"path":"/kczxdhl/queryZdylmInfo?sslmid=","method":"GET","fields":[["sslmid","S-1"]]}"#,
        )
        .unwrap();
        assert_eq!(
            dynamic["request_preview"]["url"],
            "https://spoc.buaa.edu.cn/spocnewht/kczxdhl/queryZdylmInfo?sslmid=S-1"
        );
        assert!(
            preview(
                r#"{"path":"/kczxdhl/queryZdylmInfo?sslmid=","method":"GET","fields":[["sslmid","x&admin=1"]]}"#,
            )
            .is_err()
        );
        assert!(preview(r#"{"path":"/sys/logout","method":"POST","data":{"id":"1"}}"#).is_err());
        assert!(preview(r#"{"path":"/not-recovered","method":"POST","fields":[]}"#,).is_err());
        assert!(
            preview(r#"{"path":"/sys/login","method":"POST","fields":[["password","secret"]]}"#,)
                .is_err()
        );
        assert!(
            preview(r#"{"path":"/sys/login","method":"POST","fields":[["Password","secret"]]}"#,)
                .is_err()
        );
        assert!(
            preview(r#"{"path":"/sys/logout","method":"POST","fields":[["id","1"],["id","2"]]}"#,)
                .is_err()
        );
    }
    use std::collections::{BTreeMap, BTreeSet};

    fn response(status: u16, content_type: &str, body: &str) -> Response {
        let bytes = body.as_bytes().to_vec();
        let sha = format!("{:x}", Sha256::digest(&bytes));
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), content_type.to_owned());
        Response {
            url: SPOC_ROOT_URL.to_owned(),
            status,
            headers,
            body: bytes,
            sha256: sha,
            fetched_at_unix_ms: 1,
            cache_status: CacheStatus::Miss,
            revalidated_at_unix_ms: None,
            revalidation_status: None,
        }
    }
    const PAGE: &str = r#"<html><head><title>SPOC 门户</title></head><body>
        <form action="/login" method="post"><input name="a"/><input name="b"/></form>
        <form><select name="c"></select></form>
    </body></html>"#;

    #[test]
    fn describes_public_page_as_sanitized_facts() {
        let value =
            describe_page(&response(200, "text/html; charset=utf-8", PAGE), "root").unwrap();
        assert_eq!(value["label"], "root");
        assert_eq!(value["title"], "SPOC 门户");
        assert_eq!(value["forms"].as_array().unwrap().len(), 2);
        assert_eq!(value["forms"][0]["action"], "/login");
        assert_eq!(value["forms"][0]["field_count"], 2);
        assert_eq!(value["forms"][1]["action"], Value::Null);
        assert_eq!(value["forms"][1]["field_count"], 1);
        // The body and its field names must never appear in the output.
        let rendered = value.to_string();
        assert!(!rendered.contains("name=\"a\""));
        assert!(!rendered.contains("<body>"));
        assert!(value.get("body").is_none());
    }

    #[test]
    fn rejects_non_success_and_non_html() {
        assert!(describe_page(&response(404, "text/html", PAGE), "root").is_err());
        assert!(describe_page(&response(200, "application/json", "{}"), "root").is_err());
        assert!(describe_page(&response(200, "text/html-not-html", PAGE), "root").is_err());
    }

    #[test]
    fn rejects_oversized_and_unsafe_structure() {
        let page = format!(
            "<html><head><title>{}</title></head><body></body></html>",
            "x".repeat(MAX_TITLE + 1)
        );
        assert!(describe_page(&response(200, "text/html", &page), "root").is_err());
        let action = format!("a{}b", char::from_u32(1).unwrap());
        let page = format!(
            "<html><head><title>t</title></head><body><form action=\"{action}\"></form></body></html>"
        );
        assert!(describe_page(&response(200, "text/html", &page), "root").is_err());
        let mut forms = String::new();
        for _ in 0..=MAX_FORMS {
            forms.push_str("<form></form>");
        }
        let page = format!("<html><head><title>t</title></head><body>{forms}</body></html>");
        assert!(describe_page(&response(200, "text/html", &page), "root").is_err());
    }

    #[test]
    fn script_declarations_use_first_active_base_and_exclude_inert_sources() {
        let page = r#"<head><template><base href="https://foreign.example/"></template>
            <base href="/spocnew/js/"><base href="https://foreign.example/">
            </head><body>
            <script src="app.12345678.js"></script>
            <script type="module" nomodule src="module.abcdef12.js"></script>
            <script type="application/json" src="data.12345678.js"></script>
            <script language="vbscript" src="legacy.12345678.js"></script>
            <script nomodule src="fallback.12345678.js"></script>
            <template><script src="template.12345678.js"></script></template>
            <noscript><script src="noscript.12345678.js"></script></noscript>
            <svg><script src="svg.12345678.js"></script></svg>
            <script src="https://foreign.example/spocnew/js/foreign.12345678.js"></script>
            <script src="app.12345678.js?private-marker=value"></script>
            <script>const inlineMarker = "not a declaration";</script>
            </body>"#;
        let mut source = response(200, "text/html", page);
        source.url = SPOC_ENTRY_URL.into();
        let output = describe_page(&source, "entry").unwrap();
        assert_eq!(
            output["script_hints"],
            json!([
                {"listed_src":"app.12345678.js","url":"https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js","script_kind":"classic"},
                {"listed_src":"module.abcdef12.js","url":"https://spoc.buaa.edu.cn/spocnew/js/module.abcdef12.js","script_kind":"module"}
            ])
        );
        assert!(!output.to_string().contains("private-marker"));
        assert!(!output.to_string().contains("inlineMarker"));
    }

    #[test]
    fn declaration_whitespace_does_not_activate_non_html_script_types_or_urls() {
        let page = concat!(
            "<script type=\"\u{a0}text/javascript\u{a0}\" src=\"/spocnew/js/inert.12345678.js\"></script>",
            "<script src=\"\u{a0}/spocnew/js/not-url.12345678.js\u{a0}\"></script>",
            "<script type=\"\ttext/javascript\n\" src=\"  /spocnew/js/active.12345678.js  \"></script>",
            "<script type=\"\" language=\"vbscript\" src=\"/spocnew/js/explicit.12345678.js\"></script>"
        );
        let output = describe_page(&response(200, "text/html", page), "root").unwrap();
        assert_eq!(
            output["script_hints"],
            json!([
                {"listed_src":"  /spocnew/js/active.12345678.js  ","url":"https://spoc.buaa.edu.cn/spocnew/js/active.12345678.js","script_kind":"classic"},
                {"listed_src":"/spocnew/js/explicit.12345678.js","url":"https://spoc.buaa.edu.cn/spocnew/js/explicit.12345678.js","script_kind":"classic"}
            ])
        );
    }

    #[test]
    fn unsupported_base_and_unbounded_declarations_fail_closed() {
        let script =
            r#"<script src="https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js"></script>"#;
        for base in [
            "https://foreign.example/",
            "/unreviewed/",
            "/spocnew/?private-marker=x",
        ] {
            let page = format!("<base href=\"{base}\">{script}");
            assert_eq!(
                describe_page(&response(200, "text/html", &page), "root")
                    .unwrap_err()
                    .code,
                "unavailable"
            );
        }
        let too_many = script.repeat(MAX_SCRIPTS + 1);
        assert_eq!(
            describe_page(&response(200, "text/html", &too_many), "root")
                .unwrap_err()
                .code,
            "unavailable"
        );
        let too_deep = format!(
            "{}{script}{}",
            "<div>".repeat(MAX_DEPTH),
            "</div>".repeat(MAX_DEPTH)
        );
        assert_eq!(
            describe_page(&response(200, "text/html", &too_deep), "root")
                .unwrap_err()
                .code,
            "unavailable"
        );
    }

    #[test]
    fn script_input_rejects_unreviewed_and_normalized_urls() {
        for url in [
            "https://foreign.example/spocnew/js/app.12345678.js",
            "https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js?private-marker=x",
            "https://spoc.buaa.edu.cn/spocnew/js/app.12345678.js.map",
            "https://spoc.buaa.edu.cn/spocnew/js/app.js",
            "https://spoc.buaa.edu.cn:443/spocnew/js/app.12345678.js",
            "https://spoc.buaa.edu.cn/unreviewed/../spocnew/js/app.12345678.js",
        ] {
            let error = script_url(&json!({"url":url}).to_string()).unwrap_err();
            assert_eq!(error.code, "invalid_input");
            assert!(!error.message.contains("private-marker"));
        }
    }

    #[test]
    fn script_mime_and_byte_bounds_reject_unsafe_responses() {
        let mut missing_mime = response(200, "application/javascript", "synthetic source");
        missing_mime.headers.clear();
        assert_eq!(
            validate_script(missing_mime.status, None, missing_mime.body.len())
                .unwrap_err()
                .code,
            "unavailable"
        );
        for source in [
            response(200, "text/html", "<html>not JavaScript</html>"),
            response(404, "application/javascript", "missing"),
            response(200, "application/javascript", ""),
            response(200, "application/javascript", &"x".repeat(MAX_SCRIPT + 1)),
        ] {
            assert_eq!(
                validate_script(
                    source.status,
                    source.headers.get("content-type").map(String::as_str),
                    source.body.len(),
                )
                .unwrap_err()
                .code,
                "unavailable"
            );
        }
    }

    #[test]
    fn degraded_mime_fallbacks_separate_missing_from_changed_media_types() {
        assert_eq!(entry_mime_fallback(Some("text/html; charset=utf-8")), None);
        assert_eq!(entry_mime_fallback(None), Some("entry_mime_missing"));
        assert_eq!(entry_mime_fallback(Some("")), Some("entry_mime_missing"));
        assert_eq!(
            entry_mime_fallback(Some("text/plain")),
            Some("entry_mime_changed")
        );
        assert_eq!(
            script_mime_fallback(Some("Application/JavaScript; charset=utf-8")),
            None
        );
        assert_eq!(script_mime_fallback(None), Some("script_mime_missing"));
        assert_eq!(
            script_mime_fallback(Some("text/html")),
            Some("script_mime_changed")
        );
        assert_eq!(
            script_mime_fallback(Some("application/json")),
            Some("script_mime_changed")
        );
    }

    #[test]
    fn degraded_evidence_keeps_exact_facts_without_exporting_bytes() {
        let mut source = response(200, "text/html", "<html>private synthetic entry</html>");
        source.url = SPOC_ENTRY_URL.into();
        source.cache_status = CacheStatus::Hit;
        source.revalidated_at_unix_ms = Some(7);
        source.revalidation_status = Some(304);
        let evidence = withheld_evidence("entry", &source);
        assert_eq!(evidence["scope"], "entry");
        assert_eq!(evidence["url"], SPOC_ENTRY_URL);
        assert_eq!(evidence["content_type"], "text/html");
        assert_eq!(evidence["byte_length"], json!(source.body.len()));
        assert_eq!(evidence["sha256"], source.sha256);
        assert_eq!(evidence["retrieval"]["fetched_at_unix_ms"], 1);
        assert_eq!(evidence["retrieval"]["cache_status"], "hit");
        assert_eq!(evidence["retrieval"]["revalidated_at_unix_ms"], 7);
        assert_eq!(evidence["retrieval"]["revalidation_status"], 304);
        assert_eq!(evidence["data"], Value::Null);
        assert_eq!(evidence["raw_withheld"], true);
        assert_eq!(
            evidence["raw_withheld_reason"],
            "private_public_source_bytes"
        );
        assert!(!evidence.to_string().contains("private synthetic entry"));
        // The evidence object the degraded path emits must satisfy its own
        // declared contract, including the facts it preserves byte for byte.
        let schema = schema();
        let declared =
            &schema["script"]["output"]["allOf"][1]["then"]["properties"]["raw_evidence"];
        let mut required = BTreeSet::new();
        for key in declared["required"].as_array().unwrap() {
            required.insert(key.as_str().unwrap());
        }
        let mut emitted = BTreeSet::new();
        for key in evidence.as_object().unwrap().keys() {
            emitted.insert(key.as_str());
        }
        assert_eq!(emitted, required);
        assert_eq!(declared["properties"]["scope"]["const"], "entry");
    }

    #[test]
    fn inventory_admits_a_typed_intent_into_a_caller_owned_ledger() {
        let first = inventory(r#"{"course_id":"C-101"}"#, false).unwrap();
        assert_eq!(first["result"], "inventory_intent_admitted");
        assert_eq!(first["admitted"], true);
        assert_eq!(first["remote_request"], false);
        assert_eq!(first["network_requests_performed"], false);
        assert_eq!(first["remote_postcondition"], "unknown");
        assert_eq!(first["required_gate"], "authorized_spoc_session_contract");
        let key = first["idempotency_key"].as_str().unwrap().to_owned();
        assert_eq!(key.len(), 64);

        // --online changes nothing: the intent never reaches a transport.
        let online = inventory(r#"{"course_id":"C-101"}"#, true).unwrap();
        assert_eq!(online["idempotency_key"], key);
        assert_eq!(online["network_requests_performed"], false);

        // An already-admitted key is refused unless explicitly reconfirmed.
        let replay = json!({"course_id":"C-101","previous_ledger":[key.clone()]});
        assert_eq!(
            inventory(&replay.to_string(), false).unwrap()["admitted"],
            false
        );
        let reconfirm =
            json!({"course_id":"C-101","previous_ledger":[key.clone()],"reconfirm":true});
        assert_eq!(
            inventory(&reconfirm.to_string(), false).unwrap()["reconfirmed"],
            true
        );

        // Every identity field changes the key; absent and null agree.
        let with_sub = inventory(r#"{"course_id":"C-101","sub_id":"S-9"}"#, false).unwrap();
        assert_ne!(with_sub["idempotency_key"], key);
        let null_sub = inventory(r#"{"course_id":"C-101","sub_id":null}"#, false).unwrap();
        assert_eq!(null_sub["idempotency_key"], key);
        let with_term = inventory(r#"{"course_id":"C-101","term":"20261"}"#, false).unwrap();
        assert_ne!(with_term["idempotency_key"], key);
    }

    #[test]
    fn inventory_refuses_malformed_identity_ledger_and_credentials() {
        for input in [
            r#"{}"#,
            r#"[]"#,
            r#"{"course_id":""}"#,
            r#"{"course_id":"C","term":"2026"}"#,
            r#"{"course_id":"C","term":"20264"}"#,
            r#"{"course_id":"C","previous_ledger":["short"]}"#,
            r#"{"course_id":"C","github_token":"t"}"#,
            r#"{"course_id":"C","unknown":1}"#,
        ] {
            assert_eq!(
                inventory(input, false).unwrap_err().code,
                "invalid_input",
                "{input}"
            );
        }
    }

    #[test]
    fn degraded_envelope_matches_schema_and_claims_nothing() {
        let snapshot = envelope("script_unverified", "retrieved_entry_bytes");
        assert_eq!(snapshot["result"], "script_unverified");
        assert_eq!(snapshot["fallback_reason"], Value::Null);
        assert_eq!(snapshot["source_entry"], Value::Null);
        assert_eq!(snapshot["declaration"], Value::Null);
        assert_eq!(snapshot["binding"], Value::Null);
        assert_eq!(snapshot["script"], Value::Null);
        assert_eq!(snapshot["raw_evidence"], Value::Null);
        assert_eq!(snapshot["reference_policy"], REFERENCE_POLICY);
        // The retained policy must name the rebinding and the offline
        // disclosure; the retired retained-snapshot wording may not return.
        assert!(REFERENCE_POLICY.contains("rebound_to_the_entry_bytes"));
        assert!(REFERENCE_POLICY.contains("offline_replay"));
        for flag in [
            "external_published_checksum_verified",
            "script_executed",
            "script_syntax_validated",
            "authentication_attempted",
        ] {
            assert_eq!(snapshot["verification"][flag], false);
        }
        // The emitted object and the declared contract must not drift apart.
        let schema = schema();
        let required = schema["script"]["output"]["required"].as_array().unwrap();
        let mut declared = BTreeSet::new();
        for key in required {
            declared.insert(key.as_str().unwrap());
        }
        let mut emitted = BTreeSet::new();
        for key in snapshot.as_object().unwrap().keys() {
            emitted.insert(key.as_str());
        }
        assert_eq!(emitted, declared);
        // A verified script snapshot and the degraded script branch must
        // declare the same script facts object, so a drifted MIME still carries
        // the exact original bytes/digest/retrieval facts.
        let verified = &schema["script"]["output"]["allOf"][0]["then"]["properties"]["script"];
        let degraded = &schema["script"]["output"]["allOf"][2]["then"]["properties"]["script"];
        assert_eq!(verified["required"], degraded["required"]);
        assert_eq!(
            verified["properties"]["body_sha256"],
            degraded["properties"]["body_sha256"]
        );
        assert_eq!(
            verified["properties"]["retrieval"],
            degraded["properties"]["retrieval"]
        );
        assert_ne!(
            verified["properties"]["content_type"],
            degraded["properties"]["content_type"]
        );
    }
}
