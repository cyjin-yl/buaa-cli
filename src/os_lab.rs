//! Reviewed JumpServer reads and non-executing, explicitly authorized tunnel plans.
use crate::html::{ChallengeAssessment, assess_challenge_body};
use crate::{
    governor::{FollowupError, Governor, Outcome},
    net::{self, Error},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Read;
use zeroize::Zeroizing;

const HOST: &str = "buaaos.studio";
const LIMIT: u64 = 4 * 1024 * 1024;
/// This module has no submission phase: `plan` is a pure local preview and
/// `read` is one bounded GET. Root members naming a write/submit/execute intent
/// are refused explicitly instead of being reported as merely unknown fields, so
/// no caller can believe it asked for a commit.
const SUBMISSION_MEMBERS: &[&str] = &[
    "submit", "commit", "execute", "exec", "run", "deploy", "install", "upload", "write", "mutate",
    "mutation", "action", "command", "tunnel", "helper",
];
const SUBMISSION_REFUSAL: &str = "OS lab submission is unsupported: plan is an offline preview that never connects and read performs one bounded read-only GET, so no helper upload, shell command, terminal, tunnel or Git write is performed";
fn invalid() -> Error {
    Error::new("invalid_input", "invalid reviewed OS lab request")
}
fn submission_refusal() -> Error {
    Error::new("unsupported", SUBMISSION_REFUSAL)
}
fn within_limit(bytes: usize) -> bool {
    bytes as u64 <= LIMIT
}

struct SubmissionMembers(bool);
impl<'de> serde::Deserialize<'de> for SubmissionMembers {
    /// Root member names only; every value is skipped without being parsed or
    /// retained, and duplicate members stay visible to the later strict parse.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = SubmissionMembers;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut m: M,
            ) -> Result<Self::Value, M::Error> {
                let mut found = false;
                while let Some(key) = m.next_key::<String>()? {
                    let name = key
                        .bytes()
                        .filter(u8::is_ascii_alphanumeric)
                        .map(|byte| byte.to_ascii_lowercase())
                        .collect::<Vec<_>>();
                    found |= SUBMISSION_MEMBERS
                        .iter()
                        .any(|member| member.as_bytes() == name.as_slice());
                    m.next_value::<serde::de::IgnoredAny>()?;
                }
                Ok(SubmissionMembers(found))
            }
        }
        d.deserialize_map(Visitor)
    }
}
fn declares_submission(input: &str) -> Result<bool, Error> {
    serde_json::from_str::<SubmissionMembers>(input)
        .map(|members| members.0)
        .map_err(|_| invalid())
}

/// This secret-bearing request must come directly from stdin, never argv or a receipt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    host: String,
    #[serde(deserialize_with = "secret")]
    csrftoken: Zeroizing<String>,
    #[serde(deserialize_with = "secret")]
    sessionid: Zeroizing<String>,
    asset_id: Option<String>,
}
fn secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 4096
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn parse(input: &str) -> Result<Request, Error> {
    require_object(input)?;
    if declares_submission(input)? {
        return Err(submission_refusal());
    }
    let r: Request = serde_json::from_str(input).map_err(|_| invalid())?;
    if r.host != HOST
        || !token(&r.csrftoken)
        || !token(&r.sessionid)
        || r.asset_id.as_deref().is_some_and(|v| !identifier(v))
    {
        return Err(invalid());
    }
    Ok(r)
}
fn require_object(input: &str) -> Result<(), Error> {
    if input
        .as_bytes()
        .iter()
        .copied()
        .find(|&byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        != Some(b'{')
    {
        return Err(invalid());
    }
    Ok(())
}
fn sensitive_echo(body: &[u8]) -> bool {
    if let Ok(v) = serde_json::from_slice::<JsonPrivacy>(body) {
        return v.0;
    }
    sensitive_text(body)
}
struct JsonPrivacy(bool);
impl<'de> serde::Deserialize<'de> for JsonPrivacy {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = JsonPrivacy;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut m: M,
            ) -> Result<Self::Value, M::Error> {
                let mut sensitive = false;
                while let Some(k) = m.next_key::<String>()? {
                    sensitive |= sensitive_text(k.as_bytes());
                    sensitive |= m.next_value::<JsonPrivacy>()?.0;
                }
                Ok(JsonPrivacy(sensitive))
            }
            fn visit_seq<S: serde::de::SeqAccess<'de>>(
                self,
                mut s: S,
            ) -> Result<Self::Value, S::Error> {
                let mut sensitive = false;
                while let Some(v) = s.next_element::<JsonPrivacy>()? {
                    sensitive |= v.0;
                }
                Ok(JsonPrivacy(sensitive))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(JsonPrivacy(sensitive_text(v.as_bytes())))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(JsonPrivacy(false))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(JsonPrivacy(false))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(JsonPrivacy(false))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(JsonPrivacy(false))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(JsonPrivacy(false))
            }
        }
        d.deserialize_any(Visitor)
    }
}
fn sensitive_value(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| sensitive_text(key.as_bytes()) || sensitive_value(value)),
        Value::Array(values) => values.iter().any(sensitive_value),
        Value::String(text) => sensitive_text(text.as_bytes()),
        _ => false,
    }
}
fn safe_content_type(ct: Option<&str>) -> Option<&'static str> {
    match ct?.split(';').next()?.trim() {
        v if v.eq_ignore_ascii_case("application/json") => Some("application/json"),
        v if v.eq_ignore_ascii_case("text/html") => Some("text/html"),
        v if v.eq_ignore_ascii_case("text/plain") => Some("text/plain"),
        v if v.eq_ignore_ascii_case("application/octet-stream") => Some("application/octet-stream"),
        _ => None,
    }
}
fn submitted_echo(value: &Value, secrets: &[&str]) -> bool {
    // A projected field may carry the credential literally, base64-encoded or
    // percent-encoded; every reversible form is refused.
    let contains = |text: &str| {
        secrets
            .iter()
            .any(|secret| !secret.is_empty() && crate::net::carries_secret(text.as_bytes(), secret))
    };
    match value {
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| contains(key) || submitted_echo(value, secrets)),
        Value::Array(values) => values.iter().any(|value| submitted_echo(value, secrets)),
        Value::String(text) => contains(text),
        Value::Number(_) | Value::Bool(_) | Value::Null => contains(&value.to_string()),
    }
}
fn release_response(value: Value, secrets: &[&str]) -> Result<Value, Error> {
    if submitted_echo(&value, secrets) {
        Err(Error::new(
            "unsafe_response",
            "OS lab response withheld because it echoes submitted credentials",
        ))
    } else {
        Ok(value)
    }
}
fn sensitive_text(body: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"session",
        b"cookie",
        b"token",
        b"ticket",
        b"authorization",
        b"credential",
        b"password",
        b"passwd",
        b"secret",
        b"csrf",
        b"execution",
        b"<input",
        b"<form",
        b"bearer",
        b"jwt",
        b"nonce",
        b"loginname",
        b"login_name",
        b"\\u",
        b"\\x",
        b"&#",
    ];
    MARKERS.iter().any(|marker| {
        body.windows(marker.len())
            .any(|window| window.eq_ignore_ascii_case(marker))
    })
}
fn evidence(
    body: &[u8],
    ct: Option<&str>,
    reason: &str,
    assessment: &ChallengeAssessment,
    authenticated: bool,
) -> Value {
    // An authenticated unknown response may echo credentials in arbitrary
    // encodings or fields. Its original bytes are never a safe raw fallback.
    let retain =
        !authenticated && matches!(assessment, ChallengeAssessment::Clear) && !sensitive_echo(body);
    json!({"result":"fallback","raw_base64":retain.then(||STANDARD.encode(body)),"content_type":safe_content_type(ct),"byte_count":body.len(),"sha256":format!("{:x}",Sha256::digest(body)),"fallback_reason":reason,"raw_withheld":!retain,"raw_provenance":if retain {"original_response"} else {"withheld_unsafe_or_unreviewed_response"}})
}
fn response_assessment(
    header_challenge: bool,
    body: &[u8],
    ct: Option<&str>,
    complete: bool,
) -> ChallengeAssessment {
    if header_challenge {
        ChallengeAssessment::Detected
    } else {
        assess_challenge_body(body, ct, complete)
    }
}
fn response_content_type(headers: &reqwest::header::HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(reqwest::header::CONTENT_TYPE).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(());
    }
    first
        .map(|value| value.to_str().map_err(|_| ()))
        .transpose()
}
/// Parse retained bytes without network access. Authenticated reads project only
/// the fields needed for asset selection; offline reviewed originals remain intact.
pub fn parse_assets(body: &[u8], content_type: Option<&str>) -> Value {
    let assessment = assess_challenge_body(body, content_type, true);
    parse_assets_assessed(body, content_type, &assessment, false)
}
fn parse_assets_assessed(
    body: &[u8],
    content_type: Option<&str>,
    assessment: &ChallengeAssessment,
    authenticated: bool,
) -> Value {
    if !matches!(assessment, ChallengeAssessment::Clear) {
        return evidence(
            body,
            content_type,
            "response not admitted after challenge review",
            assessment,
            authenticated,
        );
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v)
            if !sensitive_value(&v)
                && v.get("results").and_then(Value::as_array).is_some_and(|a| {
                    a.iter().all(|x| {
                        x.get("id").and_then(Value::as_str).is_some_and(identifier)
                            && x.get("name").is_some_and(Value::is_string)
                            && x.get("hostname").is_some_and(Value::is_string)
                    })
                }) =>
        {
            let response = if authenticated {
                let results=v["results"].as_array().expect("validated results").iter().map(|item|json!({"id":item["id"],"name":item["name"],"hostname":item["hostname"]})).collect::<Vec<_>>();
                json!({"results":results})
            } else {
                v
            };
            json!({"result":"assets","response":response,"pagination":"only requested offset=0 limit=15; not a complete inventory"})
        }
        _ => evidence(
            body,
            content_type,
            "asset_shape_unknown",
            assessment,
            authenticated,
        ),
    }
}
/// One request, one lease; secrets are neither cached nor returned. The caller
/// must own stdin in a Zeroizing buffer. Reqwest's internal header copies cannot
/// be guaranteed to be zeroized by this module.
///
/// Read-only by construction: the single request is a GET, no other verb is
/// built anywhere in this module, and there is no submission phase to opt into.
/// Bounded: the body stops at `LIMIT + 1` bytes, so a larger body is refused
/// rather than buffered, and redirects are never followed.
pub fn read_stdin(input: &str, online: bool) -> Result<Value, Error> {
    if !online {
        return Err(Error::new(
            "offline",
            "OS lab network access requires explicit online authorization",
        ));
    }
    let r = parse(input)?;
    let url = match &r.asset_id {
        Some(id) => {
            format!("https://{HOST}/api/v1/perms/users/assets/{id}/system-users/?cache_policy=1")
        }
        None => {
            format!("https://{HOST}/api/v1/perms/users/assets/?offset=0&limit=15&display=1&draw=1")
        }
    };
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|_| invalid())?;
    let g = Governor::open()
        .map_err(|_| Error::new("governor_error", "shared governor unavailable"))?;
    let cookie = Zeroizing::new(format!(
        "csrftoken={}; sessionid={}",
        r.csrftoken.as_str(),
        r.sessionid.as_str()
    ));
    let mut header =
        reqwest::header::HeaderValue::from_str(cookie.as_str()).map_err(|_| invalid())?;
    header.set_sensitive(true);
    drop(cookie);
    let mut lease = net::acquire(&g)?;
    let request = client
        .get(url)
        .header(reqwest::header::COOKIE, header)
        .timeout(std::time::Duration::from_secs(30));
    let response = match lease.start_request(|| request.send()) {
        Ok(result) => result,
        Err(FollowupError::Governor(_)) => {
            return Err(Error::new(
                "governor_error",
                "cannot admit OS lab request; pending outcome retained",
            ));
        }
    };
    let mut response = match response {
        Ok(v) => v,
        Err(_) => {
            lease.finish(Outcome::NetworkFailure).map_err(|_| {
                Error::new("governor_error", "cannot persist OS lab request outcome")
            })?;
            return Err(Error::new("network_error", "OS lab request failed"));
        }
    };
    let status = response.status().as_u16();
    let retry = response
        .headers()
        .contains_key(reqwest::header::RETRY_AFTER);
    let retry_after = response
        .headers()
        .get_all("retry-after")
        .iter()
        .find_map(|value| value.to_str().ok())
        .map(str::to_owned);
    let ct = response_content_type(response.headers());
    let mime_reviewed = ct.is_ok();
    let ct = ct.unwrap_or(None).map(str::to_owned);
    let header_challenge = response
        .headers()
        .iter()
        .any(|(k, v)| net::challenge_header(k.as_str(), v.as_bytes()));
    // A newly issued session cookie is a credential this client never
    // submitted and cannot revoke. Its value must never reach the caller.
    let issued_cookie = net::issues_session_cookie(response.headers());
    if lease
        .observe_http_many(
            status,
            response
                .headers()
                .get_all("retry-after")
                .iter()
                .map(|value| value.to_str().ok()),
            header_challenge,
        )
        .is_err()
    {
        drop(response);
        return Err(Error::new(
            "governor_error",
            "cannot persist OS lab HTTP headers",
        ));
    }
    let mut bytes = Vec::new();
    let read = response.by_ref().take(LIMIT + 1).read_to_end(&mut bytes);
    let complete = read.is_ok() && within_limit(bytes.len());
    let mut assessment = response_assessment(header_challenge, &bytes, ct.as_deref(), complete);
    if !mime_reviewed && matches!(&assessment, ChallengeAssessment::Clear) {
        assessment = ChallengeAssessment::Unreviewed;
    }
    // Cancel any unread body before making the shared lease available again.
    drop(response);
    let challenge = matches!(&assessment, ChallengeAssessment::Detected);
    // The complete admitted or refused result is computed while the original
    // lease is still held; the lease settles exactly once afterwards.
    let result = if matches!(status, 401 | 403) || challenge {
        Err(response_refusal(status, retry, &assessment)
            .expect("authentication refusal classified"))
    } else if read.is_err() {
        Err(Error::new("network_error", "OS lab body read failed"))
    } else if !within_limit(bytes.len()) {
        Err(Error::new("body_limit", "OS lab body exceeds limit"))
    } else if let Some(error) = response_refusal(status, retry, &assessment) {
        Err(error)
    }
    // A response that issued a session cookie carries a credential this
    // client never submitted; its body is never projected.
    else {
        admit_body(
            &bytes,
            ct.as_deref(),
            &assessment,
            r.asset_id.is_none(),
            issued_cookie,
            &[r.csrftoken.as_str(), r.sessionid.as_str()],
        )
        .map(read_contract)
    };
    lease
        .finish(Outcome::Http {
            status,
            retry_after: retry_after.as_deref(),
            challenge,
            network_failure: !complete,
        })
        .map_err(|_| Error::new("governor_error", "cannot persist OS lab request outcome"))?;
    result
}

/// Record the read contract on an admitted payload: exactly one GET inside the
/// byte bound and no mutation. The parsers stay pure projections so retained
/// offline bytes reuse them without claiming a request happened.
fn read_contract(mut value: Value) -> Value {
    if value.is_object() {
        value["read_only"] = json!(true);
        value["requests_performed"] = json!(1);
        value["body_limit_bytes"] = json!(LIMIT);
    }
    value
}

fn admit_body(
    bytes: &[u8],
    ct: Option<&str>,
    assessment: &ChallengeAssessment,
    assets: bool,
    issued_cookie: bool,
    secrets: &[&str],
) -> Result<Value, Error> {
    if issued_cookie {
        return Err(Error::new(
            "session_cookie_refused",
            "OS lab response issued a session cookie; response withheld",
        ));
    }
    let value = if assets {
        parse_assets_assessed(bytes, ct, assessment, true)
    } else {
        parse_system_users_assessed(bytes, ct, assessment)
    };
    release_response(value, secrets)
}
fn response_refusal(status: u16, retry: bool, assessment: &ChallengeAssessment) -> Option<Error> {
    if status == 401 {
        Some(Error::new(
            "auth_latched",
            "OS lab HTTP 401 authentication refusal; shared safety latched; no retry",
        ))
    } else if status == 403 {
        Some(Error::new(
            "auth_latched",
            "OS lab HTTP 403 authentication refusal; shared safety latched; no retry",
        ))
    } else if matches!(assessment, ChallengeAssessment::Detected) {
        Some(Error::new(
            "auth_latched",
            "OS lab confirmed challenge; shared safety latched; no retry",
        ))
    } else if status == 429 {
        Some(Error::new(
            "rate_limited",
            "OS lab HTTP 429 rate limit; shared cooldown recorded; no retry",
        ))
    } else if retry {
        Some(Error::new(
            "rate_limited",
            "OS lab Retry-After cooldown recorded; no retry",
        ))
    } else if matches!(assessment, ChallengeAssessment::Unreviewed) {
        Some(Error::new(
            "remote_refusal",
            "OS lab response could not be safely reviewed; admission refused without retry",
        ))
    } else if status != 200 {
        Some(Error::new(
            "remote_refusal",
            "OS lab HTTP refusal; no retry",
        ))
    } else {
        None
    }
}

fn parse_system_users_assessed(
    bytes: &[u8],
    ct: Option<&str>,
    assessment: &ChallengeAssessment,
) -> Value {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v)
            if matches!(assessment, ChallengeAssessment::Clear)
                && !sensitive_value(&v)
                && v.as_array().is_some_and(|a| {
                    a.iter()
                        .all(|x| x.get("id").and_then(Value::as_str).is_some_and(identifier))
                }) =>
        {
            let users = v
                .as_array()
                .expect("validated users")
                .iter()
                .map(|item| json!({"id":item["id"]}))
                .collect::<Vec<_>>();
            json!({"result":"system_users","response":users})
        }
        _ => evidence(bytes, ct, "system_user_shape_unknown", assessment, true),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanRequest {
    host: String,
    asset: String,
    system_user: String,
    local_port: u16,
    target_ipv4: std::net::Ipv4Addr,
    target_port: u16,
    repository: String,
    confirm: bool,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct PeerKey {
    host: std::net::Ipv4Addr,
    port: u16,
    key_type: String,
    fingerprint: String,
}

fn deserialize_optional_peer_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PeerKey>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct ObjectPeerKey(
        #[serde(deserialize_with = "crate::timetable::deserialize_object")] PeerKey,
    );

    Option::<ObjectPeerKey>::deserialize(deserializer).map(|peer| peer.map(|peer| peer.0))
}

const ROUTE_BLOCKER: &str = "pinned_jump_host_observed_nxdomain";
const KEY_TYPES: &[&str] = &[concat!("ssh-", "ed25519"), "ecdsa-sha2-nistp256", "ssh-rsa"];
const GIT_OPERATIONS: &[&str] = &["ls-remote", "clone", "fetch"];

fn host_reachability() -> Value {
    json!({"outcome":"nxdomain","observed_on":"2026-11-16",
        "source":"recorded_observation_not_probed"})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitIntent {
    operation: String,
    repository: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidationRequest {
    host: String,
    target_ipv4: std::net::Ipv4Addr,
    target_port: u16,
    #[serde(default, deserialize_with = "deserialize_optional_peer_key")]
    known_host: Option<PeerKey>,
    #[serde(default, deserialize_with = "deserialize_optional_peer_key")]
    peer_identity: Option<PeerKey>,
    repository: String,
    #[serde(deserialize_with = "crate::timetable::deserialize_object")]
    git: GitIntent,
    authorization_scope: Vec<u8>,
}

fn validation_refusal(r: &ValidationRequest) -> (&'static str, Option<bool>) {
    let Some(pin) = &r.known_host else {
        return ("missing_host_key_pin", None);
    };
    if pin.host.is_unspecified()
        || pin.port == 0
        || pin.host != r.target_ipv4
        || pin.port != r.target_port
        || !KEY_TYPES.contains(&pin.key_type.as_str())
    {
        return ("invalid_host_key_pin", None);
    }
    let mut digest = [0u8; 33];
    let valid = pin
        .fingerprint
        .strip_prefix("SHA256:")
        .is_some_and(|encoded| {
            encoded.len() == 43
                && matches!(
                    base64::engine::general_purpose::STANDARD_NO_PAD
                        .decode_slice(encoded, &mut digest),
                    Ok(32)
                )
        });
    if !valid {
        return ("invalid_host_key_fingerprint", None);
    }
    let Some(peer) = &r.peer_identity else {
        return ("missing_peer_identity", None);
    };
    if peer != pin {
        return ("peer_identity_mismatch", Some(false));
    }
    if !GIT_OPERATIONS.contains(&r.git.operation.as_str()) {
        return ("git_operation_not_allowlisted", Some(true));
    }
    if r.git.repository != r.repository {
        return ("git_repository_mismatch", Some(true));
    }
    (ROUTE_BLOCKER, Some(true))
}

/// Compare supplied SSH peer data to an operator's out-of-band binding and
/// validate Git intent without observing any remote service.
pub fn validate_plan(input: &str) -> Result<Value, Error> {
    require_object(input)?;
    if declares_submission(input)? {
        return Err(submission_refusal());
    }
    let r: ValidationRequest = serde_json::from_str(input).map_err(|_| invalid())?;
    if !identifier(&r.repository)
        || !identifier(&r.git.repository)
        || !valid_scope(&r.authorization_scope)
    {
        return Err(invalid());
    }
    let (reason, matches) = if r.host == HOST {
        validation_refusal(&r)
    } else {
        ("unpinned_jump_host", None)
    };
    let reachability = (r.host == HOST).then(host_reachability);
    Ok(
        json!({"result":"plan_validation","plan_usable_as_is":false,"reason":reason,
        "host_reachability":reachability,"supplied_peer_matches_pin":matches,"peer_verified":false,
        "inputs_validated":reason == ROUTE_BLOCKER,"decision_table":decision_table(&r.authorization_scope),
        "authorization_source":"caller_assertion","executed":false,"network_access":false,
        "requests_performed":0,"writes_performed":0}),
    )
}
/// The seven distinct authorization boundaries in reviewed order. These are
/// the same boundaries the plan's required_parameters list names, expressed as
/// an ordered workflow the caller may claim authorization for. The eighth
/// boundary, the shared governor policy, is a system contract that no caller
/// can claim, so the workflow's seventh step names the Git/SSH boundary and
/// the governor stays the system's own obligation.
const WORKFLOW_STEPS: &[(u8, &str, &str)] = &[
    (
        1,
        "owner authorization for asset, system user, terminal and destination",
        "only the owner can authorize which asset, system user, terminal and destination are reachable; a caller claim does not prove it",
    ),
    (
        2,
        "separately authorized remote helper upload",
        "uploading the remote helper needs its own owner authorization",
    ),
    (
        3,
        "separately authorized shell echo configuration, chmod and helper execution",
        "configuring the shell, changing permissions and running the helper need separate owner authorization",
    ),
    (
        4,
        "helper startup synchronization: QAQ plus a 16-character synchronization token",
        "the helper must be synchronized before its channel can be used",
    ),
    (
        5,
        "historical helper-compatible hex transport and SMUX client; native Koko is not a SMUX server",
        "the historical helper protocol is not the current deployment contract",
    ),
    (
        6,
        "reviewed bounded stream lifetime and shared governor policy",
        "the stream must have a reviewed bounded lifetime and obey the shared governor",
    ),
    (
        7,
        "independent SSH host-key verification, SSH authentication, repository authorization and exact Git operation permission",
        "SSH host-key verification, SSH authentication, repository authorization and exact Git operation permission are independent boundaries",
    ),
];
/// The complete authorization boundary list in reviewed order; the workflow's
/// required_parameters and the plan's required_parameters share these exact
/// strings, so a workflow decision table and a plan cannot drift apart.
const WORKFLOW_REQUIRED: &[&str] = &[
    WORKFLOW_STEPS[0].1,
    WORKFLOW_STEPS[1].1,
    WORKFLOW_STEPS[2].1,
    WORKFLOW_STEPS[3].1,
    WORKFLOW_STEPS[4].1,
    WORKFLOW_STEPS[5].1,
    WORKFLOW_STEPS[6].1,
];
/// One caller-claimed authorization scope. The scope is an array of distinct
/// positive step identifiers, never an object or any other shape. The host is
/// the only other reviewed member and must name the OS lab origin.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkflowRequest {
    host: String,
    authorization_scope: Vec<u8>,
}
/// An explicit authorized SSH/git workflow. The caller declares which of the
/// seven authorization boundaries it claims authorization for; the workflow
/// returns an ordered decision table where `claimed` reflects the caller's
/// assertion, `authorized` carries that claim through, and `verified` stays
/// false for every step because no offline invocation can verify a remote
/// permission. It opens no socket, reads no environment, file or clock state
/// and mutates nothing, so it is the same pure-local contract as `plan` and
/// it refuses a submission member the way `plan` does.
pub fn workflow(input: &str) -> Result<Value, Error> {
    require_object(input)?;
    if declares_submission(input)? {
        return Err(submission_refusal());
    }
    let r: WorkflowRequest = serde_json::from_str(input).map_err(|_| invalid())?;
    if r.host != HOST || !valid_scope(&r.authorization_scope) {
        return Err(invalid());
    }
    let claimed = r.authorization_scope;
    let status = if claimed.is_empty() {
        "no_claims"
    } else if claimed.len() == WORKFLOW_STEPS.len() {
        "fully_claimed_unverified"
    } else {
        "partially_claimed_unverified"
    };
    let decision_table = decision_table(&claimed);
    Ok(json!({"result":"workflow","executed":false,"status":status,
        "intent":"explicit_authorized_ssh_git_workflow","host":HOST,
        "listen":"127.0.0.1:0","target":"0.0.0.0:0",
        "git_url":format!("ssh://git@127.0.0.1:0/{HOST}"),"tls_verification":true,
        "decision_table":decision_table,
        "plan_usable_as_is":false,"reason":ROUTE_BLOCKER,"host_reachability":host_reachability(),
        "authorization_source":"caller_assertion",
        "authorization_scope":claimed,
        "confirmation_scope":"caller authorization scope; claims are not verification",
        "network_access":false,"requests_performed":0,"writes_performed":0,
        "submission_supported":false,"required_parameters":WORKFLOW_REQUIRED,
        "execution":"Not executed. Caller-claimed authorization is an assertion, not a verification: every step's verified stays false offline, and the workflow never connects, opens a tunnel, uploads a helper, runs a shell command or performs a Git operation."}))
}

fn valid_scope(scope: &[u8]) -> bool {
    let max_step = WORKFLOW_STEPS.len() as u8;
    scope.len() <= WORKFLOW_STEPS.len()
        && scope
            .iter()
            .enumerate()
            .all(|(i, step)| (1..=max_step).contains(step) && !scope[..i].contains(step))
}

fn decision_table(scope: &[u8]) -> Vec<Value> {
    WORKFLOW_STEPS.iter().map(|&(number, name, rationale)| {
        let claimed = scope.contains(&number);
        json!({"step":number,"name":name,"claimed":claimed,"authorized":claimed,"verified":false,"rationale":rationale})
    }).collect()
}
/// Pure local preview: it opens no socket, reads no environment, file or clock
/// state and mutates nothing, so the same reviewed request always yields the
/// same plan. No helper, SSH, tunnel, Git or submission phase exists here; the
/// declared negatives in the result are the whole contract.
pub fn connection_plan(input: &str) -> Result<Value, Error> {
    require_object(input)?;
    if declares_submission(input)? {
        return Err(submission_refusal());
    }
    let r: PlanRequest = serde_json::from_str(input).map_err(|_| invalid())?;
    if r.host != HOST
        || !identifier(&r.asset)
        || !identifier(&r.system_user)
        || r.local_port == 0
        || r.target_port == 0
        || !identifier(&r.repository)
        || !r.confirm
    {
        return Err(invalid());
    }
    let mut connect = Vec::with_capacity(7);
    connect.push(0);
    connect.extend(r.target_ipv4.octets());
    connect.extend(r.target_port.to_le_bytes());
    Ok(
        json!({"result":"connection_plan","executed":false,"network_access":false,
        "requests_performed":0,"writes_performed":0,"submission_supported":false,
        "intent":"preview_os_lab_git_tunnel",
        "plan_usable_as_is":false,"reason":ROUTE_BLOCKER,"host_reachability":host_reachability(),
        "host":HOST,"asset_id":r.asset,"system_user_id":r.system_user,
        "listen":format!("127.0.0.1:{}",r.local_port),"target":format!("{}:{}",r.target_ipv4,r.target_port),
        "target_source":"caller_supplied_not_verified","target_exists":null,"authorization_verified":false,
        "deployment_verified":false,"native_jumpserver_smux":null,
        "historical_reference_uses_native_smux":false,
        "helper_installation_authorized":null,"helper_execution_authorized":null,"target_access_authorized":null,
        "confirmation_scope":"local preview only; confirm and caller-supplied target are not authorization evidence",
        "protocol_source":{"repository":"https://github.com/karin0/jumpserver-proxy","commit":"62c94e1187dbd4ded397f1e207bee3649bc98660","classification":"historical_remote_helper_protocol_not_current_deployment_contract"},
        "websocket":format!("wss://{HOST}/koko/ws/terminal/?target_id={}&type=asset&system_user_id={}",r.asset,r.system_user),
        "git_url":format!("ssh://git@127.0.0.1:{}/{}",r.local_port,r.repository),"tls_verification":true,
        "required_parameters":WORKFLOW_REQUIRED,
        "envelope_fields":["data","id","type"],"terminal_types":["CONNECT","TERMINAL_INIT","TERMINAL_RESIZE","TERMINAL_DATA","PING"],
        "console_encoding":"historical helper channel: lowercase ASCII hex plus CR outbound; filter CR/LF and helper markers ! , ? before inbound hex decoding; synchronize before use",
        "smux_connect_bytes":connect,"smux_replies":{"connect_success":99,"connect_failure":1,"address_read_failure":2,"ping_command":1,"ping_reply":55,"exit_command":2,"exit_reply":66},
        "execution":"Not executed. Historical helper TCP success would not prove SSH authentication or Git access. Caller-supplied target, repository and IDs are syntax-checked only; current permissions, helper availability and deployment behavior remain unknown."}),
    )
}
pub fn schema() -> Value {
    let identifier =
        json!({"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9_-]+$"});
    let secret = json!({"type":"string","minLength":1,"maxLength":4096,"pattern":"^[A-Za-z0-9_-]+$","writeOnly":true});
    let read = json!({"type":"object","additionalProperties":false,"required":["host","csrftoken","sessionid"],"properties":{"host":{"const":HOST},"csrftoken":secret,"sessionid":secret,"asset_id":{"oneOf":[{"type":"null"},identifier]}}});
    let workflow_input = json!({"type":"object","additionalProperties":false,"required":["host","authorization_scope"],"properties":{"host":{"const":HOST},"authorization_scope":{"type":"array","uniqueItems":true,"items":{"enum":[1,2,3,4,5,6,7]}}}});
    let workflow_output = json!({"type":"object","required":["result","executed","status","intent","host","listen","target","git_url","tls_verification","decision_table","authorization_scope","confirmation_scope","network_access","requests_performed","writes_performed","submission_supported","required_parameters"],"properties":{"result":{"const":"workflow"},"executed":{"const":false},"status":{"enum":["no_claims","fully_claimed_unverified","partially_claimed_unverified"]},"intent":{"const":"explicit_authorized_ssh_git_workflow"},"host":{"const":HOST},"tls_verification":{"const":true},"decision_table":{"type":"array","minItems":7,"maxItems":7,"items":{"type":"object","required":["step","name","claimed","authorized","verified","rationale"],"properties":{"step":{"type":"integer","minimum":1,"maximum":7},"name":{"type":"string"},"claimed":{"type":"boolean"},"authorized":{"type":"boolean"},"verified":{"const":false},"rationale":{"type":"string"}}}},"confirmation_scope":{"const":"caller authorization scope; claims are not verification"},"network_access":{"const":false},"requests_performed":{"const":0},"writes_performed":{"const":0},"submission_supported":{"const":false},"required_parameters":{"type":"array","minItems":7,"maxItems":7,"items":{"type":"string"}}}});
    let target_port = json!({"type":"integer","minimum":1,"maximum":65535,
        "description":"Use a lexical JSON integer such as 22. The decoder rejects decimal and exponent forms such as 22.0 and 22e0."});
    let plan = json!({"type":"object","additionalProperties":false,"required":["host","asset","system_user","local_port","target_ipv4","target_port","repository","confirm"],"properties":{"host":{"const":HOST},"asset":identifier,"system_user":identifier,"local_port":{"type":"integer","minimum":1,"maximum":65535},"target_ipv4":{"type":"string","format":"ipv4","pattern":"^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$"},"target_port":target_port,"repository":identifier,"confirm":{"const":true}}});
    let read_output = json!({"oneOf":[{"type":"object","required":["result","response","read_only","requests_performed","body_limit_bytes"],"properties":{"result":{"enum":["assets","system_users"]},"read_only":{"const":true},"requests_performed":{"const":1},"body_limit_bytes":{"const":LIMIT}}},{"type":"object","required":["result","raw_base64","content_type","byte_count","sha256","fallback_reason","raw_withheld","raw_provenance"],"properties":{"result":{"const":"fallback"},"raw_base64":{"type":["string","null"],"contentEncoding":"base64"},"content_type":{"enum":[null,"application/json","text/html","text/plain","application/octet-stream"]},"byte_count":{"type":"integer","minimum":0},"sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},"raw_withheld":{"type":"boolean"}}}]});
    let plan_output = json!({"type":"object","required":["result","executed","intent","host","asset_id","system_user_id","listen","target","websocket","git_url","tls_verification","required_parameters","envelope_fields","terminal_types","console_encoding","smux_connect_bytes","smux_replies","execution"],"properties":{"result":{"const":"connection_plan"},"executed":{"const":false},"intent":{"const":"preview_os_lab_git_tunnel"},"host":{"const":HOST},"asset_id":identifier,"system_user_id":identifier,"tls_verification":{"const":true},"smux_connect_bytes":{"type":"array","minItems":7,"maxItems":7,"items":{"type":"integer","minimum":0,"maximum":255}}}});
    let mut plan_output = plan_output;
    let mut workflow_output = workflow_output;
    let reachability = json!({"const":host_reachability()});
    for output in [&mut plan_output, &mut workflow_output] {
        let properties = output["properties"]
            .as_object_mut()
            .expect("schema properties");
        properties.insert("plan_usable_as_is".into(), json!({"const":false}));
        properties.insert("reason".into(), json!({"const":ROUTE_BLOCKER}));
        properties.insert("host_reachability".into(), reachability.clone());
        output["required"]
            .as_array_mut()
            .expect("schema required array")
            .extend([
                json!("plan_usable_as_is"),
                json!("reason"),
                json!("host_reachability"),
            ]);
    }
    workflow_output["properties"]["authorization_source"] = json!({"const":"caller_assertion"});
    workflow_output["required"]
        .as_array_mut()
        .expect("schema required array")
        .push(json!("authorization_source"));
    let peer = json!({"type":"object","additionalProperties":false,
        "required":["host","port","key_type","fingerprint"],"properties":{
            "host":plan["properties"]["target_ipv4"],"port":plan["properties"]["target_port"],
            "key_type":{"type":"string"},"fingerprint":{"type":"string"}}});
    let validation_input = json!({"type":"object","additionalProperties":false,
        "required":["host","target_ipv4","target_port","repository","git","authorization_scope"],
        "properties":{"host":{"type":"string"},"repository":identifier,
            "target_ipv4":plan["properties"]["target_ipv4"],"target_port":plan["properties"]["target_port"],
            "known_host":{"oneOf":[peer,{"type":"null"}]},"peer_identity":{"oneOf":[peer,{"type":"null"}]},
            "git":{"type":"object","additionalProperties":false,"required":["operation","repository"],
                "properties":{"operation":{"type":"string"},"repository":identifier}},
            "authorization_scope":workflow_input["properties"]["authorization_scope"]}});
    let validation_output = json!({"type":"object","required":["result","plan_usable_as_is","reason",
        "host_reachability","supplied_peer_matches_pin","peer_verified","inputs_validated",
        "decision_table","authorization_source","executed","network_access","requests_performed","writes_performed"],
        "properties":{"result":{"const":"plan_validation"},"plan_usable_as_is":{"const":false},
            "reason":{"enum":[ROUTE_BLOCKER,"unpinned_jump_host","missing_host_key_pin","invalid_host_key_pin",
                "invalid_host_key_fingerprint","missing_peer_identity","peer_identity_mismatch",
                "git_operation_not_allowlisted","git_repository_mismatch"]},
            "host_reachability":{"oneOf":[reachability,{"type":"null"}]},
            "supplied_peer_matches_pin":{"type":["boolean","null"]},"peer_verified":{"const":false},
            "inputs_validated":{"type":"boolean"},"decision_table":workflow_output["properties"]["decision_table"],
            "authorization_source":{"const":"caller_assertion"},"executed":{"const":false},
            "network_access":{"const":false},"requests_performed":{"const":0},"writes_performed":{"const":0}},
        // Each validation reason has one combination of result flags.
        "allOf":[
            {"if":{"required":["reason"],"properties":{"reason":{"const":"unpinned_jump_host"}}},
                "then":{"properties":{"supplied_peer_matches_pin":{"const":null},
                    "inputs_validated":{"const":false},"host_reachability":{"const":null}}}},
            {"if":{"required":["reason"],"properties":{"reason":{"enum":["missing_host_key_pin",
                    "invalid_host_key_pin","invalid_host_key_fingerprint","missing_peer_identity"]}}},
                "then":{"properties":{"supplied_peer_matches_pin":{"const":null},
                    "inputs_validated":{"const":false},"host_reachability":reachability}}},
            {"if":{"required":["reason"],"properties":{"reason":{"const":"peer_identity_mismatch"}}},
                "then":{"properties":{"supplied_peer_matches_pin":{"const":false},
                    "inputs_validated":{"const":false},"host_reachability":reachability}}},
            {"if":{"required":["reason"],"properties":{"reason":{"enum":["git_operation_not_allowlisted",
                    "git_repository_mismatch"]}}},
                "then":{"properties":{"supplied_peer_matches_pin":{"const":true},
                    "inputs_validated":{"const":false},"host_reachability":reachability}}},
            {"if":{"required":["reason"],"properties":{"reason":{"const":ROUTE_BLOCKER}}},
                "then":{"properties":{"supplied_peer_matches_pin":{"const":true},
                    "inputs_validated":{"const":true},"host_reachability":reachability}}}]});
    for field in [
        "target_source",
        "target_exists",
        "authorization_verified",
        "deployment_verified",
        "native_jumpserver_smux",
        "historical_reference_uses_native_smux",
        "protocol_source",
        "helper_installation_authorized",
        "helper_execution_authorized",
        "target_access_authorized",
        "confirmation_scope",
        "network_access",
        "requests_performed",
        "writes_performed",
        "submission_supported",
    ] {
        plan_output["required"]
            .as_array_mut()
            .expect("schema required array")
            .push(json!(field));
    }
    plan_output["properties"]["target_source"] = json!({"const":"caller_supplied_not_verified"});
    plan_output["properties"]["target_exists"] = json!({"const":null});
    for field in [
        "helper_installation_authorized",
        "helper_execution_authorized",
        "target_access_authorized",
    ] {
        plan_output["properties"][field] = json!({"const":null});
    }
    plan_output["properties"]["confirmation_scope"] = json!({"const":"local preview only; confirm and caller-supplied target are not authorization evidence"});
    plan_output["properties"]["native_jumpserver_smux"] = json!({"const":null});
    plan_output["properties"]["network_access"] = json!({"const":false});
    plan_output["properties"]["requests_performed"] = json!({"const":0});
    plan_output["properties"]["writes_performed"] = json!({"const":0});
    plan_output["properties"]["submission_supported"] = json!({"const":false});
    for field in [
        "authorization_verified",
        "deployment_verified",
        "historical_reference_uses_native_smux",
    ] {
        plan_output["properties"][field] = json!({"const":false});
    }
    // Submission is a separate, unimplemented phase: it is described here so a
    // caller learns the refusal reason instead of guessing a hidden flag.
    let submission = json!({"supported":false,"implemented":false,"reason":SUBMISSION_REFUSAL,
        "requests_performed":0,"writes_performed":0,"executed":false});
    json!({"input":{"oneOf":[read,plan,workflow_input,validation_input]},"output":{"oneOf":[read_output,plan_output,workflow_output,validation_output]},
        "operations":{
            "read":{"input":read,"output":read_output,"online_required":true,
                "read_only":true,"max_requests_per_invocation":1,"body_limit_bytes":LIMIT,
                "write_operations_performed":false,"submit_supported":false,"commit_supported":false},
            "plan":{"input":plan,"output":plan_output,"offline_required":true,"network_access":false,
                "requests_performed":0,"writes_performed":0,"executed":false,
                "submit_supported":false,"commit_supported":false},
            "workflow":{"input":workflow_input,"output":workflow_output,"offline_required":true,"network_access":false,
                "requests_performed":0,"writes_performed":0,"executed":false,
                "submit_supported":false,"commit_supported":false},
            "validate":{"input":validation_input,"output":validation_output,"offline_required":true,
                "network_access":false,"requests_performed":0,"writes_performed":0,"executed":false,
                "submit_supported":false,"commit_supported":false},
            "commit":submission}})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_map_preserves_retry_values_and_refuses_ambiguous_mime() {
        use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
        let mut headers = HeaderMap::new();
        headers.append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert_eq!(
            response_content_type(&headers),
            Ok(Some("application/json"))
        );
        headers.append(CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert!(response_content_type(&headers).is_err());
        headers.remove(CONTENT_TYPE);
        headers.append(CONTENT_TYPE, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(response_content_type(&headers).is_err());
        headers.append(RETRY_AFTER, HeaderValue::from_static("0"));
        headers.append(RETRY_AFTER, HeaderValue::from_static("1800"));
        headers.append(RETRY_AFTER, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(
            headers
                .get_all("retry-after")
                .iter()
                .map(|v| v.to_str().ok())
                .collect::<Vec<_>>(),
            vec![Some("0"), Some("1800"), None]
        );
    }

    #[test]
    fn assets_fixture() {
        assert_eq!(
            parse_assets(
                br#"{"results":[{"id":"a","name":"n","hostname":"h"}]}"#,
                Some("application/json")
            )["result"],
            "assets"
        );
        assert!(parse_assets(b"html", None)["content_type"].is_null());
    }
    #[test]
    fn rejects_secrets_and_hosts() {
        assert!(parse(r#"{"host":"evil","csrftoken":"x","sessionid":"y"}"#).is_err());
        assert!(parse(r#"{"host":"buaaos.studio","csrftoken":"x"}"#).is_err());
    }
    #[test]
    fn positional_secret_arrays_are_rejected_without_echo() {
        let input =
            r#" ["buaaos.studio","synthetic_private_csrf","synthetic_private_session",null]"#;
        let error = match parse(input) {
            Ok(_) => panic!("positional read input admitted"),
            Err(error) => error,
        };
        assert_eq!(error.code, "invalid_input");
        let rendered = format!("{error:?}");
        assert!(!rendered.contains("synthetic_private"));
        let error = read_stdin(input, true).unwrap_err();
        assert_eq!(error.code, "invalid_input");
        assert!(parse(" \t\r\n{\"host\":\"buaaos.studio\",\"csrftoken\":\"synthetic_csrf\",\"sessionid\":\"synthetic_session\"}").is_ok());
        let error = connection_plan(
            r#" ["buaaos.studio","a","u",2222,"192.0.2.7",22,"synthetic_private_repo",true]"#,
        )
        .unwrap_err();
        assert_eq!(error.code, "invalid_input");
        assert!(!format!("{error:?}").contains("synthetic_private"));
        assert!(connection_plan(&format!(" \t\r\n{}", plan_input())).is_ok());
    }
    #[test]
    fn offline_rejects_before_parsing() {
        assert_eq!(read_stdin("not json", false).unwrap_err().code, "offline");
    }
    #[test]
    fn json_challenge_prose_preserves_safe_raw_source() {
        let body = br#"{"message":"CAPTCHA documentation"}"#;
        assert!(matches!(
            response_assessment(false, body, Some("application/json"), true),
            ChallengeAssessment::Clear
        ));
        let result = parse_assets(body, Some("application/json"));
        assert_eq!(
            STANDARD
                .decode(result["raw_base64"].as_str().unwrap())
                .unwrap(),
            body
        );
    }
    #[test]
    fn challenge_and_secret_fallbacks_withhold_raw() {
        for (body, ct) in [
            (b"<input name='captcha'>".as_slice(), "text/html"),
            (
                br#"{"sessionid":"private_value"}"#.as_slice(),
                "application/json",
            ),
        ] {
            let result = parse_assets(body, Some(ct));
            assert_eq!(result["result"], "fallback");
            assert!(result["raw_base64"].is_null());
            assert!(!result.to_string().contains("private_value"));
        }
    }
    #[test]
    fn authenticated_unknown_response_never_returns_raw_echo() {
        let result = parse_assets_assessed(
            br#"{"unrelated":"private_value"}"#,
            Some("application/json"),
            &ChallengeAssessment::Clear,
            true,
        );
        assert!(result["raw_base64"].is_null());
        assert_eq!(result["raw_withheld"], true);
        assert!(!result.to_string().contains("private_value"));
        assert!(result["sha256"].is_string());
    }
    #[test]
    fn incomplete_review_preserves_header_detection() {
        assert!(matches!(
            response_assessment(false, b"<html>", Some("text/html"), false),
            ChallengeAssessment::Unreviewed
        ));
        assert!(matches!(
            response_assessment(true, &[0xff], None, false),
            ChallengeAssessment::Detected
        ));
    }
    #[test]
    fn decoded_credentials_are_withheld_in_both_success_shapes() {
        let assets = parse_assets(
            br#"{"results":[],"\u0073essionid":"private_value"}"#,
            Some("application/json; sessionid=private_value"),
        );
        assert_eq!(assets["result"], "fallback");
        assert!(assets["raw_base64"].is_null());
        assert_eq!(assets["content_type"], "application/json");
        assert!(!assets.to_string().contains("private_value"));
        let users = parse_system_users_assessed(
            br#"[{"id":"u","\u0074oken":"private_value"}]"#,
            Some("application/json"),
            &ChallengeAssessment::Clear,
        );
        assert_eq!(users["result"], "fallback");
        assert!(!users.to_string().contains("private_value"));
    }
    #[test]
    fn submitted_values_are_checked_after_json_decoding() {
        let decoded: Value = serde_json::from_slice(
            br#"{"result":"assets","response":{"results":[],"other":"\u0070rivate_value"}}"#,
        )
        .unwrap();
        assert!(release_response(decoded, &["private_value"]).is_err());
        for value in [
            json!({"result":"assets","response":{"results":[],"other":"private_value"}}),
            json!({"result":"system_users","response":[{"id":"u","name":"private_value"}]}),
        ] {
            assert!(release_response(value, &["private_value", "other_credential"]).is_err());
        }
        assert!(release_response(json!({"content_type":"application/json"}), &["json"]).is_err());
        let safe = parse_assets(
            br#"{"results":[],"message":"ordinary data"}"#,
            Some("application/json"),
        );
        assert_eq!(
            release_response(safe, &["private_value"]).unwrap()["result"],
            "assets"
        );
    }
    #[test]
    fn duplicate_json_members_do_not_hide_early_secrets() {
        let result = parse_assets(
            br#"{"x":{"\u0074oken":"private_value"},"x":0}"#,
            Some("application/json"),
        );
        assert!(result["raw_base64"].is_null());
        assert!(!result.to_string().contains("private_value"));
        let safe = br#"{"x":1,"x":0}"#;
        let result = parse_assets(safe, Some("application/json"));
        assert_eq!(
            STANDARD
                .decode(result["raw_base64"].as_str().unwrap())
                .unwrap(),
            safe
        );
    }
    #[test]
    fn bearer_and_escaped_credential_successes_are_withheld() {
        for key in ["bearer", "jwt", "nonce", "loginname", "login_name"] {
            let result = parse_assets(
                json!({"results":[],(key):"synthetic_private"})
                    .to_string()
                    .as_bytes(),
                Some("application/json"),
            );
            assert_eq!(result["result"], "fallback");
            assert!(result["raw_base64"].is_null());
            assert!(!result.to_string().contains("synthetic_private"));
            let result = parse_system_users_assessed(
                json!([{"id":"u",(key):"synthetic_private"}])
                    .to_string()
                    .as_bytes(),
                Some("application/json"),
                &ChallengeAssessment::Clear,
            );
            assert_eq!(result["result"], "fallback");
            assert!(result["raw_base64"].is_null());
        }
    }
    #[test]
    fn safe_unicode_json_preserves_original_but_escaped_token_is_withheld() {
        let safe = br#"{"title":"\u4e2d"}"#;
        let result = parse_assets(safe, Some("application/json"));
        assert_eq!(
            STANDARD
                .decode(result["raw_base64"].as_str().unwrap())
                .unwrap(),
            safe
        );
        let result = parse_assets(
            br#"{"\u0074oken":"private_value"}"#,
            Some("application/json"),
        );
        assert!(result["raw_base64"].is_null());
        assert!(!result.to_string().contains("private_value"));
    }
    #[test]
    fn authentication_refusal_and_challenge_report_latched_not_unavailable() {
        for status in [401, 403] {
            let error = response_refusal(status, false, &ChallengeAssessment::Clear).unwrap();
            assert_eq!(error.code, "auth_latched");
            let text = format!("{error:?}");
            assert!(text.contains(&status.to_string()));
            assert!(!text.contains("CAPTCHA"));
            assert!(!text.contains("confirmed challenge"));
        }
        assert_eq!(
            response_refusal(200, false, &ChallengeAssessment::Detected)
                .unwrap()
                .code,
            "auth_latched"
        );
        assert_eq!(
            response_refusal(500, false, &ChallengeAssessment::Clear)
                .unwrap()
                .code,
            "remote_refusal"
        );
        assert_eq!(
            response_refusal(200, true, &ChallengeAssessment::Clear)
                .unwrap()
                .code,
            "rate_limited"
        );
        assert_eq!(
            response_refusal(429, false, &ChallengeAssessment::Unreviewed)
                .unwrap()
                .code,
            "rate_limited"
        );
        assert_eq!(
            response_refusal(200, false, &ChallengeAssessment::Unreviewed)
                .unwrap()
                .code,
            "remote_refusal"
        );
        assert!(response_refusal(200, false, &ChallengeAssessment::Clear).is_none());
    }
    #[test]
    fn authenticated_projection_drops_extra_fields_and_encoded_secrets() {
        let assets=parse_assets_assessed(br#"{"results":[{"id":"a","name":"safe","hostname":"host","extra":"YWJjMTIz"}],"extra":"YWJjMTIz"}"#,Some("application/json"),&ChallengeAssessment::Clear,true);
        assert_eq!(assets["result"], "assets");
        assert!(!assets.to_string().contains("YWJjMTIz"));
        let users = parse_system_users_assessed(
            br#"[{"id":"u","extra":"YWJjMTIz"}]"#,
            Some("application/json"),
            &ChallengeAssessment::Clear,
        );
        assert_eq!(users["result"], "system_users");
        assert!(!users.to_string().contains("YWJjMTIz"));
        let encoded = parse_assets_assessed(
            br#"{"results":[{"id":"a","name":"YWJjMTIz","hostname":"host"}]}"#,
            Some("application/json"),
            &ChallengeAssessment::Clear,
            true,
        );
        assert_eq!(
            release_response(encoded, &["abc123"]).unwrap_err().code,
            "unsafe_response"
        );
        let safe = parse_assets_assessed(
            br#"{"results":[{"id":"a","name":"safe","hostname":"host"}]}"#,
            Some("application/json"),
            &ChallengeAssessment::Clear,
            true,
        );
        assert_eq!(
            release_response(safe, &["abc123"]).unwrap()["result"],
            "assets"
        );
    }
    #[test]
    fn reversible_credential_encodings_and_issued_cookie_are_detected() {
        for (assets, body) in [
            (
                true,
                br#"{"results":[{"id":"a","name":"freshopaque123","hostname":"h"}]}"#.as_slice(),
            ),
            (false, br#"[{"id":"u","name":"freshopaque123"}]"#.as_slice()),
        ] {
            let error = admit_body(
                body,
                Some("application/json"),
                &ChallengeAssessment::Clear,
                assets,
                true,
                &["abc_123"],
            )
            .unwrap_err();
            assert_eq!(error.code, "session_cookie_refused");
            assert_eq!(
                error.message,
                "OS lab response issued a session cookie; response withheld"
            );
            let safe = admit_body(
                body,
                Some("application/json"),
                &ChallengeAssessment::Clear,
                assets,
                false,
                &["abc_123"],
            )
            .unwrap();
            assert_eq!(
                safe["result"],
                if assets { "assets" } else { "system_users" }
            );
            if assets {
                assert_eq!(safe["response"]["results"][0]["name"], "freshopaque123");
            } else {
                assert_eq!(safe["response"], json!([{"id":"u"}]));
            }
        }
        for encoded in ["%61%62%63%5F%31%32%33", "YWJjXzEyMw=="] {
            let body = json!({"results":[{"id":"a","name":encoded,"hostname":"h"}]});
            let error = admit_body(
                &serde_json::to_vec(&body).unwrap(),
                Some("application/json"),
                &ChallengeAssessment::Clear,
                true,
                false,
                &["abc_123"],
            )
            .unwrap_err();
            assert_eq!(error.code, "unsafe_response");
            assert_eq!(
                error.message,
                "OS lab response withheld because it echoes submitted credentials"
            );
            for assets in [true, false] {
                let body = if assets {
                    json!({"results":[{"id":"a","name":"safe","hostname":"h","extra":encoded}],"extra":encoded})
                } else {
                    json!([{"id":"u","name":"safe","extra":encoded}])
                };
                let safe = admit_body(
                    &serde_json::to_vec(&body).unwrap(),
                    Some("application/json"),
                    &ChallengeAssessment::Clear,
                    assets,
                    false,
                    &["abc_123"],
                )
                .unwrap();
                assert_eq!(
                    safe["result"],
                    if assets { "assets" } else { "system_users" }
                );
                assert!(!safe.to_string().contains(encoded));
            }
        }
        let error = admit_body(
            br#"[{"id":"YWJjXzEyMw"}]"#,
            Some("application/json"),
            &ChallengeAssessment::Clear,
            false,
            false,
            &["abc_123"],
        )
        .unwrap_err();
        assert_eq!(error.code, "unsafe_response");
    }
    fn plan_input() -> Value {
        json!({"host":HOST,"asset":"a","system_user":"u","local_port":2222,"target_ipv4":"192.0.2.7","target_port":22,"repository":"reviewed_repo","confirm":true})
    }
    #[test]
    fn port_bounds_and_caller_bound_target() {
        let mut input = plan_input();
        input["local_port"] = json!(0);
        assert!(connection_plan(&input.to_string()).is_err());
        input["local_port"] = json!(65535);
        input["target_port"] = json!(65535);
        let p = connection_plan(&input.to_string()).unwrap();
        assert_eq!(p["smux_connect_bytes"], json!([0, 192, 0, 2, 7, 255, 255]));
        assert_eq!(p["target"], "192.0.2.7:65535");
        assert_eq!(p["target_source"], "caller_supplied_not_verified");
        assert_eq!(p["authorization_verified"], false);
        assert!(p["native_jumpserver_smux"].is_null());
        assert_eq!(p["historical_reference_uses_native_smux"], false);
        assert_eq!(p["intent"], "preview_os_lab_git_tunnel");
        for field in [
            "helper_installation_authorized",
            "helper_execution_authorized",
            "target_access_authorized",
        ] {
            assert!(p[field].is_null());
        }
        assert!(p["target_exists"].is_null());
        assert!(p["required_parameters"].to_string().contains("upload"));
        input["extra"] = json!(true);
        assert!(connection_plan(&input.to_string()).is_err());
        input.as_object_mut().unwrap().remove("extra");
        input.as_object_mut().unwrap().remove("target_ipv4");
        assert!(connection_plan(&input.to_string()).is_err());
    }
    #[test]
    fn submission_is_refused_with_a_stated_reason_and_no_echo() {
        for member in [
            "submit", "commit", "execute", "exec", "run", "deploy", "install", "upload", "write",
            "mutate", "mutation", "action", "command", "tunnel", "helper", "SUBMIT", "Com-mit",
        ] {
            let mut plan = plan_input();
            plan[member] = json!("synthetic_private_value");
            let error = connection_plan(&plan.to_string()).unwrap_err();
            assert_eq!(error.code, "unsupported", "{member}");
            assert_eq!(error.message, SUBMISSION_REFUSAL);
            assert!(!format!("{error:?}").contains("synthetic_private_value"));
            // The read gate refuses before stdin is used for any request; parsing only.
            let read = json!({"host":HOST,"csrftoken":"synthetic_csrf","sessionid":"synthetic_session",(member):"synthetic_private_value"});
            let error = match parse(&read.to_string()) {
                Err(error) => error,
                Ok(_) => panic!("expected refusal for {member}"),
            };
            assert_eq!(error.code, "unsupported", "{member}");
            assert!(!format!("{error:?}").contains("synthetic"));
        }
        // Unrelated unknown members stay a contract violation, not a submission.
        let mut input = plan_input();
        input["extra"] = json!(true);
        assert_eq!(
            connection_plan(&input.to_string()).unwrap_err().code,
            "invalid_input"
        );
    }
    #[test]
    fn plan_is_offline_pure_and_free_of_side_effects() {
        let input = plan_input().to_string();
        let first = connection_plan(&input).unwrap();
        let second = connection_plan(&input).unwrap();
        assert_eq!(first, second);
        assert_eq!(first["executed"], false);
        assert_eq!(first["network_access"], false);
        assert_eq!(first["requests_performed"], 0);
        assert_eq!(first["writes_performed"], 0);
        assert_eq!(first["submission_supported"], false);
        let schema = schema();
        let plan = &schema["operations"]["plan"];
        assert_eq!(plan["offline_required"], true);
        assert_eq!(plan["network_access"], false);
        assert_eq!(plan["requests_performed"], 0);
        assert_eq!(plan["writes_performed"], 0);
        assert_eq!(plan["submit_supported"], false);
        assert_eq!(plan["commit_supported"], false);
        assert_eq!(
            plan["output"]["properties"]["network_access"]["const"],
            false
        );
        assert_eq!(
            plan["output"]["properties"]["requests_performed"]["const"],
            0
        );
        assert_eq!(plan["output"]["properties"]["writes_performed"]["const"], 0);
        assert_eq!(
            plan["output"]["properties"]["submission_supported"]["const"],
            false
        );
    }
    #[test]
    fn commit_operation_is_documented_unsupported() {
        let schema = schema();
        let commit = &schema["operations"]["commit"];
        assert_eq!(commit["supported"], false);
        assert_eq!(commit["implemented"], false);
        assert_eq!(commit["executed"], false);
        assert_eq!(commit["requests_performed"], 0);
        assert_eq!(commit["writes_performed"], 0);
        assert_eq!(commit["reason"], SUBMISSION_REFUSAL);
        assert!(schema["operations"].get("submit").is_none());
    }
    #[test]
    fn read_is_bounded_one_get_and_reports_its_contract() {
        assert!(within_limit(LIMIT as usize));
        assert!(!within_limit(LIMIT as usize + 1));
        let schema = schema();
        let read = &schema["operations"]["read"];
        assert_eq!(read["read_only"], true);
        assert_eq!(read["max_requests_per_invocation"], 1);
        assert_eq!(read["body_limit_bytes"], LIMIT);
        assert_eq!(read["write_operations_performed"], false);
        assert_eq!(read["submit_supported"], false);
        assert_eq!(read["commit_supported"], false);
        let admitted = read_contract(parse_assets_assessed(
            br#"{"results":[{"id":"a","name":"safe","hostname":"h"}]}"#,
            Some("application/json"),
            &ChallengeAssessment::Clear,
            true,
        ));
        assert_eq!(admitted["read_only"], true);
        assert_eq!(admitted["requests_performed"], 1);
        assert_eq!(admitted["body_limit_bytes"], LIMIT);
        let fallback = parse_assets(
            br#"{"results":[{"id":"a","name":"safe","hostname":"h"}],"token":"private_value"}"#,
            Some("application/json"),
        );
        assert!(fallback["raw_base64"].is_null());
        assert!(!fallback.to_string().contains("private_value"));
    }
    #[test]
    fn schema_covers_read_and_credential_free_plan() {
        let schema = schema();
        let read = &schema["operations"]["read"];
        let plan = &schema["operations"]["plan"];
        assert_eq!(read["online_required"], true);
        assert_eq!(read["input"]["additionalProperties"], false);
        assert_eq!(plan["input"]["additionalProperties"], false);
        assert_eq!(
            plan["input"]["required"],
            json!([
                "host",
                "asset",
                "system_user",
                "local_port",
                "target_ipv4",
                "target_port",
                "repository",
                "confirm"
            ])
        );
        assert!(plan["input"]["properties"].get("sessionid").is_none());
        let output = connection_plan(&plan_input().to_string()).unwrap();
        for field in plan["output"]["required"].as_array().unwrap() {
            assert!(output.get(field.as_str().unwrap()).is_some());
        }
        assert_eq!(
            plan["output"]["properties"]["result"]["const"],
            output["result"]
        );
        assert_eq!(
            plan["output"]["properties"]["smux_connect_bytes"]["minItems"],
            output["smux_connect_bytes"].as_array().unwrap().len()
        );
    }
    fn workflow_input(scope: &[u8]) -> Value {
        let scope = scope.iter().map(|step| json!(step)).collect::<Vec<_>>();
        json!({"host":HOST,"authorization_scope":scope})
    }
    #[test]
    fn workflow_decision_table_marks_claims_but_not_verification() {
        let input = workflow_input(&[1, 3, 7]);
        let out = workflow(&input.to_string()).unwrap();
        assert_eq!(out["result"], "workflow");
        assert_eq!(out["status"], "partially_claimed_unverified");
        assert_eq!(out["executed"], false);
        assert_eq!(out["network_access"], false);
        assert_eq!(out["requests_performed"], 0);
        assert_eq!(out["writes_performed"], 0);
        assert_eq!(out["submission_supported"], false);
        assert_eq!(out["authorization_scope"], json!([1, 3, 7]));
        let table = out["decision_table"].as_array().unwrap();
        assert_eq!(table.len(), 7);
        for (index, step) in table.iter().enumerate() {
            assert_eq!(step["step"], json!(index + 1));
            assert_eq!(step["verified"], false);
            assert!(step["rationale"].is_string());
            let claimed = index + 1 == 1 || index + 1 == 3 || index + 1 == 7;
            assert_eq!(step["claimed"], json!(claimed), "step {}", index + 1);
            assert_eq!(step["authorized"], json!(claimed), "step {}", index + 1);
        }
    }
    #[test]
    fn workflow_full_scope_reports_fully_claimed() {
        let out = workflow(&workflow_input(&[1, 2, 3, 4, 5, 6, 7]).to_string()).unwrap();
        assert_eq!(out["status"], "fully_claimed_unverified");
        for step in out["decision_table"].as_array().unwrap() {
            assert_eq!(step["claimed"], true);
            assert_eq!(step["authorized"], true);
            assert_eq!(step["verified"], false);
        }
    }
    #[test]
    fn workflow_empty_scope_reports_no_claims() {
        let out = workflow(&workflow_input(&[]).to_string()).unwrap();
        assert_eq!(out["status"], "no_claims");
        for step in out["decision_table"].as_array().unwrap() {
            assert_eq!(step["claimed"], false);
            assert_eq!(step["authorized"], false);
        }
    }
    #[test]
    fn workflow_refuses_invalid_scope_and_submission_members() {
        for bad in [
            json!({"host":HOST,"authorization_scope":[0]}),
            json!({"host":HOST,"authorization_scope":[8]}),
            json!({"host":HOST,"authorization_scope":[1,1]}),
            json!({"host":HOST,"authorization_scope":[1,2,3,4,5,6,7,8]}),
            json!({"host":"evil","authorization_scope":[1]}),
            json!({"host":HOST,"authorization_scope":[1],"extra":true}),
        ] {
            assert_eq!(
                workflow(&bad.to_string()).unwrap_err().code,
                "invalid_input"
            );
        }
        let mut submit = workflow_input(&[1]);
        submit["commit"] = json!("synthetic_private_value");
        let error = workflow(&submit.to_string()).unwrap_err();
        assert_eq!(error.code, "unsupported");
        assert!(!format!("{error:?}").contains("synthetic_private_value"));
        // The plan's required_parameters and the workflow's required_parameters
        // must share the same seven boundary strings so a decision table and a
        // plan cannot drift apart.
        let plan = connection_plan(&plan_input().to_string()).unwrap();
        let wf = workflow(&workflow_input(&[1]).to_string()).unwrap();
        assert_eq!(plan["required_parameters"], wf["required_parameters"]);
    }
    #[test]
    fn workflow_is_offline_pure_and_free_of_side_effects() {
        let input = workflow_input(&[2, 5]).to_string();
        let first = workflow(&input).unwrap();
        let second = workflow(&input).unwrap();
        assert_eq!(first, second);
        let schema = schema();
        let wf = &schema["operations"]["workflow"];
        assert_eq!(wf["offline_required"], true);
        assert_eq!(wf["network_access"], false);
        assert_eq!(wf["requests_performed"], 0);
        assert_eq!(wf["writes_performed"], 0);
        assert_eq!(wf["executed"], false);
        assert_eq!(wf["submit_supported"], false);
        assert_eq!(wf["commit_supported"], false);
        assert_eq!(wf["output"]["properties"]["result"]["const"], "workflow");
        for direction in ["input", "output"] {
            let declared = schema[direction]["oneOf"].as_array().unwrap();
            assert_eq!(declared.len(), 4);
            for operation in ["read", "plan", "workflow", "validate"] {
                assert!(declared.contains(&schema["operations"][operation][direction]));
            }
        }
    }

    fn validation_input() -> Value {
        let peer = json!({"host":"192.0.2.7","port":22,"key_type":"ssh-rsa",
            "fingerprint":format!("SHA256:{}", "A".repeat(43))});
        json!({"host":HOST,"target_ipv4":"192.0.2.7","target_port":22,
            "repository":"reviewed_repo","git":{"operation":"fetch","repository":"reviewed_repo"},
            "known_host":peer,"peer_identity":peer,"authorization_scope":[1,3,7]})
    }

    #[test]
    fn validation_schema_admits_peer_refusal_inputs() {
        let schema = schema();
        let operation_input = &schema["operations"]["validate"]["input"];
        let aggregate_input = schema["input"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|branch| *branch == operation_input)
            .unwrap();
        for input_schema in [operation_input, aggregate_input] {
            for field in ["known_host", "peer_identity"] {
                let peer = &input_schema["properties"][field]["oneOf"][0];
                assert_eq!(
                    peer["required"],
                    json!(["host", "port", "key_type", "fingerprint"])
                );
                assert_eq!(peer["properties"]["key_type"], json!({"type":"string"}));
                assert_eq!(peer["properties"]["fingerprint"], json!({"type":"string"}));
            }
        }
        for (field, value, reason) in [
            ("key_type", "ssh-dss", "invalid_host_key_pin"),
            (
                "fingerprint",
                "SHA256:short",
                "invalid_host_key_fingerprint",
            ),
        ] {
            let mut input = validation_input();
            input["known_host"][field] = json!(value);
            assert_eq!(validate_plan(&input.to_string()).unwrap()["reason"], reason);
            let mut input = validation_input();
            input["peer_identity"][field] = json!(value);
            assert_eq!(
                validate_plan(&input.to_string()).unwrap()["reason"],
                "peer_identity_mismatch"
            );
        }
    }

    #[test]
    fn validation_output_schema_binds_flags_to_every_reason() {
        let schema = schema();
        let output = &schema["operations"]["validate"]["output"];
        let clauses = output["allOf"].as_array().unwrap();
        let peer_verified = &output["properties"]["peer_verified"]["const"];
        assert_eq!(*peer_verified, false);
        for (changed_path, changed_value, reason) in [
            ("/host", json!("unpinned.example"), "unpinned_jump_host"),
            ("/known_host", Value::Null, "missing_host_key_pin"),
            (
                "/known_host/key_type",
                json!("ssh-dss"),
                "invalid_host_key_pin",
            ),
            (
                "/known_host/fingerprint",
                json!("SHA256:short"),
                "invalid_host_key_fingerprint",
            ),
            ("/peer_identity", Value::Null, "missing_peer_identity"),
            ("/peer_identity/port", json!(23), "peer_identity_mismatch"),
            (
                "/git/operation",
                json!("push"),
                "git_operation_not_allowlisted",
            ),
            (
                "/git/repository",
                json!("another_repo"),
                "git_repository_mismatch",
            ),
            ("/target_port", json!(22), ROUTE_BLOCKER),
        ] {
            let mut input = validation_input();
            *input.pointer_mut(changed_path).unwrap() = changed_value;
            let receipt = validate_plan(&input.to_string()).unwrap();
            assert_eq!(receipt["reason"], reason);

            // Evaluate the reason-specific const constraints against a real receipt.
            let mut matching = clauses.iter().filter(|clause| {
                let condition = &clause["if"]["properties"]["reason"];
                condition.get("const") == Some(&receipt["reason"])
                    || condition["enum"]
                        .as_array()
                        .is_some_and(|values| values.contains(&receipt["reason"]))
            });
            let properties = &matching.next().expect(reason)["then"]["properties"];
            assert!(
                matching.next().is_none(),
                "overlapping clauses for {reason}"
            );
            let matches_constants = |receipt: &Value| {
                receipt.get("peer_verified") == Some(peer_verified)
                    && [
                        "inputs_validated",
                        "supplied_peer_matches_pin",
                        "host_reachability",
                    ]
                    .into_iter()
                    .all(|field| {
                        receipt.get(field) == Some(properties[field].get("const").expect(field))
                    })
            };
            assert!(matches_constants(&receipt), "{reason}");
            let wrong_reachability = if receipt["host_reachability"].is_null() {
                host_reachability()
            } else {
                Value::Null
            };
            for (field, value) in [
                (
                    "inputs_validated",
                    json!(!receipt["inputs_validated"].as_bool().unwrap()),
                ),
                (
                    "supplied_peer_matches_pin",
                    json!(receipt["supplied_peer_matches_pin"] != true),
                ),
                ("host_reachability", wrong_reachability),
                ("peer_verified", json!(true)),
            ] {
                let mut impossible = receipt.clone();
                impossible[field] = value;
                assert!(
                    !matches_constants(&impossible),
                    "{reason} with altered {field}"
                );
            }
        }
    }

    #[test]
    fn target_port_documents_lexical_integer_decoding() {
        let schema = schema();
        for operation in ["plan", "validate"] {
            let port = &schema["operations"][operation]["input"]["properties"]["target_port"];
            assert_eq!(port["type"], "integer");
            let description = port["description"].as_str().unwrap();
            assert!(description.contains("lexical JSON integer"));
            assert!(description.contains("22.0"));
        }
        let requests = [
            (
                plan_input(),
                connection_plan as fn(&str) -> Result<Value, Error>,
            ),
            (validation_input(), validate_plan),
        ];
        for (input, decode) in requests {
            let input = input.to_string();
            assert!(decode(&input).is_ok());
            for spelling in ["22.0", "22.5", "22e0"] {
                let input =
                    input.replace("\"target_port\":22", &format!("\"target_port\":{spelling}"));
                assert_eq!(
                    decode(&input).unwrap_err().code,
                    "invalid_input",
                    "{spelling}"
                );
            }
        }
    }
}
