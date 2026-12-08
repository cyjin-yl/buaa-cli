//! Independent, read-only Smart BUAA services. Secrets are stdin-only inputs;
//! they are never persisted. Returned raw evidence is private caller-owned data.
//! Explicit CAS sessions are in-memory, one-attempt flows, never automatic refresh.
//! `exams` also admits a one-shot CAS session through the observed Byxt relying
//! party; `cgyy` and `running` are not CAS relying parties: their reads use a
//! credential the operator already holds, through the separate `token` path.
use crate::recordings::session::{self as cas, CasService, ServiceSession, SsoCredentials};
use crate::{
    governor::{Governor, Outcome, RequestKind, RequestLease},
    net::{self, Error},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::Md5;
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::Read};
use zeroize::Zeroizing;

const LIMIT: u64 = 8 * 1024 * 1024;
const PREFIX: &str = "c640ca392cd45fb3a55b00a63a86c618";
const MOBILE: &str = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Mobile Safari/537.36";

// Deliberately neither Debug, Clone nor Serialize: credentials must not enter
// generic Value trees or diagnostics. Clone is required only so the session
// path can carry the same operator credential in both the login input and the
// response-echo screen; each copy stays zeroizing and is never serialized.
struct Secret(Zeroizing<String>);
impl Clone for Secret {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.as_str().to_owned()))
    }
}
impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|s| Self(Zeroizing::new(s)))
    }
}
impl std::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        self.0.as_str()
    }
}

struct SecretBody {
    bytes: Zeroizing<Vec<u8>>,
    offset: usize,
}
impl Read for SecretBody {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = buffer.len().min(self.bytes.len() - self.offset);
        buffer[..count].copy_from_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

#[derive(Deserialize)]
#[serde(tag = "service", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Exams {
        enabled: bool,
        cookie: Secret,
        term_code: String,
        #[serde(skip)]
        authentication_username: Option<Secret>,
        #[serde(skip)]
        authentication_password: Option<Secret>,
        #[serde(skip)]
        authentication_session: Option<ServiceSession>,
    },
    Classrooms {
        enabled: bool,
        cookie: Secret,
        campus_id: i64,
        date: String,
        #[serde(default, deserialize_with = "classroom_filter")]
        filter: Option<ClassroomFilter>,
        #[serde(skip)]
        authentication_username: Option<Secret>,
        #[serde(skip)]
        authentication_password: Option<Secret>,
        #[serde(skip)]
        authentication_session: Option<ServiceSession>,
    },
    Library {
        enabled: bool,
        token: Secret,
        query: LibraryQuery,
        #[serde(skip)]
        authentication_cookie: Option<Secret>,
        #[serde(skip)]
        authentication_username: Option<Secret>,
        #[serde(skip)]
        authentication_password: Option<Secret>,
        #[serde(skip)]
        authentication_cas: Option<Secret>,
        #[serde(skip)]
        authentication_session: Option<ServiceSession>,
    },
    Cgyy {
        enabled: bool,
        app_key: String,
        access_token: Secret,
        query: CgyyQuery,
    },
    Running {
        enabled: bool,
        uid: Secret,
        token: Secret,
        query: RunningQuery,
    },
}

impl Request {
    fn contains_secret_bytes(&self, bytes: &[u8]) -> bool {
        fn contains(bytes: &[u8], value: &str) -> bool {
            net::carries_secret(bytes, value)
        }
        fn contains_cookie(bytes: &[u8], cookie: &str) -> bool {
            contains(bytes, cookie)
                || cookie
                    .split(';')
                    .filter_map(|part| part.split_once('='))
                    .any(|(_, value)| {
                        let value = value.trim();
                        contains(bytes, value)
                            || value
                                .strip_prefix('"')
                                .and_then(|v| v.strip_suffix('"'))
                                .is_some_and(|unquoted| contains(bytes, unquoted))
                    })
        }
        fn contains_form_value(bytes: &[u8], value: &str) -> bool {
            // Neither the literal credential nor its supported encoded forms
            // can fit in a shorter candidate. Avoid re-encoding it per scalar.
            if bytes.len() < value.len() {
                return false;
            }
            if contains(bytes, value) {
                return true;
            }
            // Running transmits these values with form_urlencoded. An echo of
            // that reversible wire representation is still a credential.
            let encoded = Zeroizing::new(
                url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>(),
            );
            contains(bytes, &encoded)
        }
        match self {
            Self::Exams {
                cookie,
                authentication_username,
                authentication_password,
                authentication_session,
                ..
            } => {
                authentication_session.as_ref().map_or_else(
                    || contains_cookie(bytes, cookie),
                    |session| contains(bytes, cookie) || session.contains_secret_bytes(bytes),
                ) || authentication_password
                    .as_ref()
                    .is_some_and(|password| contains(bytes, password))
                    || authentication_username
                        .as_ref()
                        .is_some_and(|username| contains(bytes, username))
            }
            Self::Classrooms {
                cookie,
                authentication_username,
                authentication_password,
                authentication_session,
                ..
            } => {
                authentication_session.as_ref().map_or_else(
                    || contains_cookie(bytes, cookie),
                    |session| contains(bytes, cookie) || session.contains_secret_bytes(bytes),
                ) || authentication_password
                    .as_ref()
                    .is_some_and(|password| contains(bytes, password))
                    || authentication_username
                        .as_ref()
                        .is_some_and(|username| contains(bytes, username))
            }
            Self::Library {
                token,
                authentication_cookie,
                authentication_username,
                authentication_session,
                authentication_password,
                authentication_cas,
                ..
            } => {
                contains(bytes, token)
                    || authentication_cookie
                        .as_ref()
                        .is_some_and(|cookie| contains(bytes, cookie))
                    || authentication_username
                        .as_ref()
                        .is_some_and(|username| contains(bytes, username))
                    || authentication_session
                        .as_ref()
                        .is_some_and(|session| session.contains_secret_bytes(bytes))
                    || authentication_password
                        .as_ref()
                        .is_some_and(|password| contains(bytes, password))
                    || authentication_cas
                        .as_ref()
                        .is_some_and(|credential| contains(bytes, credential))
            }
            Self::Cgyy { access_token, .. } => contains(bytes, access_token),
            Self::Running { uid, token, .. } => {
                contains_form_value(bytes, uid) || contains_form_value(bytes, token)
            }
        }
    }

    fn response_contains_secret(&self, bytes: &[u8]) -> bool {
        response_bytes_contain_secret(bytes, |bytes| self.contains_secret_bytes(bytes))
    }
}

/// Screen both the original response and every escaped JSON string it carries.
/// Each source string is visited independently, so last-member-wins duplicate
/// keys cannot hide an earlier echo. An incomplete or invalid document remains
/// inadmissible in `parse`; it is never treated as a reviewed business value.
fn response_bytes_contain_secret(
    bytes: &[u8],
    contains_secret: impl Fn(&[u8]) -> bool + Copy,
) -> bool {
    if contains_secret(bytes) {
        return true;
    }
    // JSON permits arbitrary escapes in values and keys. Decode only strings
    // containing escapes, keeping each temporary zeroized.
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] != b'"' {
            cursor += 1;
            continue;
        }
        let opening = cursor;
        cursor += 1;
        let mut escaped = false;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\\' => {
                    escaped = true;
                    cursor = cursor.saturating_add(2);
                }
                b'"' => break,
                _ => cursor += 1,
            }
        }
        if cursor >= bytes.len() {
            break;
        }
        if escaped && let Ok(value) = serde_json::from_slice::<String>(&bytes[opening..=cursor]) {
            let value = Zeroizing::new(value);
            if contains_secret(value.as_bytes()) {
                return true;
            }
        }
        cursor += 1;
    }
    false
}

fn output_contains_numeric_secret(
    value: &Value,
    contains_secret: impl Fn(&[u8]) -> bool + Copy,
) -> bool {
    match value {
        Value::Number(_) => net::json_scalar_matches(value, contains_secret),
        Value::Array(values) => values
            .iter()
            .any(|value| output_contains_numeric_secret(value, contains_secret)),
        Value::Object(fields) => fields
            .values()
            .any(|value| output_contains_numeric_secret(value, contains_secret)),
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum LibraryQuery {
    Premises {
        day: String,
    },
    Areas {
        premises_ids: Vec<String>,
        date: String,
    },
    Times {
        id: String,
    },
    Seats {
        id: String,
        day: String,
        start_time: String,
        end_time: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum CgyyQuery {
    Venues {},
    PurposeTypes {},
    DayInfo {
        search_date: String,
        venue_site_id: u32,
    },
    Orders {
        page: u32,
        size: u32,
    },
    OrderDetail {
        id: u32,
    },
    LockCode {},
    Login {
        sso_token: Secret,
    },
    ManageLogin {
        cookie: Secret,
    },
}

impl CgyyQuery {
    /// The wire/schema spelling of this operation; the caller-token allowlist
    /// and the published schema both compare against these names.
    fn operation(&self) -> &'static str {
        match self {
            Self::Venues { .. } => "venues",
            Self::PurposeTypes { .. } => "purpose_types",
            Self::DayInfo { .. } => "day_info",
            Self::Orders { .. } => "orders",
            Self::OrderDetail { .. } => "order_detail",
            Self::LockCode { .. } => "lock_code",
            Self::Login { .. } => "login",
            Self::ManageLogin { .. } => "manage_login",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum RunningQuery {
    Categories {},
    Items {
        classify_id: String,
    },
    Count {
        classify_id: String,
        user_id: String,
    },
    Records {
        classify_id: String,
        user_id: String,
        page: u32,
        limit: u32,
    },
}

impl RunningQuery {
    fn operation(&self) -> &'static str {
        match self {
            Self::Categories { .. } => "categories",
            Self::Items { .. } => "items",
            Self::Count { .. } => "count",
            Self::Records { .. } => "records",
        }
    }
}

fn error(code: &'static str, message: &'static str) -> Error {
    Error::new(code, message)
}
fn invalid() -> Error {
    error(
        "invalid_input",
        "smart input does not match the selected service contract",
    )
}
fn valid_date(s: &str) -> bool {
    chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .is_ok_and(|d| d.format("%Y-%m-%d").to_string() == s)
}
fn secret(s: &str) -> Result<(), Error> {
    if s.is_empty() || s.len() > 16384 || s.chars().any(char::is_control) {
        Err(invalid())
    } else {
        Ok(())
    }
}
fn date(s: &str) -> Result<(), Error> {
    if valid_date(s) {
        Ok(())
    } else {
        Err(invalid())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionInput {
    authorized: bool,
    username: Secret,
    password: Secret,
    intent: Secret,
    #[serde(deserialize_with = "deserialize_object")]
    read: SessionRead,
}

#[derive(Deserialize)]
#[serde(tag = "service", rename_all = "snake_case", deny_unknown_fields)]
enum SessionRead {
    Exams {
        enabled: bool,
        term_code: String,
    },
    Classrooms {
        enabled: bool,
        campus_id: i64,
        date: String,
        #[serde(default, deserialize_with = "classroom_filter")]
        filter: Option<ClassroomFilter>,
    },
    Library {
        enabled: bool,
        #[serde(deserialize_with = "deserialize_object")]
        query: LibraryQuery,
    },
}

/// Local result filters inspired by BUAASubnet/UBAA's classroom view.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassroomFilter {
    building: Option<String>,
    query: Option<String>,
    period: Option<u8>,
}

fn classroom_filter<'de, D>(deserializer: D) -> Result<Option<ClassroomFilter>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let filter: ClassroomFilter = deserialize_object(deserializer)?;
    let invalid_text = [&filter.building, &filter.query]
        .into_iter()
        .flatten()
        .any(|text| text.trim().is_empty() || text.chars().any(char::is_control));
    if invalid_text
        || filter
            .period
            .is_some_and(|period| !(1..=14).contains(&period))
    {
        return Err(serde::de::Error::custom("invalid classroom filter"));
    }
    Ok(Some(filter))
}

impl ClassroomFilter {
    fn matches(&self, room: &Value) -> bool {
        let building = room["building"].as_str().unwrap_or_default();
        self.building
            .as_deref()
            .is_none_or(|wanted| wanted == building)
            && self.query.as_deref().is_none_or(|query| {
                building.contains(query)
                    || room["name"]
                        .as_str()
                        .is_some_and(|name| name.contains(query))
            })
            && self.period.is_none_or(|period| {
                room["free_periods"].as_array().is_some_and(|periods| {
                    periods
                        .iter()
                        .any(|value| value.as_u64() == Some(u64::from(period)))
                })
            })
    }
}

// Serde's struct/tagged-enum derives also accept positional sequences. This
// boundary admits JSON objects only, without a credential-bearing Value tree.
fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_map(Object(std::marker::PhantomData))
}

/// Caller-token read envelope. `exams`, `cgyy` and `running` are not CAS
/// session reads under this path, so their only admission is a credential the
/// operator already holds. Nothing in this contract can name a CAS profile, a
/// starting login, a refresh, a stored session or a write.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenInput {
    authorized: bool,
    enabled: bool,
    #[serde(deserialize_with = "deserialize_object")]
    read: TokenRead,
}

#[derive(Deserialize)]
#[serde(tag = "service", rename_all = "snake_case", deny_unknown_fields)]
enum TokenRead {
    Exams {
        cookie: Secret,
        term_code: String,
    },
    Cgyy {
        app_key: String,
        access_token: Secret,
        #[serde(deserialize_with = "deserialize_object")]
        query: CgyyQuery,
    },
    Running {
        uid: Secret,
        token: Secret,
        #[serde(deserialize_with = "deserialize_object")]
        query: RunningQuery,
    },
}

impl TokenRead {
    fn service(&self) -> Service {
        match self {
            Self::Exams { .. } => Service::Exams,
            Self::Cgyy { .. } => Service::Cgyy,
            Self::Running { .. } => Service::Running,
        }
    }

    fn operation(&self) -> &'static str {
        match self {
            // The exams read is one fixed request: GET exams.do?termCode.
            Self::Exams { .. } => "exams",
            Self::Cgyy { query, .. } => query.operation(),
            Self::Running { query, .. } => query.operation(),
        }
    }

    /// Refuse a missing, blank, oversized or control-bearing credential before
    /// transport, admission or clock work. The deserializer only proves the
    /// fields were strings.
    fn admit_credential(&self) -> Result<(), Error> {
        match self {
            Self::Exams { cookie, term_code } => {
                secret(cookie)?;
                secret(term_code)
            }
            Self::Cgyy {
                app_key,
                access_token,
                ..
            } => {
                secret(app_key)?;
                secret(access_token)
            }
            Self::Running { uid, token, .. } => {
                secret(uid)?;
                secret(token)
            }
        }
    }

    fn into_request(self, enabled: bool) -> Request {
        match self {
            Self::Exams { cookie, term_code } => Request::Exams {
                enabled,
                cookie,
                term_code,
                authentication_username: None,
                authentication_password: None,
                authentication_session: None,
            },
            Self::Cgyy {
                app_key,
                access_token,
                query,
            } => Request::Cgyy {
                enabled,
                app_key,
                access_token,
                query,
            },
            Self::Running { uid, token, query } => Request::Running {
                enabled,
                uid,
                token,
                query,
            },
        }
    }
}

/// The complete allowlist of caller-token read operations, per service.
/// `login`, `manage_login` and every write are deliberately absent: admission
/// is default-deny, so an operation added to a shared query type later cannot
/// silently become reachable through this path. Classrooms and library are
/// CAS-lease profiles and therefore admit nothing here.
fn token_operations(service: Service) -> &'static [&'static str] {
    match service {
        Service::Exams => &["exams"],
        Service::Cgyy => &[
            "venues",
            "purpose_types",
            "day_info",
            "orders",
            "order_detail",
            "lock_code",
        ],
        Service::Running => &["categories", "items", "count", "records"],
        Service::Classrooms | Service::Library => &[],
    }
}

struct LibraryRead {
    path: &'static str,
    kind: &'static str,
    body: Value,
}

fn prepare_library_read(query: &LibraryQuery) -> Result<LibraryRead, Error> {
    let (path, kind, body) = match query {
        LibraryQuery::Premises { day } => {
            date(day)?;
            ("space/pcTopFor", "premises", json!({"day":day}))
        }
        LibraryQuery::Areas {
            premises_ids,
            date: day,
        } => {
            date(day)?;
            if premises_ids.is_empty() || premises_ids.iter().any(|id| id.is_empty()) {
                return Err(invalid());
            }
            (
                "space/pick",
                "areas",
                json!({"premisesIds":premises_ids,"categoryIds":[],"storeyIds":[],"boutiqueIds":[],"date":day}),
            )
        }
        LibraryQuery::Times { id } => {
            secret(id)?;
            ("Space/map", "times", json!({"id":id}))
        }
        LibraryQuery::Seats {
            id,
            day,
            start_time,
            end_time,
        } => {
            secret(id)?;
            date(day)?;
            secret(start_time)?;
            secret(end_time)?;
            (
                "Space/seat",
                "seats",
                json!({"id":id,"day":day,"label_id":[],"start_time":start_time,"end_time":end_time,"begdate":"","enddate":""}),
            )
        }
    };
    Ok(LibraryRead { path, kind, body })
}

fn classroom_request(
    client: &Client,
    cookie: &str,
    campus_id: i64,
    day: &str,
) -> reqwest::blocking::RequestBuilder {
    client
        .get("https://app.buaa.edu.cn/buaafreeclass/wap/default/search1")
        .query(&[
            ("xqid", campus_id.to_string().as_str()),
            ("floorid", ""),
            ("date", day),
        ])
        .header("Cookie", cookie)
        .header("User-Agent", MOBILE)
        .header("X-Requested-With", "XMLHttpRequest")
        .header(
            "Referer",
            "https://app.buaa.edu.cn/site/classRoomQuery/index",
        )
}

fn exams_request(
    client: &Client,
    cookie: &str,
    term_code: &str,
) -> reqwest::blocking::RequestBuilder {
    client
        .get("https://byxt.buaa.edu.cn/jwapp/sys/homeapp/api/home/student/exams.do")
        .query(&[("termCode", term_code)])
        .header("Cookie", cookie)
        .header("Accept", "*/*")
        .header("X-Requested-With", "XMLHttpRequest")
        .header(
            "Referer",
            "https://byxt.buaa.edu.cn/jwapp/sys/homeapp/index.html",
        )
}

fn library_request(
    client: &Client,
    token: &str,
    cookie: Option<&str>,
    read: &LibraryRead,
) -> reqwest::blocking::RequestBuilder {
    let mut authorization = Zeroizing::new(String::from("bearer"));
    authorization.push_str(token);
    let mut builder = client
        .post(format!("https://booking.lib.buaa.edu.cn/v4/{}", read.path))
        .header("Authorization", authorization.as_str())
        .json(&read.body);
    if let Some(cookie) = cookie {
        builder = builder.header("Cookie", cookie);
    }
    builder
}

fn build_read(
    builder: reqwest::blocking::RequestBuilder,
) -> Result<reqwest::blocking::Request, Error> {
    let mut request = builder
        .timeout(std::time::Duration::from_secs(45))
        .header("Accept-Encoding", "identity")
        .build()
        .map_err(|_| invalid())?;
    for name in ["cookie", "authorization", "cgauthorization"] {
        if let Some(value) = request.headers_mut().get_mut(name) {
            value.set_sensitive(true);
        }
    }
    Ok(request)
}

fn next_request(lease: &mut RequestLease<'_>) -> Result<(), Error> {
    admit_request(lease, true)
}

/// Book the follow-up slot under the shared governor. A cooldown is still a
/// durable refusal. When `continuation` is false the request is the server-
/// directed continuation of a CAS sign-on whose single-use credential expires
/// in seconds: sleeping the pacing gap makes it fail deterministically, so the
/// reservation books the slot without sleeping, exactly like the redirect
/// exemption inside the shared CAS send loop.
fn admit_request(lease: &mut RequestLease<'_>, paced: bool) -> Result<(), Error> {
    let reservation = lease
        .reserve_followup()
        .map_err(|_| error("governor_error", "cannot admit Smart follow-up"))?;
    if !reservation.cooldown_wait.is_zero() {
        return Err(error(
            "cooldown",
            "Smart authentication was deferred; no follow-up or retry was sent",
        ));
    }
    if paced && !reservation.request_wait.is_zero() {
        std::thread::sleep(reservation.request_wait);
    }
    Ok(())
}

/// Exchange the source-issued library CAS credential once. Neither the raw
/// authentication response nor its token enters a generic JSON value/output.
fn library_login(
    client: &Client,
    lease: &mut RequestLease<'_>,
    session: &mut ServiceSession,
) -> Result<(Secret, Secret), Error> {
    let url =
        url::Url::parse("https://booking.lib.buaa.edu.cn/v4/login/user").map_err(|_| invalid())?;
    let credential = session.take_service_credential()?;
    #[derive(serde::Serialize)]
    struct CasBody<'a> {
        cas: &'a str,
    }
    let body =
        Zeroizing::new(serde_json::to_vec(&CasBody { cas: &credential }).map_err(|_| invalid())?);
    let length = body.len();
    let body = reqwest::blocking::Body::sized(
        SecretBody {
            bytes: body,
            offset: 0,
        },
        length as u64,
    );
    let (cookie, expiry) = session.cookie_header(&url)?;
    let mut builder = client
        .post(url.clone())
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .header("Accept-Encoding", "identity")
        .body(body);
    if let Some(cookie) = &cookie {
        builder = builder.header("Cookie", cookie.as_str());
    }
    let mut request = builder.build().map_err(|_| invalid())?;
    if let Some(value) = request.headers_mut().get_mut("cookie") {
        value.set_sensitive(true);
    }
    // The exchange consumes the just-issued single-use CAS credential; pacing
    // must not delay it past its seconds-scale lifetime.
    admit_request(lease, false)?;
    let mut response = match lease
        .start_request(|| {
            if expiry.is_some_and(|expiry| std::time::SystemTime::now() >= expiry) {
                None
            } else {
                Some(client.execute(request))
            }
        })
        .map_err(|_| error("governor_error", "cannot start library exchange"))?
    {
        None => {
            return Err(error(
                "scoped_cookie_unusable",
                "the library cookie expired before transmission",
            ));
        }
        Some(Err(_)) => {
            return Err(error(
                "network_error",
                "library exchange failed; no automatic retry",
            ));
        }
        Some(Ok(response)) => response,
    };
    let status = response.status().as_u16();
    let challenged = response
        .headers()
        .iter()
        .any(|(key, value)| net::challenge_header(key.as_str(), value.as_bytes()));
    lease
        .observe_http_many(
            status,
            response
                .headers()
                .get_all("retry-after")
                .iter()
                .map(|value| value.to_str().ok()),
            challenged,
        )
        .map_err(|_| error("governor_error", "cannot persist library exchange headers"))?;
    session.absorb_library_headers(&url, response.headers())?;
    let deferred = response.headers().contains_key("retry-after");
    let mut types = response.headers().get_all("content-type").iter();
    let content_type = match (types.next(), types.next()) {
        (Some(value), None) => value.to_str().ok().map(str::to_owned),
        _ => None,
    };
    let mut bytes = Zeroizing::new(Vec::new());
    let read = response.by_ref().take(LIMIT + 1).read_to_end(&mut bytes);
    if read.is_err() {
        return Err(error(
            "network_error",
            "library exchange body was incomplete; no retry",
        ));
    }
    if bytes.len() as u64 > LIMIT {
        return Err(error(
            "body_limit",
            "library exchange response exceeds bounded body limit",
        ));
    }
    let assessment = crate::html::assess_challenge_body(&bytes, content_type.as_deref(), true);
    if challenged || assessment == crate::html::ChallengeAssessment::Detected {
        lease
            .observe_http(status, None, true)
            .map_err(|_| error("governor_error", "cannot persist library challenge"))?;
        return Err(error(
            "challenge_requires_human",
            "library authentication requires a human challenge; no bypass or retry",
        ));
    }
    if deferred || status == 429 {
        return Err(error(
            "cooldown",
            "library authentication was deferred; no retry or read was sent",
        ));
    }
    if matches!(status, 401 | 403) || response_denies_session(Service::Library, &bytes) {
        return Err(error(
            "auth_latched",
            "library authentication was denied; no retry or read was sent",
        ));
    }
    if !(200..300).contains(&status)
        || assessment != crate::html::ChallengeAssessment::Clear
        || !content_type.as_deref().is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(error(
            "authentication_unconfirmed",
            "library authentication was not confirmed; no retry or read was sent",
        ));
    }
    fn login_code<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<i64>, D::Error> {
        i64::deserialize(deserializer).map(Some)
    }
    #[derive(Deserialize)]
    struct Envelope {
        #[serde(default, deserialize_with = "login_code")]
        code: Option<i64>,
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        member: Member,
    }
    #[derive(Deserialize)]
    struct Member {
        token: Secret,
    }
    let envelope: Envelope = serde_json::from_slice(&bytes).map_err(|_| {
        error(
            "authentication_unconfirmed",
            "library authentication did not provide a valid token; no retry or read was sent",
        )
    })?;
    if envelope.code.is_some_and(|code| !matches!(code, 0 | 1))
        || secret(&envelope.data.member.token).is_err()
    {
        return Err(error(
            "authentication_unconfirmed",
            "library authentication did not provide an admitted token; no retry or read was sent",
        ));
    }
    Ok((envelope.data.member.token, Secret(credential)))
}

/// One explicit in-memory CAS login followed by exactly one selected read.
/// Tokens/cookies never leave this invocation; subsequent commands do not
/// refresh or reuse the resulting authentication state.
pub fn session(input: &str, online: bool) -> Result<Value, Error> {
    session_with_network(input, online, || {
        Ok((
            cas::http_client()?,
            Governor::open()
                .map_err(|_| error("governor_error", "shared request admission unavailable"))?,
        ))
    })
}

pub(crate) fn session_with_network(
    input: &str,
    online: bool,
    network: impl FnOnce() -> Result<(Client, Governor), Error>,
) -> Result<Value, Error> {
    if input.len() > 65536 {
        return Err(invalid());
    }
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let input: SessionInput = deserialize_object(&mut deserializer).map_err(|_| invalid())?;
    deserializer.end().map_err(|_| invalid())?;
    let (enabled, service, profile) = match &input.read {
        SessionRead::Exams { enabled, .. } => (*enabled, Service::Exams, CasService::Byxt),
        SessionRead::Classrooms { enabled, .. } => {
            (*enabled, Service::Classrooms, CasService::SmartClassrooms)
        }
        SessionRead::Library { enabled, .. } => (*enabled, Service::Library, CasService::Library),
    };
    if !enabled {
        return Ok(with_source(
            json!({"result":"disabled","write_operations_performed":false}),
            Source::Disabled,
        ));
    }
    if !input.authorized {
        return Err(error(
            "permission",
            "explicit authorization for one Smart authentication attempt is required",
        ));
    }
    let credentials = SsoCredentials::new(&input.username, &input.password)?;
    if *input.intent != format!("LOGIN {} smart {}", &*input.username, service.name()) {
        return Err(invalid());
    }
    let prepared_library = match &input.read {
        SessionRead::Exams { term_code, .. } => {
            secret(term_code)?;
            None
        }
        SessionRead::Classrooms { date: day, .. } => {
            date(day)?;
            None
        }
        SessionRead::Library { query, .. } => Some(prepare_library_read(query)?),
    };
    if !online {
        return Err(error(
            "online_required",
            "Smart sessions require explicit online permission; no authentication was attempted",
        ));
    }
    let (client, governor) = network()?;
    let mut lease = net::acquire_kind(&governor, RequestKind::Authentication)?;
    let authenticated = cas::authenticate_service(&mut lease, &client, profile, credentials);
    let prepared = authenticated.and_then(|mut session| {
        let (request, kind, builder, expiry) = match input.read {
            SessionRead::Exams { enabled, term_code } => {
                let url = url::Url::parse(
                    "https://byxt.buaa.edu.cn/jwapp/sys/homeapp/api/home/student/exams.do",
                )
                .map_err(|_| invalid())?;
                let (cookie, expiry) = session.cookie_header(&url)?;
                let cookie = Secret(cookie.ok_or_else(|| {
                    error(
                        "auth_latched",
                        "the exams session cookie is missing; no read was sent",
                    )
                })?);
                let builder = exams_request(&client, &cookie, &term_code);
                (
                    Request::Exams {
                        enabled,
                        cookie,
                        term_code,
                        authentication_username: Some(input.username.clone()),
                        authentication_password: Some(input.password),
                        authentication_session: Some(session),
                    },
                    "exams",
                    builder,
                    expiry,
                )
            }
            SessionRead::Classrooms {
                enabled,
                campus_id,
                date,
                filter,
            } => {
                let url =
                    url::Url::parse("https://app.buaa.edu.cn/buaafreeclass/wap/default/search1")
                        .map_err(|_| invalid())?;
                let (cookie, expiry) = session.cookie_header(&url)?;
                let cookie = Secret(cookie.ok_or_else(|| {
                    error(
                        "auth_latched",
                        "classroom-query cookie is missing; no read was sent",
                    )
                })?);
                let builder = classroom_request(&client, &cookie, campus_id, &date);
                (
                    Request::Classrooms {
                        enabled,
                        cookie,
                        campus_id,
                        date,
                        filter,
                        authentication_username: Some(input.username.clone()),
                        authentication_password: Some(input.password),
                        authentication_session: Some(session),
                    },
                    "rooms",
                    builder,
                    expiry,
                )
            }
            SessionRead::Library { enabled, query } => {
                let (token, credential) = library_login(&client, &mut lease, &mut session)?;
                let read = prepared_library.ok_or_else(invalid)?;
                let url =
                    url::Url::parse(&format!("https://booking.lib.buaa.edu.cn/v4/{}", read.path))
                        .map_err(|_| invalid())?;
                let (cookie, expiry) = session.cookie_header(&url)?;
                let cookie = cookie.map(Secret);
                let builder = library_request(&client, &token, cookie.as_deref(), &read);
                (
                    Request::Library {
                        enabled,
                        token,
                        query,
                        authentication_cookie: cookie,
                        authentication_username: Some(input.username.clone()),
                        authentication_password: Some(input.password),
                        authentication_cas: Some(credential),
                        authentication_session: Some(session),
                    },
                    read.kind,
                    builder,
                    expiry,
                )
            }
        };
        let http_request = build_read(builder)?;
        next_request(&mut lease)?;
        Ok((request, kind, http_request, expiry))
    });
    let (request, kind, http_request, cookie_expiry) = match prepared {
        Ok(prepared) => prepared,
        Err(failure) => {
            if matches!(failure.code, "governor_error" | "governor_unavailable") {
                // Persistence failure after a send is not a local refusal.
                // Drop without finishing: retain the pending outcome for review.
                return Err(failure);
            }
            let settled = match failure.code {
                "auth_latched" => lease.finish(Outcome::CredentialRejected),
                "challenge_requires_human" => lease.finish(Outcome::CaptchaRequired),
                "relying_party_error" => lease.finish(Outcome::Http {
                    status: 500,
                    retry_after: None,
                    challenge: false,
                    network_failure: false,
                }),
                "handoff_contract_mismatch" => lease.finish_without_request(),
                "network_error" | "body_limit" => lease.finish(Outcome::NetworkFailure),
                _ => lease.finish_without_request(),
            };
            settled.map_err(|_| {
                error(
                    "governor_error",
                    "cannot settle Smart authentication attempt",
                )
            })?;
            return Err(failure);
        }
    };
    perform_read(
        &client,
        ReadExecution {
            request: &request,
            service,
            kind,
            http_request,
            cookie_expiry,
        },
        lease,
    )
}

/// Upstream CgyySigner.kt: slash-prefixed API path (without server base),
/// sorted raw key+value pairs without separators, UTF-8; empty/nonprimitive
/// values and metadata keys are excluded. GET callers inject nocache first.
pub fn sign(path: &str, parameters: &BTreeMap<String, Value>, timestamp: &str) -> String {
    format!(
        "{:x}",
        Md5::digest(canonical_input(path, parameters, timestamp).as_bytes())
    )
}

pub fn canonical_input(
    path: &str,
    parameters: &BTreeMap<String, Value>,
    timestamp: &str,
) -> String {
    let mut canonical = String::from(PREFIX);
    if !path.starts_with('/') {
        canonical.push('/');
    }
    canonical.push_str(path);
    for (key, value) in parameters {
        if [
            "gmtCreate",
            "gmtModified",
            "creator",
            "modifier",
            "id",
            "_index",
            "_rowKey",
        ]
        .contains(&key.as_str())
        {
            continue;
        }
        let primitive = match value {
            Value::String(s) if !s.is_empty() => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        canonical.push_str(key);
        canonical.push_str(&primitive);
    }
    for part in [timestamp, " ", PREFIX] {
        canonical.push_str(part);
    }
    canonical
}

#[derive(Clone, Copy)]
enum Service {
    Exams,
    Classrooms,
    Library,
    Cgyy,
    Running,
}
impl Service {
    fn name(self) -> &'static str {
        match self {
            Self::Exams => "exams",
            Self::Classrooms => "classrooms",
            Self::Library => "library",
            Self::Cgyy => "cgyy",
            Self::Running => "running",
        }
    }
}

#[derive(Clone, Copy)]
enum Source {
    Network,
    OperatorSupplied,
    Disabled,
}

fn with_source(mut output: Value, source: Source) -> Value {
    let (name, performed) = match source {
        Source::Network => ("network", true),
        Source::OperatorSupplied => ("operator_supplied", false),
        Source::Disabled => ("disabled", false),
    };
    output["source"] = json!(name);
    output["network_performed"] = json!(performed);
    output
}

/// Credential values issued by this read's `Set-Cookie` headers. The Smart
/// readers maintain no cookie jar: an issued value is never persisted,
/// adopted into a later request, or returned as evidence, but an echo of it
/// inside the issuing response is still a credential disclosure. Routine
/// server-side session maintenance therefore does not withhold an otherwise
/// ordinary read; its values join this screening guard only.
#[derive(Default)]
struct IssuedCookies {
    entries: Vec<IssuedCookie>,
    bytes: usize,
}

struct IssuedCookie {
    /// Complete, trimmed first `name=value` pair exactly as issued.
    pair: Zeroizing<String>,
    /// Quoted cookies also have an unquoted composite spelling. Its base64
    /// boundaries differ from both the quoted pair and the bare value.
    unquoted_pair: Option<Zeroizing<String>>,
}

/// One response may declare only so much new credential material before the
/// whole echo set can no longer be reviewed. Refuse instead of screening a
/// subset or forgetting an earlier declaration.
const MAX_ISSUED_COOKIE_VALUES: usize = 64;
const MAX_ISSUED_COOKIE_BYTES: usize = 64 * 1024;

fn issued_cookie_refusal() -> Error {
    error(
        "invalid_headers",
        "the Smart response issued a cookie that cannot be reviewed",
    )
}

impl IssuedCookies {
    /// Review every `Set-Cookie` value while the raw header map is available.
    /// Only the first `name=value` pair is credential material. An unparseable
    /// name/value or ambiguous quoting refuses rather than guessing which
    /// spelling upstream might echo. An empty value deletes a cookie and is
    /// not a transmitting secret.
    fn absorb(&mut self, headers: &reqwest::header::HeaderMap) -> Result<(), Error> {
        for value in headers.get_all(reqwest::header::SET_COOKIE) {
            let text = value.to_str().map_err(|_| issued_cookie_refusal())?;
            let Some(pair) = text.split(';').next() else {
                return Err(issued_cookie_refusal());
            };
            let Some((name, value)) = pair.split_once('=') else {
                return Err(issued_cookie_refusal());
            };
            let name = name.trim();
            let value = value.trim();
            if !cas::valid_cookie_name(name) || !cas::valid_cookie_value(value) {
                return Err(issued_cookie_refusal());
            }
            let unquoted = value
                .strip_prefix('"')
                .and_then(|inner| inner.strip_suffix('"'))
                .unwrap_or(value);
            if unquoted.is_empty() {
                continue;
            }
            let pair = pair.trim();
            // An identical declaration carries no new secret and must not
            // exhaust the bounded history by being repeated.
            if self
                .entries
                .iter()
                .any(|retained| retained.pair.as_str() == pair)
            {
                continue;
            }
            let unquoted_pair_len = if value.len() == unquoted.len() {
                0
            } else {
                name.len() + 1 + unquoted.len()
            };
            let retained_bytes = pair.len().saturating_add(unquoted_pair_len);
            if self.entries.len() >= MAX_ISSUED_COOKIE_VALUES
                || self.bytes.saturating_add(retained_bytes) > MAX_ISSUED_COOKIE_BYTES
            {
                return Err(issued_cookie_refusal());
            }
            let unquoted_pair = if unquoted_pair_len == 0 {
                None
            } else {
                let mut canonical = Zeroizing::new(String::with_capacity(unquoted_pair_len));
                canonical.push_str(name);
                canonical.push('=');
                canonical.push_str(unquoted);
                Some(canonical)
            };
            self.bytes += retained_bytes;
            self.entries.push(IssuedCookie {
                pair: Zeroizing::new(pair.to_string()),
                unquoted_pair,
            });
        }
        Ok(())
    }

    /// Whether a response echoes any issued value, including the unquoted
    /// spelling, the complete first pair and every reversible form supported
    /// by the token guard. Escaped JSON literals receive the same decoded pass
    /// as the original request credentials.
    fn carries(&self, bytes: &[u8]) -> bool {
        self.entries.iter().any(|entry| {
            let value = entry
                .pair
                .split_once('=')
                .map(|(_, value)| value.trim())
                .expect("absorbed cookie pair contains equals");
            net::carries_secret(bytes, &entry.pair)
                || entry
                    .unquoted_pair
                    .as_ref()
                    .is_some_and(|pair| net::carries_secret(bytes, pair))
                || net::carries_secret(bytes, value)
                || value
                    .strip_prefix('"')
                    .and_then(|inner| inner.strip_suffix('"'))
                    .is_some_and(|unquoted| net::carries_secret(bytes, unquoted))
        })
    }

    fn response_contains_secret(&self, bytes: &[u8]) -> bool {
        response_bytes_contain_secret(bytes, |bytes| self.carries(bytes))
    }
}

fn withheld(
    service: Service,
    status: u16,
    content_type: Option<&str>,
    bytes: &[u8],
    reason: &'static str,
) -> Value {
    // Parameters are untrusted response data and can themselves contain a
    // credential. Retain only a safe MIME essence in a withheld receipt.
    let essence = content_type
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .filter(|value| {
            !value.is_empty()
                && value.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'+' | b'-' | b'_')
                })
        });
    json!({"service":service.name(),"result":"sensitive_response_withheld","fallback_reason":reason,
        "http_status":status,"raw_evidence_withheld":true,"content_type":essence,
        "content_type_parameters_withheld":content_type.is_some_and(|value|Some(value)!=essence),
        "byte_length":bytes.len(),"sha256":format!("{:x}",Sha256::digest(bytes))})
}

/// Check projected numbers before releasing the original request lease. JSON
/// can serialize an exponent using a different spelling from the wire bytes.
fn admit_checked_json(
    request: &Request,
    issued: &IssuedCookies,
    service: Service,
    status: u16,
    content_type: Option<&str>,
    bytes: &[u8],
    kind: &str,
) -> Value {
    let mut output = parse(service, status, content_type, bytes, kind);
    // HTTP status, byte length and other refusal metadata are generated here,
    // not echoed source fields. Preserve independent session-denial results.
    let source_value = match output.get("result").and_then(Value::as_str) {
        Some("ok") => output.get("data"),
        Some("business_error") => output.get("upstream_code"),
        _ => None,
    };
    if source_value.is_some_and(|value| {
        output_contains_numeric_secret(value, |bytes| {
            request.contains_secret_bytes(bytes) || issued.carries(bytes)
        })
    }) {
        return withheld(service, status, content_type, bytes, "credential_echo");
    }
    if let Request::Classrooms {
        filter: Some(filter),
        ..
    } = request
        && output["result"] == "ok"
        && let Some(rooms) = output["data"].as_array_mut()
    {
        let before = rooms.len();
        rooms.retain(|room| filter.matches(room));
        let matched = rooms.len();
        output["filter_counts"] = json!({"observed":before,"matched":matched});
    }
    output
}

// Inspect JSON member names before allocation into a generic Value. Decode
// escaped keys in a zeroizing buffer so escaped names cannot bypass admission.
fn unsafe_member_names(bytes: &[u8]) -> Option<&'static str> {
    fn credential_key(key: &str) -> bool {
        [
            "token",
            "access_token",
            "refresh_token",
            "id_token",
            "sso_token",
            "cas",
            "cookie",
            "set-cookie",
            "authorization",
            "cgauthorization",
            "password",
            "passwd",
            "sessionid",
            "session_id",
            "ticket",
            "execution",
            "csrf",
            "_csrf",
            "csrf_token",
            "csrftoken",
            "secret",
            "credential",
            "api_key",
            "client_secret",
        ]
        .iter()
        .any(|name| key.eq_ignore_ascii_case(name))
    }
    let mut credential = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let opening = i;
        i += 1;
        let start = i;
        let mut escaped = false;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    escaped = true;
                    i = i.saturating_add(2);
                }
                b'"' => break,
                _ => i += 1,
            }
        }
        if i >= bytes.len() {
            return Some("credential_field");
        }
        let end = i;
        i += 1;
        let mut next = i;
        while bytes.get(next).is_some_and(u8::is_ascii_whitespace) {
            next += 1;
        }
        if bytes.get(next) != Some(&b':') {
            continue;
        }
        if escaped {
            let Ok(key) = serde_json::from_slice::<String>(&bytes[opening..=end]) else {
                return Some("credential_field");
            };
            let key = Zeroizing::new(key);
            if key.as_str() == "$serde_json::private::RawValue" {
                return Some("unreviewed_representation");
            }
            credential |= credential_key(&key);
        } else if let Ok(key) = std::str::from_utf8(&bytes[start..end]) {
            if key == "$serde_json::private::RawValue" {
                return Some("unreviewed_representation");
            }
            credential |= credential_key(key);
        }
    }
    credential.then_some("credential_field")
}

fn session_expired(message: &str) -> bool {
    ["登录失效", "请重新登录", "未登录"]
        .iter()
        .any(|s| message.contains(s))
}

// Classify known session rejection independently from output withholding.
// RawValue borrows unrelated credential-bearing JSON rather than cloning it.
fn response_denies_session(service: Service, bytes: &[u8]) -> bool {
    if std::str::from_utf8(bytes).is_err() {
        return false;
    }
    struct Envelope<'a> {
        code: Option<&'a serde_json::value::RawValue>,
        message: Option<&'a serde_json::value::RawValue>,
        msg: Option<&'a serde_json::value::RawValue>,
        m: Option<&'a serde_json::value::RawValue>,
    }
    impl<'de> Deserialize<'de> for Envelope<'de> {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = Envelope<'de>;
                fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                    formatter.write_str("a JSON response object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut result = Envelope {
                        code: None,
                        message: None,
                        msg: None,
                        m: None,
                    };
                    while let Some(key) = map.next_key::<String>()? {
                        let key = Zeroizing::new(key);
                        match key.as_str() {
                            "code" => result.code = Some(map.next_value()?),
                            "message" => result.message = Some(map.next_value()?),
                            "msg" => result.msg = Some(map.next_value()?),
                            "m" => result.m = Some(map.next_value()?),
                            _ => {
                                map.next_value::<serde::de::IgnoredAny>()?;
                            }
                        }
                    }
                    Ok(result)
                }
            }
            deserializer.deserialize_map(Visitor)
        }
    }
    let Ok(envelope) = serde_json::from_slice::<Envelope<'_>>(bytes) else {
        return false;
    };
    if matches!(service, Service::Running)
        && envelope.code.is_some_and(|code| {
            serde_json::from_str::<i64>(code.get()).is_ok_and(|value| value == -98)
        })
    {
        return true;
    }
    if matches!(
        service,
        Service::Exams | Service::Classrooms | Service::Library | Service::Cgyy
    ) && let Some(message) = envelope.message.or(envelope.msg).or(envelope.m)
        && let Ok(message) = serde_json::from_str::<String>(message.get())
    {
        let message = Zeroizing::new(message);
        return session_expired(&message);
    }
    false
}

struct ResponseOutcome<'a> {
    status: u16,
    retry_after: Option<&'a str>,
    challenge: bool,
    incomplete: bool,
    service: Service,
    body: &'a [u8],
}

fn finish_response(
    mut lease: crate::governor::RequestLease<'_>,
    facts: ResponseOutcome<'_>,
) -> Result<(), Error> {
    // A complete, recognized JSON denial remains authoritative even when MIME
    // ambiguity prevents exposing or otherwise admitting the response.
    let denied = !facts.incomplete && response_denies_session(facts.service, facts.body);
    if denied {
        // Application-level authentication rejection is distinct from a CAPTCHA;
        // retain the actual HTTP/cooldown facts before latching the denial.
        lease
            .observe_http(facts.status, facts.retry_after, facts.challenge)
            .map_err(|_| error("governor_error", "cannot persist smart response facts"))?;
        lease
            .finish(Outcome::CredentialRejected)
            .map_err(|_| error("governor_error", "cannot settle smart session denial"))
    } else {
        lease
            .finish(Outcome::Http {
                status: facts.status,
                retry_after: facts.retry_after,
                challenge: facts.challenge,
                network_failure: facts.incomplete,
            })
            .map_err(|_| error("governor_error", "cannot settle smart request"))
    }
}

// Validate envelopes before projecting. Preserve all upstream fields rather
// than manufacturing absent dates, counts, seat availability or account roles.
fn parse(
    service: Service,
    status: u16,
    content_type: Option<&str>,
    bytes: &[u8],
    kind: &str,
) -> Value {
    // Even offline auth bodies can contain tickets/tokens. Never turn them into
    // generic Values or raw diagnostic evidence.
    if matches!(kind, "login" | "manage_login") {
        return json!({"service":service.name(),"result":"unsupported","reason":"authentication bodies are not read evidence and cannot be exported or imported as sessions","write_operations_performed":false});
    }
    if !(200..300).contains(&status) {
        return withheld(
            service,
            status,
            content_type,
            bytes,
            "http_status_unsafe_response",
        );
    }
    if let Some(reason) = unsafe_member_names(bytes) {
        return withheld(service, status, content_type, bytes, reason);
    }
    let Ok(v) = serde_json::from_slice::<Value>(bytes) else {
        return withheld(
            service,
            status,
            content_type,
            bytes,
            "invalid_json_authenticated_response",
        );
    };
    let message = v
        .get("message")
        .or_else(|| v.get("msg"))
        .or_else(|| v.get("m"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let code = v.get("code");
    if (matches!(
        service,
        Service::Exams | Service::Classrooms | Service::Library | Service::Cgyy
    ) && session_expired(message))
        || (matches!(service, Service::Running) && code == Some(&json!(-98)))
    {
        let mut out = withheld(service, status, content_type, bytes, "session_expired");
        out["result"] = json!("session_expired");
        return out;
    }
    let success = match service {
        Service::Exams => code == Some(&json!("0")),
        Service::Classrooms => v.get("e").and_then(Value::as_i64) == Some(0),
        Service::Library => matches!(code.and_then(Value::as_i64), Some(0 | 1)),
        Service::Cgyy => code.and_then(Value::as_i64) == Some(200),
        Service::Running => code.and_then(Value::as_i64) == Some(1),
    };
    if !success {
        let mut out = withheld(
            service,
            status,
            content_type,
            bytes,
            "business_error_or_unknown_envelope",
        );
        out["result"] = json!("business_error");
        // Exam rejection is authoritative, including graduate-account refusal.
        out["upstream_code"] = code
            .cloned()
            .or_else(|| v.get("e").cloned())
            .unwrap_or(Value::Null);
        out["upstream_message"] = json!(message);
        return out;
    }
    let data = match service {
        Service::Exams => v.get("datas").filter(|x| x.is_array()).cloned(),
        Service::Classrooms => {
            v.pointer("/d/list")
                .filter(|x| x.is_object())
                .and_then(|buildings| {
                    let mut rows = Vec::new();
                    for (building, rooms) in buildings.as_object()? {
                        for room in rooms.as_array()? {
                            let mut row = room.as_object()?.clone();
                            let periods = room.get("kxsds")?.as_str()?;
                            let mut parsed = Vec::new();
                            if !periods.is_empty() {
                                for item in periods.split(',') {
                                    parsed.push(item.trim().parse::<u32>().ok()?);
                                }
                            }
                            row.insert("building".into(), json!(building));
                            row.insert("free_periods".into(), json!(parsed));
                            rows.push(Value::Object(row));
                        }
                    }
                    Some(json!(rows))
                })
        }
        Service::Library => match kind {
            "premises" => v.pointer("/data/list").filter(|x| x.is_array()).cloned(),
            "areas" => v.pointer("/data/area").filter(|x| x.is_array()).cloned(),
            "times" => v
                .pointer("/data/date/list")
                .filter(|x| x.is_array())
                .cloned(),
            "seats" => v
                .pointer("/data/list")
                .and_then(Value::as_array)
                .and_then(|seats| {
                    seats
                        .iter()
                        .map(|seat| {
                            let mut row = seat.as_object()?.clone();
                            let status = seat.get("status")?.as_str()?;
                            row.insert("available".into(), json!(status == "1"));
                            Some(Value::Object(row))
                        })
                        .collect::<Option<Vec<_>>>()
                        .map(|x| json!(x))
                }),
            _ => None,
        },
        Service::Cgyy => {
            if kind == "venues" {
                v.pointer("/data/content").filter(|x| x.is_array()).cloned()
            } else {
                v.get("data").cloned()
            }
        }
        Service::Running => {
            if kind == "count" {
                v.get("result").filter(|x| x.is_object()).cloned()
            } else {
                v.pointer("/result/list")
                    .filter(|x| x.is_array())
                    .map(|list| json!({"list":list,"total":v.pointer("/result/total")}))
            }
        }
    };
    match data {
        Some(data) => {
            json!({"service":service.name(),"result":"ok","data":data,"write_operations_performed":false})
        }
        None => withheld(
            service,
            status,
            content_type,
            bytes,
            "unrecognized_data_shape",
        ),
    }
}

/// One caller-supplied-credential read. `online=false` always refuses network;
/// each service has its own mandatory enabled flag. Inputs must arrive on stdin
/// at the CLI boundary. No automatic login, refresh, pagination or retry occurs.
pub fn read(input: &str, online: bool) -> Result<Value, Error> {
    if input.len() > 65536 {
        return Err(invalid());
    }
    let input = Zeroizing::new(input.to_owned());
    let request: Request = serde_json::from_str(&input).map_err(|_| invalid())?;
    execute(request, online)
}

/// One caller-token read for a service without a CAS session profile here.
/// The operator-supplied credential is used for exactly one request under the
/// existing Interactive lease and is never persisted, refreshed, retried or
/// adopted from the response. No CAS profile, authentication exchange or write
/// is representable in this contract, so none of them can be reached here.
pub fn token(input: &str, online: bool) -> Result<Value, Error> {
    if input.len() > 65536 {
        return Err(invalid());
    }
    let input = Zeroizing::new(input.to_owned());
    let mut deserializer = serde_json::Deserializer::from_str(&input);
    let input: TokenInput = deserialize_object(&mut deserializer).map_err(|_| invalid())?;
    deserializer.end().map_err(|_| invalid())?;
    if !input.enabled {
        return Ok(with_source(
            json!({"result":"disabled","write_operations_performed":false}),
            Source::Disabled,
        ));
    }
    if !input.authorized {
        return Err(error(
            "permission",
            "explicit authorization for one caller-token Smart read is required",
        ));
    }
    // Default-deny: an operation is reachable only when the allowlist names it
    // for this service. Refusal precedes admission, clock reads and transport.
    if !token_operations(input.read.service()).contains(&input.read.operation()) {
        return Err(error(
            "unsupported",
            "caller-token reads admit only allowlisted read operations; no request sent",
        ));
    }
    // An absent or blank caller token refuses before any I/O, whatever the
    // online flag says.
    input.read.admit_credential()?;
    let enabled = input.enabled;
    execute(input.read.into_request(enabled), online)
}

/// Execute exactly one read request for an already-admitted input contract.
fn execute(request: Request, online: bool) -> Result<Value, Error> {
    let enabled = match &request {
        Request::Exams { enabled, .. }
        | Request::Classrooms { enabled, .. }
        | Request::Library { enabled, .. }
        | Request::Cgyy { enabled, .. }
        | Request::Running { enabled, .. } => *enabled,
    };
    if !enabled {
        return Ok(with_source(
            json!({"result":"disabled","write_operations_performed":false}),
            Source::Disabled,
        ));
    }
    if matches!(
        &request,
        Request::Cgyy {
            query: CgyyQuery::Login { .. } | CgyyQuery::ManageLogin { .. },
            ..
        }
    ) {
        return Err(error(
            "authentication_exchange_blocked",
            "authentication exchanges require proven Authentication lease, deliberate resume, credential rejection and unknown-outcome settlement; no request sent",
        ));
    }
    if !online {
        return Err(error(
            "online_required",
            "smart reads require explicit online permission; no cache is claimed",
        ));
    }
    let client = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .no_proxy()
        .timeout(std::time::Duration::from_secs(45))
        .build()
        .map_err(|_| error("network_error", "cannot initialize smart HTTPS client"))?;
    let (service, kind, builder) = match &request {
        Request::Exams {
            cookie, term_code, ..
        } => {
            secret(cookie)?;
            secret(term_code)?;
            (
                Service::Exams,
                "exams",
                exams_request(&client, cookie, term_code),
            )
        }
        Request::Classrooms {
            cookie,
            campus_id,
            date: day,
            ..
        } => {
            secret(cookie)?;
            date(day)?;
            (
                Service::Classrooms,
                "rooms",
                classroom_request(&client, cookie, *campus_id, day),
            )
        }
        Request::Library { token, query, .. } => {
            secret(token)?;
            let read = prepare_library_read(query)?;
            (
                Service::Library,
                read.kind,
                library_request(&client, token, None, &read),
            )
        }
        Request::Running {
            uid, token, query, ..
        } => {
            secret(uid)?;
            secret(token)?;
            let mut form = BTreeMap::new();
            let (path, kind) = match query {
                RunningQuery::Categories { .. } => ("Front/Clockin/Classify/getList", "categories"),
                RunningQuery::Items { classify_id } => {
                    secret(classify_id)?;
                    form.extend([
                        ("classify_id", classify_id.clone()),
                        ("page", "1".into()),
                        ("limit", "1000".into()),
                    ]);
                    ("Front/Clockin/Item/getList", "items")
                }
                RunningQuery::Count {
                    classify_id,
                    user_id,
                } => {
                    secret(classify_id)?;
                    secret(user_id)?;
                    form.extend([
                        ("classify_id", classify_id.clone()),
                        ("user_id", user_id.clone()),
                    ]);
                    ("Front/Clockin/Clockin/getCount", "count")
                }
                RunningQuery::Records {
                    classify_id,
                    user_id,
                    page,
                    limit,
                } => {
                    secret(classify_id)?;
                    secret(user_id)?;
                    if *page == 0 || *limit == 0 || *limit > 1000 {
                        return Err(invalid());
                    }
                    form.extend([
                        ("classify_id", classify_id.clone()),
                        ("user_id", user_id.clone()),
                        ("page", page.to_string()),
                        ("limit", limit.to_string()),
                    ]);
                    ("Front/Clockin/Clockin/getList", "records")
                }
            };
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer
                .append_pair("uid", uid)
                .append_pair("token", token)
                .extend_pairs(form.iter());
            let mut body = Zeroizing::new(serializer.finish());
            let length = body.len();
            let body = reqwest::blocking::Body::sized(
                SecretBody {
                    bytes: Zeroizing::new(std::mem::take(&mut *body).into_bytes()),
                    offset: 0,
                },
                length as u64,
            );
            (
                Service::Running,
                kind,
                client
                    .post(format!("https://ygdk.buaa.edu.cn/api/{path}"))
                    .header("X-Requested-With", "XMLHttpRequest")
                    .header(
                        "Content-Type",
                        "application/x-www-form-urlencoded; charset=UTF-8",
                    )
                    .body(body),
            )
        }
        Request::Cgyy {
            app_key,
            access_token,
            query,
            ..
        } => {
            secret(app_key)?;
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| error("clock_error", "system clock precedes epoch"))?
                .as_millis()
                .to_string();
            let (kind, builder) = match query {
                CgyyQuery::Venues { .. }
                | CgyyQuery::PurposeTypes { .. }
                | CgyyQuery::DayInfo { .. }
                | CgyyQuery::Orders { .. }
                | CgyyQuery::OrderDetail { .. }
                | CgyyQuery::LockCode { .. } => {
                    secret(access_token)?;
                    let (path, kind, mut params) = match query {
                        CgyyQuery::Venues { .. } => (
                            "/api/front/website/venues".to_owned(),
                            "venues",
                            BTreeMap::from([
                                ("page".to_owned(), json!(-1)),
                                ("size".to_owned(), json!(-1)),
                                ("reservationRoleId".to_owned(), json!(3)),
                            ]),
                        ),
                        CgyyQuery::PurposeTypes { .. } => {
                            ("/api/codes".into(), "purpose_types", BTreeMap::new())
                        }
                        CgyyQuery::DayInfo {
                            search_date,
                            venue_site_id,
                        } => {
                            date(search_date)?;
                            (
                                "/api/reservation/day/info".into(),
                                "day_info",
                                BTreeMap::from([
                                    ("searchDate".into(), json!(search_date)),
                                    ("venueSiteId".into(), json!(venue_site_id)),
                                ]),
                            )
                        }
                        CgyyQuery::Orders { page, size } => {
                            if *size == 0 || *size > 1000 {
                                return Err(invalid());
                            }
                            (
                                "/api/orders/mine".into(),
                                "orders",
                                BTreeMap::from([
                                    ("page".into(), json!(page)),
                                    ("size".into(), json!(size)),
                                ]),
                            )
                        }
                        CgyyQuery::OrderDetail { id } => {
                            (format!("/api/orders/{id}"), "order_detail", BTreeMap::new())
                        }
                        CgyyQuery::LockCode { .. } => {
                            ("/api/orders/lock/code".into(), "lock_code", BTreeMap::new())
                        }
                        _ => return Err(invalid()),
                    };
                    params.insert("nocache".into(), json!(timestamp));
                    let signature = sign(&path, &params, &timestamp);
                    let wire: Vec<_> = params
                        .iter()
                        .map(|(key, value)| {
                            (
                                key,
                                value
                                    .as_str()
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| value.to_string()),
                            )
                        })
                        .collect();
                    (
                        kind,
                        client
                            .get(format!("https://cgyy.buaa.edu.cn/venue-zhjs-server{path}"))
                            .query(&wire)
                            .header("app-key", app_key)
                            .header("timestamp", &timestamp)
                            .header("sign", signature)
                            .header("cgAuthorization", &**access_token)
                            .header(
                                "Referer",
                                "https://cgyy.buaa.edu.cn/venue-zhjs/mobileReservation",
                            ),
                    )
                }
                CgyyQuery::Login { sso_token } => {
                    let _ = &**sso_token;
                    return Err(error(
                        "authentication_exchange_blocked",
                        "CGYY business login disabled; no request sent",
                    ));
                }
                CgyyQuery::ManageLogin { cookie } => {
                    let _ = &**cookie;
                    return Err(error(
                        "authentication_exchange_blocked",
                        "CGYY manage login disabled; no request sent",
                    ));
                }
            };
            (
                Service::Cgyy,
                kind,
                builder.header("Accept", "application/json, text/plain, */*"),
            )
        }
    };
    // Build before admission so malformed credential headers never consume a request.
    let http_request = build_read(builder)?;
    let governor =
        Governor::open().map_err(|_| error("governor_error", "shared governor unavailable"))?;
    let lease = net::acquire(&governor)?;
    perform_read(
        &client,
        ReadExecution {
            request: &request,
            service,
            kind,
            http_request,
            cookie_expiry: None,
        },
        lease,
    )
}

struct ReadExecution<'a> {
    request: &'a Request,
    service: Service,
    kind: &'static str,
    http_request: reqwest::blocking::Request,
    cookie_expiry: Option<std::time::SystemTime>,
}

fn perform_read(
    client: &Client,
    execution: ReadExecution<'_>,
    mut lease: crate::governor::RequestLease<'_>,
) -> Result<Value, Error> {
    let ReadExecution {
        request,
        service,
        kind,
        mut http_request,
        cookie_expiry,
    } = execution;
    // Admission may wait for the shared cooldown. Sign only after that wait,
    // otherwise the timestamp can be stale before the request is transmitted.
    if matches!(service, Service::Cgyy) && kind != "manage_login" {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis().to_string());
        let timestamp = match now {
            Ok(t) => t,
            Err(_) => {
                lease
                    .finish_without_request()
                    .map_err(|_| error("governor_error", "cannot release admission"))?;
                return Err(error("clock_error", "system clock precedes epoch"));
            }
        };
        let mut params: BTreeMap<String, Value> = http_request
            .url()
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), json!(v.into_owned())))
            .collect();
        if http_request.method() == reqwest::Method::GET {
            params.insert("nocache".into(), json!(timestamp));
            http_request
                .url_mut()
                .query_pairs_mut()
                .clear()
                .extend_pairs(
                    params
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str().unwrap_or(""))),
                );
        }
        let path = http_request
            .url()
            .path()
            .strip_prefix("/venue-zhjs-server")
            .unwrap_or(http_request.url().path());
        let signature = sign(path, &params, &timestamp);
        // Generated decimal/hex strings are always valid HTTP header values.
        let headers = http_request.headers_mut();
        match (
            reqwest::header::HeaderValue::from_str(&timestamp),
            reqwest::header::HeaderValue::from_str(&signature),
        ) {
            (Ok(t), Ok(s)) => {
                headers.insert("timestamp", t);
                headers.insert("sign", s);
            }
            _ => {
                lease
                    .finish_without_request()
                    .map_err(|_| error("governor_error", "cannot release admission"))?;
                return Err(invalid());
            }
        }
    }
    let mut response = match lease.start_request(|| {
        if cookie_expiry.is_some_and(|expiry| std::time::SystemTime::now() >= expiry) {
            None
        } else {
            Some(client.execute(http_request))
        }
    }) {
        Ok(Some(Ok(r))) => r,
        Ok(Some(Err(_))) => {
            lease
                .finish(Outcome::NetworkFailure)
                .map_err(|_| error("governor_error", "cannot settle smart request"))?;
            return Err(error(
                "network_error",
                "smart request failed; no automatic retry",
            ));
        }
        Ok(None) => {
            lease
                .finish_without_request()
                .map_err(|_| error("governor_error", "cannot release smart request"))?;
            return Err(error(
                "scoped_cookie_unusable",
                "the Smart cookie expired before transmission; no further request was sent",
            ));
        }
        Err(crate::governor::FollowupError::Governor(_)) => {
            return Err(error(
                "governor_error",
                "request safety admission failed; pending outcome retained",
            ));
        }
    };
    let status = response.status().as_u16();
    let issues_session_cookie = net::issues_session_cookie(response.headers());
    let mut issued = IssuedCookies::default();
    let issued_failure = if issues_session_cookie {
        // Routine session maintenance is not itself a refusal: screen the
        // issued values, but never persist, adopt or retransmit them.
        issued.absorb(response.headers()).err()
    } else {
        None
    };
    let retry = response
        .headers()
        .get_all("retry-after")
        .iter()
        .find_map(|x| x.to_str().ok())
        .map(str::to_owned);
    let content_types = response.headers().get_all("content-type");
    let mut content_types = content_types.iter();
    let content_type = match (content_types.next(), content_types.next()) {
        (Some(value), None) => value.to_str().ok().map(str::to_owned),
        _ => None,
    };
    let header_challenge = response
        .headers()
        .iter()
        .any(|(k, v)| net::challenge_header(k.as_str(), v.as_bytes()));
    // Commit header facts before consuming a body that may fail or be cut short.
    lease
        .observe_http_many(
            status,
            response
                .headers()
                .get_all("retry-after")
                .iter()
                .map(|value| value.to_str().ok()),
            header_challenge,
        )
        .map_err(|_| error("governor_error", "cannot persist smart response headers"))?;
    let mut bytes = Zeroizing::new(Vec::new());
    let read_result = response.by_ref().take(LIMIT + 1).read_to_end(&mut bytes);
    let incomplete = read_result.is_err() || bytes.len() as u64 > LIMIT;
    // Some Smart services label a complete JSON body as HTML or plain text.
    // Validate the complete document instead of admitting arbitrary markup;
    // only genuinely JSON-shaped UTF-8 can take this content-based path.
    let json_document = !incomplete
        && std::str::from_utf8(&bytes).is_ok()
        && serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_ok();
    // A complete UTF-8 JSON string can contain markup or exceed the HTML DOM
    // budget without being HTML. Do not reinterpret it using its declared MIME;
    // genuine non-JSON HTML still follows the original assessment below.
    let assessment = if json_document {
        crate::html::ChallengeAssessment::Clear
    } else {
        crate::html::assess_challenge_body(&bytes, content_type.as_deref(), !incomplete)
    };
    // Header evidence remains authoritative even when the body is JSON.
    let challenge = header_challenge || assessment == crate::html::ChallengeAssessment::Detected;
    let metadata_echo = content_type
        .as_deref()
        .is_some_and(|value| request.response_contains_secret(value.as_bytes()));
    let issued_metadata_echo = content_type
        .as_deref()
        .is_some_and(|value| issued.carries(value.as_bytes()));
    let safe_content_type = if metadata_echo || issued_metadata_echo {
        None
    } else {
        content_type.as_deref()
    };
    let result = if read_result.is_err() {
        Err(error("network_error", "smart response body read failed"))
    } else if bytes.len() as u64 > LIMIT {
        Err(error(
            "body_limit",
            "smart response exceeds bounded body limit",
        ))
    } else if let Some(failure) = issued_failure {
        // The cookie history is still dropped with this invocation. The
        // response cannot be admitted because its complete echo set is unknown.
        Err(failure)
    } else if request.response_contains_secret(&bytes)
        || metadata_echo
        || issued.response_contains_secret(&bytes)
        || issued_metadata_echo
    {
        Ok(withheld(
            service,
            status,
            safe_content_type,
            &bytes,
            "credential_echo",
        ))
    } else if assessment == crate::html::ChallengeAssessment::Unreviewed && !challenge {
        Ok(withheld(
            service,
            status,
            content_type.as_deref(),
            &bytes,
            "response_safety_unreviewed",
        ))
    } else if challenge
        || (!json_document
            && (content_type.is_none()
                || !content_type.as_deref().is_some_and(|t| {
                    t.split(';').next().is_some_and(|t| {
                        t.eq_ignore_ascii_case("application/json")
                            || t.to_ascii_lowercase().ends_with("+json")
                    })
                })))
    {
        let mut out = withheld(
            service,
            status,
            content_type.as_deref(),
            &bytes,
            if challenge {
                "challenge_requires_human"
            } else {
                "unknown_content_type"
            },
        );
        if challenge {
            out["challenge_required"] = json!(true);
        }
        Ok(out)
    } else {
        Ok(admit_checked_json(
            request,
            &issued,
            service,
            status,
            content_type.as_deref(),
            &bytes,
            kind,
        ))
    };
    drop(response);
    finish_response(
        lease,
        ResponseOutcome {
            status,
            retry_after: retry.as_deref(),
            challenge,
            incomplete,
            service,
            body: &bytes,
        },
    )?;
    result.map(|output| with_source(output, Source::Network))
}

/// No write endpoints are implemented. Missing owner photos or confirmation
/// always refuse before any upload; even confirmed requests remain unsupported
/// until immutable preview, idempotency and postcondition are implemented.
pub fn reject_write(owner_photo_present: bool, confirmed: bool) -> Result<Value, Error> {
    if !owner_photo_present {
        return Err(error(
            "owner_photo_required",
            "real owner-provided photograph required; synthetic attendance is prohibited",
        ));
    }
    if !confirmed {
        return Err(error(
            "confirmation_required",
            "explicit owner confirmation required",
        ));
    }
    Err(error(
        "unsupported",
        "reservation, seat selection and attendance writes are not implemented",
    ))
}

/// Explicitly offline re-reader for operator-supplied private evidence. Status,
/// MIME and bytes are caller claims, never proof of a campus request or cache
/// admission. Even successful parsing retains that distinction in the output.
pub fn reread(
    service: &str,
    kind: &str,
    status: u16,
    content_type: Option<&str>,
    base64: &str,
) -> Result<Value, Error> {
    let service = match service {
        "exams" => Service::Exams,
        "classrooms" => Service::Classrooms,
        "library" => Service::Library,
        "cgyy" => Service::Cgyy,
        "running" => Service::Running,
        _ => return Err(invalid()),
    };
    if base64.len() as u64 > LIMIT.div_ceil(3) * 4 {
        return Err(invalid());
    }
    let bytes = Zeroizing::new(STANDARD.decode(base64).map_err(|_| invalid())?);
    if bytes.len() as u64 > LIMIT {
        return Err(invalid());
    }
    Ok(with_source(
        parse(service, status, content_type, &bytes, kind),
        Source::OperatorSupplied,
    ))
}

pub fn schema() -> Value {
    // Schema describes serde's accepted structural input; semantic validation
    // (dates, bounded records and nonempty credentials) is documented separately.
    fn object(fields: Vec<(&str, Value)>) -> Value {
        let required: Vec<_> = fields.iter().map(|(k, _)| *k).collect();
        let properties: serde_json::Map<String, Value> =
            fields.into_iter().map(|(k, v)| (k.into(), v)).collect();
        json!({"type":"object","additionalProperties":false,"required":required,"properties":properties})
    }
    fn string() -> Value {
        json!({"type":"string"})
    }
    fn op(name: &str, mut fields: Vec<(&str, Value)>) -> Value {
        fields.push(("operation", json!({"const":name})));
        object(fields)
    }
    fn service(name: &str, mut fields: Vec<(&str, Value)>) -> Value {
        fields.extend([
            ("service", json!({"const":name})),
            ("enabled", json!({"type":"boolean"})),
        ]);
        object(fields)
    }
    let library = json!({"oneOf":[
        op("premises",vec![("day",string())]),
        op("areas",vec![("premises_ids",json!({"type":"array","items":{"type":"string"}})),("date",string())]),
        op("times",vec![("id",string())]),
        op("seats",vec![("id",string()),("day",string()),("start_time",string()),("end_time",string())])]});
    let running = json!({"oneOf":[op("categories",vec![]),op("items",vec![("classify_id",string())]),
        op("count",vec![("classify_id",string()),("user_id",string())]),
        op("records",vec![("classify_id",string()),("user_id",string()),("page",json!({"type":"integer","minimum":0,"maximum":4294967295u64})),("limit",json!({"type":"integer","minimum":0,"maximum":4294967295u64}))])]});
    // One definition of the cgyy reads, so the caller-token path publishes
    // exactly the operations its allowlist admits.
    let cgyy_reads = vec![
        op("venues", vec![]),
        op("purpose_types", vec![]),
        op("lock_code", vec![]),
        op(
            "day_info",
            vec![
                ("search_date", string()),
                (
                    "venue_site_id",
                    json!({"type":"integer","minimum":0,"maximum":4294967295u64}),
                ),
            ],
        ),
        op(
            "orders",
            vec![
                (
                    "page",
                    json!({"type":"integer","minimum":0,"maximum":4294967295u64}),
                ),
                (
                    "size",
                    json!({"type":"integer","minimum":0,"maximum":4294967295u64}),
                ),
            ],
        ),
        op(
            "order_detail",
            vec![(
                "id",
                json!({"type":"integer","minimum":0,"maximum":4294967295u64}),
            )],
        ),
    ];
    let mut cgyy_exchanges = cgyy_reads.clone();
    cgyy_exchanges.extend([
        op("login", vec![("sso_token", string())]),
        op("manage_login", vec![("cookie", string())]),
    ]);
    let classrooms = |mut fields: Vec<(&str, Value)>| {
        fields.extend([
            (
                "campus_id",
                json!({"type":"integer","minimum":i64::MIN,"maximum":i64::MAX}),
            ),
            ("date", string()),
        ]);
        let mut shape = service("classrooms", fields);
        shape["properties"]["filter"] = json!({
            "type":"object","additionalProperties":false,"description":"Filter the admitted rows locally; all supplied criteria must match.",
            "properties":{
                "building":{"type":["string","null"],"minLength":1,"description":"Exact source building name."},
                "query":{"type":["string","null"],"minLength":1,"description":"Case-sensitive substring of the building or room name."},
                "period":{"type":["integer","null"],"minimum":1,"maximum":14,"description":"Explicit teaching period reported free for the requested date."}
            }
        });
        shape
    };
    let session_read = json!({"oneOf":[
        service("exams",vec![("term_code",string())]),
        classrooms(vec![]),
        service("library",vec![("query",library.clone())])]});
    let token_read = json!({"oneOf":[
        object(vec![("service",json!({"const":"exams"})),("cookie",string()),("term_code",string())]),
        object(vec![("service",json!({"const":"cgyy"})),("app_key",string()),("access_token",string()),
            ("query",json!({"oneOf":cgyy_reads}))]),
        object(vec![("service",json!({"const":"running"})),("uid",string()),("token",string()),
            ("query",running.clone())])]});
    let mut schema = json!({"input":{"oneOf":[
        service("exams",vec![("cookie",string()),("term_code",string())]),
        classrooms(vec![("cookie",string())]),
        service("library",vec![("token",string()),("query",library)]),
        service("cgyy",vec![("app_key",string()),("access_token",string()),
            ("query",json!({"oneOf":cgyy_exchanges}))]),
        service("running",vec![("uid",string()),("token",string()),("query",running)])]},
        "output":{"type":"object","required":["result","source","network_performed"],"oneOf":[
            {"properties":{"source":{"const":"network"},"network_performed":{"const":true}}},
            {"properties":{"source":{"const":"operator_supplied"},"network_performed":{"const":false}}},
            {"properties":{"source":{"const":"disabled"},"network_performed":{"const":false}}}],
            "properties":{"result":{"enum":["ok","disabled","unsupported","unstructured","business_error","session_expired","sensitive_response_withheld"]},"source":{"enum":["network","operator_supplied","disabled"]},"network_performed":{"type":"boolean"},"service":{"enum":["exams","classrooms","library","cgyy","running"]},"data":{},"raw_evidence_withheld":{"const":true},"raw_evidence":{"type":"object","required":["encoding","data","content_type","byte_length","sha256"],"properties":{"encoding":{"const":"base64"},"data":{"type":"string"},"content_type":{"type":["string","null"]},"byte_length":{"type":"integer"},"sha256":{"type":"string"}}}}},
        "provenance":"network means an actual request completed in this invocation; reread always operator_supplied, including caller-supplied HTTP status and MIME; no cache implementation or cache provenance is claimed",
        "authentication":"default read uses stdin-only established cookie/token. token uses one operator-supplied credential for exams, cgyy or running: cgyy and running are not CAS relying parties and have no session profile. session accepts one explicit authorized CAS login for exams, classrooms or library and exactly one selected read, under one Authentication lease, without persistence, refresh or retry. Caller-supplied library CAS and CGYY exchanges are not supported",
        "writes":"unsupported; never uploads or fabricates attendance photographs",
        "cgyy_app_key":"8fceb735082b5a529312040b58ea780b",
        "unknown":["campus id enumeration"],
        "validation":"enabled requests require nonempty control-free credentials; strict YYYY-MM-DD dates; records page >= 1 and limit 1..1000; caller-token reads additionally require authorized=true and an allowlisted read operation"});
    schema["output"]["properties"]["filter_counts"] = json!({
        "type":"object","additionalProperties":false,"required":["observed","matched"],
        "properties":{"observed":{"type":"integer","minimum":0},"matched":{"type":"integer","minimum":0}}
    });
    schema["session"] = json!({
        "input":object(vec![("authorized",json!({"type":"boolean"})),("username",string()),("password",string()),("intent",string()),("read",session_read)]),
        "output":schema["output"].clone(),
        "intent":"LOGIN <username> smart <service>; service is exams, classrooms or library; cgyy and running are caller-token reads, not CAS profiles; JSON must arrive through protected stdin",
        "validation":"disabled read performs no I/O; enabled read requires authorized=true, exact intent, locally valid query and --online before opening transport or admission; no authentication material may be supplied inside read"
    });
    schema["token"] = json!({
        "input":object(vec![("authorized",json!({"type":"boolean"})),("enabled",json!({"type":"boolean"})),("read",token_read)]),
        "output":schema["output"].clone(),
        "operations":json!({
            "exams":token_operations(Service::Exams),
            "cgyy":token_operations(Service::Cgyy),
            "running":token_operations(Service::Running)}),
        "operations_note":"exams has one fixed read, labelled exams, and takes no query object; cgyy and running name the admitted operation in read.query.operation; any other operation refuses before transport, admission or clock work",
        "authorization":"authorized=true records the operator's explicit decision to use a credential they already hold; it is not a claim that the credential is valid, current or shared knowingly by its subject",
        "validation":"object root only; duplicate/unknown fields, positional arrays and trailing documents rejected; authorized=true, a nonempty control-free credential for the selected service and an allowlisted operation are required before transport, admission or clock work; disabled performs no I/O; login, manage_login and every write are unreachable; exactly one governed read, with no persistence, refresh, retry, cookie adoption or session upgrade",
        "provenance":"source=network only after an actual request completed in this invocation; the response passes the same credential, cookie and metadata echo screening as every other Smart read"
    });
    schema
}

// These fixed synthetic scenarios stop before transport and governor work.
#[cfg(test)]
mod numeric_library_regression {
    use super::*;

    const BODY: &[u8] = br#"{"code":1,"data":{"list":[{"n":1e3}]}}"#;
    const SAFE_BODY: &[u8] = br#"{"code":1,"data":{"list":[{"n":42}]}}"#;
    const MIME: &str = "application/json";

    fn numeric_request() -> Request {
        serde_json::from_str(r#"{"service":"library","enabled":true,"token":"1000.0","query":{"operation":"premises","day":"2026-10-28"}}"#).unwrap()
    }

    fn unrelated_request() -> Request {
        serde_json::from_str(r#"{"service":"library","enabled":true,"token":"unrelated-secret","query":{"operation":"premises","day":"2026-10-28"}}"#).unwrap()
    }

    fn admit(request: &Request, body: &[u8]) -> Value {
        assert!(
            matches!(request, Request::Library { enabled:true, query:LibraryQuery::Premises { day }, .. } if day == "2026-10-28")
        );
        assert!(body.len() as u64 <= LIMIT);
        assert_eq!(
            crate::html::assess_challenge_body(body, Some(MIME), true),
            crate::html::ChallengeAssessment::Clear
        );
        let metadata_echo = request.response_contains_secret(MIME.as_bytes());
        assert!(!metadata_echo);
        // Under the established fixed preconditions (complete JSON, no issued
        // cookie or challenge), these are the screening/projection branches in
        // read. Do not attach Network provenance to a synthetic observation.
        if request.response_contains_secret(body) || metadata_echo {
            withheld(Service::Library, 200, Some(MIME), body, "credential_echo")
        } else {
            admit_checked_json(
                request,
                &IssuedCookies::default(),
                Service::Library,
                200,
                Some(MIME),
                body,
                "premises",
            )
        }
    }

    #[test]
    pub(super) fn normalized_numeric_credential_is_withheld() {
        let result = admit(&numeric_request(), BODY);
        assert_eq!(
            result,
            json!({
                "service":"library", "result":"sensitive_response_withheld",
                "fallback_reason":"credential_echo", "http_status":200,
                "raw_evidence_withheld":true, "content_type":"application/json",
                "content_type_parameters_withheld":false, "byte_length":BODY.len(),
                "sha256":format!("{:x}", Sha256::digest(BODY))
            })
        );
        assert!(!result.to_string().contains("1000.0"));
    }

    #[test]
    pub(super) fn numeric_credential_controls() {
        let expected = json!({"service":"library", "result":"ok",
            "data":[{"n":1000.0}], "write_operations_performed":false});
        assert_eq!(admit(&unrelated_request(), BODY), expected);
        assert_eq!(
            admit(&numeric_request(), SAFE_BODY),
            json!({"service":"library",
            "result":"ok", "data":[{"n":42}], "write_operations_performed":false})
        );
        assert!(!response_denies_session(Service::Library, BODY));
    }

    #[test]
    pub(super) fn independent_denial_remains_recognized() {
        let body =
            "{\"code\":1,\"message\":\"请重新登录\",\"data\":{\"list\":[{\"n\":1e3}]}}".as_bytes();
        // finish_response uses this independently of the withheld projection;
        // classification only is exercised here, not governor settlement.
        assert!(response_denies_session(Service::Library, body));
        let result = admit(&numeric_request(), body);
        assert_eq!(result["raw_evidence_withheld"], true);
        assert!(result.get("data").is_none());
        assert!(result.get("raw_evidence").is_none());
        assert!(!result.to_string().contains("1000.0"));
        assert_eq!(result["fallback_reason"], "session_expired");
    }

    #[test]
    pub(super) fn generated_http_status_does_not_hide_session_denial() {
        let request: Request = serde_json::from_str(r#"{"service":"library","enabled":true,"token":"200","query":{"operation":"premises","day":"2026-10-28"}}"#).unwrap();
        let body = "{\"code\":1,\"message\":\"请重新登录\",\"data\":{\"list\":[]}}".as_bytes();
        assert!(response_denies_session(Service::Library, body));
        let result = admit(&request, body);
        assert_eq!(result["result"], "session_expired");
        assert_eq!(result["fallback_reason"], "session_expired");
        assert_eq!(result["http_status"], 200);
        assert_eq!(result["raw_evidence_withheld"], true);
    }

    #[test]
    pub(super) fn source_business_error_number_is_still_screened() {
        let body = br#"{"code":1e3,"message":"ordinary"}"#;
        let result = admit(&numeric_request(), body);
        assert_eq!(result["result"], "sensitive_response_withheld");
        assert_eq!(result["fallback_reason"], "credential_echo");
        assert!(result.get("upstream_code").is_none());
    }
}

// Synthetic caller-token inputs only: every case refuses, or reports disabled,
// before transport, admission and governor work.
#[cfg(test)]
mod token_path_regression {
    use super::*;

    fn exams(cookie: &str) -> String {
        format!(
            r#"{{"authorized":true,"enabled":true,"read":{{"service":"exams","cookie":"{cookie}","term_code":"2026-2027-1"}}}}"#
        )
    }

    #[test]
    fn object_root_and_service_read_objects_are_required() {
        for input in [
            r#"["exams","synthetic-cookie","2026-2027-1"]"#.to_string(),
            r#"{"authorized":true,"enabled":true,"read":["exams","synthetic-cookie","2026-2027-1"]}"#.to_string(),
            r#"{"authorized":true,"enabled":true,"read":{"service":"cgyy","app_key":"public","access_token":"synthetic","query":["venues"]}}"#.to_string(),
            format!("{}{}",exams("synthetic-cookie"),"{}"),
        ] {
            assert_eq!(token(&input,false).unwrap_err().code,"invalid_input");
        }
    }

    #[test]
    fn missing_or_blank_caller_token_refuses_before_any_io() {
        // online=false would otherwise answer online_required, so these prove
        // the credential refusal precedes the online gate.
        for input in [
            r#"{"authorized":true,"enabled":true,"read":{"service":"exams","term_code":"2026-2027-1"}}"#.to_string(),
            exams(""),
            r#"{"authorized":true,"enabled":true,"read":{"service":"cgyy","app_key":"public","access_token":"","query":{"operation":"venues"}}}"#.to_string(),
            r#"{"authorized":true,"enabled":true,"read":{"service":"cgyy","app_key":"","access_token":"synthetic","query":{"operation":"venues"}}}"#.to_string(),
            r#"{"authorized":true,"enabled":true,"read":{"service":"running","uid":"synthetic-user","token":"","query":{"operation":"categories"}}}"#.to_string(),
            r#"{"authorized":true,"enabled":true,"read":{"service":"running","uid":"","token":"synthetic","query":{"operation":"categories"}}}"#.to_string(),
        ] {
            assert_eq!(token(&input,false).unwrap_err().code,"invalid_input");
        }
    }

    #[test]
    fn authentication_exchanges_are_not_allowlisted() {
        for query in [
            r#"{"operation":"login","sso_token":"synthetic-ticket"}"#,
            r#"{"operation":"manage_login","cookie":"synthetic=sid"}"#,
        ] {
            let input = format!(
                r#"{{"authorized":true,"enabled":true,"read":{{"service":"cgyy","app_key":"public","access_token":"synthetic","query":{query}}}}}"#
            );
            let failure = token(&input, false).unwrap_err();
            assert_eq!(failure.code, "unsupported");
            assert!(
                !failure.message.contains("synthetic"),
                "the refusal must not repeat the supplied credential"
            );
        }
        for service in ["classrooms", "library"] {
            let input = format!(
                r#"{{"authorized":true,"enabled":true,"read":{{"service":"{service}","cookie":"synthetic=sid"}}}}"#
            );
            assert_eq!(token(&input, false).unwrap_err().code, "invalid_input");
        }
        // No hidden field may import a CAS session, cookie or envelope here.
        for input in [
            r#"{"authorized":true,"enabled":true,"read":{"service":"exams","cookie":"synthetic=sid","term_code":"2026-2027-1","authentication_session":"planted"}}"#.to_string(),
            r#"{"authorized":true,"enabled":true,"session":"planted","read":{"service":"exams","cookie":"synthetic=sid","term_code":"2026-2027-1"}}"#.to_string(),
        ] {
            assert_eq!(token(&input,false).unwrap_err().code,"invalid_input");
        }
    }

    #[test]
    fn disabled_and_authorization_gates_perform_no_io() {
        let disabled = r#"{"authorized":true,"enabled":false,"read":{"service":"exams","cookie":"","term_code":""}}"#;
        let output = token(disabled, false).unwrap();
        assert_eq!(output["result"], "disabled");
        assert_eq!(output["source"], "disabled");
        assert_eq!(output["network_performed"], false);
        let unauthorized =
            exams("synthetic-cookie").replace("\"authorized\":true", "\"authorized\":false");
        assert_eq!(token(&unauthorized, false).unwrap_err().code, "permission");
        // A structurally valid, authorized, allowlisted read still refuses
        // without --online instead of claiming an offline cache.
        assert_eq!(
            token(&exams("synthetic-cookie"), false).unwrap_err().code,
            "online_required"
        );
    }

    #[test]
    fn allowlisted_operations_match_the_published_schema() {
        let published = schema();
        for service in ["exams", "cgyy", "running"] {
            let mut operations: Vec<&str> = published["token"]["operations"][service]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap())
                .collect();
            let allowlist = match service {
                "exams" => token_operations(Service::Exams),
                "cgyy" => token_operations(Service::Cgyy),
                _ => token_operations(Service::Running),
            };
            let mut allowlist = allowlist.to_vec();
            operations.sort_unstable();
            allowlist.sort_unstable();
            assert_eq!(
                operations, allowlist,
                "schema operations must equal the code allowlist"
            );
        }
        assert!(!token_operations(Service::Cgyy).contains(&"login"));
        assert!(!token_operations(Service::Cgyy).contains(&"manage_login"));
        assert!(token_operations(Service::Classrooms).is_empty());
        assert!(token_operations(Service::Library).is_empty());
        for query in [
            CgyyQuery::Venues {},
            CgyyQuery::PurposeTypes {},
            CgyyQuery::LockCode {},
            CgyyQuery::DayInfo {
                search_date: "2031-04-12".into(),
                venue_site_id: 1,
            },
            CgyyQuery::Orders { page: 1, size: 10 },
            CgyyQuery::OrderDetail { id: 1 },
        ] {
            assert!(
                token_operations(Service::Cgyy).contains(&query.operation()),
                "{}",
                query.operation()
            );
        }
        for query in [
            RunningQuery::Categories {},
            RunningQuery::Items {
                classify_id: "synthetic-class".into(),
            },
            RunningQuery::Count {
                classify_id: "synthetic-class".into(),
                user_id: "synthetic-user".into(),
            },
            RunningQuery::Records {
                classify_id: "synthetic-class".into(),
                user_id: "synthetic-user".into(),
                page: 1,
                limit: 10,
            },
        ] {
            assert!(
                token_operations(Service::Running).contains(&query.operation()),
                "{}",
                query.operation()
            );
        }
    }

    #[test]
    fn token_requests_keep_the_shared_credential_echo_screening() {
        // Parsed through the same contract the CLI uses, then screened by the
        // shared guard. No request is transmitted.
        let input: TokenInput = serde_json::from_str(
            r#"{"authorized":true,"enabled":true,"read":{"service":"running","uid":"synthetic user","token":"abc+/=","query":{"operation":"categories"}}}"#
        ).unwrap();
        assert_eq!(input.read.service().name(), "running");
        assert_eq!(input.read.operation(), "categories");
        let request = input.read.into_request(true);
        for body in [
            br#"{"code":0,"message":"abc%2B%2F%3D"}"#.as_slice(),
            br#"{"code":0,"message":"synthetic+user"}"#.as_slice(),
            br#"{"code":0,"message":"abc+/="}"#.as_slice(),
            br#"{"code":0,"message":"abc\u002b\u002f\u003d"}"#.as_slice(),
        ] {
            assert!(request.response_contains_secret(body));
        }
        assert!(!request.response_contains_secret(br#"{"code":1,"result":{"list":[],"total":0}}"#));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exam_business_rejection() {
        let out = parse(
            Service::Exams,
            200,
            None,
            br#"{"code":"9","msg":"graduate accounts unsupported","datas":[]}"#,
            "exams",
        );
        assert_eq!(out["result"], "business_error");
        assert_eq!(out["raw_evidence_withheld"], true);
    }
    #[test]
    fn running_wire_credentials_are_withheld_even_in_json_escapes() {
        // Synthetic wire echoes, not observed campus responses.
        let request: Request = serde_json::from_str(r#"{"service":"running","enabled":true,"uid":"synthetic user","token":"abc+/=","query":{"operation":"categories"}}"#).unwrap();
        for body in [
            br#"{"code":0,"message":"abc%2B%2F%3D"}"#.as_slice(),
            br#"{"code":0,"message":"abc\u00252B%2F%3D"}"#.as_slice(),
            br#"{"code":0,"message":"synthetic+user"}"#.as_slice(),
        ] {
            assert!(request.response_contains_secret(body));
            let output = withheld(
                Service::Running,
                200,
                Some("application/json"),
                body,
                "credential_echo",
            );
            assert!(output.get("upstream_message").is_none());
            assert!(output.get("raw_evidence").is_none());
        }
        assert!(!request.response_contains_secret(br#"{"code":0,"message":"business refusal"}"#));
    }
    #[test]
    fn cookie_service_explicit_denials_latch_with_retry_after() {
        use std::os::unix::fs::DirBuilderExt;
        // Synthetic instances of existing envelopes and denial markers only.
        for (service, body, kind) in [
            (
                Service::Exams,
                "{\"code\":\"9\",\"msg\":\"请重新登录\"}",
                "exams",
            ),
            (Service::Classrooms, "{\"e\":1,\"m\":\"未登录\"}", "rooms"),
        ] {
            let root = std::env::temp_dir().join(format!(
                "buaa-smart-cookie-denial-{}-{}-{}",
                service.name(),
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .unwrap();
            let governor = Governor::isolated_for_test(&root).unwrap();
            let lease = governor
                .try_acquire(crate::governor::RequestKind::Interactive)
                .unwrap();
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::SET_COOKIE, "x=q".parse().unwrap());
            let mut issued = IssuedCookies::default();
            issued.absorb(&headers).unwrap();
            assert!(!issued.carries(body.as_bytes()));
            let output = parse(
                service,
                200,
                Some("application/json"),
                body.as_bytes(),
                kind,
            );
            assert_eq!(output["result"], "session_expired");
            assert_eq!(output["fallback_reason"], "session_expired");
            assert!(output.get("data").is_none());
            assert!(output.get("upstream_message").is_none());
            finish_response(
                lease,
                ResponseOutcome {
                    status: 200,
                    retry_after: Some("60"),
                    challenge: false,
                    incomplete: false,
                    service,
                    body: body.as_bytes(),
                },
            )
            .unwrap();
            let state = governor.status().unwrap();
            assert!(!state.safety_latched);
            assert!(!state.authentication_armed);
            assert!(state.cooldown_until_boottime_ms > state.next_request_boottime_ms);
            assert!(!response_denies_session(
                service,
                br#"{"code":"9","e":1,"msg":"business refusal"}"#
            ));
            drop(governor);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
    #[test]
    fn issued_cookies_are_screened_without_refusing_safe_content() {
        let body = br#"{"code":200,"data":{"content":[{"id":7,"venueName":"q","siteList":[]}]}}"#;
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::SET_COOKIE,
            "sid=synthetic-issued-value; Path=/; HttpOnly"
                .parse()
                .unwrap(),
        );
        headers.append(
            reqwest::header::SET_COOKIE,
            "empty=; Path=/".parse().unwrap(),
        );
        headers.append(
            reqwest::header::SET_COOKIE,
            "quoted=\"synthetic-quoted\"".parse().unwrap(),
        );
        let mut issued = IssuedCookies::default();
        issued.absorb(&headers).unwrap();
        // Repetition carries no new secret and cannot exhaust the guard.
        issued.absorb(&headers).unwrap();
        assert_eq!(issued.entries.len(), 2);
        assert!(!issued.carries(body));
        let safe = parse(Service::Cgyy, 200, Some("application/json"), body, "venues");
        assert_eq!(safe["result"], "ok");
        assert_eq!(safe["data"][0]["id"], 7);
        for echo in [
            br#"{"code":200,"message":"synthetic-issued-value"}"#.as_slice(),
            br#"{"code":200,"message":"synthetic-quoted"}"#,
            br#"{"code":200,"message":"\"synthetic-quoted\""}"#,
        ] {
            assert!(issued.carries(echo));
            let withheld_output = withheld(
                Service::Cgyy,
                200,
                Some("application/json"),
                echo,
                "credential_echo",
            );
            assert_eq!(withheld_output["raw_evidence_withheld"], true);
            assert!(!withheld_output.to_string().contains("synthetic-"));
        }
        for invalid in ["missing-equals", "=no-name", "x=\"unterminated"] {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::SET_COOKIE, invalid.parse().unwrap());
            assert_eq!(
                IssuedCookies::default().absorb(&headers).unwrap_err().code,
                "invalid_headers"
            );
        }
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::SET_COOKIE, "x=q".parse().unwrap());
        let mut issued = IssuedCookies::default();
        issued.absorb(&headers).unwrap();
        // The venue name echoes the just-issued value, so this response is
        // still withheld even though issuance alone is no longer a refusal.
        assert!(issued.carries(body));
        let echo = withheld(
            Service::Cgyy,
            200,
            Some("application/json"),
            body,
            "credential_echo",
        );
        assert_eq!(echo["raw_evidence_withheld"], true);
        assert!(echo.get("data").is_none());
        assert!(echo.get("upstream_message").is_none());
    }

    #[test]
    fn complete_json_is_admitted_despite_a_non_json_mime_label() {
        let body = br#"{"e":0,"m":"","d":{"list":{"A":[{"id":1,"name":"101","kxsds":"1,3"}]}}}"#;
        for mime in ["text/html", "text/plain; charset=UTF-8", "application/json"] {
            let assessment = crate::html::assess_challenge_body(body, Some(mime), true);
            assert!(
                matches!(
                    assessment,
                    crate::html::ChallengeAssessment::Clear
                        | crate::html::ChallengeAssessment::Unreviewed
                ),
                "a JSON-only document cannot assert a CAPTCHA: {assessment:?}"
            );
            let output = parse(Service::Classrooms, 200, Some(mime), body, "rooms");
            assert_eq!(output["result"], "ok");
            assert_eq!(output["data"][0]["free_periods"], json!([1, 3]));
        }
        let html = b"<html><body>an actual HTML page</body></html>";
        let output = parse(Service::Classrooms, 200, Some("text/html"), html, "rooms");
        assert_eq!(output["result"], "sensitive_response_withheld");
        assert_eq!(
            output["fallback_reason"],
            "invalid_json_authenticated_response"
        );
    }
    #[test]
    fn classroom_periods() {
        let out = parse(Service::Classrooms,200,Some("application/json"),br#"{"e":0,"m":"","d":{"list":{"A":[{"id":1,"floorid":2,"name":"101","kxsds":"1,3, 5"}]}}}"#,"rooms");
        assert_eq!(out["data"][0]["free_periods"], json!([1, 3, 5]));
    }
    #[test]
    fn classroom_filter_keeps_matching_rows_after_admission() {
        let request: Request = serde_json::from_str(
            r#"{
            "service":"classrooms","enabled":true,"cookie":"sid=1234567",
            "campus_id":1,"date":"2026-11-23",
            "filter":{"building":"A","query":"10","period":3}
        }"#,
        )
        .unwrap();
        let body = r#"{"e":0,"m":"ok","d":{"list":{
            "A":[{"id":1,"name":"101","kxsds":"1,3"},
                {"id":2,"name":"102","kxsds":"1"},
                {"id":3,"name":"201","kxsds":"3"}],
            "B":[{"id":4,"name":"101","kxsds":"3"}]}}}"#;
        let admit = |body: &str| {
            admit_checked_json(
                &request,
                &IssuedCookies::default(),
                Service::Classrooms,
                200,
                Some("application/json"),
                body.as_bytes(),
                "rooms",
            )
        };
        let filtered = admit(body);
        assert_eq!(filtered["filter_counts"], json!({"observed":4,"matched":1}));
        assert_eq!(filtered["data"][0]["id"], 1);
        assert_eq!(filtered["data"][0]["free_periods"], json!([1, 3]));
        let echoed = admit(&body.replace("\"id\":4", "\"id\":1234567"));
        assert_eq!(echoed["fallback_reason"], "credential_echo");
        assert!(echoed.get("data").is_none());
    }
    #[test]
    fn seat_status_is_literal_string() {
        let out = parse(
            Service::Library,
            200,
            None,
            br#"{"code":1,"data":{"list":[{"id":1,"status":"1"},{"id":2,"status":"0"}]}}"#,
            "seats",
        );
        assert_eq!(out["data"][0]["available"], true);
        assert_eq!(out["data"][1]["available"], false);
        assert_eq!(
            parse(
                Service::Library,
                200,
                None,
                br#"{"code":7,"data":{}}"#,
                "seats"
            )["result"],
            "business_error"
        );
    }
    #[test]
    fn expired_sessions() {
        assert_eq!(
            parse(
                Service::Running,
                200,
                None,
                br#"{"code":-98}"#,
                "categories"
            )["result"],
            "session_expired"
        );
        assert_eq!(
            parse(
                Service::Library,
                200,
                None,
                "{\"code\":1,\"message\":\"请重新登录\"}".as_bytes(),
                "seats"
            )["result"],
            "session_expired"
        );
    }
    #[test]
    fn cgyy_envelope_and_authentication_tokens() {
        assert_eq!(
            parse(
                Service::Cgyy,
                200,
                None,
                br#"{"code":200,"data":{"content":[{"id":7,"venueName":"room","siteList":[]}]}}"#,
                "venues"
            )["data"][0]["id"],
            7
        );
        assert_eq!(
            parse(
                Service::Cgyy,
                200,
                None,
                br#"{"code":500,"message":"failure"}"#,
                "venues"
            )["result"],
            "business_error"
        );
        assert_eq!(
            parse(
                Service::Library,
                200,
                None,
                br#"{"code":0,"data":{"member":{"token":"synthetic"}}}"#,
                "login"
            )["result"],
            "unsupported"
        );
        assert_eq!(
            parse(
                Service::Cgyy,
                200,
                None,
                br#"{"code":200,"data":{"token":{"access_token":"synthetic"}}}"#,
                "login"
            )["result"],
            "unsupported"
        );
    }
    #[test]
    fn authentication_is_blocked_before_transport_even_offline() {
        for input in [
            r#"{"service":"cgyy","enabled":true,"app_key":"public","access_token":"","query":{"operation":"login","sso_token":"private-ticket"}}"#,
            r#"{"service":"cgyy","enabled":true,"app_key":"public","access_token":"","query":{"operation":"manage_login","cookie":"private-cookie"}}"#,
        ] {
            let failure = read(input, false).unwrap_err();
            assert_eq!(failure.code, "authentication_exchange_blocked");
        }
        let request: Request = serde_json::from_str(
            r#"{"service":"exams","enabled":true,"term_code":"2026","cookie":"private-cookie"}"#,
        )
        .unwrap();
        assert!(request.response_contains_secret(b"upstream echoed private-cookie"));
        let out = parse(
            Service::Library,
            200,
            None,
            br#"{"code":0,"data":{"token":"private-token"}}"#,
            "premises",
        );
        assert_eq!(out["result"], "sensitive_response_withheld");
        assert!(!out.to_string().contains("private-token"));
        assert!(out.get("raw_evidence").is_none());
    }
    #[test]
    fn signature_material_vector() {
        // Synthetic upstream-formula vector independently computed with Python
        // hashlib; not an observed campus response.
        let mut params = BTreeMap::from([
            ("page".into(), json!(-1)),
            ("size".into(), json!(-1)),
            ("reservationRoleId".into(), json!(3)),
            ("nocache".into(), json!("1700000000000")),
        ]);
        assert_eq!(
            sign("/api/front/website/venues", &params, "1700000000000"),
            "76e3f52710020a03872b6bb2fafcdc6a"
        );
        params.insert("id".into(), json!(99));
        params.insert("empty".into(), json!(""));
        params.insert("array".into(), json!([1]));
        assert_eq!(
            sign("api/front/website/venues", &params, "1700000000000"),
            "76e3f52710020a03872b6bb2fafcdc6a"
        );
    }
    #[test]
    fn no_bogus_attendance() {
        assert_eq!(
            reject_write(false, true).unwrap_err().code,
            "owner_photo_required"
        );
        assert_eq!(
            reject_write(true, false).unwrap_err().code,
            "confirmation_required"
        );
        assert_eq!(reject_write(true, true).unwrap_err().code, "unsupported");
    }
    #[test]
    fn independent_disabled_service() {
        assert_eq!(
            read(
                r#"{"service":"exams","enabled":false,"cookie":"","term_code":""}"#,
                false
            )
            .unwrap()["result"],
            "disabled"
        );
        assert!(
            read(
                r#"{"service":"exams","enabled":false,"cookie":null,"term_code":""}"#,
                false
            )
            .is_err()
        );
    }
    #[test]
    fn fallback_roundtrip() {
        let bytes = b"not JSON";
        let out = parse(Service::Exams, 200, None, bytes, "exams");
        assert_eq!(out["raw_evidence_withheld"], true);
        let supplied = reread("exams", "exams", 200, None, &STANDARD.encode(bytes)).unwrap();
        assert_eq!(supplied, with_source(out, Source::OperatorSupplied));
        assert_eq!(supplied["source"], "operator_supplied");
        assert_eq!(supplied["network_performed"], false);
    }
    #[test]
    fn reserved_raw_value_members_are_unreviewed_at_any_depth() {
        for body in [
            br#"{"$serde_json::private::RawValue":"{\"token\":\"fresh-secret\"}"}"#.as_slice(),
            br#"{"code":1,"result":{"$serde_json::private::RawValue":"{\"token\":\"fresh-secret\"}"}}"#,
            br#"{"code":1,"result":{"items":[{"other":0,"$serde_json::private::Raw\u0056alue":"{\"token\":\"fresh-secret\"}"}]}}"#,
            br#"{"code":1,"result":{"token":"fresh-secret","\u0024serde_json::private::RawValue":"{}"}}"#,
        ] {
            let out = parse(Service::Running,200,Some("application/json"),body,"count");
            assert_eq!(out["result"],"sensitive_response_withheld");
            assert_eq!(out["fallback_reason"],"unreviewed_representation");
            assert_eq!(out["raw_evidence_withheld"],true);
            assert!(out.get("raw_evidence").is_none());
            assert!(out.get("data").is_none());
            assert!(out.get("challenge_required").is_none());
            assert!(!out.to_string().contains("fresh-secret"));
            assert!(!response_denies_session(Service::Running,body));
        }
    }
    #[test]
    fn raw_value_text_is_safe_as_a_string_value() {
        let body = br#"{"code":1,"result":{"count":2,"text":"$serde_json::private::RawValue","quoted":"\"$serde_json::private::RawValue\": {}"}}"#;
        let out = parse(
            Service::Running,
            200,
            Some("application/json"),
            body,
            "count",
        );
        assert_eq!(out["result"], "ok");
        assert_eq!(out["data"]["count"], 2);
        assert_eq!(out["data"]["text"], "$serde_json::private::RawValue");
        let duplicate = parse(
            Service::Running,
            200,
            Some("application/json"),
            br#"{"code":-98,"code":1,"result":{"count":2}}"#,
            "count",
        );
        assert_eq!(duplicate["result"], "ok");
        assert_eq!(duplicate["data"]["count"], 2);
        let credential = parse(
            Service::Running,
            200,
            Some("application/json"),
            br#"{"code":1,"result":{"\u0074oken":"fresh-secret"}}"#,
            "count",
        );
        assert_eq!(credential["fallback_reason"], "credential_field");
        assert!(!credential.to_string().contains("fresh-secret"));
    }
    #[test]
    fn challenge_and_secrets_never_become_raw_evidence() {
        for bytes in [
            br#"{"access_token":"fresh-secret"}"#.as_slice(),
            br#"{new token invalid json"#,
        ] {
            let out = parse(Service::Library, 200, None, bytes, "seats");
            assert_eq!(out["result"], "sensitive_response_withheld");
            assert!(out.get("raw_evidence").is_none());
            assert!(!out.to_string().contains("fresh-secret"));
        }
        let out = parse(
            Service::Library,
            503,
            None,
            br#"{"token":"new-secret"}"#,
            "seats",
        );
        assert_eq!(out["result"], "sensitive_response_withheld");
        assert!(!out.to_string().contains("new-secret"));
        let escaped = parse(
            Service::Library,
            200,
            Some("application/json"),
            br#"{"code":0,"data":{"list":[{"\u0074oken":"new-secret"}]}}"#,
            "premises",
        );
        assert_eq!(escaped["result"], "sensitive_response_withheld");
        assert!(!escaped.to_string().contains("new-secret"));
        let request: Request = serde_json::from_str(r#"{"service":"exams","enabled":true,"term_code":"2026","cookie":"sid=private-value; other=other-value"}"#).unwrap();
        assert!(request.response_contains_secret(b"upstream echoed private-value"));
        assert!(request.response_contains_secret(br#"{"message":"\u0070rivate-value"}"#));
        let quoted: Request = serde_json::from_str(r#"{"service":"exams","enabled":true,"term_code":"2026","cookie":"sid=\"synthetic-secret\""}"#).unwrap();
        assert!(quoted.response_contains_secret(br#"{"echo":"\u0073ynthetic-secret"}"#));
        let library: Request = serde_json::from_str(r#"{"service":"library","enabled":true,"token":"synthetic-secret","query":{"operation":"premises","day":"2026-10-28"}}"#).unwrap();
        assert!(library.response_contains_secret(
            br#"{"code":0,"data":{"list":[{"echo":"\u0073ynthetic-secret"}]}}"#
        ));
        let cgyy = parse(
            Service::Cgyy,
            200,
            Some("application/json"),
            br#"{"code":200,"data":{"\u0063gAuthorization":"fresh-secret"}}"#,
            "order_detail",
        );
        assert_eq!(cgyy["result"], "sensitive_response_withheld");
        assert!(!cgyy.to_string().contains("fresh-secret"));
        let denial = br#"{"code":-98,"token":"replacement-secret"}"#;
        assert!(response_denies_session(Service::Running, denial));
        assert!(response_denies_session(
            Service::Running,
            br#"{"code":1,"code":-98}"#
        ));
        assert!(!response_denies_session(
            Service::Running,
            br#"{"code":-98,"code":1}"#
        ));
        assert_eq!(
            parse(
                Service::Running,
                200,
                Some("application/json"),
                denial,
                "count"
            )["result"],
            "sensitive_response_withheld"
        );
        let metadata = withheld(
            Service::Exams,
            200,
            Some("application/json; sessionid=private-value"),
            b"{}",
            "unsafe_metadata",
        );
        assert_eq!(metadata["content_type"], "application/json");
        assert!(!metadata.to_string().contains("private-value"));
        let partial = serde_json::to_string(&withheld(
            Service::Exams,
            403,
            None,
            b"upstream session=private-part refresh=brand-new",
            "partial_cookie_echo",
        ))
        .unwrap();
        assert!(!partial.contains("private-part") && !partial.contains("brand-new"));
    }

    #[test]
    fn withheld_session_denial_still_latches_and_preserves_cooldown() {
        use std::os::unix::fs::DirBuilderExt;
        let root = std::env::temp_dir().join(format!(
            "buaa-smart-denial-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let governor = Governor::isolated_for_test(&root).unwrap();
        let mut lease = governor
            .try_acquire(crate::governor::RequestKind::Interactive)
            .unwrap();
        lease.observe_http(200, Some("60"), false).unwrap();
        let body = br#"{"code":-98,"token":"replacement-secret"}"#;
        assert_eq!(
            parse(
                Service::Running,
                200,
                Some("application/json"),
                body,
                "count"
            )["result"],
            "sensitive_response_withheld"
        );
        finish_response(
            lease,
            ResponseOutcome {
                status: 200,
                retry_after: Some("60"),
                challenge: false,
                incomplete: false,
                service: Service::Running,
                body,
            },
        )
        .unwrap();
        let status = governor.status().unwrap();
        assert!(!status.safety_latched);
        assert!(!status.authentication_armed);
        assert!(status.cooldown_until_boottime_ms > status.next_request_boottime_ms);
        drop(governor);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_mime_does_not_hide_a_complete_session_denial() {
        use std::os::unix::fs::DirBuilderExt;
        let root = std::env::temp_dir().join(format!(
            "buaa-smart-mime-denial-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let governor = Governor::isolated_for_test(&root).unwrap();
        let lease = governor
            .try_acquire(crate::governor::RequestKind::Interactive)
            .unwrap();
        let body = br#"{"code":1,"code":-98}"#;
        assert_eq!(
            crate::html::assess_challenge_body(body, None, true),
            crate::html::ChallengeAssessment::Unreviewed
        );
        assert_eq!(
            parse(Service::Running, 200, None, body, "count")["result"],
            "session_expired"
        );
        finish_response(
            lease,
            ResponseOutcome {
                status: 200,
                retry_after: None,
                challenge: false,
                incomplete: false,
                service: Service::Running,
                body,
            },
        )
        .unwrap();
        assert!(!governor.status().unwrap().safety_latched);
        drop(governor);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn supplied_success_never_claims_network_observation() {
        let bytes = br#"{"code":"0","datas":[]}"#;
        let supplied = reread(
            "exams",
            "exams",
            200,
            Some("application/json"),
            &STANDARD.encode(bytes),
        )
        .unwrap();
        assert_eq!(supplied["result"], "ok");
        assert_eq!(supplied["source"], "operator_supplied");
        assert_eq!(supplied["network_performed"], false);
        // Synthetic test of the live terminal annotation, not a real request.
        let live_shape = with_source(
            parse(
                Service::Exams,
                200,
                Some("application/json"),
                bytes,
                "exams",
            ),
            Source::Network,
        );
        assert_eq!(live_shape["data"], supplied["data"]);
        assert_eq!(live_shape["source"], "network");
        assert_eq!(live_shape["network_performed"], true);
        assert_ne!(live_shape, supplied);
        let rejected = reread(
            "library",
            "login",
            200,
            None,
            &STANDARD.encode(br#"{"token":"private"}"#),
        )
        .unwrap();
        assert_eq!(rejected["result"], "unsupported");
        assert_eq!(rejected["source"], "operator_supplied");
        assert_eq!(rejected["network_performed"], false);
    }
}
