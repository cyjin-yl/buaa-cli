//! Library seat availability and the caller's bookings, read with an
//! invocation-only token and never logging in or refreshing credentials.
//! Reserve/cancel is admitted as an offline intent into a caller-owned ledger
//! with a public-frontend-derived request preview and is never transmitted.
use crate::preview::{credential_field, js_number, scalar_json};
use crate::{
    governor::{Governor, Outcome},
    net::{self, Error},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{blocking::Client, header::HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const ORIGIN: &str = "https://booking.lib.buaa.edu.cn";
const REFERER: &str = "https://booking.lib.buaa.edu.cn/";
const BODY_LIMIT: usize = 8 * 1024 * 1024;
const TOKEN_LIMIT: usize = 8192;
// GlobalSign GCC R3 DV TLS CA 2020, distributed by Yiki21/iclass_buaa_tui
// (GPL-3.0): https://github.com/Yiki21/iclass_buaa_tui/blob/main/assets/certs/globalsign-gcc-r3-dv-tls-ca-2020.pem
// Only the public certificate is reused; no upstream implementation is copied.
const INTERMEDIATE: &[u8] = include_bytes!("../assets/certs/globalsign-gcc-r3-dv-tls-ca-2020.pem");

fn invalid() -> Error {
    Error::new(
        "invalid_input",
        "invalid libbook input; consult libbook schema",
    )
}

#[derive(Clone, Copy, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Libraries,
    Areas,
    Area,
    Seats,
    Bookings,
}

impl Operation {
    const ALL: [Self; 5] = [
        Self::Libraries,
        Self::Areas,
        Self::Area,
        Self::Seats,
        Self::Bookings,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Libraries => "libraries",
            Self::Areas => "areas",
            Self::Area => "area",
            Self::Seats => "seats",
            Self::Bookings => "bookings",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Libraries => "/v4/space/pcTopFor",
            Self::Areas => "/v4/space/pick",
            Self::Area => "/v4/Space/map",
            Self::Seats => "/v4/Space/seat",
            Self::Bookings => "/v4/member/seat",
        }
    }

    fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Libraries => &["day"],
            Self::Areas => &["library_id", "day"],
            Self::Area => &["area_id"],
            Self::Seats => &["area_id", "day", "start", "end"],
            Self::Bookings => &["page", "size"],
        }
    }
}

/// Serde structs also accept positional arrays by default. Every input object,
/// including payload and session, goes through this map-only deserializer.
fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Visitor<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, access: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(access))
        }
    }
    deserializer.deserialize_map(Visitor(std::marker::PhantomData))
}

fn parse_object<'de, T: Deserialize<'de>>(input: &'de str) -> Result<T, Error> {
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let value = object(&mut deserializer).map_err(|_| invalid())?;
    deserializer.end().map_err(|_| invalid())?;
    Ok(value)
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn session<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Session>, D::Error> {
    object(deserializer).map(Some)
}

fn secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

// No Debug, Clone or Serialize implementation: credentials stay in the caller's
// stdin allocation and this zeroizing field, never in an output JSON value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    #[serde(deserialize_with = "secret")]
    token: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input<'a> {
    operation: Operation,
    #[serde(default, borrow, deserialize_with = "present")]
    payload: Option<&'a RawValue>,
}

type Text = String;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    #[serde(default, deserialize_with = "session")]
    session: Option<Session>,
    #[serde(default, deserialize_with = "present")]
    day: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    library_id: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    area_id: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    seat_id: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    start: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    end: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    kind: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    begdate: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    enddate: Option<Text>,
    #[serde(default, deserialize_with = "present")]
    page: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    size: Option<u32>,
}

fn valid_day(day: &str) -> bool {
    day.len() == 10
        && day.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            _ => byte.is_ascii_digit(),
        })
        && day.as_bytes()[..4] != *b"0000"
        && chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d").is_ok()
}

fn valid_time(time: &str) -> bool {
    let bytes = time.as_bytes();
    bytes.len() == 5
        && bytes[2] == b':'
        && [0, 1, 3, 4].iter().all(|&i| bytes[i].is_ascii_digit())
        && bytes[..2] <= b"23"[..]
        && bytes[3..] <= b"59"[..]
}

fn validate_token(token: &str) -> Result<(), Error> {
    if token.is_empty()
        || token.len() > TOKEN_LIMIT
        || !token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn authorization(token: &str) -> Result<HeaderValue, Error> {
    validate_token(token)?;
    let value = Zeroizing::new(format!("bearer{token}"));
    let mut header = HeaderValue::from_str(&value).map_err(|_| invalid())?;
    header.set_sensitive(true);
    Ok(header)
}

impl Payload {
    fn validate(&self, operation: Operation) -> Result<(), Error> {
        let fields = [
            ("day", self.day.is_some()),
            ("library_id", self.library_id.is_some()),
            ("area_id", self.area_id.is_some()),
            ("start", self.start.is_some()),
            ("end", self.end.is_some()),
            ("page", self.page.is_some()),
            ("size", self.size.is_some()),
            ("kind", self.kind.is_some()),
            ("begdate", self.begdate.is_some()),
            ("enddate", self.enddate.is_some()),
        ];
        if fields
            .iter()
            .any(|(field, present)| *present && !operation.fields().contains(field))
            || self.day.as_deref().is_some_and(|day| !valid_day(day))
            || self.library_id.as_deref().is_some_and(str::is_empty)
            || self.area_id.as_deref().is_some_and(str::is_empty)
            || self.start.as_deref().is_some_and(|time| !valid_time(time))
            || self.end.as_deref().is_some_and(|time| !valid_time(time))
            || matches!((&self.start, &self.end), (Some(start), Some(end)) if start >= end)
            || self.page.is_some_and(|page| page == 0)
            || self.size == Some(0)
        {
            return Err(invalid());
        }
        if let Some(session) = &self.session {
            validate_token(&session.token)?;
        }
        Ok(())
    }

    fn body(&self, operation: Operation) -> Result<Value, Error> {
        fn required(value: &Option<String>) -> Result<&str, Error> {
            value.as_deref().ok_or_else(invalid)
        }
        Ok(match operation {
            Operation::Libraries => json!({"day":required(&self.day)?}),
            Operation::Areas => json!({
                "premisesIds": required(&self.library_id)?, "date": required(&self.day)?,
                "categoryIds": [], "storeyIds": [], "boutiqueIds": [],
            }),
            Operation::Area => json!({"id":required(&self.area_id)?}),
            Operation::Seats => json!({
                "id": required(&self.area_id)?, "day": required(&self.day)?, "label_id": [],
                "start_time": required(&self.start)?, "end_time": required(&self.end)?,
                "begdate": "", "enddate": "",
            }),
            Operation::Bookings => {
                json!({"page":self.page.ok_or_else(invalid)?,"size":self.size.ok_or_else(invalid)?})
            }
        })
    }
}

fn endpoint(path: &str) -> Result<url::Url, Error> {
    if !Operation::ALL
        .iter()
        .any(|operation| operation.path() == path)
    {
        return Err(Error::new(
            "unsupported",
            "only the five fixed library read endpoints are allowed",
        ));
    }
    url::Url::parse(&format!("{ORIGIN}{path}"))
        .map_err(|_| Error::new("transport", "cannot construct library endpoint"))
}

/// Strict response JSON with zeroizing failure paths. Duplicate members may
/// otherwise overwrite a credential echo before the decoded tree is screened.
struct PrivateJson(Value);
impl<'de> Deserialize<'de> for PrivateJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = PrivateJson;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON without duplicate object members")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<Self::Value, A::Error> {
                let mut result = PrivateJson(Value::Object(serde_json::Map::new()));
                while let Some(key) = access.next_key::<String>()? {
                    let mut key = Zeroizing::new(key);
                    let object = result.0.as_object_mut().expect("object");
                    if object.contains_key(key.as_str()) {
                        return Err(serde::de::Error::custom("duplicate JSON member"));
                    }
                    let mut value = access.next_value::<PrivateJson>()?;
                    object.insert(std::mem::take(&mut *key), std::mem::take(&mut value.0));
                }
                Ok(result)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<Self::Value, A::Error> {
                let mut result = PrivateJson(Value::Array(Vec::new()));
                while let Some(mut value) = access.next_element::<PrivateJson>()? {
                    result
                        .0
                        .as_array_mut()
                        .expect("array")
                        .push(std::mem::take(&mut value.0));
                }
                Ok(result)
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(PrivateJson(Value::String(value.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(PrivateJson(Value::String(value)))
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(PrivateJson(Value::Bool(value)))
            }
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(PrivateJson(value.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(PrivateJson(value.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(PrivateJson(Value::from(value)))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PrivateJson(Value::Null))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
impl Drop for PrivateJson {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(values) => values.iter_mut().for_each(wipe),
                Value::Object(values) => {
                    for (mut key, mut value) in std::mem::take(values) {
                        key.zeroize();
                        wipe(&mut value);
                    }
                }
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

fn credential_member(key: &str) -> bool {
    const NAMES: &[&str] = &[
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "ssotoken",
        "cas",
        "cookie",
        "setcookie",
        "authorization",
        "cgauthorization",
        "password",
        "passwd",
        "sessionid",
        "ticket",
        "execution",
        "csrf",
        "csrftoken",
        "secret",
        "credential",
        "apikey",
        "clientsecret",
    ];
    let normalized = key
        .bytes()
        .filter(|byte| !matches!(byte, b'-' | b'_'))
        .map(|byte| byte.to_ascii_lowercase());
    NAMES.iter().any(|name| normalized.clone().eq(name.bytes()))
}

fn private_response(value: &Value, token: &str) -> bool {
    match value {
        Value::Object(values) => values.iter().any(|(key, value)| {
            credential_member(key)
                || net::sensitive_text_marker(key)
                || net::carries_secret(key.as_bytes(), token)
                || private_response(value, token)
        }),
        Value::Array(values) => values.iter().any(|value| private_response(value, token)),
        Value::String(text) => net::carries_secret(text.as_bytes(), token),
        _ => net::json_scalar_matches(value, |bytes| net::carries_secret(bytes, token)),
    }
}

fn fallback(reason: &'static str) -> Value {
    // Account-scoped unrecognized bytes are not safe public raw evidence.
    json!({"result":"fallback","fallback_reason":reason,
        "raw_evidence":{"raw_withheld":true,"raw_withheld_reason":"authenticated_response_not_exportable"}})
}

fn parse_response(
    operation: Operation,
    status: u16,
    body: &[u8],
    token: &str,
) -> Result<Value, Error> {
    let http_success = (200..300).contains(&status);
    if status == 401 {
        return Ok(json!({"result":"session_expired"}));
    }
    if net::carries_secret(body, token) {
        return Err(Error::new(
            "sensitive_response_withheld",
            "library response contains credential material",
        ));
    }
    let mut document = match serde_json::from_slice::<PrivateJson>(body) {
        Ok(value) => value,
        Err(_) if http_success => return Ok(fallback("invalid_json_contract")),
        Err(_) => return Ok(json!({"result":"upstream_error"})),
    };
    if private_response(&document.0, token) {
        return Err(Error::new(
            "sensitive_response_withheld",
            "library response contains credential material",
        ));
    }
    match document.0.get("code").and_then(Value::as_i64) {
        Some(401) => return Ok(json!({"result":"session_expired"})),
        _ if !http_success => return Ok(json!({"result":"upstream_error"})),
        Some(0) => {}
        Some(_) => return Ok(json!({"result":"upstream_error"})),
        None => return Ok(fallback("missing_business_code")),
    }
    let Some(data) = document.0.get_mut("data") else {
        return Ok(fallback("missing_response_data"));
    };
    if operation == Operation::Area {
        return Ok(if data.is_object() {
            let mut output = json!({"result":"success"});
            output["response"] = std::mem::take(data);
            output
        } else {
            fallback("invalid_area_contract")
        });
    }
    let total = if operation == Operation::Bookings {
        match data.get("total").and_then(Value::as_u64) {
            Some(total) => Some(total),
            None => return Ok(fallback("missing_booking_total")),
        }
    } else {
        None
    };
    let rows = match operation {
        Operation::Libraries => data.get_mut("list"),
        Operation::Areas => {
            if data.get("area").is_some_and(Value::is_array) {
                data.get_mut("area")
            } else {
                data.get_mut("list")
            }
        }
        Operation::Seats => {
            if data.is_array() {
                Some(data)
            } else {
                data.get_mut("list")
            }
        }
        Operation::Bookings => data.get_mut("data"),
        Operation::Area => unreachable!(),
    };
    let Some(Value::Array(rows)) = rows else {
        return Ok(fallback("missing_row_list"));
    };
    if !rows.iter().all(Value::is_object) || total.is_some_and(|total| total < rows.len() as u64) {
        return Ok(fallback("invalid_row_list"));
    }
    let mut output = json!({"result":if rows.is_empty() {"empty"} else {"success"}});
    output["entries"] = Value::Array(std::mem::take(rows));
    if let Some(total) = total {
        output["total"] = total.into();
    }
    Ok(output)
}

struct LibbookClient {
    http: Client,
    governor: Governor,
}

impl LibbookClient {
    fn http() -> Result<Client, Error> {
        let certificate = reqwest::Certificate::from_pem(INTERMEDIATE).map_err(|_| {
            Error::new(
                "transport",
                "invalid pinned library intermediate certificate",
            )
        })?;
        Client::builder()
            .add_root_certificate(certificate)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| Error::new("transport", "cannot initialize library HTTPS client"))
    }

    fn open() -> Result<Self, Error> {
        Ok(Self {
            http: Self::http()?,
            governor: Governor::open()
                .map_err(|_| Error::new("governor_denied", "cannot open shared governor"))?,
        })
    }

    fn request(
        http: &Client,
        operation: Operation,
        token: &str,
        body: &Value,
    ) -> Result<reqwest::blocking::Request, Error> {
        http.post(endpoint(operation.path())?)
            .header(reqwest::header::AUTHORIZATION, authorization(token)?)
            .header(reqwest::header::REFERER, REFERER)
            .header(reqwest::header::ORIGIN, REFERER)
            .json(body)
            .build()
            .map_err(|_| Error::new("transport", "cannot construct library HTTPS request"))
    }

    fn read(&self, operation: Operation, token: &str, body: &Value) -> Result<Value, Error> {
        let request = Self::request(&self.http, operation, token, body)?;
        let mut lease = net::acquire(&self.governor)?;
        let mut response = match lease
            .start_request(|| self.http.execute(request))
            .map_err(|_| Error::new("governor_denied", "library request admission unavailable"))?
        {
            Ok(response) => response,
            Err(_) => {
                lease
                    .finish(Outcome::NetworkFailure)
                    .map_err(|_| Error::new("governor_denied", "cannot settle library request"))?;
                return Err(Error::new(
                    "network_error",
                    "library HTTPS request failed; no retry",
                ));
            }
        };
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let header_challenge = response
            .headers()
            .iter()
            .any(|(key, value)| net::challenge_header(key.as_str(), value.as_bytes()));
        lease
            .observe_http_many(
                status,
                response
                    .headers()
                    .get_all(reqwest::header::RETRY_AFTER)
                    .iter()
                    .map(|value| value.to_str().ok()),
                header_challenge,
            )
            .map_err(|_| Error::new("governor_denied", "cannot persist library response status"))?;
        let mut cookies = net::IssuedCookies::new();
        for declaration in response.headers().get_all(reqwest::header::SET_COOKIE) {
            cookies.absorb(declaration.to_str().ok());
        }
        let mut bytes = Zeroizing::new(Vec::new());
        let read = response
            .by_ref()
            .take(BODY_LIMIT as u64 + 1)
            .read_to_end(&mut bytes);
        let network_failure = read.is_err() || bytes.len() > BODY_LIMIT;
        drop(response);
        let assessment =
            crate::html::assess_challenge_body(&bytes, content_type.as_deref(), !network_failure);
        let challenge =
            header_challenge || assessment == crate::html::ChallengeAssessment::Detected;
        let result = if status == 401 {
            parse_response(operation, status, &[], token)
        } else if status == 429 {
            Err(Error::new(
                "rate_limited",
                "library request was rate limited",
            ))
        } else if challenge {
            Err(Error::new(
                "challenge_requires_human",
                "library challenge requires human review",
            ))
        } else if network_failure {
            Err(Error::new(
                "network_error",
                "library response is incomplete or too large",
            ))
        } else if cookies.echoed(&bytes) {
            Err(Error::new(
                "sensitive_response_withheld",
                "library response contains issued credentials",
            ))
        } else if !net::classroom_json_mime(content_type.as_deref()) {
            if (200..300).contains(&status) {
                Ok(fallback("unexpected_content_type"))
            } else {
                Ok(json!({"result":"upstream_error"}))
            }
        } else {
            parse_response(operation, status, &bytes, token).and_then(|value| {
                if cookies.echoed_value(&value) {
                    Err(Error::new(
                        "sensitive_response_withheld",
                        "library response contains issued credentials",
                    ))
                } else {
                    Ok(value)
                }
            })
        };
        // Keep the lease through parsing and credential admission.
        lease
            .finish(Outcome::Http {
                status,
                retry_after: retry_after.as_deref(),
                challenge,
                network_failure,
            })
            .map_err(|_| Error::new("governor_denied", "cannot settle library response"))?;
        result
    }
}

/// All operation failures use the same typed, credential-free result envelope
/// as checkin. Offline execution never constructs a client or opens a governor.
pub fn run(input: &str, online: bool) -> Result<Value, Error> {
    let result = (|| -> Result<Value, Error> {
        let input: Input<'_> = parse_object(input)?;
        let payload: Payload = input
            .payload
            .map(|value| parse_object(value.get()))
            .transpose()?
            .unwrap_or_default();
        payload.validate(input.operation)?;
        if !online {
            return Ok(
                json!({"result":"unsupported","reason":"online_required","network_performed":false}),
            );
        }
        let session = payload.session.as_ref().ok_or_else(invalid)?;
        let body = payload.body(input.operation)?;
        let mut value = LibbookClient::open()?.read(input.operation, &session.token, &body)?;
        value["operation"] = input.operation.name().into();
        value["network_performed"] = true.into();
        Ok(value)
    })();
    let mut value = match result {
        Ok(value) => value,
        Err(error) => {
            json!({"result":if error.code == "unsupported" {"unsupported"} else {"blocked"},"reason":error.code})
        }
    };
    value["write_performed"] = false.into();
    Ok(value)
}

// ------------------------------------------------------- reservation intents
//
// The public frontend establishes the seat-reservation endpoint and AES
// request shape, but no authorized remote acceptance or postcondition is
// verified, so a write is never transmitted; the intent is admitted into a
// caller-owned ledger.

const MAX_LEDGER: usize = 1024;
const MAX_IDENTITY: usize = 200;
const INTENT_GATE: &str = "live_library_token_and_seat_availability_recheck";

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Intent {
    Reserve,
    Cancel,
}
impl Intent {
    fn name(self) -> &'static str {
        match self {
            Self::Reserve => "reserve",
            Self::Cancel => "cancel",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentInput<'a> {
    operation: Intent,
    #[serde(default, borrow, deserialize_with = "present")]
    payload: Option<&'a RawValue>,
    #[serde(default, deserialize_with = "present")]
    reservation_id: Option<String>,
    #[serde(default)]
    previous_ledger: Vec<String>,
    #[serde(default)]
    reconfirm: bool,
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_IDENTITY
        && !value.chars().any(char::is_control)
}

fn valid_ledger_key(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn invalid_intent() -> Error {
    Error::new(
        "invalid_input",
        "invalid library reservation intent: operation reserve|cancel with slot fields or kind=study dates and seat_id (plus reservation_id for cancel); no credential is accepted",
    )
}

fn intent_key(input: &IntentInput<'_>, payload: &Payload) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        b"libbook-reservation-v1".as_slice(),
        input.operation.name().as_bytes(),
        payload.area_id.as_deref().unwrap_or("").as_bytes(),
        payload.day.as_deref().unwrap_or("").as_bytes(),
        payload.start.as_deref().unwrap_or("").as_bytes(),
        payload.end.as_deref().unwrap_or("").as_bytes(),
        payload.seat_id.as_deref().unwrap_or("").as_bytes(),
        payload.kind.as_deref().unwrap_or("").as_bytes(),
        payload.begdate.as_deref().unwrap_or("").as_bytes(),
        payload.enddate.as_deref().unwrap_or("").as_bytes(),
        input.reservation_id.as_deref().unwrap_or("").as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    format!("{:x}", hasher.finalize())
}

/// The browser's request wrapper: AES-128-CBC/PKCS7 with a date-derived key
/// and the fixed frontend IV, emitted as CryptoJS-compatible base64.
fn libbook_aes_json(plain: &[u8], day: &str) -> Result<String, Error> {
    let key = format!("{day}{}", day.chars().rev().collect::<String>());
    let ciphertext = openssl::symm::encrypt(
        openssl::symm::Cipher::aes_128_cbc(),
        key.as_bytes(),
        Some(b"ZZWBKJ_ZHIHUAWEI"),
        plain,
    )
    .map_err(|_| invalid())?;
    Ok(STANDARD.encode(ciphertext))
}

fn reservation_request_preview(
    request: &IntentInput<'_>,
    payload: &Payload,
) -> Result<Value, Error> {
    let day = payload.day.as_deref().unwrap_or("");
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid_intent())?
        .as_secs() as i64;
    // The frontend formats the browser's local date. The deployed service and
    // CLI both use Beijing time, so the preview key day is UTC+8.
    let preview_day = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds + 8 * 3600, 0)
        .ok_or_else(invalid_intent)?
        .format("%Y%m%d")
        .to_string();
    let (path, body, encrypted): (&str, String, bool) = match request.operation {
        Intent::Reserve => {
            let seat = payload.seat_id.as_deref().ok_or_else(invalid_intent)?;
            let plain = if payload.kind.as_deref() == Some("study") {
                format!(
                    "{{\"seat_id\":{},\"begdate\":{},\"enddate\":{}}}",
                    serde_json::to_string(seat).map_err(|_| invalid_intent())?,
                    serde_json::to_string(&payload.begdate).map_err(|_| invalid_intent())?,
                    serde_json::to_string(&payload.enddate).map_err(|_| invalid_intent())?,
                )
            } else {
                // The slot object always starts with an empty segment, then the
                // selected day and times. Property order is the browser's.
                format!(
                    "{{\"seat_id\":{},\"segment\":\"\",\"day\":{},\"start_time\":{},\"end_time\":{}}}",
                    serde_json::to_string(seat).map_err(|_| invalid_intent())?,
                    serde_json::to_string(day).map_err(|_| invalid_intent())?,
                    serde_json::to_string(&payload.start).map_err(|_| invalid_intent())?,
                    serde_json::to_string(&payload.end).map_err(|_| invalid_intent())?,
                )
            };
            let path = if payload.kind.as_deref() == Some("study") {
                "/v4/space/studyConfirm"
            } else {
                "/v4/space/confirm"
            };
            (path, plain, true)
        }
        Intent::Cancel => {
            let path = if payload.kind.as_deref() == Some("study") {
                "/v4/space/studyCancel"
            } else {
                "/v4/space/cancel"
            };
            (
                path,
                serde_json::to_string(
                    &json!({"id": request.reservation_id.as_deref().ok_or_else(invalid_intent)?}),
                )
                .map_err(|_| invalid_intent())?,
                false,
            )
        }
    };
    let wire_body = if encrypted {
        json!({"aesjson": libbook_aes_json(body.as_bytes(), &preview_day)?})
    } else {
        serde_json::from_str(&body).map_err(|_| invalid_intent())?
    };
    let bytes = serde_json::to_vec(&wire_body).map_err(|_| invalid_intent())?;
    Ok(json!({
        "method": "POST",
        "url": format!("{ORIGIN}{path}"),
        "headers": {
            "authorization": "bearer<caller-supplied-token>",
            "content-type": "application/json",
            "x-requested-with": "XMLHttpRequest",
        },
        "body": wire_body,
        "body_sha256": format!("{:x}", Sha256::digest(bytes)),
        "encryption": if encrypted {
            json!({"cipher":"AES-128-CBC","padding":"PKCS7","key_day":preview_day,"iv":"ZZWBKJ_ZHIHUAWEI"})
        } else { Value::Null },
        "sent": false,
    }))
}

const ENDPOINTS: &[(&str, &str, &str, bool)] = &[
    ("v4_index_notice", "/v4/index/notice", "POST", false),
    (
        "v4_index_bookingRules",
        "/v4/index/bookingRules",
        "POST",
        false,
    ),
    (
        "v4_index_noticeDetail",
        "/v4/index/noticeDetail",
        "POST",
        false,
    ),
    ("v4_member_language", "/v4/member/language", "POST", false),
    ("v4_login_verify", "/v4/login/verify", "POST", false),
    ("v4_login_login", "/v4/login/login", "POST", true),
    ("v4_member_unwx", "/v4/member/unwx", "POST", false),
    ("v4_index_category", "/v4/index/category", "POST", false),
    ("v4_index_subscribe", "/v4/index/subscribe", "POST", false),
    ("v4_space_cancel", "/v4/space/cancel", "POST", false),
    (
        "v4_space_studyCancel",
        "/v4/space/studyCancel",
        "POST",
        false,
    ),
    ("v4_space_signin", "/v4/space/signin", "POST", true),
    ("v4_space_studySign", "/v4/space/studySign", "POST", true),
    ("v4_space_leave", "/v4/space/leave", "POST", true),
    ("v4_space_checkout", "/v4/space/checkout", "POST", true),
    ("v4_seminar_leave", "/v4/seminar/leave", "POST", false),
    ("v4_seminar_cancel", "/v4/seminar/cancel", "POST", false),
    (
        "apiLocker_lock_cancelBook",
        "/apiLocker/lock/cancelBook",
        "POST",
        false,
    ),
    (
        "v4_Space_studyOpenTime",
        "/v4/Space/studyOpenTime",
        "POST",
        false,
    ),
    (
        "v4_Space_studyOpenCheck",
        "/v4/Space/studyOpenCheck",
        "POST",
        false,
    ),
    (
        "v4_Space_studyOpenOrder",
        "/v4/Space/studyOpenOrder",
        "POST",
        true,
    ),
    ("v4_activity_qr_scan", "/v4/activity/qr_scan", "POST", false),
    ("v4_activity_partake", "/v4/activity/partake", "POST", false),
    (
        "reserve_index_scanLockerQRCode",
        "/reserve/index/scanLockerQRCode",
        "POST",
        true,
    ),
    (
        "apiLocker_Lock_midwayPickUp",
        "/apiLocker/Lock/midwayPickUp",
        "POST",
        false,
    ),
    (
        "apiLocker_Lock_closeBook",
        "/apiLocker/Lock/closeBook",
        "POST",
        false,
    ),
    (
        "reserve_lostlocker_extract",
        "/reserve/lostlocker/extract",
        "POST",
        false,
    ),
    ("v4_seminar_signin", "/v4/seminar/signin", "POST", false),
    (
        "v4_member_sendverify",
        "/v4/member/sendverify",
        "POST",
        true,
    ),
    ("v4_space_pcTopFor", "/v4/space/pcTopFor", "POST", false),
    ("v4_space_detail", "/v4/space/detail", "POST", false),
    ("v4_space_pick", "/v4/space/pick", "POST", false),
    ("v4_space_index", "/v4/space/index", "POST", false),
    ("v4_Space_label", "/v4/Space/label", "POST", false),
    ("v4_Space_map", "/v4/Space/map", "POST", false),
    ("v4_Space_seat", "/v4/Space/seat", "POST", false),
    ("v4_space_rule", "/v4/space/rule", "POST", false),
    ("v4_space_confirm", "/v4/space/confirm", "POST", true),
    (
        "v4_member_checkStudyOpenTime",
        "/v4/member/checkStudyOpenTime",
        "POST",
        false,
    ),
    (
        "v4_space_studyConfirm",
        "/v4/space/studyConfirm",
        "POST",
        true,
    ),
    (
        "v4_member_collectseat",
        "/v4/member/collectseat",
        "POST",
        false,
    ),
    (
        "v4_member_uncollectseat",
        "/v4/member/uncollectseat",
        "POST",
        false,
    ),
    (
        "reserve_smartDevice_setLightStatus",
        "/reserve/smartDevice/setLightStatus",
        "POST",
        false,
    ),
    (
        "reserve_smartDevice_setLightBrightness",
        "/reserve/smartDevice/setLightBrightness",
        "POST",
        false,
    ),
    (
        "reserve_smartDevice_setRelayStatus",
        "/reserve/smartDevice/setRelayStatus",
        "POST",
        false,
    ),
    ("v4_space_qr_scan", "/v4/space/qr_scan", "POST", true),
    ("v4_space_qr_change", "/v4/space/qr_change", "POST", true),
    ("v4_space_qr_touch", "/v4/space/qr_touch", "POST", true),
    ("v4_member_studyTree", "/v4/member/studyTree", "POST", false),
    ("v4_space_qr_wait", "/v4/space/qr_wait", "POST", true),
    ("v4_space_unwait", "/v4/space/unwait", "POST", false),
];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionPoints {
    lat: serde_json::Number,
    lng: serde_json::Number,
    time: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionPreviewInput {
    operation: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    space_id: Option<String>,
    #[serde(default)]
    points: Option<ActionPoints>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    fields: Option<Vec<(String, Value)>>,
}

fn endpoint_by_name(name: &str) -> Option<(&'static str, &'static str, bool)> {
    ENDPOINTS
        .iter()
        .find(|(id, _, _, _)| *id == name)
        .map(|(_, path, method, encrypted)| (*path, *method, *encrypted))
}

/// Serialize field pairs in caller order, matching the browser object's
/// insertion order. `serde_json::Map` would sort the keys and change the AES
/// ciphertext.
fn ordered_object(fields: &[(String, Value)]) -> Result<String, Error> {
    let mut object = String::from("{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            object.push(',');
        }
        object.push_str(&serde_json::to_string(key).map_err(|_| invalid_intent())?);
        object.push(':');
        object.push_str(&scalar_json(value).ok_or_else(invalid_intent)?);
    }
    object.push('}');
    Ok(object)
}

fn beijing_key_day() -> Result<String, Error> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid_intent())?
        .as_secs() as i64;
    Ok(
        chrono::DateTime::<chrono::Utc>::from_timestamp(seconds + 8 * 3600, 0)
            .ok_or_else(invalid_intent)?
            .format("%Y%m%d")
            .to_string(),
    )
}

fn action_plaintext(input: &ActionPreviewInput) -> Result<String, Error> {
    // The browser's object order is query, id, points. `serde_json::Map` sorts
    // keys by default, so the object is assembled by hand.
    let mut body = String::from("{");
    let mut separator = "";
    if let Some(query) = &input.query {
        if query.chars().count() > 2000 || query.chars().any(char::is_control) {
            return Err(invalid_intent());
        }
        body.push_str(separator);
        body.push_str("\"query\":");
        body.push_str(&serde_json::to_string(query).map_err(|_| invalid_intent())?);
        separator = ",";
    }
    let id = input.id.as_deref().ok_or_else(invalid_intent)?;
    if !valid_identity(id) {
        return Err(invalid_intent());
    }
    body.push_str(separator);
    body.push_str("\"id\":");
    body.push_str(&serde_json::to_string(id).map_err(|_| invalid_intent())?);
    if let Some(points) = &input.points {
        body.push_str(",\"points\":");
        body.push_str(&points_json(points)?);
    }
    body.push('}');
    Ok(body)
}

fn points_json(points: &ActionPoints) -> Result<String, Error> {
    if !points.lat.as_f64().is_some_and(f64::is_finite)
        || !points.lng.as_f64().is_some_and(f64::is_finite)
        || points.time < 0
    {
        return Err(invalid_intent());
    }
    Ok(format!(
        "{{\"lat\":{},\"lng\":{},\"time\":{}}}",
        js_number(&points.lat),
        js_number(&points.lng),
        js_number(&serde_json::Number::from(points.time))
    ))
}

/// Preview one recovered seat action. Sign-in, leave and checkout share the
/// QR call site's `{query,id,points?}` object and its AES wrapper. Collect and
/// uncollect post `{space_id}` without encryption. StudySign posts
/// `{seat_id,points?}` with AES. Nothing is transmitted.
pub fn preview(input: &str, online: bool) -> Result<Value, Error> {
    let _ = online;
    let request: ActionPreviewInput = parse_object(input).map_err(|_| invalid_intent())?;
    if request.operation == "endpoint" {
        if request.id.is_some()
            || request.query.is_some()
            || request.space_id.is_some()
            || request.points.is_some()
        {
            return Err(invalid_intent());
        }
    } else if request.fields.is_some() {
        return Err(invalid_intent());
    }
    if let Some(endpoint_name) = &request.endpoint {
        if request.operation != "endpoint" {
            return Err(invalid_intent());
        }
        let (path, method, encrypted) = endpoint_by_name(endpoint_name).ok_or_else(|| {
            Error::new(
                "unsupported",
                "the selected endpoint is not in the recovered public-app allowlist",
            )
        })?;
        let fields = request.fields.as_ref().ok_or_else(invalid_intent)?;
        if fields.is_empty() || fields.len() > 32 {
            return Err(invalid_intent());
        }
        let mut names = std::collections::BTreeSet::new();
        for (key, value) in fields {
            if credential_field(key)
                || !names.insert(key)
                || key.is_empty()
                || key.chars().count() > MAX_IDENTITY
                || key.chars().any(char::is_control)
                || !matches!(
                    value,
                    Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
                )
            {
                return Err(invalid_intent());
            }
            if let Value::String(text) = value
                && (text.chars().count() > 2000 || text.chars().any(char::is_control))
            {
                return Err(invalid_intent());
            }
        }
        let plain = ordered_object(fields)?;
        let preview_day = beijing_key_day()?;
        let wire_body = if encrypted {
            json!({"aesjson": libbook_aes_json(plain.as_bytes(), &preview_day)?})
        } else {
            serde_json::from_str(&plain).map_err(|_| invalid_intent())?
        };
        let bytes = serde_json::to_vec(&wire_body).map_err(|_| invalid_intent())?;
        return Ok(json!({
            "schema_version": 1,
            "type": "libbook_action_request_preview",
            "operation": "endpoint",
            "endpoint": endpoint_name,
            "request_preview": {
                "method": method,
                "url": format!("{ORIGIN}{path}"),
                "headers": {
                    "authorization": "bearer<caller-supplied-token>",
                    "content-type": "application/json",
                    "x-requested-with": "XMLHttpRequest",
                },
                "body": wire_body,
                "body_sha256": format!("{:x}", Sha256::digest(bytes)),
                "encryption": if encrypted {
                    json!({"cipher":"AES-128-CBC","padding":"PKCS7","key_day":preview_day,"iv":"ZZWBKJ_ZHIHUAWEI"})
                } else { Value::Null },
                "sent": false,
            },
            "remote_request": false,
            "network_requests_performed": false,
            "write_operations_performed": false,
            "remote_postcondition": "unknown",
            "evidence_basis": "public_frontend_call_site_reconstruction",
            "not_claimed": ["remote_success", "remote_postcondition", "authorized_session"],
        }));
    }
    let (path, plain, encrypted) = match request.operation.as_str() {
        "signin" | "leave" | "checkout" => {
            if request.space_id.is_some() {
                return Err(invalid_intent());
            }
            let path = match request.operation.as_str() {
                "signin" => "/v4/space/signin",
                "leave" => "/v4/space/leave",
                "checkout" => "/v4/space/checkout",
                _ => unreachable!(),
            };
            (path, action_plaintext(&request)?, true)
        }
        "collect" | "uncollect" => {
            if request.id.is_some() || request.query.is_some() || request.points.is_some() {
                return Err(invalid_intent());
            }
            let space = request.space_id.as_deref().ok_or_else(invalid_intent)?;
            if !valid_identity(space) {
                return Err(invalid_intent());
            }
            let path = if request.operation == "collect" {
                "/v4/member/collectseat"
            } else {
                "/v4/member/uncollectseat"
            };
            (
                path,
                format!("{{\"space_id\":{}}}", serde_json::to_string(space).unwrap()),
                false,
            )
        }
        "studySign" => {
            if request.id.is_some() || request.query.is_some() {
                return Err(invalid_intent());
            }
            let seat = request.space_id.as_deref().ok_or_else(invalid_intent)?;
            if !valid_identity(seat) {
                return Err(invalid_intent());
            }
            let mut plain = format!("{{\"seat_id\":{}", serde_json::to_string(seat).unwrap());
            if let Some(points) = &request.points {
                plain.push_str(",\"points\":");
                plain.push_str(&points_json(points)?);
            }
            plain.push('}');
            ("/v4/space/studySign", plain, true)
        }
        _ => {
            return Err(Error::new(
                "unsupported",
                "libbook preview only reconstructs signin, studySign, leave, checkout, collect and uncollect",
            ));
        }
    };
    let preview_day = beijing_key_day()?;
    let wire_body = if encrypted {
        json!({"aesjson": libbook_aes_json(plain.as_bytes(), &preview_day)?})
    } else {
        serde_json::from_str(&plain).map_err(|_| invalid_intent())?
    };
    let bytes = serde_json::to_vec(&wire_body).map_err(|_| invalid_intent())?;
    Ok(json!({
        "schema_version": 1,
        "type": "libbook_action_request_preview",
        "operation": request.operation,
        "request_preview": {
            "method": "POST",
            "url": format!("{ORIGIN}{path}"),
            "headers": {
                "authorization": "bearer<caller-supplied-token>",
                "content-type": "application/json",
                "x-requested-with": "XMLHttpRequest",
            },
            "body": wire_body,
            "body_sha256": format!("{:x}", Sha256::digest(bytes)),
            "encryption": if encrypted {
                json!({"cipher":"AES-128-CBC","padding":"PKCS7","key_day":preview_day,"iv":"ZZWBKJ_ZHIHUAWEI"})
            } else { Value::Null },
            "sent": false,
        },
        "remote_request": false,
        "network_requests_performed": false,
        "write_operations_performed": false,
        "remote_postcondition": "unknown",
        "evidence_basis": "public_frontend_call_site_reconstruction",
        "not_claimed": ["checked_in", "left_seat", "checked_out", "collected", "remote_confirmation"],
    }))
}

/// Admit one typed library seat-reservation intent into a caller-owned ledger.
pub fn reservation(input: &str, online: bool) -> Result<Value, Error> {
    let request: IntentInput<'_> = parse_object(input).map_err(|_| invalid_intent())?;
    let payload: Payload = request
        .payload
        .map(|raw| parse_object(raw.get()))
        .transpose()
        .map_err(|_| invalid_intent())?
        .unwrap_or_default();
    // Read-only expectations do not apply here, so the slot fields are checked
    // directly instead of through `Payload::validate`.
    let study = payload.kind.as_deref() == Some("study");
    if payload.kind.as_deref().is_some_and(|kind| kind != "study")
        || payload.session.is_some()
        || payload.library_id.is_some()
        || payload.page.is_some()
        || payload.size.is_some()
        || request.previous_ledger.len() > MAX_LEDGER
        || !request
            .previous_ledger
            .iter()
            .all(|key| valid_ledger_key(key))
    {
        return Err(invalid_intent());
    }
    if study {
        if payload.area_id.is_some()
            || payload.day.is_some()
            || payload.start.is_some()
            || payload.end.is_some()
        {
            return Err(invalid_intent());
        }
        if matches!(request.operation, Intent::Reserve)
            && (payload.begdate.as_deref().is_none_or(|day| !valid_day(day))
                || payload.enddate.as_deref().is_none_or(|day| !valid_day(day))
                || matches!((&payload.begdate, &payload.enddate), (Some(start), Some(end)) if start > end))
        {
            return Err(invalid_intent());
        }
        if matches!(request.operation, Intent::Cancel)
            && (payload.begdate.is_some() || payload.enddate.is_some())
        {
            return Err(invalid_intent());
        }
    } else if payload
        .area_id
        .as_deref()
        .is_none_or(|id| !valid_identity(id))
        || payload.day.as_deref().is_none_or(|day| !valid_day(day))
        || payload
            .start
            .as_deref()
            .is_none_or(|time| !valid_time(time))
        || payload.end.as_deref().is_none_or(|time| !valid_time(time))
        || matches!((&payload.start, &payload.end), (Some(start), Some(end)) if start >= end)
        || payload.begdate.is_some()
        || payload.enddate.is_some()
    {
        return Err(invalid_intent());
    }
    match request.operation {
        Intent::Reserve => {
            if payload
                .seat_id
                .as_deref()
                .is_none_or(|seat| !valid_identity(seat))
                || request.reservation_id.is_some()
            {
                return Err(invalid_intent());
            }
        }
        Intent::Cancel => {
            let id = request
                .reservation_id
                .as_deref()
                .ok_or_else(invalid_intent)?;
            if !valid_identity(id)
                || payload
                    .seat_id
                    .as_deref()
                    .is_none_or(|seat| !valid_identity(seat))
            {
                return Err(invalid_intent());
            }
        }
    }
    let _ = online;
    let key = intent_key(&request, &payload);
    let duplicate = request.previous_ledger.iter().any(|entry| entry == &key);
    let mut ledger = request.previous_ledger.clone();
    if !duplicate {
        ledger.push(key.clone());
    }
    Ok(json!({
        "schema_version": 1,
        "type": "libbook_reservation_intent",
        "result": "reservation_intent_admitted",
        "operation": request.operation.name(),
        "area_id": payload.area_id,
        "day": payload.day,
        "start": payload.start,
        "end": payload.end,
        "seat_id": payload.seat_id,
        "reservation_id": request.reservation_id,
        "idempotency_key": key,
        "admitted": !duplicate || request.reconfirm,
        "reconfirmed": request.reconfirm && duplicate,
        "lifecycle_ledger": ledger,
        "required_gate": INTENT_GATE,
        "remote_request": false,
        "network_requests_performed": false,
        "write_operations_performed": false,
        "remote_postcondition": "unknown",
        "performed_by": "external_authorized_workflow",
        "evidence_basis": "caller_assertion_offline_ledger_admission_only",
        "request_preview": reservation_request_preview(&request, &payload)?,
        "not_claimed": ["seat_reserved", "seat_held", "remote_confirmation"],
    }))
}

fn input_schema(online: bool) -> Value {
    let variants: Vec<_> = Operation::ALL
        .into_iter().map(|operation| {
            let mut properties = serde_json::Map::new();
            properties.insert("session".into(), json!({"type":"object","additionalProperties":false,"required":["token"],
                "properties":{"token":{"type":"string","minLength":1,"maxLength":TOKEN_LIMIT,"pattern":"^[A-Za-z0-9._~+/=-]+$"}}}));
            for field in operation.fields() {
                let schema = match *field {
                    "day" => json!({"type":"string","format":"date","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"}),
                    "start" | "end" => json!({"type":"string","pattern":"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$"}),
                    "page" | "size" => json!({"type":"integer","minimum":1,"maximum":u32::MAX}),
                    _ => json!({"type":"string","minLength":1}),
                };
                properties.insert((*field).into(), schema);
            }
            let mut required = Vec::new();
            if online {
                required.push("session");
                required.extend_from_slice(operation.fields());
            }
            json!({"type":"object","additionalProperties":false,
                "required":if online {vec!["operation","payload"]} else {vec!["operation"]},
                "properties":{"operation":{"const":operation.name()},"payload":{"type":"object",
                    "additionalProperties":false,"properties":properties,"required":required}}})
        }).collect();
    json!({"$schema":"https://json-schema.org/draft/2020-12/schema","oneOf":variants})
}

pub fn schema() -> Value {
    json!({"module":"libbook","state":"partial-live-verified","read_only":true,
        "input":input_schema(false),"online_input":input_schema(true),
        "network":"Explicit --online, one shared governor lease, one fixed HTTPS POST, no redirect or retry",
        "authentication":"Caller-supplied payload.session.token through protected JSON stdin; never echoed, stored or refreshed",
        "endpoints":Operation::ALL.map(Operation::path),
        "validation":"Gregorian YYYY-MM-DD; HH:MM start strictly before end on the same day; positive integer page and size",
        "output":{"type":"object","required":["result","write_performed"],"properties":{
            "result":{"enum":["success","empty","session_expired","upstream_error","fallback","blocked","unsupported"]},
            "write_performed":{"const":false},"entries":{"type":"array","items":{"type":"object"}},
            "total":{"type":"integer","minimum":0},"response":{"type":"object"},"reason":{"type":"string"},
            "operation":{"enum":["libraries","areas","area","seats","bookings"]},"network_performed":{"type":"boolean"},
            "fallback_reason":{"type":"string"},"raw_evidence":{"type":"object"}},"additionalProperties":false},
        "reservation":{"description":"Offline seat-reservation-intent ledger plus a frontend-derived request preview. The public app posts /v4/space/confirm with an AES-CBC body and /v4/space/cancel with the reservation id; nothing is transmitted.",
            "input":{"type":"object","additionalProperties":false,"required":["operation","payload"],
                "properties":{"operation":{"enum":["reserve","cancel"]},
                    "payload":{"type":"object","additionalProperties":false,"required":["seat_id"],"properties":{
                        "area_id":{"type":"string"},"day":{"type":"string"},"start":{"type":"string"},"end":{"type":"string"},
                        "kind":{"enum":["study"]},"begdate":{"type":"string"},"enddate":{"type":"string"},
                        "seat_id":{"type":"string","minLength":1}}},
                    "reservation_id":{"type":["string","null"]},
                    "previous_ledger":{"type":"array","maxItems":1024,"items":{"type":"string","pattern":"^[0-9a-f]{64}$"}},
                    "reconfirm":{"type":"boolean"}},
                "allOf":[
                    {"if":{"properties":{"operation":{"const":"reserve"}}},"then":{"properties":{"payload":{"anyOf":[
                        {"required":["area_id","day","start","end","seat_id"],
                            "not":{"anyOf":[{"required":["kind"]},{"required":["begdate"]},{"required":["enddate"]}]}},
                        {"required":["kind","begdate","enddate","seat_id"],"properties":{"kind":{"const":"study"}},
                            "not":{"anyOf":[{"required":["area_id"]},{"required":["day"]},{"required":["start"]},{"required":["end"]}]}}
                    ]}}}},
                    {"if":{"properties":{"operation":{"const":"cancel"}}},"then":{
                        "required":["reservation_id"],
                        "properties":{"reservation_id":{"type":"string","minLength":1},"payload":{"anyOf":[
                            {"required":["area_id","day","start","end","seat_id"],
                                "not":{"anyOf":[{"required":["kind"]},{"required":["begdate"]},{"required":["enddate"]}]}},
                            {"required":["kind","seat_id"],"properties":{"kind":{"const":"study"}},
                                "not":{"anyOf":[{"required":["area_id"]},{"required":["day"]},{"required":["start"]},{"required":["end"]},{"required":["begdate"]},{"required":["enddate"]}]}}
                        ]}}}}
                ]},
            "output":{"type":"object","required":["type","result","operation","idempotency_key","admitted","lifecycle_ledger","required_gate","remote_request","network_requests_performed","write_operations_performed","remote_postcondition","evidence_basis","request_preview"],
                "properties":{"type":{"const":"libbook_reservation_intent"},"result":{"const":"reservation_intent_admitted"},
                    "operation":{"enum":["reserve","cancel"]},"idempotency_key":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                    "admitted":{"type":"boolean"},"reconfirmed":{"type":"boolean"},
                    "lifecycle_ledger":{"type":"array","items":{"type":"string","pattern":"^[0-9a-f]{64}$"}},
                    "required_gate":{"const":"live_library_token_and_seat_availability_recheck"},
                    "remote_request":{"const":false},"network_requests_performed":{"const":false},
                    "write_operations_performed":{"const":false},"remote_postcondition":{"const":"unknown"},
                    "evidence_basis":{"const":"caller_assertion_offline_ledger_admission_only"},
                    "request_preview":{"type":"object","required":["method","url","headers","body","body_sha256","encryption","sent"],
                        "properties":{"method":{"const":"POST"},"url":{"type":"string"},"headers":{"type":"object"},
                            "body":{"type":"object"},"body_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                            "encryption":{"type":["object","null"]},"sent":{"const":false}}}}},
            "network":"None. Offline intent ledger; --online changes nothing."},
        "preview":{"description":"Offline previews for recovered frontend endpoints. Named seat actions keep their exact bodies; operation=endpoint with endpoint and ordered fields covers the full recovered allowlist. Ordered fields preserve AES plaintext order; plain JSON output is normalized. Nothing is transmitted.",
            "operations":["signin","studySign","leave","checkout","collect","uncollect","endpoint"],
            "endpoints":ENDPOINTS.iter().map(|(name,path,method,encrypted)| json!({"name":name,"path":path,"method":method,"encrypted":encrypted})).collect::<Vec<_>>(),
            "network":"None."}})
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "synthetic.library.credential";

    fn parse(operation: Operation, value: Value) -> Value {
        parse_response(operation, 200, &serde_json::to_vec(&value).unwrap(), TOKEN).unwrap()
    }

    #[test]
    fn libraries_preserve_nested_floor_availability() {
        let value = parse(
            Operation::Libraries,
            json!({"code":0,"message":"操作成功","data":{"list":[
            {"id":"library-1","name":"测试馆","total_num":200,"free_num":50,"children":[
                {"id":"floor-2","name":"二层","total_num":100,"free_num":25}]}]}}),
        );
        assert_eq!(value["result"], "success");
        assert_eq!(value["entries"][0]["free_num"], 50);
        assert_eq!(value["entries"][0]["children"][0]["total_num"], 100);
    }

    #[test]
    fn areas_accept_area_rows() {
        let value = parse(
            Operation::Areas,
            json!({"code":0,"data":{"area":[{"id":"area-1","areaName":"阅览区"}]}}),
        );
        assert_eq!(value["entries"][0]["areaName"], "阅览区");
    }

    #[test]
    fn areas_accept_list_rows() {
        let value = parse(
            Operation::Areas,
            json!({"code":0,"data":{"list":[{"id":"area-1","name":"阅览区"}]}}),
        );
        assert_eq!(value["entries"][0]["name"], "阅览区");
    }

    #[test]
    fn area_preserves_available_dates_and_segments() {
        let data = json!({"id":"area-1","date":["2026-11-20"],"segment":[{"start":"08:00","end":"22:00"}]});
        let value = parse(Operation::Area, json!({"code":0,"data":data}));
        assert_eq!(value["response"], data);
    }

    #[test]
    fn seats_preserve_status_and_coordinates() {
        let rows = json!([{"seat_no":"001","status":1,"statusName":"空闲","x":12.5,"y":40},
            {"name":"002","status":2,"statusName":"已预约","x":30,"y":40}]);
        let value = parse(Operation::Seats, json!({"code":0,"data":rows}));
        assert_eq!(value["entries"], rows);
    }

    #[test]
    fn seats_accept_list_wrapper() {
        let value = parse(
            Operation::Seats,
            json!({"code":0,"data":{"list":[{"seat_no":"003","status":0,"x":0,"y":1}]}}),
        );
        assert_eq!(value["entries"][0]["seat_no"], "003");
    }

    #[test]
    fn bookings_preserve_rows_and_source_total() {
        let rows = json!([{"id":"booking-1","seat_no":"001","day":"2026-11-20",
            "segment_start":"08:00","segment_end":"09:00","statusName":"已预约"}]);
        let value = parse(
            Operation::Bookings,
            json!({"code":0,"data":{"data":rows,"total":7}}),
        );
        assert_eq!(value["entries"], rows);
        assert_eq!(value["total"], 7);
    }

    #[test]
    fn empty_rows_are_not_a_parser_failure() {
        for operation in [
            Operation::Libraries,
            Operation::Areas,
            Operation::Seats,
            Operation::Bookings,
        ] {
            let data = match operation {
                Operation::Bookings => json!({"data":[],"total":0}),
                Operation::Seats => json!([]),
                _ => json!({"list":[]}),
            };
            assert_eq!(
                parse(operation, json!({"code":0,"data":data}))["result"],
                "empty"
            );
        }
    }

    #[test]
    fn authorization_prefix_has_no_space_and_is_sensitive() {
        let header = authorization(TOKEN).unwrap();
        assert_eq!(
            header.to_str().unwrap(),
            "bearersynthetic.library.credential"
        );
        assert!(header.is_sensitive());
        for token in ["", "a b", "a\nb", "a\rb", "a:b", "汉字"] {
            assert!(authorization(token).is_err());
        }
        assert!(authorization(&"x".repeat(TOKEN_LIMIT + 1)).is_err());
    }

    #[test]
    fn actual_request_uses_the_reviewed_post_headers_and_body() {
        let http = LibbookClient::http().unwrap();
        let body = json!({"day":"2026-11-20"});
        let request = LibbookClient::request(&http, Operation::Libraries, TOKEN, &body).unwrap();
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(
            request.url().as_str(),
            "https://booking.lib.buaa.edu.cn/v4/space/pcTopFor"
        );
        assert_eq!(
            request.headers()[reqwest::header::AUTHORIZATION],
            "bearersynthetic.library.credential"
        );
        assert!(request.headers()[reqwest::header::AUTHORIZATION].is_sensitive());
        assert_eq!(request.headers()[reqwest::header::ORIGIN], REFERER);
        assert_eq!(request.headers()[reqwest::header::REFERER], REFERER);
        assert_eq!(
            request.headers()[reqwest::header::CONTENT_TYPE],
            "application/json"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(request.body().unwrap().as_bytes().unwrap()).unwrap(),
            body
        );
    }

    #[test]
    fn endpoints_admit_only_five_exact_read_paths() {
        for operation in [
            Operation::Libraries,
            Operation::Areas,
            Operation::Area,
            Operation::Seats,
            Operation::Bookings,
        ] {
            let url = endpoint(operation.path()).unwrap();
            assert_eq!(url.scheme(), "https");
            assert_eq!(url.host_str(), Some("booking.lib.buaa.edu.cn"));
            assert_eq!(url.path(), operation.path());
        }
        for path in [
            "/v4/login/user",
            "/v4/Space/book",
            "/v4/member/cancel",
            "/v4/space/map",
            "/v4/Space/seat?delete=1",
            "/v4/Space/%73eat",
            "https://example.org/v4/Space/seat",
            "/v4/Space/../member/seat",
        ] {
            assert_eq!(endpoint(path).unwrap_err().code, "unsupported");
        }
    }

    #[test]
    fn business_errors_are_classified_without_upstream_message() {
        let value = parse(
            Operation::Libraries,
            json!({"code":400,"message":"untrusted server text","data":{}}),
        );
        assert_eq!(value, json!({"result":"upstream_error"}));
        assert_eq!(
            parse(
                Operation::Libraries,
                json!({"code":401,"message":"expired"})
            )["result"],
            "session_expired"
        );
    }

    #[test]
    fn http_or_business_401_classifies_session_expiry() {
        assert_eq!(
            parse_response(Operation::Libraries, 401, b"", TOKEN).unwrap()["result"],
            "session_expired"
        );
        assert_eq!(
            parse_response(Operation::Libraries, 403, br#"{"code":401}"#, TOKEN).unwrap()["result"],
            "session_expired"
        );
        assert_eq!(
            parse_response(
                Operation::Libraries,
                403,
                br#"{"code":0,"data":{"list":[]}}"#,
                TOKEN
            )
            .unwrap()["result"],
            "upstream_error"
        );
    }

    #[test]
    fn offline_without_session_has_no_network_and_no_write() {
        for operation in ["libraries", "areas", "area", "seats", "bookings"] {
            let value = run(
                &json!({"operation":operation,"payload":{}}).to_string(),
                false,
            )
            .unwrap();
            assert_eq!(
                value,
                json!({"result":"unsupported","reason":"online_required","network_performed":false,"write_performed":false})
            );
        }
    }

    #[test]
    fn strict_input_rejects_unknown_duplicate_and_positional_fields() {
        for input in [
            r#"[]"#,
            r#"["libraries",{}]"#,
            r#"{"operation":"libraries","extra":1}"#,
            r#"{"operation":"libraries","operation":"libraries"}"#,
            r#"{"operation":"libraries","payload":[]}"#,
            r#"{"operation":"libraries","payload":null}"#,
            r#"{"operation":"libraries","payload":{"unknown":1}}"#,
            r#"{"operation":"libraries","payload":{"day":"2026-11-20","day":"2026-11-21"}}"#,
            r#"{"operation":"libraries","payload":{"session":["opaque"]}}"#,
            r#"{"operation":"libraries","payload":{"session":{"token":"one","token":"two"}}}"#,
            r#"{"operation":"libraries","payload":{"session":{"token":123}}}"#,
            r#"{"operation":"libraries","payload":{"session":null}}"#,
            r#"{"operation":"libraries","payload":{"day":null}}"#,
            r#"{"operation":"libraries"} {}"#,
            r#"{"operation":"cancel","payload":{}}"#,
        ] {
            assert_eq!(
                run(input, false).unwrap()["reason"],
                "invalid_input",
                "{input}"
            );
        }
    }

    #[test]
    fn payload_validation_enforces_operation_dates_times_and_pagination() {
        for input in [
            json!({"operation":"libraries","payload":{"day":"2026-02-29"}}),
            json!({"operation":"libraries","payload":{"day":"2026-2-20"}}),
            json!({"operation":"libraries","payload":{"day":"0000-01-01"}}),
            json!({"operation":"area","payload":{"area_id":""}}),
            json!({"operation":"area","payload":{"day":"2026-11-20"}}),
            json!({"operation":"seats","payload":{"start":"24:00"}}),
            json!({"operation":"seats","payload":{"start":"09:60"}}),
            json!({"operation":"seats","payload":{"start":"10:00","end":"09:00"}}),
            json!({"operation":"seats","payload":{"start":"09:00","end":"09:00"}}),
            json!({"operation":"bookings","payload":{"page":0}}),
            json!({"operation":"bookings","payload":{"size":0}}),
            json!({"operation":"bookings","payload":{"page":1.5}}),
        ] {
            assert_eq!(
                run(&input.to_string(), false).unwrap()["reason"],
                "invalid_input"
            );
        }
        assert!(valid_day("2028-02-29"));
    }

    #[test]
    fn request_bodies_match_the_read_protocol() {
        let payload: Payload = parse_object(r#"{"day":"2026-11-20","library_id":"lib-1","area_id":"area-1","start":"08:00","end":"09:00","page":2,"size":10}"#).unwrap();
        assert_eq!(
            payload.body(Operation::Libraries).unwrap(),
            json!({"day":"2026-11-20"})
        );
        assert_eq!(
            payload.body(Operation::Areas).unwrap(),
            json!({
                "premisesIds": "lib-1", "date": "2026-11-20", "categoryIds": [], "storeyIds": [], "boutiqueIds": [],
            })
        );
        assert_eq!(
            payload.body(Operation::Area).unwrap(),
            json!({"id":"area-1"})
        );
        assert_eq!(
            payload.body(Operation::Seats).unwrap(),
            json!({
                "id": "area-1", "day": "2026-11-20", "label_id": [], "start_time": "08:00",
                "end_time": "09:00", "begdate": "", "enddate": "",
            })
        );
        assert_eq!(
            payload.body(Operation::Bookings).unwrap(),
            json!({"page":2,"size":10})
        );
        assert_eq!(
            Payload::default()
                .body(Operation::Bookings)
                .unwrap_err()
                .code,
            "invalid_input"
        );
    }

    #[test]
    fn missing_online_session_or_arguments_refuses_before_client() {
        let value = run(
            r#"{"operation":"libraries","payload":{"day":"2026-11-20"}}"#,
            true,
        )
        .unwrap();
        assert_eq!(value["reason"], "invalid_input");
        let value = run(
            &json!({"operation":"seats","payload":{"session":{"token":TOKEN}}}).to_string(),
            true,
        )
        .unwrap();
        assert_eq!(value["reason"], "invalid_input");
        assert!(!value.to_string().contains(TOKEN));
    }

    #[test]
    fn response_never_exports_literal_encoded_or_decoded_token() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        for text in [
            TOKEN.to_owned(),
            STANDARD.encode(TOKEN),
            TOKEN.replace('.', "%2E"),
        ] {
            let bytes =
                serde_json::to_vec(&json!({"code":0,"data":{"list":[{"name":text}]}})).unwrap();
            assert_eq!(
                parse_response(Operation::Libraries, 200, &bytes, TOKEN)
                    .unwrap_err()
                    .code,
                "sensitive_response_withheld"
            );
        }
        let escaped =
            br#"{"code":0,"data":{"list":[{"name":"\u0073ynthetic.library.credential"}]}}"#;
        assert_eq!(
            parse_response(Operation::Libraries, 200, escaped, TOKEN)
                .unwrap_err()
                .code,
            "sensitive_response_withheld"
        );
        let value = run(
            &json!({"operation":"libraries","payload":{"session":{"token":TOKEN}}}).to_string(),
            false,
        )
        .unwrap();
        assert!(!value.to_string().contains(TOKEN));
    }

    #[test]
    fn response_with_new_member_token_is_withheld() {
        let body = br#"{"code":0,"data":{"list":[],"member":{"token":"new-issued-credential"}}}"#;
        assert_eq!(
            parse_response(Operation::Libraries, 200, body, TOKEN)
                .unwrap_err()
                .code,
            "sensitive_response_withheld"
        );
    }

    #[test]
    fn response_with_nested_or_escaped_credential_alias_is_withheld() {
        for name in [
            "access_token",
            "refreshToken",
            "Authorization",
            "cookie",
            "session-id",
            r"\u0061ccess_token",
        ] {
            let body = format!(
                r#"{{"code":0,"data":{{"list":[{{"detail":{{"{name}":"synthetic-issued-value"}}}}]}}}}"#
            );
            let error =
                parse_response(Operation::Libraries, 200, body.as_bytes(), TOKEN).unwrap_err();
            assert_eq!(error.code, "sensitive_response_withheld");
        }
    }

    #[test]
    fn malformed_and_duplicate_responses_withhold_raw_bytes() {
        for bytes in [
            br#"{"code":0,"code":400,"data":{"list":[]}}"#.as_slice(),
            br#"{"code":0,"data":{"list":[{"name":"first","name":"last"}]}}"#,
            br#"{"code":0,"data":{"list":[]}} trailing"#,
            br#"<html>unrecognized private response</html>"#,
        ] {
            let value = parse_response(Operation::Libraries, 200, bytes, TOKEN).unwrap();
            assert_eq!(value["result"], "fallback");
            assert_eq!(value["raw_evidence"]["raw_withheld"], true);
            assert!(value["raw_evidence"].get("data").is_none());
        }
    }

    #[test]
    fn malformed_rows_and_missing_booking_total_do_not_fabricate_results() {
        for (operation, data) in [
            (Operation::Libraries, json!({"list":"unexpected"})),
            (Operation::Areas, json!({"list":[null]})),
            (Operation::Area, json!([])),
            (Operation::Seats, json!({})),
            (Operation::Bookings, json!({"data":[]})),
            (
                Operation::Bookings,
                json!({"data":[{"id":"one"}],"total":0}),
            ),
        ] {
            assert_eq!(
                parse(operation, json!({"code":0,"data":data}))["result"],
                "fallback"
            );
        }
    }

    #[test]
    fn pinned_certificate_is_parsed_by_the_actual_client() {
        let certificate = openssl::x509::X509::from_pem(INTERMEDIATE).unwrap();
        let name = certificate
            .subject_name()
            .entries_by_nid(openssl::nid::Nid::COMMONNAME)
            .next()
            .unwrap()
            .data()
            .to_string()
            .unwrap();
        assert_eq!(name, "GlobalSign GCC R3 DV TLS CA 2020");
        assert!(LibbookClient::http().is_ok());
    }

    #[test]
    fn schema_declares_all_operations_and_online_session_requirements() {
        let schema = schema();
        assert_eq!(schema["read_only"], true);
        let variants = schema["online_input"]["oneOf"].as_array().unwrap();
        assert_eq!(variants.len(), 5);
        for variant in variants {
            let payload = &variant["properties"]["payload"];
            assert!(
                payload["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("session"))
            );
            assert_eq!(
                payload["properties"]["session"]["additionalProperties"],
                false
            );
        }
    }

    #[test]
    fn libbook_aes_preview_matches_the_frontend_vector() {
        let plain = br#"{"seat_id":"S-9","segment":"","day":"2026-12-02","start_time":"09:00","end_time":"11:00"}"#;
        assert_eq!(
            libbook_aes_json(plain, "20261202").unwrap(),
            "sbG/hxT48buLLg2JPVceGySyhcPstv1P9K1YkkLjjKyqShxV7ePPUcnMgSCeZOq6CINER+P4Mu+CtPaQudG5cZvf5damSDbl796YI1zs/vcgdRjS12MY8sPMWar9zsbu"
        );
        assert_eq!(
            libbook_aes_json(
                br#"{"seat_id":"S-9","begdate":"2026-12-02","enddate":"2026-12-05"}"#,
                "20261202",
            )
            .unwrap(),
            concat!(
                "sbG/hxT48buLLg2JPVceG9UIofoAsz6LuvdPkBemPZygLsOedoHS51rv9PxhzZV",
                "KpKP2IKTw5x681mtZra32rQ=="
            )
        );
    }

    #[test]
    fn seat_action_previews_match_the_recovered_call_sites() {
        let plain = br#"{"query":"q","id":"B1"}"#;
        assert_eq!(
            libbook_aes_json(plain, "20261202").unwrap(),
            [
                "Ojak", "Euh6", "ib7L", "22Fn", "hOQF", "otZ6", "dn4i", "cxxk", "aQ4Z", "uZq2",
                "uqQ="
            ]
            .concat()
        );
        let signin = preview(r#"{"operation":"signin","id":"B1","query":"q"}"#, false).unwrap();
        let day = signin["request_preview"]["encryption"]["key_day"]
            .as_str()
            .unwrap();
        assert_eq!(
            signin["request_preview"]["url"],
            "https://booking.lib.buaa.edu.cn/v4/space/signin"
        );
        assert_eq!(
            signin["request_preview"]["body"]["aesjson"],
            libbook_aes_json(plain, day).unwrap()
        );
        assert_eq!(signin["request_preview"]["sent"], false);
        assert_eq!(signin["network_requests_performed"], false);
        let located: ActionPreviewInput = serde_json::from_str(
            r#"{"operation":"leave","id":"B1","points":{"lat":39.9,"lng":116.3,"time":1700000000}}"#,
        )
        .unwrap();
        assert_eq!(
            action_plaintext(&located).unwrap(),
            r#"{"id":"B1","points":{"lat":39.9,"lng":116.3,"time":1700000000}}"#
        );
        assert_eq!(
            preview(r#"{"operation":"leave","id":"B1"}"#, false).unwrap()["request_preview"]["url"],
            "https://booking.lib.buaa.edu.cn/v4/space/leave"
        );
        assert_eq!(
            preview(r#"{"operation":"checkout","id":"B1"}"#, false).unwrap()["request_preview"]["url"],
            "https://booking.lib.buaa.edu.cn/v4/space/checkout"
        );
        let collect = preview(r#"{"operation":"collect","space_id":"S-9"}"#, false).unwrap();
        assert_eq!(
            collect["request_preview"]["url"],
            "https://booking.lib.buaa.edu.cn/v4/member/collectseat"
        );
        assert_eq!(collect["request_preview"]["body"]["space_id"], "S-9");
        assert!(collect["request_preview"]["encryption"].is_null());
        assert_eq!(
            preview(r#"{"operation":"uncollect","space_id":"S-9"}"#, false).unwrap()["request_preview"]
                ["url"],
            "https://booking.lib.buaa.edu.cn/v4/member/uncollectseat"
        );
        assert!(preview(r#"{"operation":"studySign","id":"B1"}"#, false).is_err());
        assert_eq!(
            preview(r#"{"operation":"studySign","space_id":"S-9"}"#, false).unwrap()["request_preview"]
                ["url"],
            "https://booking.lib.buaa.edu.cn/v4/space/studySign"
        );
        assert!(preview(r#"{"operation":"collect","id":"B1"}"#, false).is_err());
        assert!(
            preview(
                r#"{"operation":"signin","id":"B1","fields":[["id","B1"]]}"#,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn full_endpoint_preview_covers_the_recovered_allowlist() {
        assert_eq!(ENDPOINTS.len(), 51);
        let scanned = preview(
            r#"{"operation":"endpoint","endpoint":"v4_space_qr_scan","fields":[["str","B1"]]}"#,
            false,
        )
        .unwrap();
        assert_eq!(
            scanned["request_preview"]["url"],
            "https://booking.lib.buaa.edu.cn/v4/space/qr_scan"
        );
        assert_eq!(
            scanned["request_preview"]["encryption"]["cipher"],
            "AES-128-CBC"
        );
        assert_eq!(scanned["request_preview"]["sent"], false);
        assert!(
            preview(
                r#"{"operation":"endpoint","endpoint":"v4_space_qr_scan","id":"B1","fields":[["str","B1"]]}"#,
                false,
            )
            .is_err()
        );
        let plain = preview(
            r#"{"operation":"endpoint","endpoint":"v4_space_unwait","fields":[["seat_id","S-9"],["wait_id","W-1"]]}"#,
            false,
        )
        .unwrap();
        assert_eq!(plain["request_preview"]["body"]["seat_id"], "S-9");
        assert_eq!(plain["request_preview"]["body"]["wait_id"], "W-1");
        assert!(plain["request_preview"]["encryption"].is_null());
        assert!(
            preview(
                r#"{"operation":"endpoint","endpoint":"v4_member_unknown","fields":[["id","1"]]}"#,
                false,
            )
            .is_err()
        );
        assert!(
            preview(
                r#"{"operation":"endpoint","endpoint":"v4_space_qr_scan","fields":[]}"#,
                false,
            )
            .is_err()
        );
        assert!(
            preview(
                r#"{"operation":"endpoint","endpoint":"v4_space_qr_scan","fields":[["token","secret"]]}"#,
                false,
            )
            .is_err()
        );
        assert!(
            preview(
                r#"{"operation":"endpoint","endpoint":"v4_space_unwait","fields":[["id","1"],["id","2"]]}"#,
                false,
            )
            .is_err()
        );
        assert_eq!(
            ordered_object(&[("n".into(), serde_json::json!(1.0))]).unwrap(),
            r#"{"n":1}"#
        );
    }

    #[test]
    fn reservation_intent_is_admitted_into_a_caller_owned_ledger() {
        let first = reservation(
            r#"{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"}}"#,
            false,
        )
        .unwrap();
        assert_eq!(first["result"], "reservation_intent_admitted");
        assert_eq!(first["admitted"], true);
        assert_eq!(first["remote_request"], false);
        assert_eq!(first["network_requests_performed"], false);
        assert_eq!(first["remote_postcondition"], "unknown");
        assert_eq!(
            first["required_gate"],
            "live_library_token_and_seat_availability_recheck"
        );
        assert_eq!(first["request_preview"]["method"], "POST");
        assert_eq!(
            first["request_preview"]["url"],
            "https://booking.lib.buaa.edu.cn/v4/space/confirm"
        );
        let study = reservation(
            r#"{"operation":"reserve","payload":{"kind":"study","seat_id":"S-9","begdate":"2026-12-02","enddate":"2026-12-05"}}"#,
            false,
        )
        .unwrap();
        assert_eq!(
            study["request_preview"]["url"],
            "https://booking.lib.buaa.edu.cn/v4/space/studyConfirm"
        );
        assert_eq!(study["request_preview"]["sent"], false);
        assert_eq!(study["network_requests_performed"], false);
        assert_eq!(first["request_preview"]["sent"], false);
        assert_eq!(
            first["request_preview"]["encryption"]["cipher"],
            "AES-128-CBC"
        );
        assert!(first["request_preview"]["body"]["aesjson"].is_string());
        let key = first["idempotency_key"].as_str().unwrap().to_owned();
        assert_eq!(key.len(), 64);

        let online = reservation(
            r#"{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"}}"#,
            true,
        )
        .unwrap();
        assert_eq!(online["idempotency_key"], key);
        assert_eq!(online["network_requests_performed"], false);

        // A cancel names the seat and the reservation, and hashes differently.
        let cancel = reservation(
            r#"{"operation":"cancel","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"},"reservation_id":"R-7"}"#,
            false,
        )
        .unwrap();
        assert_ne!(cancel["idempotency_key"], key);
        assert_eq!(cancel["admitted"], true);

        let replay = json!({"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"},"previous_ledger":[key.clone()]});
        assert_eq!(
            reservation(&replay.to_string(), false).unwrap()["admitted"],
            false
        );
        let reconfirm = json!({"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"},"previous_ledger":[key],"reconfirm":true});
        assert_eq!(
            reservation(&reconfirm.to_string(), false).unwrap()["reconfirmed"],
            true
        );
    }

    #[test]
    fn reservation_intent_refuses_malformed_or_mistyped_input() {
        for input in [
            r#"{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"},"reservation_id":"R"}"#,
            r#"{"operation":"cancel","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"}}"#,
            r#"{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-13-02","start":"09:00","end":"11:00","seat_id":"S-9"}}"#,
            r#"{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"11:00","end":"09:00","seat_id":"S-9"}}"#,
            r#"{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9"},"previous_ledger":["zz"]}"#,
            // No credential is accepted on the intent surface.
            r#"{"operation":"reserve","payload":{"area_id":"A-1","day":"2026-12-02","start":"09:00","end":"11:00","seat_id":"S-9","session":{"token":"t"}}}"#,
            // Study intents reject slot-only fields and unvalidated cancel dates.
            r#"{"operation":"reserve","payload":{"kind":"study","begdate":"2026-12-02","enddate":"2026-12-03","seat_id":"S-9","area_id":"A-1"}}"#,
            r#"{"operation":"reserve","payload":{"kind":"study","begdate":"2026-12-02","enddate":"2026-12-03","seat_id":"S-9","day":"2026-12-02"}}"#,
            r#"{"operation":"cancel","reservation_id":"R","payload":{"kind":"study","seat_id":"S-9","begdate":"2026-12-02"}}"#,
        ] {
            let outcome = reservation(input, false);
            assert_eq!(outcome.unwrap_err().code, "invalid_input", "{input}");
        }
    }
}
