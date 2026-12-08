//! Seminar-room availability and personal reservations. Reads are signed
//! HTTPS GETs with a caller-supplied token and no login, persistence or
//! refresh. Reserve/cancel and the other recovered write paths emit the
//! public app's signed form preview and are never transmitted.
use crate::preview::{credential_field, js_number};
use crate::{
    governor::{Governor, Outcome},
    net::{self, Error},
    smart::sign,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::NaiveDate;
use reqwest::{blocking::Client, header::HeaderValue};
use serde::{Deserialize, de::MapAccess};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const ORIGIN: &str = "https://cgyy.buaa.edu.cn";
const SERVER: &str = "/venue-zhjs-server";
const APP_KEY: &str = "8fceb735082b5a529312040b58ea780b";
const REFERER: &str = "https://cgyy.buaa.edu.cn/venue-zhjs/mobileReservation";
const BODY_LIMIT: u64 = 8 * 1024 * 1024;

fn invalid() -> Error {
    Error::new(
        "invalid_input",
        "expected a valid venue operation and strict JSON payload",
    )
}

// Derived structs also accept JSON sequences unless their caller explicitly
// requires a map. Apply the same object-only boundary to every input layer.
fn object<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct Visitor<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, access: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(access))
        }
    }
    deserializer.deserialize_map(Visitor(std::marker::PhantomData))
}

fn optional_session<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Session>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Option<Session>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("session object or null")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            object(deserializer).map(Some)
        }
    }
    deserializer.deserialize_option(Visitor)
}

fn secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

// Deliberately neither Debug nor Serialize: a session must never be output.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    #[serde(deserialize_with = "secret")]
    access_token: Zeroizing<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Venues,
    Orders,
    Day,
    Codes,
}
impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Venues => "venues",
            Self::Orders => "orders",
            Self::Day => "day",
            Self::Codes => "codes",
        }
    }
    fn path(self) -> &'static str {
        match self {
            Self::Venues => "/api/front/website/venues",
            Self::Orders => "/api/orders/mine",
            Self::Day => "/api/reservation/day/info",
            Self::Codes => "/api/codes",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunInput {
    operation: Operation,
    #[serde(default, deserialize_with = "object")]
    payload: RunPayload,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunPayload {
    #[serde(default, deserialize_with = "optional_session")]
    session: Option<Session>,
    page: Option<u32>,
    size: Option<u16>,
    venue_site_id: Option<u64>,
    date: Option<String>,
    code_key: Option<String>,
    /// Reservation-intent slot bounds. Read operations never declare these, so
    /// `validate()` refuses them there; the intent path validates them itself.
    start: Option<String>,
    end: Option<String>,
    /// Frontend slot identity. Reads never declare these.
    space_id: Option<String>,
    time_id: Option<String>,
    week_start_date: Option<String>,
}
impl RunPayload {
    fn validate(&self) -> Result<(), Error> {
        if self.size.is_some_and(|size| !(1..=1000).contains(&size))
            || self.start.as_deref().is_some_and(|time| !valid_clock(time))
            || self.end.as_deref().is_some_and(|time| !valid_clock(time))
            || matches!((&self.start, &self.end), (Some(start), Some(end)) if start >= end)
            || self.venue_site_id == Some(0)
            || self
                .space_id
                .as_deref()
                .is_some_and(|id| !valid_identity(id))
            || self
                .time_id
                .as_deref()
                .is_some_and(|id| !valid_identity(id))
            || self
                .week_start_date
                .as_deref()
                .is_some_and(|date| !valid_date(date))
            || self.date.as_ref().is_some_and(|date| {
                date.len() != 10
                    || !date.bytes().enumerate().all(|(i, byte)| {
                        if matches!(i, 4 | 7) {
                            byte == b'-'
                        } else {
                            byte.is_ascii_digit()
                        }
                    })
                    || NaiveDate::parse_from_str(date, "%Y-%m-%d").is_err()
            })
            || self.code_key.as_ref().is_some_and(|key| {
                key.is_empty() || key.chars().count() > 200 || key.chars().any(char::is_control)
            })
            || self.session.as_ref().is_some_and(|session| {
                session.access_token.is_empty()
                    || session.access_token.len() > 8192
                    || !session
                        .access_token
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic())
            })
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn parameters(&self, operation: Operation) -> Result<BTreeMap<String, Value>, Error> {
        if self.start.is_some()
            || self.end.is_some()
            || self.space_id.is_some()
            || self.time_id.is_some()
            || self.week_start_date.is_some()
        {
            // Slot bounds belong to a reservation intent, never to a read.
            return Err(invalid());
        }
        Ok(match operation {
            Operation::Venues => BTreeMap::new(),
            Operation::Orders => BTreeMap::from([
                (
                    "page".into(),
                    Value::String(self.page.unwrap_or(1).to_string()),
                ),
                (
                    "size".into(),
                    Value::String(self.size.unwrap_or(10).to_string()),
                ),
            ]),
            Operation::Day => BTreeMap::from([
                (
                    "searchDate".into(),
                    Value::String(self.date.as_ref().ok_or_else(invalid)?.clone()),
                ),
                (
                    "venueSiteId".into(),
                    Value::String(self.venue_site_id.ok_or_else(invalid)?.to_string()),
                ),
            ]),
            Operation::Codes => BTreeMap::from([(
                "codeKey".into(),
                Value::String(self.code_key.as_ref().ok_or_else(invalid)?.clone()),
            )]),
        })
    }
}

// Private response trees reject duplicate members, and wipe both discarded
// credentials and temporary strings even when deserialization fails midway.
struct PrivateValue(Value);
impl<'de> Deserialize<'de> for PrivateValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = PrivateValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON value")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PrivateValue(Value::Null))
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(PrivateValue(Value::Bool(value)))
            }
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(PrivateValue(Value::from(value)))
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(PrivateValue(Value::from(value)))
            }
            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(PrivateValue(Value::from(value)))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(PrivateValue(Value::String(value.into())))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(PrivateValue(Value::String(value)))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<Self::Value, A::Error> {
                let mut result = PrivateValue(Value::Array(Vec::new()));
                while let Some(mut value) = access.next_element::<PrivateValue>()? {
                    result
                        .0
                        .as_array_mut()
                        .unwrap()
                        .push(std::mem::take(&mut value.0));
                }
                Ok(result)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut result = PrivateValue(Value::Object(serde_json::Map::new()));
                while let Some(key) = access.next_key::<String>()? {
                    let mut key = Zeroizing::new(key);
                    let values = result.0.as_object_mut().unwrap();
                    if values.contains_key(key.as_str()) {
                        return Err(serde::de::Error::custom("duplicate JSON key"));
                    }
                    let mut value = access.next_value::<PrivateValue>()?;
                    values.insert(std::mem::take(&mut *key), std::mem::take(&mut value.0));
                }
                Ok(result)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
impl Drop for PrivateValue {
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

fn marked(bytes: &[u8]) -> bool {
    [
        "token",
        "cookie",
        "password",
        "ticket",
        "authorization",
        "session",
        "csrf",
        "secret",
        "loginname",
        "login_name",
        "credential",
        "bearer",
        "execution",
        "nonce",
        "jwt",
    ]
    .iter()
    .any(|marker| {
        bytes
            .windows(marker.len())
            .any(|part| part.eq_ignore_ascii_case(marker.as_bytes()))
    })
}

fn private_value(value: &Value, secret: Option<&str>) -> bool {
    let sensitive = |bytes: &[u8]| {
        marked(bytes) || secret.is_some_and(|secret| net::carries_secret(bytes, secret))
    };
    match value {
        Value::String(text) => sensitive(text.as_bytes()),
        Value::Array(values) => values.iter().any(|value| private_value(value, secret)),
        Value::Object(values) => values
            .iter()
            .any(|(key, value)| sensitive(key.as_bytes()) || private_value(value, secret)),
        _ => secret.is_some_and(|secret| {
            net::json_scalar_matches(value, |bytes| net::carries_secret(bytes, secret))
        }),
    }
}

fn safe_mime(content_type: Option<&str>) -> Option<&'static str> {
    let essence = content_type?.split(';').next()?.trim();
    [
        "application/json",
        "text/plain",
        "text/html",
        "application/xhtml+xml",
        "application/octet-stream",
    ]
    .into_iter()
    .find(|candidate| essence.eq_ignore_ascii_case(candidate))
}

fn fallback(
    body: &[u8],
    content_type: Option<&str>,
    reason: &'static str,
    withheld: Option<&str>,
) -> Value {
    // Unparsed escape sequences could conceal a credential. Raw evidence is
    // allowed only after the same conservative screen as the checkin reader.
    let withheld = withheld.or_else(|| {
        (marked(body)
            || body.contains(&b'\\')
            || body.windows(2).any(|part| part == b"&#")
            || url::form_urlencoded::parse(body)
                .any(|(key, value)| marked(key.as_bytes()) || marked(value.as_bytes())))
        .then_some("sensitive_response_material")
    });
    json!({"result":"fallback","fallback_reason":reason,"raw_html":withheld.is_none().then(|| STANDARD.encode(body)),
        "content_type":safe_mime(content_type),"byte_length":body.len(),"raw_withheld":withheld.is_some(),
        "raw_withheld_reason":withheld,"write_performed":false})
}

fn data_contract(operation: Operation, data: &Value) -> bool {
    let identifier =
        |value: &Value| value.is_u64() || value.as_str().is_some_and(|text| !text.is_empty());
    let rows = || data.get("content").and_then(Value::as_array);
    let slot_status = |slot: &Value| {
        slot.get("reservationStatus")
            .is_some_and(|status| status.is_string() || status.is_i64())
    };
    match operation {
        Operation::Venues => rows().is_some_and(|rows| {
            rows.iter().all(|row| {
                identifier(&row["id"])
                    && identifier(&row["campusId"])
                    && row["venueName"].is_string()
                    && row["campusName"].is_string()
                    && row["siteList"].as_array().is_some_and(|sites| {
                        sites
                            .iter()
                            .all(|site| identifier(&site["id"]) && site["siteName"].is_string())
                    })
            })
        }),
        Operation::Orders => {
            rows().is_some_and(|rows| rows.iter().all(Value::is_object))
                && data.get("totalElements").is_some_and(Value::is_u64)
        }
        Operation::Codes => rows().is_some_and(|rows| rows.iter().all(Value::is_object)),
        Operation::Day => {
            data.get("spaceTimeInfo")
                .and_then(Value::as_array)
                .is_some_and(|slots| {
                    slots.iter().all(|slot| {
                        identifier(&slot["id"])
                            && slot["beginTime"].is_string()
                            && slot["endTime"].is_string()
                    })
                })
                && data
                    .get("reservationDateSpaceInfo")
                    .and_then(Value::as_object)
                    .is_some_and(|dates| {
                        dates.values().all(|spaces| match spaces {
                            Value::Array(rooms) => rooms.iter().all(|room| {
                                room["spaceName"].is_string()
                                    && room.as_object().is_some_and(|fields| {
                                        fields
                                            .iter()
                                            .filter(|(key, _)| {
                                                !key.is_empty()
                                                    && key.bytes().all(|byte| byte.is_ascii_digit())
                                            })
                                            .all(|(_, slot)| slot_status(slot))
                                    })
                            }),
                            Value::Object(rooms) => rooms.values().all(|slots| {
                                slots
                                    .as_object()
                                    .is_some_and(|slots| slots.values().all(slot_status))
                            }),
                            _ => false,
                        })
                    })
        }
    }
}

fn parse_response(
    operation: Operation,
    status: u16,
    body: &[u8],
    content_type: Option<&str>,
    secret: &str,
    assessment: crate::html::ChallengeAssessment,
) -> Value {
    let mut document = serde_json::from_slice::<PrivateValue>(body).ok();
    let issued_token = if matches!(operation, Operation::Day) {
        document
            .as_mut()
            .and_then(|document| document.0.get_mut("data"))
            .and_then(Value::as_object_mut)
            .and_then(|data| data.remove("token"))
            .map(PrivateValue)
    } else {
        None
    };
    let value = document.as_ref().map(|document| &document.0);
    let code = value
        .and_then(|value| value.get("code"))
        .and_then(Value::as_i64);
    let message = value
        .and_then(|value| value.get("message").or_else(|| value.get("msg")))
        .and_then(Value::as_str);
    const DENIAL: &str = "没有权限访问此接口";
    if status == 401
        || code == Some(401)
        || value.is_some_and(|value| {
            ["message", "msg"].into_iter().any(|key| {
                value[key]
                    .as_str()
                    .is_some_and(|message| message.contains(DENIAL))
            })
        })
        || std::str::from_utf8(body).is_ok_and(|text| text.trim() == DENIAL)
    {
        return json!({"result":"session_expired","write_performed":false});
    }
    let issued_material = issued_token.as_ref().is_some_and(|token| match &token.0 {
        Value::Null => false,
        Value::String(token) => {
            !token.is_empty() && value.is_some_and(|value| private_value(value, Some(token)))
        }
        _ => true,
    });
    let sensitive = issued_material
        || net::carries_secret(body, secret)
        || value.is_some_and(|value| private_value(value, Some(secret)));
    if assessment == crate::html::ChallengeAssessment::Clear
        && (status != 200 || code.is_some_and(|code| code != 200))
    {
        let code = code
            .filter(|code| *code != 200)
            .unwrap_or(i64::from(status));
        let message = if sensitive {
            "upstream error message withheld"
        } else {
            message.unwrap_or("upstream HTTP failure")
        };
        let mut error = json!({"result":"upstream_error","message":message.chars().take(200).collect::<String>(),"write_performed":false});
        if !net::json_scalar_matches(&Value::from(code), |bytes| {
            net::carries_secret(bytes, secret)
                || issued_token
                    .as_ref()
                    .and_then(|token| token.0.as_str())
                    .filter(|token| !token.is_empty())
                    .is_some_and(|token| net::carries_secret(bytes, token))
        }) {
            error["code"] = Value::from(code);
        }
        return error;
    }
    let withheld = if sensitive {
        Some("sensitive_response_material")
    } else {
        match assessment {
            crate::html::ChallengeAssessment::Clear => None,
            crate::html::ChallengeAssessment::Detected => Some("challenge_detected"),
            crate::html::ChallengeAssessment::Unreviewed => Some("response_safety_unreviewed"),
        }
    };
    if withheld.is_some() {
        return fallback(body, content_type, "response_withheld", withheld);
    }
    if code != Some(200)
        || !value
            .and_then(|value| value.get("data"))
            .is_some_and(|data| data_contract(operation, data))
    {
        return fallback(
            body,
            content_type,
            "unrecognized_json_contract",
            issued_token
                .is_some()
                .then_some("sensitive_response_material"),
        );
    }
    let data = document
        .as_mut()
        .unwrap()
        .0
        .as_object_mut()
        .unwrap()
        .remove("data")
        .unwrap();
    json!({"result":"success","operation":operation.name(),"response":data,"write_performed":false})
}

fn admitted(url: &Url, body: Option<&[u8]>) -> bool {
    body.is_none()
        && url.scheme() == "https"
        && url.host_str() == Some("cgyy.buaa.edu.cn")
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && [
            Operation::Venues,
            Operation::Orders,
            Operation::Day,
            Operation::Codes,
        ]
        .iter()
        .any(|operation| url.path().strip_prefix(SERVER) == Some(operation.path()))
}

struct VenueClient {
    http: Client,
    governor: Governor,
}
impl VenueClient {
    fn open() -> Result<Self, Error> {
        Ok(Self {
            http: Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|_| Error::new("transport", "cannot initialize HTTPS client"))?,
            governor: Governor::open()
                .map_err(|_| Error::new("governor_denied", "cannot open shared governor"))?,
        })
    }

    fn request_inner(
        &self,
        operation: Operation,
        url: Url,
        session: &Session,
        parameters: &BTreeMap<String, Value>,
        body: Option<&[u8]>,
    ) -> Result<Value, Error> {
        if !admitted(&url, body) {
            return Err(Error::new(
                "unsupported",
                "venue transport permits only the four fixed HTTPS GET endpoints",
            ));
        }
        let mut token = HeaderValue::from_str(&session.access_token).map_err(|_| invalid())?;
        token.set_sensitive(true);
        let mut lease = net::acquire(&self.governor)?;
        let mut response = match lease.start_request(|| {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::new("clock", "invalid clock"))?
                .as_millis()
                .to_string();
            Ok(self
                .http
                .get(url)
                .header("app-key", APP_KEY)
                .header("timestamp", &timestamp)
                .header("sign", sign(operation.path(), parameters, &timestamp))
                .header("Referer", REFERER)
                .header("cgAuthorization", token)
                .send())
        }) {
            Ok(Ok(Ok(response))) => response,
            Ok(Err(failure)) => {
                lease.finish_without_request().map_err(|_| {
                    Error::new("governor_denied", "cannot settle local request refusal")
                })?;
                return Err(failure);
            }
            Ok(Ok(Err(_))) => {
                lease
                    .finish(Outcome::NetworkFailure)
                    .map_err(|_| Error::new("governor_denied", "cannot settle request"))?;
                return Err(Error::new(
                    "network_error",
                    "HTTPS request failed; no retry performed",
                ));
            }
            Err(_) => {
                return Err(Error::new(
                    "governor_denied",
                    "request-start admission unavailable",
                ));
            }
        };
        let status = response.status().as_u16();
        let header_challenge = response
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
                header_challenge,
            )
            .map_err(|_| Error::new("governor_denied", "cannot persist response headers"))?;
        let retry = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let content_type = Zeroizing::new(
            (response.headers().get_all("content-type").iter().count() == 1)
                .then(|| {
                    response
                        .headers()
                        .get("content-type")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned)
                })
                .flatten(),
        );
        let cookies: Vec<Zeroizing<String>> = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .map(Zeroizing::new)
            .collect();
        let mut bytes = Zeroizing::new(Vec::new());
        let read = response
            .by_ref()
            .take(BODY_LIMIT + 1)
            .read_to_end(&mut bytes);
        let network_failure = read.is_err() || bytes.len() as u64 > BODY_LIMIT;
        let assessment =
            crate::html::assess_challenge_body(&bytes, content_type.as_deref(), !network_failure);
        let challenge =
            header_challenge || assessment == crate::html::ChallengeAssessment::Detected;
        let result = if status == 401 {
            Ok(json!({"result":"session_expired","write_performed":false}))
        } else if network_failure {
            Err(Error::new(
                "body_error",
                "response incomplete or over limit",
            ))
        } else if status == 429 {
            Err(Error::new(
                "rate_limited",
                "request denied; no retry performed",
            ))
        } else if header_challenge {
            Err(Error::new(
                "challenge_requires_human",
                "upstream request requires human verification",
            ))
        } else {
            let mut value = parse_response(
                operation,
                status,
                &bytes,
                content_type.as_deref(),
                &session.access_token,
                assessment,
            );
            // Issued cookies are never adopted. Check every declaration and
            // credential-length value, including escaped JSON projections.
            for cookie in &cookies {
                if value["result"] == "session_expired" {
                    break;
                }
                let pair_value = cookie
                    .split(';')
                    .next()
                    .and_then(|pair| pair.split_once('='))
                    .map(|(_, value)| value.trim())
                    .filter(|value| value.len() >= 8);
                for secret in std::iter::once(cookie.as_str()).chain(pair_value) {
                    if net::carries_secret(&bytes, secret) || private_value(&value, Some(secret)) {
                        value = fallback(
                            &bytes,
                            content_type.as_deref(),
                            "response_withheld",
                            Some("sensitive_response_material"),
                        );
                    }
                }
            }
            if !cookies.is_empty() && value["result"] == "fallback" {
                value["raw_html"] = Value::Null;
                value["raw_withheld"] = Value::Bool(true);
                value["raw_withheld_reason"] = json!("session_cookie_issued");
            }
            Ok(value)
        };
        drop(response);
        let business_denial = result
            .as_ref()
            .is_ok_and(|value| value["result"] == "session_expired");
        lease
            .finish(Outcome::Http {
                status,
                retry_after: retry.as_deref(),
                challenge: challenge || business_denial,
                network_failure,
            })
            .map_err(|_| Error::new("governor_denied", "cannot settle request"))?;
        result
    }

    fn read(
        &self,
        operation: Operation,
        session: &Session,
        parameters: &BTreeMap<String, Value>,
    ) -> Result<Value, Error> {
        let mut url = Url::parse(ORIGIN).map_err(|_| invalid())?;
        url.set_path(&format!("{SERVER}{}", operation.path()));
        if !parameters.is_empty() {
            let mut query = url.query_pairs_mut();
            for (key, value) in parameters {
                query.append_pair(key, value.as_str().ok_or_else(invalid)?);
            }
        }
        self.request_inner(operation, url, session, parameters, None)
    }
}

// ------------------------------------------------------- reservation intents
//
// The public frontend establishes the reservation endpoint and signed form
// shape, but no authorized remote acceptance or postcondition is verified, so
// a write is never transmitted. The intent is admitted into a caller-owned
// idempotency ledger instead.

const MAX_LEDGER: usize = 1024;
const MAX_IDENTITY: usize = 200;
const INTENT_GATE: &str = "live_venue_session_token_and_slot_recheck";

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
struct IntentInput {
    operation: Intent,
    #[serde(default, deserialize_with = "object")]
    payload: RunPayload,
    #[serde(default)]
    reservation_id: Option<String>,
    #[serde(default)]
    previous_ledger: Vec<String>,
    #[serde(default)]
    reconfirm: bool,
    /// Milliseconds used only to reproduce emitAjax's timestamp. Absent means now.
    #[serde(default)]
    preview_timestamp: Option<String>,
}

/// `HH:MM` in 24-hour form, the shape the day read reports its slots in.
fn valid_clock(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 5
        && bytes[2] == b':'
        && bytes[..2].iter().all(u8::is_ascii_digit)
        && bytes[3..].iter().all(u8::is_ascii_digit)
        && value[..2].parse::<u8>().is_ok_and(|hour| hour < 24)
        && value[3..].parse::<u8>().is_ok_and(|minute| minute < 60)
}

fn valid_date(value: &str) -> bool {
    value.len() == 10
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 4 | 7) {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
        && NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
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
        "invalid venue reservation intent: operation reserve|cancel with venue_site_id, date, start, end, space_id and time_id (plus reservation_id for cancel); no credential is accepted",
    )
}

fn intent_key(input: &IntentInput, start: &str, end: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        b"venue-reservation-v2".as_slice(),
        input.operation.name().as_bytes(),
        input
            .payload
            .venue_site_id
            .unwrap_or(0)
            .to_string()
            .as_bytes(),
        input.payload.date.as_deref().unwrap_or("").as_bytes(),
        start.as_bytes(),
        end.as_bytes(),
        input.payload.space_id.as_deref().unwrap_or("").as_bytes(),
        input.payload.time_id.as_deref().unwrap_or("").as_bytes(),
        input
            .payload
            .week_start_date
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
        input.reservation_id.as_deref().unwrap_or("").as_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    format!("{:x}", hasher.finalize())
}

fn encode_uri_component(value: &str) -> String {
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

fn preview_timestamp(requested: Option<&str>) -> Result<String, Error> {
    match requested {
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().to_string())
            .map_err(|_| invalid_intent()),
        Some(value)
            if (1..=16).contains(&value.len())
                && value.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            Ok(value.to_string())
        }
        Some(_) => Err(invalid_intent()),
    }
}

/// `emitAjax` signs sorted primitive fields. GET appends `nocache` and sends
/// the fields as a query string; POST sends them as a form body. Empty strings
/// stay on the wire but are omitted from the signature.
fn signed_preview(path: &str, method: &str, fields: &[(&str, String)], timestamp: &str) -> Value {
    use sha2::{Digest, Sha256};
    let mut fields = fields.to_vec();
    if method == "GET" {
        fields.retain(|(key, _)| *key != "nocache");
        fields.push(("nocache", timestamp.to_string()));
    }
    let mut parameters = BTreeMap::new();
    let mut encoded = String::new();
    for (key, value) in &fields {
        if !encoded.is_empty() {
            encoded.push('&');
        }
        encoded.push_str(&encode_uri_component(key));
        encoded.push('=');
        encoded.push_str(&encode_uri_component(value));
        if !value.is_empty() {
            parameters.insert((*key).to_string(), Value::String(value.clone()));
        }
    }
    let signature = sign(path, &parameters, timestamp);
    let (url, body) = if method == "GET" {
        (format!("{ORIGIN}{SERVER}{path}?{encoded}"), String::new())
    } else {
        (format!("{ORIGIN}{SERVER}{path}"), encoded)
    };
    json!({
        "method": method,
        "url": url,
        "headers": {
            "app-key": APP_KEY,
            "timestamp": timestamp,
            "sign": signature,
            "cgAuthorization": "<caller-supplied-token>",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json, text/plain, */*",
        },
        "body": body,
        "body_sha256": format!("{:x}", Sha256::digest(body.as_bytes())),
        "sent": false,
    })
}

fn reservation_request_preview(request: &IntentInput, timestamp: &str) -> Result<Value, Error> {
    let fields = match request.operation {
        Intent::Reserve => {
            let space = request
                .payload
                .space_id
                .as_deref()
                .ok_or_else(invalid_intent)?;
            let time = request
                .payload
                .time_id
                .as_deref()
                .ok_or_else(invalid_intent)?;
            let order = format!(
                "[{{\"spaceId\":{},\"timeId\":{},\"venueSpaceGroupId\":null}}]",
                serde_json::to_string(space).map_err(|_| invalid_intent())?,
                serde_json::to_string(time).map_err(|_| invalid_intent())?,
            );
            let mut fields = vec![
                (
                    "venueSiteId",
                    js_number(&serde_json::Number::from(
                        request.payload.venue_site_id.unwrap_or(0),
                    )),
                ),
                (
                    "reservationDate",
                    request.payload.date.clone().unwrap_or_default(),
                ),
                ("reservationOrderJson", order),
            ];
            if let Some(week) = request.payload.week_start_date.clone() {
                fields.push(("weekStartDate", week));
            }
            // The form always sends the order token. An empty token is not signed.
            fields.push(("token", String::new()));
            fields
        }
        Intent::Cancel => vec![(
            "orderDetailIds",
            request.reservation_id.clone().unwrap_or_default(),
        )],
    };
    let path = match request.operation {
        Intent::Reserve => "/api/reservation/order/submit",
        Intent::Cancel => "/api/orders/cancel/batch_space",
    };
    Ok(signed_preview(path, "POST", &fields, timestamp))
}

/// Admit one typed seminar-room reservation intent into a caller-owned ledger.
///
/// The receipt reports the gate a live write would still need and states that
/// no request was made. `online` changes nothing: this operation never opens a
/// transport.
pub fn reservation(input: &str, online: bool) -> Result<Value, Error> {
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let request: IntentInput = object(&mut deserializer).map_err(|_| invalid_intent())?;
    deserializer.end().map_err(|_| invalid_intent())?;
    if request.payload.session.is_some()
        || request.payload.page.is_some()
        || request.payload.size.is_some()
        || request.payload.code_key.is_some()
    {
        return Err(invalid_intent());
    }
    request.payload.validate().map_err(|_| invalid_intent())?;
    // A reserve needs the slot it would take; a cancel needs the reservation
    // it would release and must not carry slot fields of its own.
    let (start, end) = match request.operation {
        Intent::Reserve => (
            request
                .payload
                .start
                .as_deref()
                .ok_or_else(invalid_intent)?,
            request.payload.end.as_deref().ok_or_else(invalid_intent)?,
        ),
        Intent::Cancel => (
            request.payload.start.as_deref().unwrap_or(""),
            request.payload.end.as_deref().unwrap_or(""),
        ),
    };
    if request.payload.venue_site_id.is_none() || request.payload.date.is_none() {
        return Err(invalid_intent());
    }
    match request.operation {
        Intent::Reserve => {
            if request.reservation_id.is_some()
                || request
                    .payload
                    .space_id
                    .as_deref()
                    .is_none_or(|id| !valid_identity(id))
                || request
                    .payload
                    .time_id
                    .as_deref()
                    .is_none_or(|id| !valid_identity(id))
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
                || request.payload.start.is_some()
                || request.payload.end.is_some()
                || request.payload.space_id.is_some()
                || request.payload.time_id.is_some()
            {
                return Err(invalid_intent());
            }
        }
    }
    if request.previous_ledger.len() > MAX_LEDGER
        || !request
            .previous_ledger
            .iter()
            .all(|key| valid_ledger_key(key))
    {
        return Err(invalid_intent());
    }
    let _ = online;
    let key = intent_key(&request, start, end);
    let timestamp = preview_timestamp(request.preview_timestamp.as_deref())?;
    let request_preview = reservation_request_preview(&request, &timestamp)?;
    let duplicate = request.previous_ledger.iter().any(|entry| entry == &key);
    let mut ledger = request.previous_ledger.clone();
    if !duplicate {
        ledger.push(key.clone());
    }
    Ok(json!({
        "schema_version": 1,
        "type": "venue_reservation_intent",
        "result": "reservation_intent_admitted",
        "operation": request.operation.name(),
        "venue_site_id": request.payload.venue_site_id,
        "date": request.payload.date,
        "start": if start.is_empty() { Value::Null } else { json!(start) },
        "end": if end.is_empty() { Value::Null } else { json!(end) },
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
        "request_preview": request_preview,
        "not_claimed": ["reservation_created", "slot_held", "payment", "remote_confirmation"],
    }))
}

const RECOVERED_ENDPOINTS: &[(&str, &str, bool)] = &[
    ("/api/right", "GET", false),
    ("/api/users", "GET", false),
    ("/api/codes/parent_ids", "GET", false),
    ("/api/codes/code_keys", "GET", false),
    ("/api/front/website/codes/code_keys", "GET", false),
    ("/api/syssets", "GET", false),
    ("/api/sys_sets/key/", "GET", true),
    ("/api/middle/nationality", "GET", false),
    ("/changeSys", "GET", false),
    ("/api/front/website/catalog_list", "GET", false),
    ("/roleLogin", "POST", false),
    ("/delFile/", "POST", true),
    ("/api/coupons/mine/valid", "GET", false),
    ("/api/venue/finances/order/detail", "GET", false),
    ("/api/venue/finances/order/pay", "POST", false),
    ("/api/venue/finances/order/cancel", "POST", false),
    ("/api/orders/code/", "GET", true),
    ("/api/orders/order_no_code", "GET", false),
    ("/api/orders/print/detail", "GET", false),
    ("/api/venue/prints", "POST", false),
    ("/api/sys/attachment/view/", "GET", true),
    ("/api/reservation/campus/venue/info", "GET", false),
    ("/api/reservation/day/info", "GET", false),
    ("/api/reservation/order/info", "POST", false),
    ("/api/orders/admin/take", "POST", false),
    ("/api/orders/", "GET", true),
    ("/api/front/website/venue_sites/", "GET", true),
    ("/api/orders/cancel/batch_space", "POST", false),
    ("/api/users/check_uid", "GET", false),
    ("/api/captcha/check", "POST", false),
    ("/api/captcha/get", "GET", false),
    ("/api/reservation/order/submit", "POST", false),
    ("/api/middle/college/leader", "GET", false),
    ("/api/orders/wait_order", "GET", false),
];

fn endpoint_method(path: &str) -> Option<&'static str> {
    if !path.starts_with('/')
        || path.contains('?')
        || path.contains('#')
        || path.chars().any(char::is_control)
    {
        return None;
    }
    for (candidate, method, dynamic) in RECOVERED_ENDPOINTS {
        if !dynamic && *candidate == path {
            return Some(method);
        }
    }
    for (candidate, method, dynamic) in RECOVERED_ENDPOINTS {
        if *dynamic && path.starts_with(candidate) && path.len() > candidate.len() {
            let suffix = &path[candidate.len()..];
            if !suffix.contains('/')
                && suffix != "."
                && suffix != ".."
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
            {
                return Some(method);
            }
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WritePreviewInput {
    path: String,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    data: serde_json::Map<String, Value>,
    #[serde(default)]
    fields: Option<Vec<(String, Value)>>,
}

/// Reconstruct one recovered `emitAjax` POST without accepting a credential or
/// opening a transport. Secret fields are rejected rather than signed.
pub fn preview(input: &str, online: bool) -> Result<Value, Error> {
    let _ = online;
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let request: WritePreviewInput = object(&mut deserializer).map_err(|_| invalid_intent())?;
    deserializer.end().map_err(|_| invalid_intent())?;
    let method = endpoint_method(&request.path).ok_or_else(|| {
        Error::new(
            "unsupported",
            "venue preview only reconstructs recovered emitAjax endpoints and never sends them",
        )
    })?;
    if request.data.len() > 32
        || request
            .fields
            .as_ref()
            .is_some_and(|fields| fields.len() > 32)
    {
        return Err(invalid_intent());
    }
    if request.fields.is_some() && !request.data.is_empty() {
        return Err(invalid_intent());
    }
    let timestamp = preview_timestamp(request.timestamp.as_deref())?;
    let mut fields = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    let input_fields = match request.fields {
        Some(fields) => fields,
        None if request.data.is_empty() => Vec::new(),
        None => return Err(invalid_intent()),
    };
    for (key, value) in input_fields {
        if credential_field(&key)
            || !names.insert(key.clone())
            || key.is_empty()
            || key.chars().any(char::is_control)
            || key.chars().count() > MAX_IDENTITY
        {
            return Err(invalid_intent());
        }
        let text = match value {
            Value::Null => continue,
            Value::String(text)
                if !text.chars().any(char::is_control) && text.chars().count() <= 2000 =>
            {
                text
            }
            Value::Number(number) => js_number(&number),
            Value::Bool(flag) => flag.to_string(),
            _ => return Err(invalid_intent()),
        };
        fields.push((key, text));
    }
    let borrowed: Vec<(&str, String)> = fields
        .iter()
        .map(|(key, value)| (key.as_str(), value.clone()))
        .collect();
    Ok(json!({
        "schema_version": 1,
        "type": "venue_signed_request_preview",
        "path": request.path,
        "method": method,
        "request_preview": signed_preview(&request.path, method, &borrowed, &timestamp),
        "remote_request": false,
        "network_requests_performed": false,
        "write_operations_performed": false,
        "remote_postcondition": "unknown",
        "evidence_basis": "public_frontend_emitajax_reconstruction",
        "not_claimed": ["remote_success", "payment", "reservation_created", "authorized_session"],
    }))
}

pub fn run(input: &str, online: bool) -> Result<Value, Error> {
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let input: RunInput = object(&mut deserializer).map_err(|_| invalid())?;
    deserializer.end().map_err(|_| invalid())?;
    input.payload.validate()?;
    if !online {
        return Ok(
            json!({"result":"unsupported","reason":"offline","operation":input.operation.name(),
            "network_performed":false,"write_performed":false}),
        );
    }
    let session = input.payload.session.as_ref().ok_or_else(invalid)?;
    let parameters = input.payload.parameters(input.operation)?;
    VenueClient::open()?.read(input.operation, session, &parameters)
}

pub fn schema() -> Value {
    json!({"module":"venue","state":"partial-live-verified",
        "input":{"type":"object","additionalProperties":false,"required":["operation"],"properties":{
            "operation":{"enum":["venues","orders","day","codes"]},
            "payload":{"type":"object","additionalProperties":false,"properties":{
                "session":{"type":["object","null"],"additionalProperties":false,"required":["access_token"],"properties":{
                    "access_token":{"type":"string","minLength":1,"maxLength":8192,"pattern":"^[!-~]+$","writeOnly":true}}},
                "page":{"type":["integer","null"],"minimum":0,"maximum":u32::MAX,"default":1},
                "size":{"type":["integer","null"],"minimum":1,"maximum":1000,"default":10},
                "venue_site_id":{"type":["integer","null"],"minimum":1,"maximum":u64::MAX},
                "date":{"type":["string","null"],"format":"date","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"},
                "code_key":{"type":["string","null"],"minLength":1,"maxLength":200,"pattern":"^[^\\u0000-\\u001f\\u007f-\\u009f]+$"},
                "start":{"type":["string","null"],"pattern":"^([01][0-9]|2[0-3]):[0-5][0-9]$","description":"Reservation-intent slot start. Read operations refuse it."},
                "end":{"type":["string","null"],"pattern":"^([01][0-9]|2[0-3]):[0-5][0-9]$","description":"Reservation-intent slot end, strictly after start. Read operations refuse it."}
            }}}},
        "reservation":{"description":"Offline reservation-intent ledger plus the public app's signed form preview. Reserve posts /api/reservation/order/submit and cancel posts /api/orders/cancel/batch_space. Nothing is transmitted.",
            "input":{"type":"object","additionalProperties":false,"required":["operation","payload"],
                "properties":{"operation":{"enum":["reserve","cancel"]},
                    "payload":{"type":"object","additionalProperties":false,"required":["venue_site_id","date"],"properties":{
                        "venue_site_id":{"type":"integer","minimum":1},"date":{"type":"string","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"},
                        "start":{"type":["string","null"]},"end":{"type":["string","null"]},
                        "space_id":{"type":["string","null"]},"time_id":{"type":["string","null"]},
                        "week_start_date":{"type":["string","null"]}}},
                    "reservation_id":{"type":["string","null"]},
                    "preview_timestamp":{"type":["string","null"],"pattern":"^[0-9]{1,16}$"},
                    "previous_ledger":{"type":"array","maxItems":1024,"items":{"type":"string","pattern":"^[0-9a-f]{64}$"}},
                    "reconfirm":{"type":"boolean"}},
                "allOf":[
                    {"if":{"properties":{"operation":{"const":"reserve"}}},"then":{
                        "properties":{"reservation_id":{"type":"null"},"payload":{
                            "required":["start","end","space_id","time_id"],
                            "properties":{"start":{"type":"string"},"end":{"type":"string"},
                                "space_id":{"type":"string"},"time_id":{"type":"string"}}}}}},
                    {"if":{"properties":{"operation":{"const":"cancel"}}},"then":{
                        "required":["reservation_id"],
                        "properties":{"reservation_id":{"type":"string","minLength":1},
                            "payload":{"properties":{"start":{"type":"null"},"end":{"type":"null"},
                                "space_id":{"type":"null"},"time_id":{"type":"null"}}}}}}
                ]},
            "output":{"type":"object","required":["type","result","operation","idempotency_key","admitted","lifecycle_ledger","required_gate","remote_request","network_requests_performed","write_operations_performed","remote_postcondition","evidence_basis","request_preview"],
                "properties":{"type":{"const":"venue_reservation_intent"},"result":{"const":"reservation_intent_admitted"},
                    "operation":{"enum":["reserve","cancel"]},"idempotency_key":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                    "admitted":{"type":"boolean"},"reconfirmed":{"type":"boolean"},
                    "lifecycle_ledger":{"type":"array","items":{"type":"string","pattern":"^[0-9a-f]{64}$"}},
                    "required_gate":{"const":"live_venue_session_token_and_slot_recheck"},
                    "remote_request":{"const":false},"network_requests_performed":{"const":false},
                    "write_operations_performed":{"const":false},"remote_postcondition":{"const":"unknown"},
                    "evidence_basis":{"const":"caller_assertion_offline_ledger_admission_only"},
                    "request_preview":{"type":"object","required":["method","url","headers","body","body_sha256","sent"],
                        "properties":{"method":{"const":"POST"},"sent":{"const":false}}}}},
            "network":"None. The preview reproduces emitAjax signing and form encoding; --online changes nothing."},
        "preview":{"description":"Signed preview for a recovered emitAjax endpoint. GET adds nocache and a query string; POST sends a form body. Secret fields are refused and nothing is transmitted.",
            "endpoints":RECOVERED_ENDPOINTS.iter().map(|(path,method,dynamic)| json!({"path":path,"method":method,"dynamic":dynamic})).collect::<Vec<_>>(),
            "network":"None."},
        "online_requires":{"all":["payload.session.access_token"],"day":["payload.venue_site_id","payload.date"],"codes":["payload.code_key"]},
        "authentication":"Existing access_token from protected stdin only; cgAuthorization header, no login, persistence, refresh or retry.",
        "network_policy":{"default":"offline","opt_in":"--online","host":"cgyy.buaa.edu.cn:443","methods":["GET"],"redirects":false,"timeout_seconds":30,"governor":"shared"},
        "output":{"type":"object","required":["result","write_performed"],"properties":{
            "result":{"enum":["success","session_expired","upstream_error","fallback","unsupported"]},
            "response":{"type":"object"},"reason":{"type":"string"},"code":{"type":"integer"},
            "message":{"type":"string","maxLength":200},"fallback_reason":{"type":"string"},
            "raw_html":{"type":["string","null"],"contentEncoding":"base64"},"write_performed":{"const":false}}}})
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "synthetic.private.session";

    fn parse(operation: Operation, status: u16, body: &[u8]) -> Value {
        let mime = Some("application/json");
        parse_response(
            operation,
            status,
            body,
            mime,
            TOKEN,
            crate::html::assess_challenge_body(body, mime, true),
        )
    }

    #[test]
    fn venue_signature_uses_browser_constants_and_empty_query() {
        let probe_key = concat!("8fceb735082b5a52", "9312040b58ea780b");
        assert!(APP_KEY == probe_key);
        assert_eq!(
            sign(Operation::Venues.path(), &BTreeMap::new(), "1700000000123"),
            "ca025887dcd32679975387bf5e0656df"
        );
    }

    #[test]
    fn venue_signature_sorts_query_and_drops_metadata() {
        let mut params = BTreeMap::from([("size".into(), json!(10)), ("page".into(), json!(1))]);
        for key in [
            "gmtCreate",
            "gmtModified",
            "creator",
            "modifier",
            "id",
            "_index",
            "_rowKey",
        ] {
            params.insert(key.into(), json!("ignored"));
        }
        assert_eq!(
            sign("api/orders/mine", &params, "1700000000123"),
            "50215f436dbc52e75d406f956bdbec47"
        );
    }

    #[test]
    fn venue_signature_uses_raw_query_values_and_api_path() {
        let params = RunPayload {
            date: Some("2026-11-20".into()),
            venue_site_id: Some(1),
            ..Default::default()
        };
        assert_eq!(
            sign(
                Operation::Day.path(),
                &params.parameters(Operation::Day).unwrap(),
                "1700000000123"
            ),
            "3cfdade37e5ffe9f7faf9c703236aa12"
        );
        let params = RunPayload {
            code_key: Some("用途 类型".into()),
            ..Default::default()
        };
        assert_eq!(
            sign(
                Operation::Codes.path(),
                &params.parameters(Operation::Codes).unwrap(),
                "1700000000123"
            ),
            "ada463e551544e3bd335dd33936d4e2f"
        );
    }

    #[test]
    fn venue_parses_campuses_and_sites() {
        let body = r#"{"code":200,"data":{"content":[{"id":1,"campusId":2,"venueName":"研讨室","campusName":"学院路","siteList":[{"id":3,"siteName":"示例场地"}]}]}}"#;
        let value = parse(Operation::Venues, 200, body.as_bytes());
        assert_eq!(value["result"], "success");
        assert_eq!(value["response"]["content"][0]["siteList"][0]["id"], 3);
    }

    #[test]
    fn venue_parses_order_rows_and_totals() {
        let value = parse(
            Operation::Orders,
            200,
            br#"{"code":200,"data":{"content":[{"id":42,"status":1}],"totalElements":23}}"#,
        );
        assert_eq!(value["result"], "success");
        assert_eq!(value["response"]["content"][0]["id"], 42);
        assert_eq!(value["response"]["totalElements"], 23);
    }

    #[test]
    fn venue_parses_empty_orders_as_a_successful_page() {
        let value = parse(
            Operation::Orders,
            200,
            br#"{"code":200,"data":{"content":[],"totalElements":0}}"#,
        );
        assert_eq!(value["result"], "success");
        assert_eq!(value["response"]["content"], json!([]));
    }

    #[test]
    fn venue_parses_day_slot_and_availability_maps() {
        let body = r#"{"code":200,"data":{"spaceTimeInfo":[{"id":4,"beginTime":"09:00","endTime":"10:00"}],"reservationDateSpaceInfo":{"2026-11-20":{"示例场地":{"4":{"reservationStatus":0,"orderId":null}}}}}}"#;
        let value = parse(Operation::Day, 200, body.as_bytes());
        assert_eq!(value["result"], "success");
        assert_eq!(value["response"]["spaceTimeInfo"][0]["beginTime"], "09:00");
        assert_eq!(
            value["response"]["reservationDateSpaceInfo"]["2026-11-20"]["示例场地"]["4"]["reservationStatus"],
            0
        );
    }

    #[test]
    fn venue_parses_day_room_rows_with_numeric_slot_keys() {
        let body = r#"{"code":200,"data":{"spaceTimeInfo":[{"id":4,"beginTime":"09:00","endTime":"10:00"}],"reservationDateSpaceInfo":{"2026-11-20":[{"id":12,"spaceName":"示例场地","4":{"reservationStatus":1,"orderId":null}},{"id":13,"spaceName":"另一间","4":{"reservationStatus":4,"orderId":null}}]}}}"#;
        let value = parse(Operation::Day, 200, body.as_bytes());
        assert_eq!(value["result"], "success");
        let rooms = &value["response"]["reservationDateSpaceInfo"]["2026-11-20"];
        assert_eq!(rooms[0]["4"]["reservationStatus"], 1);
        assert_eq!(rooms[1]["4"]["reservationStatus"], 4);
        let malformed = body.replace("\"reservationStatus\":4", "\"reservationStatus\":null");
        assert_eq!(
            parse(Operation::Day, 200, malformed.as_bytes())["fallback_reason"],
            "unrecognized_json_contract"
        );
    }

    #[test]
    fn venue_discards_day_token_and_withholds_echoes_and_raw_fallback() {
        let body = r#"{"code":200,"data":{"token":"fixture-private-value","spaceTimeInfo":[],"reservationDateSpaceInfo":{}}}"#;
        let clean = parse(Operation::Day, 200, body.as_bytes());
        assert_eq!(clean["result"], "success");
        assert!(clean["response"].get("token").is_none());
        let echo = body.replace(
            "\"spaceTimeInfo\":[]",
            "\"note\":\"fixture-private-value\",\"spaceTimeInfo\":[]",
        );
        let malformed = body.replace("\"spaceTimeInfo\":[]", "\"spaceTimeInfo\":null");
        for rejected in [echo, malformed] {
            let result = parse(Operation::Day, 200, rejected.as_bytes());
            assert_eq!(result["result"], "fallback");
            assert_eq!(result["raw_withheld"], true);
            assert!(result["raw_html"].is_null());
        }
    }

    #[test]
    fn venue_parses_code_table() {
        let value = parse(Operation::Codes, 200, br#"{"code":200,"data":{"content":[{"codeKey":"purpose_type","codeValue":"discussion"}]}}"#);
        assert_eq!(value["result"], "success");
        assert_eq!(value["response"]["content"][0]["codeValue"], "discussion");
    }

    #[test]
    fn venue_classifies_http_401_even_without_a_json_body() {
        assert_eq!(
            parse(Operation::Orders, 401, b"")["result"],
            "session_expired"
        );
    }

    #[test]
    fn venue_classifies_business_401_and_permission_text() {
        for body in [
            r#"{"code":401}"#,
            r#"{"code":403,"msg":"没有权限访问此接口"}"#,
            "没有权限访问此接口",
        ] {
            assert_eq!(
                parse(Operation::Orders, 200, body.as_bytes())["result"],
                "session_expired"
            );
        }
    }

    #[test]
    fn venue_truncates_business_error_message_at_character_boundary() {
        let body = json!({"code": 500, "message": "错".repeat(201)}).to_string();
        let value = parse(Operation::Orders, 200, body.as_bytes());
        assert_eq!(value["result"], "upstream_error");
        assert_eq!(value["code"], 500);
        assert_eq!(value["message"], "错".repeat(200));
    }

    #[test]
    fn venue_withholds_numeric_credential_echo_in_error_code() {
        let value = parse_response(
            Operation::Orders,
            200,
            br#"{"code":1234}"#,
            Some("application/json"),
            "1234",
            crate::html::ChallengeAssessment::Clear,
        );
        assert_eq!(value["result"], "upstream_error");
        assert!(value.get("code").is_none());
    }

    #[test]
    fn venue_retains_safe_fallback_bytes() {
        let body = br#"{"code":200,"data":{"content":null}}"#;
        let value = parse(Operation::Venues, 200, body);
        assert_eq!(value["fallback_reason"], "unrecognized_json_contract");
        assert_eq!(
            STANDARD
                .decode(value["raw_html"].as_str().unwrap())
                .unwrap(),
            body
        );
    }

    #[test]
    fn venue_withholds_credentials_in_errors_data_and_raw_fallback() {
        let error = json!({"code": 500, "msg": TOKEN}).to_string();
        let value = parse(Operation::Orders, 200, error.as_bytes());
        assert_eq!(value["result"], "upstream_error");
        assert_eq!(value["message"], "upstream error message withheld");
        for body in [
            r#"{"code":200,"data":{"content":[{"name":"synthetic.private.\u0073ession"}],"totalElements":1}}"#,
            r#"{"code":200,"data":{"content":[{"access_token":"other-secret"}],"totalElements":1}}"#,
            r#"{"code":200,"data":{"content":null,"format":"synthetic.private.session"}}"#,
            r#"{"code":200,"code":401,"message":"synthetic.private.\u0073ession"}"#,
        ] {
            let value = parse(Operation::Orders, 200, body.as_bytes());
            assert_eq!(value["result"], "fallback");
            assert!(value["raw_html"].is_null());
            assert_eq!(value["raw_withheld"], true);
            assert!(!value.to_string().contains(TOKEN));
        }
    }

    #[test]
    fn venue_requires_strict_object_inputs() {
        for input in [
            r#"{"operation":"venues","unknown":true}"#,
            r#"{"operation":"venues","payload":{"unknown":true}}"#,
            r#"{"operation":"venues","payload":{"session":{"access_token":"demo","unknown":true}}}"#,
            r#"{"operation":"venues","payload":{"session":{"access_token":"a","access_token":"b"}}}"#,
            r#"["venues",{}]"#,
            r#"{"operation":"venues","payload":[]}"#,
            r#"{"operation":"venues","payload":{"session":["demo"]}}"#,
            r#"{"operation":"login"}"#,
        ] {
            assert_eq!(run(input, false).unwrap_err().code, "invalid_input");
        }
    }

    #[test]
    fn venue_offline_every_operation_works_without_a_session() {
        for operation in ["venues", "orders", "day", "codes"] {
            let input = json!({"operation":operation,"payload":{}}).to_string();
            let value = run(&input, false).unwrap();
            assert_eq!(value["result"], "unsupported");
            assert_eq!(value["reason"], "offline");
            assert_eq!(value["network_performed"], false);
        }
    }

    #[test]
    fn venue_online_validation_rejects_missing_session_or_query_before_transport() {
        for input in [
            r#"{"operation":"venues"}"#,
            r#"{"operation":"day","payload":{"session":{"access_token":"demo"},"date":"2026-11-20"}}"#,
            r#"{"operation":"day","payload":{"session":{"access_token":"demo"},"venue_site_id":1}}"#,
            r#"{"operation":"codes","payload":{"session":{"access_token":"demo"}}}"#,
        ] {
            assert_eq!(run(input, true).unwrap_err().code, "invalid_input");
        }
    }

    #[test]
    fn venue_validates_page_size_site_date_key_and_header_input() {
        for payload in [
            json!({"page":-1}),
            json!({"size":0}),
            json!({"size":1001}),
            json!({"venue_site_id":0}),
            json!({"date":"2026-02-29"}),
            json!({"date":"2026-1-01"}),
            json!({"code_key":""}),
            json!({"session":{"access_token":"\r\n"}}),
        ] {
            let input = json!({"operation":"orders","payload":payload}).to_string();
            assert_eq!(run(&input, false).unwrap_err().code, "invalid_input");
        }
        assert!(
            run(
                r#"{"operation":"day","payload":{"date":"2028-02-29","venue_site_id":1}}"#,
                false
            )
            .is_ok()
        );
        let defaults = RunPayload::default().parameters(Operation::Orders).unwrap();
        assert_eq!(defaults["page"], "1");
        assert_eq!(defaults["size"], "10");
    }

    #[test]
    fn venue_transport_admits_only_reviewed_https_get_routes() {
        for operation in [
            Operation::Venues,
            Operation::Orders,
            Operation::Day,
            Operation::Codes,
        ] {
            let url = Url::parse(&format!("{ORIGIN}{SERVER}{}", operation.path())).unwrap();
            assert!(admitted(&url, None));
            assert!(!admitted(&url, Some(b"")));
        }
        for url in [
            "http://cgyy.buaa.edu.cn/venue-zhjs-server/api/codes",
            "https://cgyy.buaa.edu.cn:8443/venue-zhjs-server/api/codes",
            "https://cgyy.buaa.edu.cn.example.org/venue-zhjs-server/api/codes",
            "https://user@cgyy.buaa.edu.cn/venue-zhjs-server/api/codes",
            "https://cgyy.buaa.edu.cn/venue-zhjs-server/api/login",
            "https://cgyy.buaa.edu.cn/venue-zhjs-server/api/orders/lock/code",
        ] {
            assert!(!admitted(&Url::parse(url).unwrap(), None));
        }
    }

    #[test]
    fn reservation_intent_is_admitted_into_a_caller_owned_ledger() {
        let first = reservation(
            r#"{"operation":"reserve","preview_timestamp":"1700000000123","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34"}}"#,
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
            "live_venue_session_token_and_slot_recheck"
        );
        assert_eq!(first["request_preview"]["method"], "POST");
        assert_eq!(
            first["request_preview"]["url"],
            "https://cgyy.buaa.edu.cn/venue-zhjs-server/api/reservation/order/submit"
        );
        assert_eq!(
            first["request_preview"]["headers"]["sign"],
            "9bf4f7f2b7355dcea307c3f5f1af633c"
        );
        assert_eq!(first["request_preview"]["headers"]["app-key"], APP_KEY);
        assert_eq!(first["request_preview"]["sent"], false);
        assert_eq!(
            first["request_preview"]["body"],
            "venueSiteId=7&reservationDate=2026-12-02&reservationOrderJson=%5B%7B%22spaceId%22%3A%2212%22%2C%22timeId%22%3A%2234%22%2C%22venueSpaceGroupId%22%3Anull%7D%5D&token="
        );
        let key = first["idempotency_key"].as_str().unwrap().to_owned();
        assert_eq!(key.len(), 64);

        // --online must not turn the intent into a request.
        let online = reservation(
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34"}}"#,
            true,
        )
        .unwrap();
        assert_eq!(online["idempotency_key"], key);
        assert_eq!(online["network_requests_performed"], false);

        // The same slot with a different date is a different identity.
        let other = reservation(
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-03","start":"09:00","end":"10:30","space_id":"12","time_id":"34"}}"#,
            false,
        )
        .unwrap();
        assert_ne!(other["idempotency_key"], key);
        let other_week = reservation(
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34","week_start_date":"2026-11-30"}}"#,
            false,
        )
        .unwrap();
        assert_ne!(other_week["idempotency_key"], key);

        // A duplicate is refused unless reconfirmed.
        let replay = json!({"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34"},"previous_ledger":[key.clone()]});
        assert_eq!(
            reservation(&replay.to_string(), false).unwrap()["admitted"],
            false
        );
        let reconfirm = json!({"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34"},"previous_ledger":[key],"reconfirm":true});
        assert_eq!(
            reservation(&reconfirm.to_string(), false).unwrap()["reconfirmed"],
            true
        );

        let cancel = reservation(
            r#"{"operation":"cancel","preview_timestamp":"1700000000123","reservation_id":"r1","payload":{"venue_site_id":7,"date":"2026-12-02"}}"#,
            false,
        )
        .unwrap();
        assert_eq!(
            cancel["request_preview"]["headers"]["sign"],
            "55da8e0ac0d0f18a2b575398eeb1de81"
        );
        assert_eq!(cancel["request_preview"]["body"], "orderDetailIds=r1");
        assert_eq!(cancel["request_preview"]["sent"], false);
        let null_cancel = reservation(
            r#"{"operation":"cancel","reservation_id":"r1","payload":{"venue_site_id":7,"date":"2026-12-02","start":null,"end":null,"space_id":null,"time_id":null}}"#,
            false,
        )
        .unwrap();
        assert_eq!(null_cancel["idempotency_key"], cancel["idempotency_key"]);
    }

    #[test]
    fn venue_preview_signs_recovered_writes_and_refuses_secrets() {
        let pay = preview(
            r#"{"path":"/api/venue/finances/order/pay","timestamp":"1700000000123","fields":[["isApp",0],["payType",1],["venueTradeNo","T1"]]}"#,
            false,
        )
        .unwrap();
        assert_eq!(pay["request_preview"]["sent"], false);
        assert_eq!(pay["network_requests_performed"], false);
        assert_eq!(
            pay["request_preview"]["headers"]["sign"],
            sign(
                "/api/venue/finances/order/pay",
                &BTreeMap::from([
                    ("isApp".into(), json!(0)),
                    ("payType".into(), json!(1)),
                    ("venueTradeNo".into(), json!("T1")),
                ]),
                "1700000000123",
            )
        );
        assert!(
            preview(
                r#"{"path":"/api/venue/finances/order/pay","fields":[["paySecret","secret"]]}"#,
                false,
            )
            .is_err()
        );
        assert!(preview(r#"{"path":"/api/login","data":{}}"#, false).is_err());
        let get = preview(
            r#"{"path":"/api/orders/wait_order","timestamp":"1700000000123","fields":[]}"#,
            false,
        )
        .unwrap();
        assert_eq!(get["request_preview"]["method"], "GET");
        assert_eq!(
            get["request_preview"]["url"],
            "https://cgyy.buaa.edu.cn/venue-zhjs-server/api/orders/wait_order?nocache=1700000000123"
        );
        assert_eq!(
            get["request_preview"]["headers"]["sign"],
            "b13190f91edc96cb2439020c2aec9221"
        );
        assert_eq!(get["request_preview"]["body"], "");
        let dynamic = preview(
            r#"{"path":"/api/orders/code/42","timestamp":"1700000000123"}"#,
            false,
        )
        .unwrap();
        assert_eq!(
            dynamic["request_preview"]["headers"]["sign"],
            "03343a388c74c2bd05bb59a0ee751405"
        );
        let delete = preview(
            r#"{"path":"/delFile/9","timestamp":"1700000000123"}"#,
            false,
        )
        .unwrap();
        assert_eq!(delete["request_preview"]["method"], "POST");
        assert_eq!(
            delete["request_preview"]["headers"]["sign"],
            "b49517f1bcdf69242f1a61cf2912809b"
        );
        assert!(
            preview(
                r#"{"path":"/api/venue/finances/order/pay","fields":[["Password","secret"]]}"#,
                false,
            )
            .is_err()
        );
        assert!(
            preview(
                r#"{"path":"/api/venue/prints","fields":[["sourceId","1"],["sourceId","2"]]}"#,
                false,
            )
            .is_err()
        );
        assert!(
            preview(
                r#"{"path":"/api/orders/../../sys/login","fields":[]}"#,
                false,
            )
            .is_err()
        );
        for path in [
            "/api/orders/code/../x",
            "/api/sys_sets/key/..",
            "/api/orders/code/%2e%2e",
            "/api/orders/code/a/b",
            "/delFile/a%2Fb",
        ] {
            assert!(
                preview(&format!(r#"{{"path":"{path}","fields":[]}}"#), false).is_err(),
                "{path}"
            );
        }
        assert!(
            preview(
                r#"{"path":"/api/sys_sets/key/front.website.name","fields":[]}"#,
                false,
            )
            .is_ok()
        );
        assert!(
            preview(
                r#"{"path":"/api/venue/prints","data":{"sourceId":"1"}}"#,
                false,
            )
            .is_err()
        );
        assert!(
            preview(
                r#"{"path":"/api/venue/finances/order/pay","fields":[["Access_Token","secret"]]}"#,
                false,
            )
            .is_err()
        );
        let encoded = preview(
            r#"{"path":"/api/venue/prints","timestamp":"1700000000123","fields":[["a&b","1"]]}"#,
            false,
        )
        .unwrap();
        assert_eq!(encoded["request_preview"]["body"], "a%26b=1");
        let numeric = preview(
            r#"{"path":"/api/venue/prints","timestamp":"1700000000123","fields":[["sourceId",1.0]]}"#,
            false,
        )
        .unwrap();
        assert_eq!(numeric["request_preview"]["body"], "sourceId=1");
    }

    #[test]
    fn reservation_intent_refuses_malformed_or_mistyped_input() {
        for input in [
            // A reserve must not name a reservation; a cancel must name one.
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30"},"reservation_id":"r1"}"#,
            r#"{"operation":"cancel","payload":{"venue_site_id":7,"date":"2026-12-02"}}"#,
            // Slot order and clock shape.
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"10:30","end":"09:00"}}"#,
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"9:00","end":"10:30"}}"#,
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"24:00","end":"25:00"}}"#,
            // Missing required identity and a bad ledger key.
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"start":"09:00","end":"10:30"}}"#,
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30"},"previous_ledger":["short"]}"#,
            // A read operation must never accept slot bounds.
            r#"{"operation":"day","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00"}}"#,
            // Reservation intents never accept read-only or credential fields.
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34","session":{"access_token":"secret"}}}"#,
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34","page":1}}"#,
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34","size":10}}"#,
            r#"{"operation":"reserve","payload":{"venue_site_id":7,"date":"2026-12-02","start":"09:00","end":"10:30","space_id":"12","time_id":"34","code_key":"secret"}}"#,
        ] {
            let outcome = reservation(input, false);
            assert_eq!(outcome.unwrap_err().code, "invalid_input", "{input}");
        }
    }
}
