//! Shared admission and serialization rules for offline frontend previews.

use serde_json::{Number, Value};

/// Credential-shaped member names are never accepted by a preview, regardless
/// of case, underscores or hyphens. The preview uses placeholders for headers.
pub(crate) fn credential_field(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        normalized.as_str(),
        "token"
            | "password"
            | "passwd"
            | "pwd"
            | "cookie"
            | "auth"
            | "authorization"
            | "authentication"
            | "proxyauthorization"
            | "cgauthorization"
            | "xapikey"
            | "jwt"
            | "bearer"
            | "ticket"
            | "assertion"
            | "signature"
            | "session"
            | "csrf"
            | "captcha"
            | "otp"
            | "onetimecode"
            | "passphrase"
            | "setcookie"
            | "ssotoken"
            | "jsessionid"
            | "execution"
            | "cas"
            | "xsrftoken"
            | "sessionkey"
            | "phpsessid"
            | "castgc"
            | "accesstoken"
            | "refreshtoken"
            | "sessiontoken"
            | "sessionid"
            | "paysecret"
            | "cardno"
            | "cardnumber"
            | "apikey"
            | "csrftoken"
            | "clientsecret"
            | "idtoken"
            | "privatekey"
            | "secretkey"
            | "accesskey"
            | "accesskeyid"
            | "secretaccesskey"
            | "secret"
            | "code"
            | "verificationcode"
            | "smscode"
            | "credential"
            | "credentials"
    )
}

/// Format a finite number the way JavaScript `JSON.stringify` does.
pub(crate) fn js_number(value: &Number) -> String {
    let Some(number) = value.as_f64() else {
        return value.to_string();
    };
    if !number.is_finite() {
        return value.to_string();
    }
    if number == 0.0 {
        return "0".into();
    }
    let shortest = serde_json::Number::from_f64(number)
        .map(|number| number.to_string())
        .unwrap_or_else(|| number.to_string());
    let (negative, unsigned) = match shortest.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, shortest.as_str()),
    };
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let dot = mantissa.find('.').unwrap_or(mantissa.len());
    let mut digits: String = mantissa.chars().filter(|ch| *ch != '.').collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let decimal_pos = dot as i32 + exponent;
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if decimal_pos > -6 && decimal_pos <= 21 {
        if decimal_pos <= 0 {
            out.push_str("0.");
            out.push_str(&"0".repeat((-decimal_pos) as usize));
            out.push_str(&digits);
        } else if decimal_pos as usize >= digits.len() {
            out.push_str(&digits);
            out.push_str(&"0".repeat(decimal_pos as usize - digits.len()));
        } else {
            let split = decimal_pos as usize;
            out.push_str(&digits[..split]);
            out.push('.');
            out.push_str(&digits[split..]);
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let exponent = decimal_pos - 1;
        if exponent >= 0 {
            out.push('+');
        }
        out.push_str(&exponent.to_string());
    }
    out
}

/// Compact JSON for a scalar, using JavaScript number spelling.
pub(crate) fn scalar_json(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("null".into()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(js_number(number)),
        Value::String(text) => serde_json::to_string(text).ok(),
        Value::Array(_) | Value::Object(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{credential_field, js_number};
    use serde_json::json;

    #[test]
    fn matches_javascript_json_number_spelling() {
        for (value, expected) in [
            (json!(1.0), "1"),
            (json!(-0.0), "0"),
            (json!(1e-7), "1e-7"),
            (json!(1e-6), "0.000001"),
            (json!(1e20), "100000000000000000000"),
            (json!(1e21), "1e+21"),
            (json!(1.234_567_890_123_456_7), "1.2345678901234567"),
            (json!(u64::MAX), "18446744073709552000"),
        ] {
            assert_eq!(js_number(value.as_number().unwrap()), expected, "{value}");
        }
    }

    #[test]
    fn rejects_case_and_separator_aliases() {
        for name in [
            "cardNumber",
            "card_number",
            "sessionId",
            "api-key",
            "csrfToken",
            "client_secret",
            "idToken",
            "privateKey",
            "secretKey",
            "accessKeyId",
            "secretAccessKey",
            "auth",
            "authentication",
            "proxy-authorization",
            "x-api-key",
            "jwt",
            "bearer",
            "ticket",
            "assertion",
            "signature",
            "session",
            "csrf",
            "captcha",
            "otp",
            "oneTimeCode",
            "passphrase",
            "setCookie",
            "ssoToken",
            "JSESSIONID",
            "execution",
            "cas",
            "XSRF-TOKEN",
            "sessionKey",
            "PHPSESSID",
            "CASTGC",
        ] {
            assert!(credential_field(name), "{name}");
        }
        assert!(!credential_field("course_code"));
    }
}
