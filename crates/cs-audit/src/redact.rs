use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn secret_regexes() -> &'static [Regex] {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        vec![
            Regex::new(r"(?i)bearer\s+[A-Za-z0-9._\-=+/]{8,}").unwrap(),
            Regex::new(r"csmcp_[0-9a-f]{16,}").unwrap(),
            Regex::new(r"sk-[A-Za-z0-9_\-]{16,}").unwrap(),
            Regex::new(r"ghp_[A-Za-z0-9]{16,}").unwrap(),
            Regex::new(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}").unwrap(),
        ]
    })
}

fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    matches!(
        k.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "bearer_token"
            | "access_token"
            | "refresh_token"
            | "api_key"
            | "apikey"
            | "cookie"
            | "set-cookie"
            | "authorization"
            | "private_key"
            | "passphrase"
    )
}

/// Redact secret patterns in any string value.
pub fn redact_string(input: &str) -> String {
    let mut out = input.to_string();
    for re in secret_regexes() {
        out = re.replace_all(&out, "<REDACTED>").into_owned();
    }
    out
}

/// Recursively redact sensitive keys and secret tokens inside JSON values.
pub fn redact_json(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(redact_string(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String("<REDACTED>".to_string()));
                } else {
                    out.insert(k.clone(), redact_json(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Summarize keyboard typing text so passwords/secrets never hit disk in plain text.
pub fn summarize_typed_text(text: &str) -> Value {
    let char_count = text.chars().count();
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let sha = hex::encode(hasher.finalize());
    if char_count <= 16 {
        let redacted = redact_string(text);
        if redacted != text {
            return serde_json::json!({
                "preview": "<REDACTED>",
                "chars": char_count,
                "sha256": &sha[..16]
            });
        }
    }
    let preview: String = text.chars().take(8).collect();
    serde_json::json!({
        "preview": if char_count > 8 { format!("{preview}…") } else { preview },
        "chars": char_count,
        "sha256": &sha[..16]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_tokens_and_sensitive_keys() {
        let input = json!({
            "password": "my-super-password",
            "header": "Authorization: Bearer abcdef1234567890",
            "note": "key is sk-1234567890abcdef1234 and csmcp_0123456789abcdef012345",
            "safe": "hello world"
        });
        let clean = redact_json(&input);
        assert_eq!(clean["password"], "<REDACTED>");
        assert!(!clean["header"].as_str().unwrap().contains("abcdef1234567890"));
        assert!(!clean["note"].as_str().unwrap().contains("sk-1234567890"));
        assert!(!clean["note"].as_str().unwrap().contains("csmcp_012345"));
        assert_eq!(clean["safe"], "hello world");
    }

    #[test]
    fn typed_text_summary_truncates_and_hashes() {
        let s = summarize_typed_text("this is a very long secret sentence");
        assert_eq!(s["chars"], 35);
        assert!(s["preview"].as_str().unwrap().ends_with('…'));
        assert!(s["sha256"].as_str().unwrap().len() == 16);
    }
}
