use jsonschema::JSONSchema;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Deserialize)]
pub struct ScopedTokenClaims {
    pub adapter_id: String,
    pub consumer_id: String,
    pub dataset: String,
    pub exp: u64,
    pub purpose: String,
}

/// Standard RFC 2104 HMAC-SHA256 using sha2::Sha256 (zero extra crate dependencies).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn extract_derived_adapter_id(path: &str) -> Option<&str> {
    let clean = path.split('?').next().unwrap_or(path);
    let suffix = clean.strip_prefix("/api/v1/derived/")?;
    if suffix.len() < 2 || suffix.len() > 48 {
        return None;
    }
    let bytes = suffix.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return None;
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        Some(suffix)
    } else {
        None
    }
}

pub fn verify_scoped_token(
    secret: &str,
    token: &str,
    expected_adapter_id: &str,
) -> Result<ScopedTokenClaims, ValidationError> {
    if secret.is_empty() {
        return Err(ValidationError::Forbidden(
            "scoped token verification secret is not configured".to_string(),
        ));
    }
    let mut parts = token.trim().split('.');
    let payload_hex = parts.next().unwrap_or("");
    let sig_hex = parts.next().unwrap_or("");
    if payload_hex.is_empty() || sig_hex.is_empty() || parts.next().is_some() {
        return Err(ValidationError::Forbidden(
            "malformed x-ggateway-access-token".to_string(),
        ));
    }

    let payload_bytes = hex::decode(payload_hex)
        .map_err(|_| ValidationError::Forbidden("invalid token payload encoding".to_string()))?;
    let sig_bytes = hex::decode(sig_hex)
        .map_err(|_| ValidationError::Forbidden("invalid token signature encoding".to_string()))?;

    let expected_sig = hmac_sha256(secret.as_bytes(), &payload_bytes);
    if !constant_time_eq(&expected_sig, &sig_bytes) {
        return Err(ValidationError::Forbidden(
            "invalid x-ggateway-access-token signature".to_string(),
        ));
    }

    let claims: ScopedTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ValidationError::Forbidden("invalid token claims JSON".to_string()))?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if claims.exp < now {
        return Err(ValidationError::Forbidden(
            "x-ggateway-access-token has expired".to_string(),
        ));
    }
    if claims.adapter_id != expected_adapter_id {
        return Err(ValidationError::Forbidden(format!(
            "token scoped to adapter '{}' cannot access '{}'",
            claims.adapter_id, expected_adapter_id
        )));
    }
    Ok(claims)
}

#[derive(Debug, Deserialize)]
pub struct PolicyFile {
    pub version: String,
    pub max_body_bytes: usize,
    pub allowed_paths: Vec<String>,
    pub denied_request_fields: Vec<String>,
    pub request_schema: Value,
    pub pii_redaction: PiiRedactionConfig,
}

#[derive(Debug, Deserialize)]
pub struct PiiRedactionConfig {
    pub replacement: String,
    pub sensitive_keys: Vec<String>,
    pub patterns: Vec<PatternRule>,
}

#[derive(Debug, Deserialize)]
pub struct PatternRule {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ValidationError {
    Forbidden(String),
    Unprocessable(String),
    PayloadTooLarge(String),
}

pub struct PolicyEngine {
    pub version: String,
    pub bundle_hash: String,
    pub max_body_bytes: usize,
    allowed_paths: HashSet<String>,
    denied_request_fields: HashSet<String>,
    compiled_schema: JSONSchema,
    redaction_replacement: String,
    sensitive_keys: HashSet<String>,
    compiled_patterns: Vec<(String, Regex)>,
}

/// Produce canonical JSON matching Python's `json.dumps(data, sort_keys=True, separators=(",", ":"))`
/// so policy hashes are byte-for-byte identical across Rust, Go, and CLI scripts.
fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = Map::new();
            for k in keys {
                sorted.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

pub fn compute_canonical_hash(raw_json: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let parsed: Value = serde_json::from_str(raw_json)?;
    let canonical = canonicalize_json(&parsed);
    let serialized = serde_json::to_vec(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(serialized);
    Ok(hex::encode(hasher.finalize()))
}

impl PolicyEngine {
    pub fn from_file(path: &Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let raw = fs::read_to_string(path)?;
        Self::from_str(&raw)
    }

    pub fn from_str(raw: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let bundle_hash = compute_canonical_hash(raw)?;
        let policy: PolicyFile = serde_json::from_str(raw)?;
        let compiled_schema = JSONSchema::compile(&policy.request_schema)
            .map_err(|e| format!("failed to compile request_schema: {e}"))?;

        let mut compiled_patterns = Vec::with_capacity(policy.pii_redaction.patterns.len());
        for p in &policy.pii_redaction.patterns {
            let rx = Regex::new(&p.regex)?;
            compiled_patterns.push((p.name.clone(), rx));
        }

        Ok(Self {
            version: policy.version,
            bundle_hash,
            max_body_bytes: policy.max_body_bytes,
            allowed_paths: policy.allowed_paths.into_iter().collect(),
            denied_request_fields: policy
                .denied_request_fields
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            compiled_schema,
            redaction_replacement: policy.pii_redaction.replacement,
            sensitive_keys: policy
                .pii_redaction
                .sensitive_keys
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            compiled_patterns,
        })
    }

    pub fn check_path(&self, path: &str) -> Result<(), ValidationError> {
        let clean_path = path.split('?').next().unwrap_or(path);
        if self.allowed_paths.contains(clean_path) || extract_derived_adapter_id(clean_path).is_some() {
            Ok(())
        } else {
            Err(ValidationError::Forbidden(format!(
                "path '{clean_path}' is not allow-listed by policy"
            )))
        }
    }

    pub fn validate_request_body(&self, body: &[u8]) -> Result<(), ValidationError> {
        if body.len() > self.max_body_bytes {
            return Err(ValidationError::PayloadTooLarge(format!(
                "body size {} exceeds max_body_bytes {}",
                body.len(),
                self.max_body_bytes
            )));
        }

        let value: Value = serde_json::from_slice(body)
            .map_err(|e| ValidationError::Unprocessable(format!("malformed JSON payload: {e}")))?;

        if let Some(denied) = self.find_denied_field(&value) {
            return Err(ValidationError::Forbidden(format!(
                "disallowed request field '{denied}' blocked by policy"
            )));
        }

        if let Err(errors) = self.compiled_schema.validate(&value) {
            let messages: Vec<String> = errors.map(|e| e.to_string()).collect();
            return Err(ValidationError::Unprocessable(format!(
                "schema validation failed: {}",
                messages.join("; ")
            )));
        }

        Ok(())
    }

    fn find_denied_field(&self, value: &Value) -> Option<String> {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    if self.denied_request_fields.contains(&k.to_ascii_lowercase()) {
                        return Some(k.clone());
                    }
                    if let Some(found) = self.find_denied_field(v) {
                        return Some(found);
                    }
                }
                None
            }
            Value::Array(items) => {
                for item in items {
                    if let Some(found) = self.find_denied_field(item) {
                        return Some(found);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Recursively scrub sensitive keys and inline regex patterns from a JSON response body.
    /// Returns `(mutated_bytes, redaction_count)`.
    pub fn redact_response_body(&self, body: &[u8]) -> (Vec<u8>, usize) {
        if let Ok(mut parsed) = serde_json::from_slice::<Value>(body) {
            let count = self.redact_value(&mut parsed);
            if count > 0 {
                if let Ok(serialized) = serde_json::to_vec(&parsed) {
                    return (serialized, count);
                }
            }
            return (body.to_vec(), 0);
        }

        // Fallback for non-JSON text payloads: apply regex redaction directly.
        let text = String::from_utf8_lossy(body);
        let (scrubbed, count) = self.redact_text(&text);
        if count > 0 {
            (scrubbed.into_bytes(), count)
        } else {
            (body.to_vec(), 0)
        }
    }

    fn redact_value(&self, value: &mut Value) -> usize {
        match value {
            Value::Object(map) => {
                let mut count = 0;
                for (k, v) in map.iter_mut() {
                    if self.sensitive_keys.contains(&k.to_ascii_lowercase()) {
                        *v = Value::String(self.redaction_replacement.clone());
                        count += 1;
                    } else {
                        count += self.redact_value(v);
                    }
                }
                count
            }
            Value::Array(arr) => arr.iter_mut().map(|v| self.redact_value(v)).sum(),
            Value::String(s) => {
                let (scrubbed, count) = self.redact_text(s);
                if count > 0 {
                    *s = scrubbed;
                }
                count
            }
            _ => 0,
        }
    }

    fn redact_text(&self, input: &str) -> (String, usize) {
        let mut current = input.to_string();
        let mut count = 0;
        for (_, rx) in &self.compiled_patterns {
            let matches = rx.find_iter(&current).count();
            if matches > 0 {
                count += matches;
                current = rx
                    .replace_all(&current, self.redaction_replacement.as_str())
                    .into_owned();
            }
        }
        (current, count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_POLICY: &str = r#"{
      "version": "1.0.0",
      "max_body_bytes": 65536,
      "allowed_paths": ["/api/v1/query", "/api/v1/records", "/healthz"],
      "denied_request_fields": ["raw_pii", "bypass_audit", "override_policy"],
      "request_schema": {
        "type": "object",
        "required": ["consumer_id", "dataset", "purpose"],
        "additionalProperties": false,
        "properties": {
          "consumer_id": { "type": "string", "minLength": 2 },
          "dataset": { "type": "string", "enum": ["customer_summary", "order_metrics", "inventory_levels"] },
          "purpose": { "type": "string", "enum": ["analytics", "compliance_audit", "operations"] },
          "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
        }
      },
      "pii_redaction": {
        "replacement": "[REDACTED]",
        "sensitive_keys": ["ssn", "email", "phone", "credit_card", "account_number", "dob"],
        "patterns": [
          { "name": "us_ssn", "regex": "\\b\\d{3}-\\d{2}-\\d{4}\\b" },
          { "name": "email", "regex": "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b" }
        ]
      }
    }"#;

    #[test]
    fn valid_request_passes() {
        let engine = PolicyEngine::from_str(SAMPLE_POLICY).unwrap();
        let body = br#"{"consumer_id":"enclave-b","dataset":"customer_summary","purpose":"analytics","limit":2}"#;
        assert_eq!(engine.check_path("/api/v1/query"), Ok(()));
        assert_eq!(engine.validate_request_body(body), Ok(()));
    }

    #[test]
    fn disallowed_field_returns_forbidden() {
        let engine = PolicyEngine::from_str(SAMPLE_POLICY).unwrap();
        let body = br#"{"consumer_id":"enclave-b","dataset":"customer_summary","purpose":"analytics","raw_pii":true}"#;
        assert!(matches!(
            engine.validate_request_body(body),
            Err(ValidationError::Forbidden(_))
        ));
    }

    #[test]
    fn invalid_schema_returns_unprocessable() {
        let engine = PolicyEngine::from_str(SAMPLE_POLICY).unwrap();
        let body = br#"{"consumer_id":"enclave-b","dataset":"invalid_set"}"#;
        assert!(matches!(
            engine.validate_request_body(body),
            Err(ValidationError::Unprocessable(_))
        ));
    }

    #[test]
    fn disallowed_path_returns_forbidden() {
        let engine = PolicyEngine::from_str(SAMPLE_POLICY).unwrap();
        assert!(matches!(
            engine.check_path("/admin/secrets"),
            Err(ValidationError::Forbidden(_))
        ));
    }

    #[test]
    fn pii_redaction_scrubs_keys_and_patterns() {
        let engine = PolicyEngine::from_str(SAMPLE_POLICY).unwrap();
        let raw = br#"{"record_id":"r1","ssn":"123-45-6789","email":"a@b.com","notes":"Call user@corp.io about 987-65-4321"}"#;
        let (scrubbed, count) = engine.redact_response_body(raw);
        let text = String::from_utf8(scrubbed).unwrap();
        assert!(count >= 4);
        assert!(!text.contains("123-45-6789"));
        assert!(!text.contains("987-65-4321"));
        assert!(!text.contains("a@b.com"));
        assert!(!text.contains("user@corp.io"));
        assert!(text.contains("[REDACTED]"));
        assert!(text.contains("r1"));
    }

    #[test]
    fn scoped_token_verification_enforces_sig_scope_and_expiry() {
        let secret = "unit-test-secret";
        let future_exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let payload = format!(
            r#"{{"adapter_id":"regional_order_totals","consumer_id":"enclave-b","dataset":"customer_summary","exp":{future_exp},"purpose":"analytics"}}"#
        );
        let sig = hex::encode(hmac_sha256(secret.as_bytes(), payload.as_bytes()));
        let token = format!("{}.{}", hex::encode(payload.as_bytes()), sig);

        let claims = verify_scoped_token(secret, &token, "regional_order_totals").unwrap();
        assert_eq!(claims.consumer_id, "enclave-b");

        assert!(matches!(
            verify_scoped_token(secret, &token, "other_metric"),
            Err(ValidationError::Forbidden(_))
        ));
        assert!(matches!(
            verify_scoped_token("wrong-secret", &token, "regional_order_totals"),
            Err(ValidationError::Forbidden(_))
        ));

        let expired_payload = r#"{"adapter_id":"regional_order_totals","consumer_id":"enclave-b","dataset":"customer_summary","exp":1,"purpose":"analytics"}"#;
        let exp_sig = hex::encode(hmac_sha256(secret.as_bytes(), expired_payload.as_bytes()));
        let exp_token = format!("{}.{}", hex::encode(expired_payload.as_bytes()), exp_sig);
        assert!(matches!(
            verify_scoped_token(secret, &exp_token, "regional_order_totals"),
            Err(ValidationError::Forbidden(_))
        ));
    }
}
