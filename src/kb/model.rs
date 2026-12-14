//! Local representation schemas for `sncfr kb` (KB-LOC-1..10, KB-CONV-11).
//!
//! No ServiceNow client types appear in this module so conversion and local
//! storage compile and test independently of HTTP transport.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum allowed size of `metadata.yaml` or `.snkb-state.json` (1 MiB, KB-CONV-11).
pub const MAX_METADATA_BYTES: usize = 1024 * 1024;
/// Maximum allowed size of `.snkb-state.json` (1 MiB, KB-CONV-11).
pub const MAX_STATE_BYTES: usize = 1024 * 1024;
/// Default maximum allowed size of an article body or `article.md` (5 MiB, KB-CONV-11).
pub const DEFAULT_MAX_BODY_BYTES: usize = 5 * 1024 * 1024;
/// Default maximum allowed size of a single attachment (50 MiB, OQ-KB-7).
pub const DEFAULT_MAX_ATTACHMENT_BYTES: u64 = 50 * 1024 * 1024;
/// Maximum tree depth when walking HTML or Markdown ASTs (KB-CONV-11).
pub const MAX_TREE_DEPTH: usize = 256;
/// Current `.snkb-state.json` schema version.
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Header comment written at the top of every `metadata.yaml` (KB-LOC-2).
pub const METADATA_HEADER_COMMENT: &str = "# Editable: title, fields, management. The servicenow block is identity; if you edit it, kb push refuses.\n";

/// Compute lowercase hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Management mode for a local article directory (KB-MODE-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ManagementMode {
    #[default]
    Imported,
    Managed,
    GitManaged,
}

impl ManagementMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imported => "imported",
            Self::Managed => "managed",
            Self::GitManaged => "git-managed",
        }
    }
}

/// Read restriction classification recorded on `kb pull` (KB-EXP-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadRestricted {
    True,
    False,
    #[default]
    Unknown,
}

impl ReadRestricted {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Unknown => "unknown",
        }
    }
}

impl Serialize for ReadRestricted {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::True => serializer.serialize_bool(true),
            Self::False => serializer.serialize_bool(false),
            Self::Unknown => serializer.serialize_str("unknown"),
        }
    }
}

impl<'de> Deserialize<'de> for ReadRestricted {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ReadRestricted;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "true, false, or \"unknown\"")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v {
                    ReadRestricted::True
                } else {
                    ReadRestricted::False
                })
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v {
                    "true" => Ok(ReadRestricted::True),
                    "false" => Ok(ReadRestricted::False),
                    "unknown" => Ok(ReadRestricted::Unknown),
                    other => Err(E::custom(format!("invalid read_restricted value: {other}"))),
                }
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// ServiceNow identity block in `metadata.yaml` (KB-LOC-2, KB-LOC-8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceNowIdentity {
    pub number: String,
    pub sys_id: String,
    pub class: String,
    pub article_type: String,
    pub knowledge_base: String,
    pub knowledge_base_sys_id: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub category_sys_id: Option<String>,
    pub version: String,
    pub workflow_state: String,
}

/// Local-only management block in `metadata.yaml` (KB-LOC-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Management {
    #[serde(default)]
    pub mode: ManagementMode,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub last_verified: Option<String>,
    #[serde(default = "default_review_cycle_days")]
    pub review_cycle_days: u32,
    #[serde(default = "default_verification_status")]
    pub verification_status: String,
}

fn default_review_cycle_days() -> u32 {
    90
}

fn default_verification_status() -> String {
    "unverified".to_string()
}

impl Default for Management {
    fn default() -> Self {
        Self {
            mode: ManagementMode::Imported,
            owner: None,
            last_verified: None,
            review_cycle_days: default_review_cycle_days(),
            verification_status: default_verification_status(),
        }
    }
}

/// Schema for `metadata.yaml` (KB-LOC-2).
///
/// Unknown top-level keys are preserved in `extra` across rewrites.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    pub servicenow: ServiceNowIdentity,
    pub title: String,
    #[serde(default)]
    pub fields: BTreeMap<String, serde_yaml::Value>,
    #[serde(default)]
    pub read_restricted: ReadRestricted,
    #[serde(default)]
    pub management: Management,
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, serde_yaml::Value>,
}

/// Errors returned when parsing bounded KB metadata or state files.
#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("input exceeds maximum allowed size ({actual} bytes > {limit} bytes)")]
    InputTooLarge { actual: usize, limit: usize },
    #[error("YAML anchors, aliases, and custom tags are not allowed in KB metadata: {detail}")]
    YamlUnsafeConstruct { detail: String },
    #[error("invalid YAML in metadata.yaml: {0}")]
    YamlParse(String),
    #[error("invalid JSON in .snkb-state.json: {0}")]
    JsonParse(String),
    #[error("unsupported .snkb-state.json schema version {0} (supported: {STATE_SCHEMA_VERSION})")]
    UnsupportedStateSchema(u32),
}

/// Reject YAML anchors (`&name`), aliases (`*name`), merge keys (`<<:`), and custom tags (`!tag`)
/// before invoking `serde_yaml`, preventing billion-laughs / alias-bomb attacks (KB-CONV-11, CT-KB-17).
pub fn check_safe_yaml(input: &str) -> Result<(), ModelError> {
    if input.len() > MAX_METADATA_BYTES {
        return Err(ModelError::InputTooLarge {
            actual: input.len(),
            limit: MAX_METADATA_BYTES,
        });
    }
    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Check for YAML merge key `<<:`
        if trimmed.starts_with("<<:") || trimmed.starts_with("<< ") {
            return Err(ModelError::YamlUnsafeConstruct {
                detail: format!("line {}: merge key `<<`", idx + 1),
            });
        }
        // Inspect tokens outside single/double-quoted strings and comments.
        let bytes = line.as_bytes();
        let mut i = 0;
        let mut in_single = false;
        let mut in_double = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_single {
                if b == b'\'' {
                    in_single = false;
                }
                i += 1;
                continue;
            }
            if in_double {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' => {
                    if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                        break;
                    }
                }
                b'&' | b'*' | b'!' => {
                    let prev_delim = i == 0
                        || matches!(
                            bytes[i - 1],
                            b' ' | b'\t' | b':' | b'-' | b'[' | b',' | b'{'
                        );
                    let next_ident = bytes.get(i + 1).is_some_and(|n| {
                        !n.is_ascii_whitespace() && !matches!(n, b',' | b']' | b'}')
                    });
                    if prev_delim && next_ident {
                        let kind = match b {
                            b'&' => "anchor `&`",
                            b'*' => "alias `*`",
                            _ => "tag `!`",
                        };
                        return Err(ModelError::YamlUnsafeConstruct {
                            detail: format!("line {}: YAML {kind}", idx + 1),
                        });
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    Ok(())
}

impl Metadata {
    /// Parse `metadata.yaml` with size and YAML safety checks (KB-CONV-11).
    pub fn from_yaml_str(raw: &str) -> Result<Self, ModelError> {
        check_safe_yaml(raw)?;
        serde_yaml::from_str(raw).map_err(|e| ModelError::YamlParse(e.to_string()))
    }

    /// Serialize `metadata.yaml` deterministically with header comment, LF endings,
    /// and a single trailing newline (KB-LOC-2, KB-LOC-4).
    pub fn to_yaml_string(&self) -> Result<String, ModelError> {
        let body = serde_yaml::to_string(self).map_err(|e| ModelError::YamlParse(e.to_string()))?;
        let body = body.strip_prefix("---\n").unwrap_or(&body);
        let normalized = body.replace("\r\n", "\n");
        let mut out = String::with_capacity(METADATA_HEADER_COMMENT.len() + normalized.len() + 1);
        out.push_str(METADATA_HEADER_COMMENT);
        out.push_str(normalized.trim_end_matches('\n'));
        out.push('\n');
        Ok(out)
    }

    /// Deterministic SHA-256 of the non-`management` portion of `metadata.yaml` (KB-LOC-3, KB-LOC-7).
    pub fn non_management_hash(&self) -> String {
        #[derive(Serialize)]
        struct NonManagement<'a> {
            servicenow: &'a ServiceNowIdentity,
            title: &'a str,
            fields: &'a BTreeMap<String, serde_yaml::Value>,
            read_restricted: ReadRestricted,
            extra: &'a BTreeMap<String, serde_yaml::Value>,
        }
        let view = NonManagement {
            servicenow: &self.servicenow,
            title: &self.title,
            fields: &self.fields,
            read_restricted: self.read_restricted,
            extra: &self.extra,
        };
        let canonical = serde_json::to_vec(&view).unwrap_or_default();
        sha256_hex(&canonical)
    }
}

/// Finding severity (KB-VAL-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSeverity {
    Error,
    Warning,
    Info,
}

impl FindingSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

/// Origin of a fidelity finding (KB-VAL-1, KB-VAL-3, KB-VAL-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingOrigin {
    Roundtrip,
    Local,
    Sanitizer,
}

impl FindingOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Roundtrip => "roundtrip",
            Self::Local => "local",
            Self::Sanitizer => "sanitizer",
        }
    }
}

/// One reported conversion, sanitizer, or fidelity problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: FindingSeverity,
    pub origin: FindingOrigin,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// Condensed finding stored inside `.snkb-state.json` (omits message prose so state holds no article text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateFinding {
    pub id: String,
    pub severity: FindingSeverity,
    pub origin: FindingOrigin,
}

impl From<&Finding> for StateFinding {
    fn from(f: &Finding) -> Self {
        Self {
            id: f.id.clone(),
            severity: f.severity,
            origin: f.origin,
        }
    }
}

/// Reason an attachment was not downloaded (KB-ATT-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingReason {
    Acl,
    NotFound,
    TooLarge,
    NotDownloaded,
}

/// One attachment row in the `.snkb-state.json` manifest (KB-ATT-3, KB-LOC-9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentEntry {
    pub sys_id: String,
    pub local: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_name: Option<String>,
    pub content_type: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub referenced: bool,
    #[serde(default)]
    pub missing: Option<MissingReason>,
}

/// Remote record baseline stored in `.snkb-state.json` (KB-LOC-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteState {
    pub class: String,
    pub number: String,
    pub sys_id: String,
    pub knowledge_base_sys_id: String,
    pub version: String,
    pub workflow_state: String,
    pub sys_mod_count: u64,
    pub sys_updated_on: String,
    pub body_sha256_raw: String,
    pub body_sha256_canonical: String,
    pub metadata_sha256: String,
}

/// Local hashes captured at sync time (KB-LOC-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalHashes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub article_sha256: Option<String>,
    pub metadata_sha256: String,
}

/// Recorded when a `kb push --write` PATCH could not be confirmed (KB-PUSH-9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingPush {
    pub draft_sys_id: String,
    pub sent_canonical_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returned_canonical_sha256: Option<String>,
}

/// Unsupported body kind recorded in `.snkb-state.json` (KB-EXP-7, KB-EXP-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnsupportedBody {
    Wiki,
    Markdown,
}

/// Schema for `.snkb-state.json` (KB-LOC-3, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncState {
    pub schema: u32,
    pub converter: u32,
    pub remote: RemoteState,
    pub local: LocalHashes,
    #[serde(default)]
    pub findings: Vec<StateFinding>,
    #[serde(default)]
    pub attachments: Vec<AttachmentEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments_unreadable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_body: Option<UnsupportedBody>,
    #[serde(default)]
    pub pending_push: Option<PendingPush>,
}

impl SyncState {
    /// Parse `.snkb-state.json` with size bound and schema version check.
    pub fn from_json_str(raw: &str) -> Result<Self, ModelError> {
        if raw.len() > MAX_STATE_BYTES {
            return Err(ModelError::InputTooLarge {
                actual: raw.len(),
                limit: MAX_STATE_BYTES,
            });
        }
        let state: Self =
            serde_json::from_str(raw).map_err(|e| ModelError::JsonParse(e.to_string()))?;
        if state.schema != STATE_SCHEMA_VERSION {
            return Err(ModelError::UnsupportedStateSchema(state.schema));
        }
        Ok(state)
    }

    /// Serialize deterministically with pretty JSON, LF endings, and a single trailing newline.
    pub fn to_json_string(&self) -> Result<String, ModelError> {
        let mut s =
            serde_json::to_string_pretty(self).map_err(|e| ModelError::JsonParse(e.to_string()))?;
        s.push('\n');
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_rejects_alias_bomb_and_tags() {
        let bomb = "a: &a [\"lol\", \"lol\"]\nb: [*a, *a]\n";
        let err = Metadata::from_yaml_str(bomb).expect_err("must reject anchors/aliases");
        assert!(matches!(err, ModelError::YamlUnsafeConstruct { .. }));

        let tagged = "title: !custom foo\n";
        let err = Metadata::from_yaml_str(tagged).expect_err("must reject tags");
        assert!(matches!(err, ModelError::YamlUnsafeConstruct { .. }));
    }

    #[test]
    fn metadata_preserves_unknown_keys_and_excludes_management_from_hash() {
        let mut meta = Metadata {
            servicenow: ServiceNowIdentity {
                number: "KB0001234".into(),
                sys_id: "9f1c00000000000000000000000000e2".into(),
                class: "kb_knowledge".into(),
                article_type: "html".into(),
                knowledge_base: "IT Self-Service".into(),
                knowledge_base_sys_id: "0a1b0000000000000000000000000001".into(),
                category: Some("Network".into()),
                category_sys_id: Some("0a1b0000000000000000000000000002".into()),
                version: "2.0".into(),
                workflow_state: "published".into(),
            },
            title: "Configure VPN".into(),
            fields: BTreeMap::new(),
            read_restricted: ReadRestricted::False,
            management: Management::default(),
            extra: BTreeMap::from([(
                "team_note".to_string(),
                serde_yaml::Value::String("keep me".into()),
            )]),
        };
        let h1 = meta.non_management_hash();
        meta.management.mode = ManagementMode::Managed;
        meta.management.owner = Some("alice".into());
        let h2 = meta.non_management_hash();
        assert_eq!(h1, h2);

        let yaml = meta.to_yaml_string().expect("serialize");
        assert!(yaml.starts_with(METADATA_HEADER_COMMENT));
        let roundtrip = Metadata::from_yaml_str(&yaml).expect("parse");
        assert_eq!(
            roundtrip.extra.get("team_note"),
            meta.extra.get("team_note")
        );
    }

    #[test]
    fn sync_state_denies_unknown_fields() {
        let raw = r#"{
            "schema": 1,
            "converter": 1,
            "remote": {
                "class": "kb_knowledge",
                "number": "KB0001234",
                "sys_id": "9f1c00000000000000000000000000e2",
                "knowledge_base_sys_id": "0a1b0000000000000000000000000001",
                "version": "2.0",
                "workflow_state": "published",
                "sys_mod_count": 1,
                "sys_updated_on": "2026-11-30 17:04:11",
                "body_sha256_raw": "aa",
                "body_sha256_canonical": "bb",
                "metadata_sha256": "cc"
            },
            "local": { "article_sha256": "dd", "metadata_sha256": "cc" },
            "extra_bad": true
        }"#;
        assert!(SyncState::from_json_str(raw).is_err());
    }
}
