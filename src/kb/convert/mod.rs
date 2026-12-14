//! Offline HTML <-> GFM conversion pipeline for `sncfr kb` (KB-CONV-1..12).
//!
//! Pure functions with zero network or filesystem dependencies.

pub mod html_to_md;
pub mod md_to_html;
pub mod sanitize;

use crate::kb::model::{DEFAULT_MAX_BODY_BYTES, Finding};
use std::collections::BTreeMap;

/// Current converter version recorded in `.snkb-state.json` (KB-CONV-9).
/// Bump whenever canonical Markdown output changes.
pub const CONVERTER_VERSION: u32 = 1;

/// Output of an HTML -> Markdown or Markdown -> HTML conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversion {
    pub output: String,
    pub findings: Vec<Finding>,
}

/// Options for [`html_to_md::html_to_markdown`].
#[derive(Debug, Clone)]
pub struct HtmlToMdOptions {
    /// Map from lowercase 32-hex attachment `sys_id` to local path (e.g. `assets/diagram.png`).
    pub attachment_map: BTreeMap<String, String>,
    /// Maximum allowed input size in bytes (KB-CONV-11).
    pub max_body_bytes: usize,
}

impl Default for HtmlToMdOptions {
    fn default() -> Self {
        Self {
            attachment_map: BTreeMap::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Extracts a lowercase 32-hex attachment `sys_id` from any of the three recognized
/// ServiceNow attachment URL forms (§Attachment URL forms):
/// - `/sys_attachment.do?sys_id=<32 hex>` (extra query params ignored)
/// - `/<32 hex>.iix`
/// - `/api/now/attachment/<32 hex>/file`
///
/// Recognized case-insensitively, with or without an instance origin.
pub fn extract_attachment_sys_id(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    // Strip scheme + authority if present.
    let path_and_query = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => return None,
        }
    } else {
        trimmed
    };

    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q.split('#').next().unwrap_or(q))),
        None => (
            path_and_query.split('#').next().unwrap_or(path_and_query),
            None,
        ),
    };
    let path_lower = path.to_ascii_lowercase();
    let path_norm = path_lower.trim_start_matches('/');

    // Form 1: sys_attachment.do?sys_id=<32hex>
    if path_norm == "sys_attachment.do"
        && let Some(q) = query
    {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k.eq_ignore_ascii_case("sys_id")
                && is_hex32(v)
            {
                return Some(v.to_ascii_lowercase());
            }
        }
    }

    // Form 2: <32hex>.iix
    if let Some(stem) = path_norm.strip_suffix(".iix")
        && is_hex32(stem)
    {
        return Some(stem.to_string());
    }

    // Form 3: api/now/attachment/<32hex>/file
    if let Some(rest) = path_norm.strip_prefix("api/now/attachment/")
        && let Some(id) = rest.strip_suffix("/file")
        && is_hex32(id)
    {
        return Some(id.to_string());
    }

    None
}

pub(crate) fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub use html_to_md::html_to_markdown;
pub use md_to_html::{MdToHtmlOptions, markdown_to_html};
pub use sanitize::{EditorProfile, SanitizedBody, sanitize_html};
