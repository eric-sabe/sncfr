//! Pure GFM -> sanitized HTML fragment converter (KB-CONV-5..7, KB-CONV-11).

use crate::kb::convert::sanitize::{EditorProfile, SanitizedBody, sanitize_html};
use crate::kb::fsio::validate_asset_rel_path;
use crate::kb::model::{
    DEFAULT_MAX_BODY_BYTES, Finding, FindingOrigin, FindingSeverity, MAX_TREE_DEPTH,
};
use comrak::{Options, markdown_to_html as comrak_render};
use std::collections::{BTreeMap, BTreeSet};

/// Options for [`markdown_to_html`].
#[derive(Debug, Clone)]
pub struct MdToHtmlOptions {
    /// Map from local asset path (`assets/<name>`) to target URL
    /// (`/sys_attachment.do?sys_id=<32hex>` or `sncfr-pending-attachment:<n>`).
    pub attachment_local_to_url: BTreeMap<String, String>,
    /// Local asset file names currently present under `assets/` (for offline convert/validate).
    pub existing_assets: BTreeSet<String>,
    /// Editor profile allowlist.
    pub profile: EditorProfile,
    /// Maximum allowed Markdown input size in bytes.
    pub max_body_bytes: usize,
}

impl Default for MdToHtmlOptions {
    fn default() -> Self {
        Self {
            attachment_local_to_url: BTreeMap::new(),
            existing_assets: BTreeSet::new(),
            profile: EditorProfile::default(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Converts GitHub-Flavored Markdown to a sanitized HTML fragment [`SanitizedBody`].
pub fn markdown_to_html(markdown: &str, opts: &MdToHtmlOptions) -> SanitizedBody {
    if markdown.len() > opts.max_body_bytes {
        return SanitizedBody::error_only(vec![Finding {
            id: "KB_INPUT_TOO_LARGE".to_string(),
            severity: FindingSeverity::Error,
            origin: FindingOrigin::Local,
            message: format!(
                "Markdown body ({} bytes) exceeds max_body_bytes ({})",
                markdown.len(),
                opts.max_body_bytes
            ),
        }]);
    }

    if exceeds_markdown_nesting_limit(markdown, MAX_TREE_DEPTH) {
        return SanitizedBody::error_only(vec![Finding {
            id: "KB_INPUT_TOO_LARGE".to_string(),
            severity: FindingSeverity::Error,
            origin: FindingOrigin::Local,
            message: format!("Markdown nesting depth exceeded limit ({MAX_TREE_DEPTH})"),
        }]);
    }

    let mut local_findings = Vec::new();
    let rewritten_md = resolve_asset_references(markdown, opts, &mut local_findings);

    let mut comrak_opts = Options::default();
    comrak_opts.extension.strikethrough = true;
    comrak_opts.extension.table = true;
    comrak_opts.extension.autolink = true;
    comrak_opts.extension.tasklist = true;
    comrak_opts.render.unsafe_ = true; // Pass raw HTML through so our sanitizer inspects and reports it.

    let raw_html = comrak_render(&rewritten_md, &comrak_opts);
    sanitize_html(&raw_html, &opts.profile).with_extra_findings(local_findings)
}

/// Rejects pathological blockquote/list nesting before handing to comrak (CT-KB-17, CT-KB-100).
fn exceeds_markdown_nesting_limit(md: &str, limit: usize) -> bool {
    for line in md.lines() {
        let mut quote_depth = 0usize;
        for b in line.bytes() {
            if b == b'>' {
                quote_depth += 1;
                if quote_depth > limit {
                    return true;
                }
            } else if !b.is_ascii_whitespace() {
                break;
            }
        }
    }
    false
}

/// Scans Markdown image/link destinations starting with `assets/` and resolves them via
/// `opts.attachment_local_to_url` (or records a `local` error finding if missing or unsafe).
fn resolve_asset_references(
    md: &str,
    opts: &MdToHtmlOptions,
    findings: &mut Vec<Finding>,
) -> String {
    let mut out = String::with_capacity(md.len());
    let mut rest = md;
    let mut idx = 0usize;

    while let Some(pos) = rest.find("](assets/") {
        out.push_str(&rest[..pos + 2]); // include `](`
        let after = &rest[pos + 2..];
        let end = after
            .find([')', ' ', '\t', '\n', '"'])
            .unwrap_or(after.len());
        let target = &after[..end];
        idx += 1;

        match validate_asset_rel_path(target) {
            Err(e) => {
                findings.push(Finding {
                    id: format!("unsafe-asset:ref.{idx}"),
                    severity: FindingSeverity::Error,
                    origin: FindingOrigin::Local,
                    message: format!("unsafe asset path `{target}`: {e}"),
                });
                out.push_str(target);
            }
            Ok(name) => {
                if let Some(url) = opts.attachment_local_to_url.get(target) {
                    out.push_str(url);
                } else if opts.existing_assets.contains(&name) {
                    out.push_str(target);
                } else {
                    findings.push(Finding {
                        id: format!("missing-asset:{name}"),
                        severity: FindingSeverity::Error,
                        origin: FindingOrigin::Local,
                        message: format!(
                            "referenced asset `{target}` is not in the manifest or under assets/"
                        ),
                    });
                    out.push_str(target);
                }
            }
        }

        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_asset_produces_local_error() {
        let md = "![diagram](assets/x.png)\n";
        let body = markdown_to_html(md, &MdToHtmlOptions::default());
        assert!(body.has_errors());
        assert!(body.findings().iter().any(|f| {
            f.origin == FindingOrigin::Local
                && f.severity == FindingSeverity::Error
                && f.message.contains("assets/x.png")
        }));
    }

    #[test]
    fn mapped_asset_rewrites_to_attachment_url() {
        let mut opts = MdToHtmlOptions::default();
        opts.attachment_local_to_url.insert(
            "assets/net.png".into(),
            "/sys_attachment.do?sys_id=1a2b0000000000000000000000000001".into(),
        );
        let body = markdown_to_html("![net](assets/net.png)\n", &opts);
        assert!(!body.has_errors());
        assert!(
            body.html()
                .contains("/sys_attachment.do?sys_id=1a2b0000000000000000000000000001")
        );
    }
}
