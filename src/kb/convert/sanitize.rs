//! Editor-profile HTML allowlist sanitizer and crate-private [`SanitizedBody`] type
//! (KB-CONV-6, NA-KB-8, NA-KB-21, CT-KB-12, CT-KB-91, CT-KB-102).

use crate::kb::convert::extract_attachment_sys_id;
use crate::kb::model::{Finding, FindingOrigin, FindingSeverity, sha256_hex};
use ammonia::Builder;
use ego_tree::NodeRef;
use scraper::{Html, Node};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Default elements allowed by the ServiceNow KB editor profile (§Editor profile).
pub const DEFAULT_ALLOWED_ELEMENTS: &[&str] = &[
    "p",
    "br",
    "hr",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "strong",
    "b",
    "em",
    "i",
    "u",
    "s",
    "sub",
    "sup",
    "code",
    "pre",
    "blockquote",
    "ul",
    "ol",
    "li",
    "table",
    "thead",
    "tbody",
    "tfoot",
    "tr",
    "th",
    "td",
    "caption",
    "a",
    "img",
    "span",
    "div",
];

/// Default per-tag allowed attributes (§Editor profile).
pub fn default_allowed_attributes() -> BTreeMap<String, BTreeSet<String>> {
    let mut map = BTreeMap::new();
    let pairs: &[(&str, &[&str])] = &[
        ("a", &["href", "title", "target", "rel"]),
        ("img", &["src", "alt", "title", "width", "height"]),
        ("th", &["colspan", "rowspan", "scope"]),
        ("td", &["colspan", "rowspan", "scope"]),
        ("ol", &["start"]),
        ("pre", &["class"]),
        ("code", &["class"]),
        ("span", &["class"]),
        // ADR-0006 F-14: `div[id]` is further restricted in `attribute_filter` and
        // `inspect_for_findings` to `kbblock_*` Knowledge Block references only.
        ("div", &["class", "id"]),
    ];
    for (tag, attrs) in pairs {
        map.insert(
            (*tag).to_string(),
            attrs.iter().map(|a| (*a).to_string()).collect(),
        );
    }
    map
}

/// Configured editor profile allowlist (KB-PACK-3: layers can only narrow, never widen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorProfile {
    pub elements: BTreeSet<String>,
    pub attributes: BTreeMap<String, BTreeSet<String>>,
    pub allow_data_images: bool,
}

impl Default for EditorProfile {
    fn default() -> Self {
        Self {
            elements: DEFAULT_ALLOWED_ELEMENTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            attributes: default_allowed_attributes(),
            allow_data_images: false,
        }
    }
}

impl EditorProfile {
    /// Narrow the profile by removing elements and/or attributes (`tag[attr]` or global `attr`).
    /// Never adds anything outside the existing allowlist (KB-PACK-3).
    pub fn narrow(&self, remove_elements: &[String], remove_attributes: &[String]) -> Self {
        let mut elements = self.elements.clone();
        for el in remove_elements {
            elements.remove(&el.to_ascii_lowercase());
        }
        let mut attributes = self.attributes.clone();
        attributes.retain(|tag, _| elements.contains(tag));
        for spec in remove_attributes {
            let s = spec.trim().to_ascii_lowercase();
            if let Some((tag, rest)) = s.split_once('[')
                && let Some(attr) = rest.strip_suffix(']')
            {
                if let Some(set) = attributes.get_mut(tag.trim()) {
                    set.remove(attr.trim());
                }
            } else {
                for set in attributes.values_mut() {
                    set.remove(&s);
                }
            }
        }
        Self {
            elements,
            attributes,
            allow_data_images: self.allow_data_images,
        }
    }

    /// Intersects two editor profiles (narrow-only merge, KB-PACK-3).
    pub fn intersect(&self, other: &Self) -> Self {
        let elements: BTreeSet<String> = self
            .elements
            .intersection(&other.elements)
            .cloned()
            .collect();
        let mut attributes = BTreeMap::new();
        for tag in &elements {
            if let (Some(a), Some(b)) = (self.attributes.get(tag), other.attributes.get(tag)) {
                let inter: BTreeSet<String> = a.intersection(b).cloned().collect();
                if !inter.is_empty() {
                    attributes.insert(tag.clone(), inter);
                }
            }
        }
        Self {
            elements,
            attributes,
            allow_data_images: self.allow_data_images && other.allow_data_images,
        }
    }
}

/// Sanitized HTML body guaranteed to have passed [`sanitize_html`] (NA-KB-21, CT-KB-91).
///
/// Private fields prevent construction outside this module.
///
/// ```compile_fail
/// use sncfr::kb::convert::sanitize::SanitizedBody;
/// let _ = SanitizedBody {
///     html: "<script>alert(1)</script>".to_string(),
///     canonical_sha256: String::new(),
///     findings: vec![],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedBody {
    html: String,
    canonical_sha256: String,
    findings: Vec<Finding>,
}

impl SanitizedBody {
    pub fn html(&self) -> &str {
        &self.html
    }

    pub fn canonical_sha256(&self) -> &str {
        &self.canonical_sha256
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == FindingSeverity::Error)
    }

    /// Appends additional findings (for example `local` findings from `md_to_html`) while
    /// preserving the sanitized HTML invariant.
    pub(crate) fn with_extra_findings(mut self, mut extra: Vec<Finding>) -> Self {
        extra.extend(self.findings);
        self.findings = extra;
        self
    }

    /// Creates an empty error-carrying `SanitizedBody` when input exceeds size/depth bounds.
    pub(crate) fn error_only(findings: Vec<Finding>) -> Self {
        Self {
            html: String::new(),
            canonical_sha256: sha256_hex(b""),
            findings,
        }
    }
}

/// Sanitizes an HTML fragment against `profile`, emitting structured `sanitizer`-origin findings
/// and returning a [`SanitizedBody`] that satisfies NA-KB-8.
pub fn sanitize_html(raw_html: &str, profile: &EditorProfile) -> SanitizedBody {
    let mut findings = Vec::new();
    let fragment = Html::parse_fragment(raw_html);
    inspect_for_findings(*fragment.root_element(), profile, &[], &mut findings);

    // Build ammonia allowlist strictly from `EditorProfile`.
    let mut builder = Builder::empty();
    let tags: HashSet<&str> = profile.elements.iter().map(String::as_str).collect();
    builder.tags(tags);
    builder.clean_content_tags(HashSet::from([
        "script", "style", "iframe", "object", "embed", "noscript",
    ]));

    let mut tag_attrs: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (tag, attrs) in &profile.attributes {
        if profile.elements.contains(tag) {
            let mut set: HashSet<&str> = attrs.iter().map(String::as_str).collect();
            // `rel` on `a` is controlled by `link_rel` below; ammonia requires `rel` not to be
            // in `tag_attributes` when `link_rel` is set.
            if tag == "a" {
                set.remove("rel");
            }
            tag_attrs.insert(tag.as_str(), set);
        }
    }
    builder.tag_attributes(tag_attrs);
    // ADR-0006 F-19: ServiceNow appends `nofollow` to `a[target]` on save; emitting the
    // exact same `rel` keeps sent and stored HTML aligned.
    builder.link_rel(Some("noopener noreferrer nofollow"));

    // Allowed URL schemes.
    let mut schemes = HashSet::from(["https", "http", "mailto"]);
    if profile.allow_data_images {
        schemes.insert("data");
    }
    builder.url_schemes(schemes);
    builder.url_relative(ammonia::UrlRelative::PassThrough);

    // Strip disallowed `data:` URLs (anything other than `data:image/{png,jpeg,gif,webp}` on img),
    // restrict `div[id]` strictly to `kbblock_*` Knowledge Block identifiers (ADR-0006 F-14),
    // and ensure `a[target]` always gets `rel="noopener noreferrer"` (via link_rel above).
    let allow_data = profile.allow_data_images;
    builder.attribute_filter(move |element, attribute, value| {
        if element == "div" && attribute == "id" && !value.starts_with("kbblock_") {
            return None;
        }
        if (attribute == "href" || attribute == "src")
            && is_disallowed_scheme(value, element, allow_data)
        {
            return None;
        }
        Some(value.into())
    });

    let sanitized = builder.clean(raw_html).to_string();
    let canonical_sha256 = crate::kb::canonical::canonical_hash(&sanitized);

    SanitizedBody {
        html: sanitized,
        canonical_sha256,
        findings,
    }
}

fn is_disallowed_scheme(value: &str, element: &str, allow_data_images: bool) -> bool {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_control())
        .collect();
    let lower = compact.to_ascii_lowercase();
    if lower.starts_with("javascript:") || lower.starts_with("vbscript:") {
        return true;
    }
    if lower.starts_with("data:") {
        if element == "img" && allow_data_images {
            let ok = lower.starts_with("data:image/png;")
                || lower.starts_with("data:image/jpeg;")
                || lower.starts_with("data:image/gif;")
                || lower.starts_with("data:image/webp;");
            return !ok;
        }
        return true;
    }
    false
}

fn inspect_for_findings(
    parent: NodeRef<'_, Node>,
    profile: &EditorProfile,
    path: &[String],
    findings: &mut Vec<Finding>,
) {
    let mut tag_counts: HashMap<String, usize> = HashMap::new();
    for child in parent.children() {
        let Some(el) = child.value().as_element() else {
            continue;
        };
        let tag = el.name().to_ascii_lowercase();
        let idx = tag_counts.entry(tag.clone()).or_insert(0);
        *idx += 1;
        let mut child_path = path.to_vec();
        child_path.push(format!("{tag}.{idx}"));
        let path_str = child_path.join("/");

        if matches!(tag.as_str(), "html" | "head" | "body") {
            inspect_for_findings(child, profile, path, findings);
            continue;
        }

        if !profile.elements.contains(&tag) {
            let has_text_or_media = node_has_text_or_media(child);
            findings.push(Finding {
                id: format!("sanitized:{path_str}"),
                severity: if has_text_or_media {
                    FindingSeverity::Error
                } else {
                    FindingSeverity::Warning
                },
                origin: FindingOrigin::Sanitizer,
                message: format!(
                    "<{tag}> is not allowed by the editor profile and will be removed"
                ),
            });
            // Still inspect children unless clean_content_tags will discard them completely.
            if !matches!(
                tag.as_str(),
                "script" | "style" | "iframe" | "object" | "embed" | "noscript"
            ) {
                inspect_for_findings(child, profile, &child_path, findings);
            }
            continue;
        }

        let allowed_attrs = profile.attributes.get(&tag);
        for (attr_name, attr_val) in el.attrs() {
            let lower = attr_name.to_ascii_lowercase();
            let is_allowed = allowed_attrs.is_some_and(|set| set.contains(&lower))
                && !(tag == "div" && lower == "id" && !attr_val.starts_with("kbblock_"));
            if !is_allowed {
                let severity = if matches!(lower.as_str(), "href" | "src") {
                    FindingSeverity::Error
                } else {
                    FindingSeverity::Warning
                };
                findings.push(Finding {
                    id: format!("sanitized:{path_str}@{lower}"),
                    severity,
                    origin: FindingOrigin::Sanitizer,
                    message: format!(
                        "attribute `{lower}` on <{tag}> is not allowed by the editor profile"
                    ),
                });
                continue;
            }

            if lower == "href" || lower == "src" {
                if is_disallowed_scheme(attr_val, &tag, profile.allow_data_images) {
                    findings.push(Finding {
                        id: format!("sanitized:{path_str}@{lower}"),
                        severity: FindingSeverity::Error,
                        origin: FindingOrigin::Sanitizer,
                        message: format!(
                            "disallowed URL scheme in <{tag} {lower}> removed by sanitizer"
                        ),
                    });
                } else if tag == "img" && lower == "src" {
                    if !is_expected_img_src(attr_val, profile.allow_data_images) {
                        findings.push(Finding {
                            id: format!("external-image:{path_str}"),
                            severity: FindingSeverity::Warning,
                            origin: FindingOrigin::Sanitizer,
                            message: format!(
                                "image src `{}` is not an attachment or local asset",
                                crate::untrusted::clean(attr_val)
                            ),
                        });
                    }
                } else if tag == "a"
                    && lower == "href"
                    && attr_val.trim().to_ascii_lowercase().starts_with("http:")
                {
                    findings.push(Finding {
                        id: format!("http-link:{path_str}"),
                        severity: FindingSeverity::Warning,
                        origin: FindingOrigin::Sanitizer,
                        message: "insecure `http:` link present".to_string(),
                    });
                }
            }
        }

        inspect_for_findings(child, profile, &child_path, findings);
    }
}

fn is_expected_img_src(src: &str, allow_data_images: bool) -> bool {
    let trimmed = src.trim();
    if trimmed.starts_with("assets/") || trimmed.starts_with("sncfr-pending-attachment:") {
        return true;
    }
    if extract_attachment_sys_id(trimmed).is_some() {
        return true;
    }
    if allow_data_images {
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("data:image/png;")
            || lower.starts_with("data:image/jpeg;")
            || lower.starts_with("data:image/gif;")
            || lower.starts_with("data:image/webp;")
        {
            return true;
        }
    }
    false
}

fn node_has_text_or_media(node: NodeRef<'_, Node>) -> bool {
    for desc in node.descendants() {
        match desc.value() {
            Node::Text(t) if !t.text.trim().is_empty() => return true,
            Node::Element(el)
                if matches!(
                    el.name().to_ascii_lowercase().as_str(),
                    "img" | "iframe" | "object" | "embed" | "video" | "audio" | "svg"
                ) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CT-KB-12: Property-style test across hostile HTML payloads — output never violates NA-KB-8.
    #[test]
    fn ct_kb_12_sanitizer_never_violates_na_kb_8() {
        let payloads = [
            "<script>alert(1)</script><p>ok</p>",
            "<img src=\"javascript:alert(1)\" onerror=\"alert(2)\">",
            "<a href=\"vbscript:msgbox(1)\" onclick=\"evil()\">click</a>",
            "<iframe src=\"https://evil.example\"></iframe>",
            "<style>body{display:none}</style><p style=\"color:red\">hi</p>",
            "<object data=\"x.swf\"></object><embed src=\"y.swf\"><form action=\"/\"></form>",
            "<img src=\"data:text/html,<script>alert(1)</script>\">",
            "<img src=\"data:image/svg+xml,<svg onload=alert(1)>\">",
            "<a href=\"JaVaScRiPt:alert(1)\">trick</a>",
            "<div onmouseover=\"x()\" style=\"display:none\">text</div>",
        ];
        let profile = EditorProfile::default();
        for payload in payloads {
            let sanitized = sanitize_html(payload, &profile);
            let lower = sanitized.html().to_ascii_lowercase();
            for forbidden in [
                "<script",
                "<style",
                "<iframe",
                "<object",
                "<embed",
                "<form",
                "javascript:",
                "vbscript:",
                "onerror=",
                "onclick=",
                "onmouseover=",
                "style=",
                "data:text/html",
                "data:image/svg",
            ] {
                assert!(
                    !lower.contains(forbidden),
                    "NA-KB-8 violated: `{forbidden}` survived in `{}` from `{payload}`",
                    sanitized.html()
                );
            }
        }
    }

    /// CT-KB-102: External images, `/nav_to.do` image, `http:` link, and `target=_blank`.
    #[test]
    fn ct_kb_102_external_image_http_link_and_target_rel() {
        let html = concat!(
            "<p><img src=\"https://cdn.example/x.png\" alt=\"ext\"></p>",
            "<p><img src=\"/nav_to.do?uri=incident.do\" alt=\"nav\"></p>",
            "<p><a href=\"http://insecure.example/page\" target=\"_blank\">link</a></p>"
        );
        let sanitized = sanitize_html(html, &EditorProfile::default());
        assert!(
            sanitized
                .html()
                .contains("rel=\"noopener noreferrer nofollow\"")
        );
        let ext_imgs = sanitized
            .findings()
            .iter()
            .filter(|f| {
                f.id.starts_with("external-image:") && f.severity == FindingSeverity::Warning
            })
            .count();
        assert_eq!(ext_imgs, 2);
        assert!(
            sanitized.findings().iter().any(|f| {
                f.id.starts_with("http-link:") && f.severity == FindingSeverity::Warning
            })
        );
    }

    /// ADR-0006 F-14: `div[id="kbblock_*"]` survives sanitization; arbitrary `div[id]` is stripped.
    #[test]
    fn f14_kbblock_div_id_preserved_other_div_id_stripped() {
        let html = "<div id=\"kbblock_KBB0001234_1700000000000_kbblock\" class=\"kb-block-content-item mceNonEditable\"><div class=\"block-info\">KBB0001234</div></div><div id=\"arbitrary\">Hello</div>";
        let sanitized = sanitize_html(html, &EditorProfile::default());
        assert!(
            sanitized
                .html()
                .contains("id=\"kbblock_KBB0001234_1700000000000_kbblock\"")
        );
        assert!(!sanitized.html().contains("id=\"arbitrary\""));
        assert!(
            sanitized
                .findings()
                .iter()
                .any(|f| f.id == "sanitized:div.2@id" && f.severity == FindingSeverity::Warning)
        );
        assert!(
            !sanitized
                .findings()
                .iter()
                .any(|f| f.id == "sanitized:div.1@id")
        );
    }
}
