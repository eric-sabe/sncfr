//! Canonical HTML tree, deterministic canonical hashing, internal-link inventory,
//! and iterative structural comparison (KB-VAL-2, KB-VAL-3, CT-KB-03/06/14/17/24).

use crate::kb::convert::extract_attachment_sys_id;
use crate::kb::model::{
    DEFAULT_MAX_BODY_BYTES, Finding, FindingOrigin, FindingSeverity, MAX_TREE_DEPTH, sha256_hex,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// One node in a canonicalized HTML fragment tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalNode {
    Text(String),
    Element {
        tag: String,
        attrs: BTreeMap<String, String>,
        children: Vec<CanonicalNode>,
    },
}

/// An internal ServiceNow KB link extracted from a canonical tree (CT-KB-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InternalLink {
    pub href: String,
    pub path: String,
    pub form: &'static str,
}

/// Canonical representation of an HTML fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTree {
    pub children: Vec<CanonicalNode>,
}

/// Fast pre-parse nesting depth check so pathological inputs like 100,000 nested `<div>`s
/// are rejected immediately without allocating a huge DOM or overflowing any stack (CT-KB-17).
pub fn check_html_bounds(html: &str, max_body_bytes: usize) -> Result<(), Finding> {
    if html.len() > max_body_bytes {
        return Err(Finding {
            id: "KB_INPUT_TOO_LARGE".to_string(),
            severity: FindingSeverity::Error,
            origin: FindingOrigin::Roundtrip,
            message: format!(
                "HTML input ({} bytes) exceeds max_body_bytes ({max_body_bytes})",
                html.len()
            ),
        });
    }
    let mut depth = 0usize;
    let bytes = html.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes.get(i + 1) == Some(&b'/') {
                depth = depth.saturating_sub(1);
            } else if bytes.get(i + 1).is_some_and(|b| b.is_ascii_alphabetic()) {
                // Find end of opening tag.
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                let tag = &html[start..j];
                let void = matches!(
                    tag.to_ascii_lowercase().as_str(),
                    "br" | "hr"
                        | "img"
                        | "input"
                        | "meta"
                        | "link"
                        | "area"
                        | "col"
                        | "source"
                        | "wbr"
                );
                if !void {
                    depth += 1;
                    if depth > MAX_TREE_DEPTH {
                        return Err(Finding {
                            id: "KB_INPUT_TOO_LARGE".to_string(),
                            severity: FindingSeverity::Error,
                            origin: FindingOrigin::Roundtrip,
                            message: format!(
                                "HTML nesting depth exceeded limit ({MAX_TREE_DEPTH})"
                            ),
                        });
                    }
                }
            }
        }
        i += 1;
    }
    Ok(())
}

impl CanonicalTree {
    /// Parses and canonicalizes an HTML fragment with size and depth bounds.
    pub fn parse(html: &str, max_body_bytes: usize) -> Result<Self, Finding> {
        check_html_bounds(html, max_body_bytes)?;
        let frag = scraper::Html::parse_fragment(html);
        let root = *frag.root_element();
        let children = build_canonical_children(root, false, 0)?;
        Ok(Self { children })
    }

    /// Deterministic SHA-256 of the canonical tree serialization.
    pub fn hash(&self) -> String {
        let mut buf = String::new();
        serialize_nodes(&self.children, &mut buf);
        sha256_hex(buf.as_bytes())
    }

    /// Extracts all recognized internal ServiceNow KB links (F-17, CT-KB-06).
    pub fn internal_links(&self) -> Vec<InternalLink> {
        let mut out = Vec::new();
        collect_internal_links(&self.children, &[], &mut out);
        out
    }

    /// Structurally compares `self` (baseline) against `reconstructed` (round-trip)
    /// and returns findings with stable bracket-free paths (KB-VAL-2, KB-VAL-3).
    pub fn compare(&self, reconstructed: &CanonicalTree) -> Vec<Finding> {
        if self.hash() == reconstructed.hash() {
            return Vec::new();
        }
        let mut findings = Vec::new();

        // 1. Compare link targets (hrefs).
        let base_links = collect_all_links(&self.children, &[]);
        let rec_hrefs: HashMap<&str, usize> = {
            let mut m = HashMap::new();
            for (_, href) in collect_all_links(&reconstructed.children, &[]) {
                *m.entry(href).or_insert(0) += 1;
            }
            m
        };
        let mut remaining_hrefs = rec_hrefs;
        for (path, href) in base_links {
            if let Some(count) = remaining_hrefs.get_mut(href)
                && *count > 0
            {
                *count -= 1;
                continue;
            }
            findings.push(Finding {
                id: format!("link-lost:{path}"),
                severity: FindingSeverity::Error,
                origin: FindingOrigin::Roundtrip,
                message: format!(
                    "link target `{}` lost during round-trip",
                    crate::untrusted::clean(href)
                ),
            });
        }

        // 2. Compare image sources (canonicalized).
        let base_imgs = collect_all_images(&self.children, &[]);
        let mut remaining_imgs: HashMap<&str, usize> = HashMap::new();
        for (_, src) in collect_all_images(&reconstructed.children, &[]) {
            *remaining_imgs.entry(src).or_insert(0) += 1;
        }
        for (path, src) in base_imgs {
            if let Some(count) = remaining_imgs.get_mut(src)
                && *count > 0
            {
                *count -= 1;
                continue;
            }
            findings.push(Finding {
                id: format!("image-lost:{path}"),
                severity: FindingSeverity::Error,
                origin: FindingOrigin::Roundtrip,
                message: format!(
                    "image `{}` lost during round-trip",
                    crate::untrusted::clean(src)
                ),
            });
        }

        // 3. Compare table shapes (row and cell counts).
        let base_tables = collect_table_shapes(&self.children, &[]);
        let rec_tables = collect_table_shapes(&reconstructed.children, &[]);
        for (idx, (path, base_shape)) in base_tables.iter().enumerate() {
            match rec_tables.get(idx) {
                None => findings.push(Finding {
                    id: format!("table-lost:{path}"),
                    severity: FindingSeverity::Error,
                    origin: FindingOrigin::Roundtrip,
                    message: "table lost during round-trip".to_string(),
                }),
                Some((_, rec_shape)) if rec_shape != base_shape => findings.push(Finding {
                    id: format!("table-shape-changed:{path}"),
                    severity: FindingSeverity::Error,
                    origin: FindingOrigin::Roundtrip,
                    message: format!(
                        "table shape changed from {:?} to {:?} during round-trip",
                        base_shape, rec_shape
                    ),
                }),
                _ => {}
            }
        }

        // 4. Compare block text content.
        let base_text = collect_visible_text(&self.children);
        let rec_text = collect_visible_text(&reconstructed.children);
        if base_text != rec_text {
            findings.push(Finding {
                id: "text-changed:doc.1".to_string(),
                severity: FindingSeverity::Error,
                origin: FindingOrigin::Roundtrip,
                message: "visible text content changed during round-trip".to_string(),
            });
        }

        // 5. Compare heading levels (warning if a heading level changed).
        let base_headings = collect_headings(&self.children, &[]);
        let rec_headings = collect_headings(&reconstructed.children, &[]);
        for (idx, (path, level)) in base_headings.iter().enumerate() {
            if rec_headings.get(idx).map(|(_, l)| l) != Some(level) {
                findings.push(Finding {
                    id: format!("heading-changed:{path}"),
                    severity: FindingSeverity::Warning,
                    origin: FindingOrigin::Roundtrip,
                    message: format!("heading level <{level}> changed during round-trip"),
                });
            }
        }

        findings
    }
}

/// Convenience helper: compute canonical SHA-256 of an HTML fragment with the default size limit.
pub fn canonical_hash(html: &str) -> String {
    match CanonicalTree::parse(html, DEFAULT_MAX_BODY_BYTES) {
        Ok(tree) => tree.hash(),
        Err(_) => sha256_hex(html.as_bytes()),
    }
}

/// Classifies an `href` as a ServiceNow internal KB link form (F-17).
pub fn classify_internal_kb_link(href: &str) -> Option<&'static str> {
    let lower = href.trim().to_ascii_lowercase();
    if lower.contains("kb_view.do") && lower.contains("sysparm_article=") {
        return Some("kb_view.do");
    }
    if lower.contains("/kb?")
        && lower.contains("id=kb_article_view")
        && (lower.contains("sysparm_article=")
            || lower.contains("sys_kb_id=")
            || lower.contains("sys_id="))
    {
        return Some("kb_article_view");
    }
    if lower.contains("/sp?") && lower.contains("id=kb_article") && lower.contains("sys_id=") {
        return Some("sp_kb_article");
    }
    None
}

fn build_canonical_children(
    parent: ego_tree::NodeRef<'_, scraper::Node>,
    in_pre: bool,
    depth: usize,
) -> Result<Vec<CanonicalNode>, Finding> {
    if depth > MAX_TREE_DEPTH {
        return Err(Finding {
            id: "KB_INPUT_TOO_LARGE".to_string(),
            severity: FindingSeverity::Error,
            origin: FindingOrigin::Roundtrip,
            message: format!("HTML tree depth exceeded limit ({MAX_TREE_DEPTH})"),
        });
    }

    let mut nodes = Vec::new();
    for child in parent.children() {
        match child.value() {
            scraper::Node::Text(t) => {
                let s = if in_pre {
                    t.text.to_string()
                } else {
                    collapse_ws(t.text.as_ref())
                };
                if !s.is_empty() {
                    if let Some(CanonicalNode::Text(prev)) = nodes.last_mut()
                        && !in_pre
                    {
                        if !prev.ends_with(' ') && !s.starts_with(' ') {
                            prev.push(' ');
                        }
                        prev.push_str(s.trim_start());
                    } else {
                        nodes.push(CanonicalNode::Text(s));
                    }
                }
            }
            scraper::Node::Element(el) => {
                let raw_tag = el.name().to_ascii_lowercase();
                if matches!(raw_tag.as_str(), "html" | "head" | "body") {
                    let sub = build_canonical_children(child, in_pre, depth)?;
                    nodes.extend(sub);
                    continue;
                }
                let tag = match raw_tag.as_str() {
                    "b" => "strong".to_string(),
                    "i" => "em".to_string(),
                    other => other.to_string(),
                };

                let mut attrs = BTreeMap::new();
                for (k, v) in el.attrs() {
                    let lk = k.to_ascii_lowercase();
                    // Normalize rel on links (sanitizer adds noopener noreferrer) so it doesn't cause false drift.
                    if tag == "a" && lk == "rel" {
                        continue;
                    }
                    let val = if (tag == "img" && lk == "src") || (tag == "a" && lk == "href") {
                        canonicalize_url(v)
                    } else {
                        v.trim().to_string()
                    };
                    attrs.insert(lk, val);
                }

                let child_in_pre = in_pre || tag == "pre";
                let mut children = build_canonical_children(child, child_in_pre, depth + 1)?;

                // Transparent wrappers (`span`, `font`) with no attributes are unwrapped.
                if matches!(tag.as_str(), "span" | "font") && attrs.is_empty() {
                    nodes.extend(children);
                    continue;
                }

                // Trim whitespace at block boundaries and remove trailing `<br>` inside blocks.
                if is_block_element(&tag) && !child_in_pre {
                    trim_block_children(&mut children);
                }

                // Remove empty `<p>`.
                if tag == "p" && children.is_empty() {
                    continue;
                }

                nodes.push(CanonicalNode::Element {
                    tag,
                    attrs,
                    children,
                });
            }
            _ => {}
        }
    }

    if !in_pre {
        trim_block_children(&mut nodes);
    }

    Ok(nodes)
}

fn canonicalize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("sncfr-pending-attachment:") {
        return format!("attachment:pending:{rest}");
    }
    if let Some(sys_id) = extract_attachment_sys_id(trimmed) {
        return format!("attachment:{sys_id}");
    }
    trimmed.to_string()
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for c in s.chars() {
        if c.is_ascii_whitespace() || c == '\u{00A0}' {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(c);
            prev_ws = false;
        }
    }
    out
}

fn is_block_element(tag: &str) -> bool {
    matches!(
        tag,
        "p" | "div"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "li"
            | "ul"
            | "ol"
            | "blockquote"
            | "table"
            | "thead"
            | "tbody"
            | "tfoot"
            | "tr"
            | "th"
            | "td"
    )
}

fn trim_block_children(children: &mut Vec<CanonicalNode>) {
    // Remove inter-element whitespace-only text nodes adjacent to any block element
    // (e.g. `\n` emitted by comrak between `<ul>`/`<li>` or `<table>`/`<tr>`/`<td>`,
    // which ServiceNow collapses on save). Preserves spaces between inline elements.
    let mut cleaned = Vec::with_capacity(children.len());
    for i in 0..children.len() {
        let is_ws_only = matches!(&children[i], CanonicalNode::Text(s) if s.trim().is_empty());
        if is_ws_only {
            let prev_is_block = i > 0
                && matches!(&children[i - 1], CanonicalNode::Element { tag, .. } if is_block_element(tag));
            let next_is_block = i + 1 < children.len()
                && matches!(&children[i + 1], CanonicalNode::Element { tag, .. } if is_block_element(tag));
            if prev_is_block || next_is_block {
                continue;
            }
        }
        cleaned.push(children[i].clone());
    }
    *children = cleaned;

    // Trim leading whitespace text nodes.
    while let Some(first) = children.first_mut() {
        match first {
            CanonicalNode::Text(s) => {
                let trimmed = s.trim_start().to_string();
                if trimmed.is_empty() {
                    children.remove(0);
                } else {
                    *s = trimmed;
                    break;
                }
            }
            _ => break,
        }
    }
    // Trim trailing whitespace text nodes and trailing `<br>`.
    loop {
        match children.last_mut() {
            Some(CanonicalNode::Text(s)) => {
                let trimmed = s.trim_end().to_string();
                if trimmed.is_empty() {
                    children.pop();
                } else {
                    *s = trimmed;
                    break;
                }
            }
            Some(CanonicalNode::Element { tag, .. }) if tag == "br" => {
                children.pop();
            }
            _ => break,
        }
    }
}

fn serialize_nodes(nodes: &[CanonicalNode], out: &mut String) {
    for node in nodes {
        match node {
            CanonicalNode::Text(t) => {
                out.push('T');
                out.push_str(&t.len().to_string());
                out.push(':');
                out.push_str(t);
                out.push(';');
            }
            CanonicalNode::Element {
                tag,
                attrs,
                children,
            } => {
                out.push('<');
                out.push_str(tag);
                for (k, v) in attrs {
                    out.push(' ');
                    out.push_str(k);
                    out.push('=');
                    out.push_str(v);
                }
                out.push('>');
                serialize_nodes(children, out);
                out.push_str("</");
                out.push_str(tag);
                out.push('>');
            }
        }
    }
}

fn collect_internal_links(nodes: &[CanonicalNode], path: &[String], out: &mut Vec<InternalLink>) {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for node in nodes {
        if let CanonicalNode::Element {
            tag,
            attrs,
            children,
        } = node
        {
            let idx = counts.entry(tag.as_str()).or_insert(0);
            *idx += 1;
            let mut cpath = path.to_vec();
            cpath.push(format!("{tag}.{idx}"));
            if tag == "a"
                && let Some(href) = attrs.get("href")
                && let Some(form) = classify_internal_kb_link(href)
            {
                out.push(InternalLink {
                    href: href.clone(),
                    path: cpath.join("/"),
                    form,
                });
            }
            collect_internal_links(children, &cpath, out);
        }
    }
}

fn collect_all_links<'a>(nodes: &'a [CanonicalNode], path: &[String]) -> Vec<(String, &'a str)> {
    let mut out = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for node in nodes {
        if let CanonicalNode::Element {
            tag,
            attrs,
            children,
        } = node
        {
            let idx = counts.entry(tag.as_str()).or_insert(0);
            *idx += 1;
            let mut cpath = path.to_vec();
            cpath.push(format!("{tag}.{idx}"));
            if tag == "a"
                && let Some(href) = attrs.get("href")
            {
                out.push((cpath.join("/"), href.as_str()));
            }
            // Skip `thead`/`tbody` segments in table paths so `table.1/tr.3/td.2/a.1` stays clean.
            let next_path = if matches!(tag.as_str(), "thead" | "tbody" | "tfoot") {
                path.to_vec()
            } else {
                cpath
            };
            out.extend(collect_all_links(children, &next_path));
        }
    }
    out
}

fn collect_all_images<'a>(nodes: &'a [CanonicalNode], path: &[String]) -> Vec<(String, &'a str)> {
    let mut out = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for node in nodes {
        if let CanonicalNode::Element {
            tag,
            attrs,
            children,
        } = node
        {
            let idx = counts.entry(tag.as_str()).or_insert(0);
            *idx += 1;
            let mut cpath = path.to_vec();
            cpath.push(format!("{tag}.{idx}"));
            if tag == "img"
                && let Some(src) = attrs.get("src")
            {
                out.push((cpath.join("/"), src.as_str()));
            }
            out.extend(collect_all_images(children, &cpath));
        }
    }
    out
}

fn collect_table_shapes(nodes: &[CanonicalNode], path: &[String]) -> Vec<(String, Vec<usize>)> {
    let mut out = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for node in nodes {
        if let CanonicalNode::Element { tag, children, .. } = node {
            let idx = counts.entry(tag.as_str()).or_insert(0);
            *idx += 1;
            let mut cpath = path.to_vec();
            cpath.push(format!("{tag}.{idx}"));
            if tag == "table" {
                let mut row_cells = Vec::new();
                collect_table_rows(children, &mut row_cells);
                out.push((cpath.join("/"), row_cells));
            } else {
                out.extend(collect_table_shapes(children, &cpath));
            }
        }
    }
    out
}

fn collect_table_rows(nodes: &[CanonicalNode], out: &mut Vec<usize>) {
    for node in nodes {
        if let CanonicalNode::Element { tag, children, .. } = node {
            match tag.as_str() {
                "thead" | "tbody" | "tfoot" => collect_table_rows(children, out),
                "tr" => {
                    let count = children
                        .iter()
                        .filter(|c| {
                            matches!(c, CanonicalNode::Element { tag, .. } if tag == "th" || tag == "td")
                        })
                        .count();
                    out.push(count);
                }
                _ => {}
            }
        }
    }
}

fn collect_visible_text(nodes: &[CanonicalNode]) -> String {
    let mut parts = Vec::new();
    fn walk(nodes: &[CanonicalNode], parts: &mut Vec<String>) {
        for n in nodes {
            match n {
                CanonicalNode::Text(t) => {
                    let s = t.trim();
                    if !s.is_empty() {
                        parts.push(s.to_string());
                    }
                }
                CanonicalNode::Element { children, .. } => walk(children, parts),
            }
        }
    }
    walk(nodes, &mut parts);
    parts.join(" ")
}

fn collect_headings<'a>(nodes: &'a [CanonicalNode], path: &[String]) -> Vec<(String, &'a str)> {
    let mut out = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for node in nodes {
        if let CanonicalNode::Element { tag, children, .. } = node {
            let idx = counts.entry(tag.as_str()).or_insert(0);
            *idx += 1;
            let mut cpath = path.to_vec();
            cpath.push(format!("{tag}.{idx}"));
            if matches!(tag.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6") {
                out.push((cpath.join("/"), tag.as_str()));
            }
            out.extend(collect_headings(children, &cpath));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::convert::{
        HtmlToMdOptions, MdToHtmlOptions, html_to_markdown, markdown_to_html,
    };

    /// CT-KB-03 (round trip): Nested headings and three-level lists round-trip with no error or warning.
    #[test]
    fn ct_kb_03_roundtrip_clean() {
        let html = "<h2>Steps</h2><ul><li>Level 1<ul><li>Level 2<ol><li>Level 3</li></ol></li></ul></li></ul>";
        let md = html_to_markdown(html, &HtmlToMdOptions::default());
        assert!(md.findings.is_empty());
        let rebuilt = markdown_to_html(&md.output, &MdToHtmlOptions::default());
        assert!(rebuilt.findings().is_empty());
        let base_tree = CanonicalTree::parse(html, DEFAULT_MAX_BODY_BYTES).unwrap();
        let rec_tree = CanonicalTree::parse(rebuilt.html(), DEFAULT_MAX_BODY_BYTES).unwrap();
        let diff = base_tree.compare(&rec_tree);
        assert!(diff.is_empty(), "expected clean round-trip, got: {diff:?}");
    }

    /// CT-KB-06: Internal KB links in each form preserved and listed in inventory.
    #[test]
    fn ct_kb_06_internal_links_inventory() {
        let html = concat!(
            "<p><a href=\"kb_view.do?sysparm_article=KB0001100\">A</a></p>",
            "<p><a href=\"/kb?id=kb_article_view&amp;sysparm_article=KB0001101\">B</a></p>",
            "<p><a href=\"/sp?id=kb_article&amp;sys_id=KB0001102\">C</a></p>",
            "<p><a href=\"https://example.com/ext\">D</a></p>"
        );
        let tree = CanonicalTree::parse(html, DEFAULT_MAX_BODY_BYTES).unwrap();
        let links = tree.internal_links();
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].form, "kb_view.do");
        assert_eq!(links[1].form, "kb_article_view");
        assert_eq!(links[2].form, "sp_kb_article");
    }

    /// CT-KB-14 (round trip): Knowledge block (ADR-0006 F-14) round-trips without error.
    #[test]
    fn ct_kb_14_knowledge_block_roundtrip_no_error() {
        let html = "<p>Intro</p><div id=\"kbblock_KBB0001234_1700000000000_kbblock\" class=\"kb-block-content-item mceNonEditable\"><div class=\"block-info\">KBB0001234<br><span class=\"block-info\">Shared notice</span></div></div>";
        let md = html_to_markdown(html, &HtmlToMdOptions::default());
        let rebuilt = markdown_to_html(&md.output, &MdToHtmlOptions::default());
        assert!(
            rebuilt
                .html()
                .contains("id=\"kbblock_KBB0001234_1700000000000_kbblock\""),
            "expected kbblock id to survive round-trip: {}",
            rebuilt.html()
        );
        let base_tree = CanonicalTree::parse(html, DEFAULT_MAX_BODY_BYTES).unwrap();
        let rec_tree = CanonicalTree::parse(rebuilt.html(), DEFAULT_MAX_BODY_BYTES).unwrap();
        let diff = base_tree.compare(&rec_tree);
        assert!(
            !diff.iter().any(|f| f.severity == FindingSeverity::Error),
            "unexpected round-trip errors: {diff:?}"
        );
    }

    /// CT-KB-17: 100,000 nested `<div>`s and 100,000 nested `>` quotes produce `KB_INPUT_TOO_LARGE` without stack overflow.
    #[test]
    fn ct_kb_17_deep_nesting_bounded() {
        let deep_html = format!(
            "{}text{}",
            "<div>".repeat(100_000),
            "</div>".repeat(100_000)
        );
        let err = CanonicalTree::parse(&deep_html, DEFAULT_MAX_BODY_BYTES)
            .expect_err("must reject 100k nested divs");
        assert_eq!(err.id, "KB_INPUT_TOO_LARGE");

        let deep_md = format!("{} text\n", "> ".repeat(100_000));
        let rebuilt = markdown_to_html(&deep_md, &MdToHtmlOptions::default());
        assert!(
            rebuilt
                .findings()
                .iter()
                .any(|f| f.id == "KB_INPUT_TOO_LARGE")
        );
    }

    /// CT-KB-24: Whitespace, attribute order, and `b`/`strong` differences only -> equal canonical hashes.
    #[test]
    fn ct_kb_24_canonical_equivalence() {
        let a = "<p>  Hello   <b>world</b>  <a title=\"T\" href=\"https://example.com\">link</a><br></p><p>  </p>";
        let b = "<p>Hello <strong>world</strong> <a href=\"https://example.com\" title=\"T\">link</a></p>";
        let ta = CanonicalTree::parse(a, DEFAULT_MAX_BODY_BYTES).unwrap();
        let tb = CanonicalTree::parse(b, DEFAULT_MAX_BODY_BYTES).unwrap();
        assert_eq!(ta.hash(), tb.hash());
        assert!(ta.compare(&tb).is_empty());
    }

    /// Bug #3 regression: pretty-printed vs minified `<ul>` and `<table>` HTML have identical
    /// canonical hashes while inline spaces between `<strong>`/`<em>` remain preserved.
    #[test]
    fn canonical_ignores_inter_element_ws_in_lists_and_tables() {
        let pretty = "<h2>Steps</h2>\n<ul>\n<li>One</li>\n<li>Two</li>\n</ul>\n<table>\n<thead>\n<tr>\n<th>A</th>\n<th>B</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>1</td>\n<td>2</td>\n</tr>\n</tbody>\n</table>\n<p><strong>hi</strong> <em>there</em></p>";
        let compact = "<h2>Steps</h2><ul><li>One</li><li>Two</li></ul><table><thead><tr><th>A</th><th>B</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table><p><strong>hi</strong> <em>there</em></p>";
        let tp = CanonicalTree::parse(pretty, DEFAULT_MAX_BODY_BYTES).unwrap();
        let tc = CanonicalTree::parse(compact, DEFAULT_MAX_BODY_BYTES).unwrap();
        assert_eq!(tp.hash(), tc.hash());
        assert!(tp.compare(&tc).is_empty());

        let no_inline_space = "<p><strong>hi</strong><em>there</em></p>";
        let with_inline_space = "<p><strong>hi</strong> <em>there</em></p>";
        assert_ne!(
            CanonicalTree::parse(no_inline_space, DEFAULT_MAX_BODY_BYTES)
                .unwrap()
                .hash(),
            CanonicalTree::parse(with_inline_space, DEFAULT_MAX_BODY_BYTES)
                .unwrap()
                .hash()
        );
    }
}
