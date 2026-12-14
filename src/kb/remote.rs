//! Read-only ServiceNow KB API queries, version resolution, attachment listing,
//! and push-target / draft comparison (KB-EXP-2, KB-EXP-3, KB-EXP-8, KB-EXP-10,
//! KB-PUSH-4, KB-PUSH-5, NA-KB-1, NA-KB-9).
//!
//! Every function in this module accepts `&ReadOnlyClient` only.

use crate::client::ReadOnlyClient;
use crate::error::{ErrorCode, SncfrError};
use crate::kb::model::ReadRestricted;
use crate::pack::merged::MergedKb;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// One row from `kb_knowledge` (or a `kb_template_*` child table), normalized from
/// `sysparm_display_value=all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbVersionRow {
    pub sys_id: String,
    pub number: String,
    pub short_description: String,
    pub class: String,
    pub article_type: String,
    pub knowledge_base: String,
    pub knowledge_base_sys_id: String,
    pub category: Option<String>,
    pub category_sys_id: Option<String>,
    pub version: String,
    pub workflow_state: String,
    pub latest: Option<bool>,
    pub sys_mod_count: u64,
    pub sys_updated_on: String,
    pub body: Option<String>,
    pub extra_fields: BTreeMap<String, String>,
    pub read_restricted: ReadRestricted,
}

#[derive(Debug, Deserialize)]
struct TableListResponse {
    result: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct TableSingleResponse {
    result: Value,
}

/// Extracts `(raw_value, display_value)` from a `sysparm_display_value=all` field.
pub fn extract_dv(row: &Value, field: &str) -> Option<(String, String)> {
    let v = row.get(field)?;
    if v.is_null() {
        return None;
    }
    if let Some(obj) = v.as_object() {
        let val = obj
            .get("value")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let disp = obj
            .get("display_value")
            .and_then(|x| x.as_str())
            .unwrap_or(&val)
            .to_string();
        Some((val, disp))
    } else if let Some(s) = v.as_str() {
        Some((s.to_string(), s.to_string()))
    } else {
        let s = v.to_string();
        Some((s.clone(), s))
    }
}

fn opt_non_empty(s: String) -> Option<String> {
    if s.trim().is_empty() { None } else { Some(s) }
}

/// Parses a `kb_knowledge` JSON row using the pack's `[kb]` field names.
pub fn parse_kb_row(row: &Value, kb: &MergedKb, body_col: Option<&str>) -> KbVersionRow {
    let val = |f: &str| extract_dv(row, f).map(|(v, _)| v).unwrap_or_default();
    let disp = |f: &str| extract_dv(row, f).map(|(_, d)| d).unwrap_or_default();

    let kb_col = &kb.field_names.knowledge_base;
    let cat_col = &kb.field_names.category;
    let ws_col = &kb.field_names.workflow_state;
    let at_col = &kb.field_names.article_type;
    let latest_col = &kb.field_names.latest;

    let latest =
        extract_dv(row, latest_col).and_then(|(v, _)| match v.to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        });

    let sys_mod_count = val("sys_mod_count").trim().parse::<u64>().unwrap_or(0);
    let raw_type = val(at_col);
    let article_type = normalize_article_type(&raw_type, &disp(at_col));
    let body_field = body_col.unwrap_or(&kb.body_field.html);
    let body = extract_dv(row, body_field).map(|(v, _)| v);

    let mut extra_fields = BTreeMap::new();
    for (local_key, col) in &kb.metadata_fields {
        if let Some((v, _)) = extract_dv(row, col) {
            extra_fields.insert(local_key.clone(), v);
        }
    }
    // Also capture any template fields if present on the row.
    let class = {
        let c = val("sys_class_name");
        if c.is_empty() {
            "kb_knowledge".to_string()
        } else {
            c
        }
    };
    if let Some(tmpl) = kb.templates.get(&class) {
        for col in &tmpl.fields {
            if let Some((v, _)) = extract_dv(row, col) {
                extra_fields.insert(col.clone(), v);
            }
        }
    }

    // Provisional read_restricted classification (KB-EXP-11).
    let read_restricted = classify_read_restricted(row);

    KbVersionRow {
        sys_id: val("sys_id"),
        number: val("number"),
        short_description: disp("short_description"),
        class,
        article_type,
        knowledge_base: disp(kb_col),
        knowledge_base_sys_id: val(kb_col),
        category: opt_non_empty(disp(cat_col)),
        category_sys_id: opt_non_empty(val(cat_col)),
        version: val("version"),
        workflow_state: val(ws_col).to_ascii_lowercase(),
        latest,
        sys_mod_count,
        sys_updated_on: val("sys_updated_on"),
        body,
        extra_fields,
        read_restricted,
    }
}

fn normalize_article_type(raw: &str, display: &str) -> String {
    let r = raw.trim().to_ascii_lowercase();
    let d = display.trim().to_ascii_lowercase();
    if r == "wiki" || d == "wiki" {
        "wiki".to_string()
    } else if r == "markdown" || d == "markdown" {
        "markdown".to_string()
    } else {
        "html".to_string()
    }
}

/// Classifies `read_restricted` from provisional article fields (KB-EXP-11).
pub fn classify_read_restricted(row: &Value) -> ReadRestricted {
    let fields = [
        "roles",
        "can_read_user_criteria",
        "cannot_read_user_criteria",
    ];
    let mut any_missing = false;
    for f in fields {
        match row.get(f) {
            None => any_missing = true,
            Some(v) => {
                let s = extract_dv(row, f).map(|(val, _)| val).unwrap_or_default();
                if !v.is_null() && !s.trim().is_empty() {
                    return ReadRestricted::True;
                }
            }
        }
    }
    if any_missing {
        ReadRestricted::Unknown
    } else {
        ReadRestricted::False
    }
}

/// Pure version-resolution algorithm (§Version resolution, KB-EXP-2, CT-KB-31, CT-KB-31b).
pub fn select_version<'a>(
    rows: &'a [KbVersionRow],
    number_label: &str,
    requested_version: Option<&str>,
) -> Result<&'a KbVersionRow, SncfrError> {
    if rows.is_empty() {
        return Err(SncfrError::NotFound {
            identifier: number_label.to_string(),
            table: Some("kb_knowledge".to_string()),
        });
    }

    // Step 3: Rows in more than one knowledge base, or two rows with the same version number (F-4).
    let kbs: BTreeSet<&str> = rows
        .iter()
        .map(|r| r.knowledge_base_sys_id.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    if kbs.len() > 1 {
        let list = format_candidates(rows);
        return Err(SncfrError::KbError {
            code: ErrorCode::KbAmbiguousVersion,
            message: format!(
                "Article number {number_label} exists in {} different knowledge bases:\n{list}",
                kbs.len()
            ),
            remediation: Some(
                "Re-run with the exact `sys_id` of the article version you want.".to_string(),
            ),
        });
    }

    let mut seen_versions = BTreeSet::new();
    for r in rows {
        if !r.version.is_empty() && !seen_versions.insert(r.version.as_str()) {
            let list = format_candidates(rows);
            return Err(SncfrError::KbError {
                code: ErrorCode::KbAmbiguousVersion,
                message: format!(
                    "Duplicate version number `{}` for {number_label}:\n{list}",
                    r.version
                ),
                remediation: Some(
                    "Re-run with the exact `sys_id` of the article version you want.".to_string(),
                ),
            });
        }
    }

    // Explicit `--version <v>` skips steps 4..7.
    if let Some(want_v) = requested_version {
        let matches: Vec<&KbVersionRow> = rows.iter().filter(|r| r.version == want_v).collect();
        return match matches.as_slice() {
            [one] => Ok(*one),
            [] => Err(SncfrError::NotFound {
                identifier: format!("{number_label} version {want_v}"),
                table: Some("kb_knowledge".to_string()),
            }),
            _ => Err(SncfrError::KbError {
                code: ErrorCode::KbAmbiguousVersion,
                message: format!(
                    "Multiple records match {number_label} version {want_v}:\n{}",
                    format_candidates(rows)
                ),
                remediation: Some("Re-run with the exact `sys_id`.".to_string()),
            }),
        };
    }

    // Step 4: One row -> use it.
    if rows.len() == 1 {
        return Ok(&rows[0]);
    }

    // Step 5: Published rows -> if exactly one, use it; if >1, ambiguous.
    let published: Vec<&KbVersionRow> = rows
        .iter()
        .filter(|r| r.workflow_state == "published")
        .collect();
    if published.len() == 1 {
        return Ok(published[0]);
    }
    if published.len() > 1 {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbAmbiguousVersion,
            message: format!(
                "Multiple published versions found for {number_label}:\n{}",
                format_candidates(rows)
            ),
            remediation: Some("Re-run with `--version <v>` or the exact `sys_id`.".to_string()),
        });
    }

    // Step 6: No published row -> take rows with latest=true.
    let latest_rows: Vec<&KbVersionRow> = rows.iter().filter(|r| r.latest == Some(true)).collect();
    if latest_rows.len() == 1 {
        return Ok(latest_rows[0]);
    }

    // Step 7: Ambiguous -> list candidates and hint `--version <v>`.
    Err(SncfrError::KbError {
        code: ErrorCode::KbAmbiguousVersion,
        message: format!(
            "Multiple candidate versions for {number_label}; cannot choose unambiguously:\n{}",
            format_candidates(rows)
        ),
        remediation: Some("Re-run with `--version <v>` or the exact `sys_id`.".to_string()),
    })
}

pub fn format_candidates(rows: &[KbVersionRow]) -> String {
    rows.iter()
        .map(|r| {
            format!(
                "  - version {} ({}, latest={}, kb={}, sys_id={}, updated={})",
                r.version,
                r.workflow_state,
                r.latest.map_or("unknown".to_string(), |b| b.to_string()),
                crate::untrusted::clean(&r.knowledge_base),
                r.sys_id,
                r.sys_updated_on
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Builds the comma-separated `sysparm_fields` list for `kb_knowledge` metadata/body reads.
pub fn kb_query_fields(kb: &MergedKb, include_body: bool) -> String {
    let mut fields: BTreeSet<String> = BTreeSet::new();
    for f in [
        "sys_id",
        "number",
        "short_description",
        "version",
        "sys_updated_on",
        "sys_mod_count",
        "sys_class_name",
        "roles",
        "can_read_user_criteria",
        "cannot_read_user_criteria",
    ] {
        fields.insert(f.to_string());
    }
    fields.insert(kb.field_names.article_type.clone());
    fields.insert(kb.field_names.workflow_state.clone());
    fields.insert(kb.field_names.latest.clone());
    fields.insert(kb.field_names.knowledge_base.clone());
    fields.insert(kb.field_names.category.clone());
    for col in kb.metadata_fields.values() {
        fields.insert(col.clone());
    }
    if include_body {
        fields.insert(kb.body_field.html.clone());
        fields.insert(kb.body_field.wiki.clone());
        if let Some(md_col) = &kb.body_field.markdown {
            fields.insert(md_col.clone());
        }
    }
    fields.into_iter().collect::<Vec<_>>().join(",")
}

/// Fetches all `kb_knowledge` versions for an article `number` (NA-KB-1, NA-KB-9).
pub async fn fetch_versions_by_number(
    client: &ReadOnlyClient,
    number: &str,
    kb: &MergedKb,
    include_body: bool,
) -> Result<Vec<KbVersionRow>, SncfrError> {
    let safe_num = crate::untrusted::query_value(number)?;
    let query = format!("number={safe_num}^ORDERBYDESCsys_updated_on");
    let fields = kb_query_fields(kb, include_body);
    let resp: TableListResponse = client
        .get_json(
            "/api/now/table/kb_knowledge",
            &[
                ("sysparm_query", query.as_str()),
                ("sysparm_fields", fields.as_str()),
                ("sysparm_display_value", "all"),
                ("sysparm_exclude_reference_link", "true"),
                ("sysparm_no_count", "true"),
            ],
        )
        .await?;
    Ok(resp
        .result
        .iter()
        .map(|row| parse_kb_row(row, kb, None))
        .collect())
}

/// Fetches a single `kb_knowledge` (or `kb_template_*` class table) record by `sys_id`.
pub async fn fetch_record_by_sys_id(
    client: &ReadOnlyClient,
    table: &str,
    sys_id: &str,
    kb: &MergedKb,
    extra_cols: &[String],
) -> Result<KbVersionRow, SncfrError> {
    if !crate::untrusted::is_sys_id(sys_id) {
        return Err(SncfrError::InvalidArgs {
            message: format!("Invalid sys_id '{sys_id}'"),
            remediation: None,
        });
    }
    let path = format!("/api/now/table/{table}/{sys_id}");
    crate::untrusted::check_api_path(&path)?;
    let mut fields = kb_query_fields(kb, true);
    for col in extra_cols {
        fields.push(',');
        fields.push_str(col);
    }
    let resp: TableSingleResponse = client
        .get_json(
            &path,
            &[
                ("sysparm_fields", fields.as_str()),
                ("sysparm_display_value", "all"),
                ("sysparm_exclude_reference_link", "true"),
            ],
        )
        .await?;
    let body_col = if resp
        .result
        .get(&kb.body_field.wiki)
        .and_then(|_| extract_dv(&resp.result, &kb.field_names.article_type))
        .is_some_and(|(v, d)| normalize_article_type(&v, &d) == "wiki")
    {
        Some(kb.body_field.wiki.as_str())
    } else {
        Some(kb.body_field.html.as_str())
    };
    Ok(parse_kb_row(&resp.result, kb, body_col))
}

/// Resolves an article argument (either a KB number or a 32-hex `sys_id`) to one `KbVersionRow`.
pub async fn resolve_article(
    client: &ReadOnlyClient,
    identifier: &str,
    requested_version: Option<&str>,
    kb: &MergedKb,
) -> Result<KbVersionRow, SncfrError> {
    if crate::untrusted::is_sys_id(identifier) {
        let mut row = fetch_record_by_sys_id(client, "kb_knowledge", identifier, kb, &[]).await?;
        if row.class != "kb_knowledge"
            && let Some(tmpl) = kb.templates.get(&row.class)
        {
            row = fetch_record_by_sys_id(client, &row.class, &row.sys_id, kb, &tmpl.fields).await?;
        }
        return Ok(row);
    }

    let rows = fetch_versions_by_number(client, identifier, kb, true).await?;
    let chosen = select_version(&rows, identifier, requested_version)?.clone();
    // If the chosen article is a template class, re-read through its class table (KB-EXP-6, F-25).
    if chosen.class != "kb_knowledge"
        && let Some(tmpl) = kb.templates.get(&chosen.class)
    {
        return fetch_record_by_sys_id(client, &chosen.class, &chosen.sys_id, kb, &tmpl.fields)
            .await;
    }
    Ok(chosen)
}

/// One row from `sys_attachment` for a KB article version (KB-ATT-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAttachment {
    pub sys_id: String,
    pub file_name: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub hash: Option<String>,
}

/// Lists `sys_attachment` rows for a KB record (`table_name=<class>^table_sys_id=<sys_id>`, KB-ATT-1).
pub async fn fetch_attachments(
    client: &ReadOnlyClient,
    table_name: &str,
    table_sys_id: &str,
) -> Result<Vec<RemoteAttachment>, SncfrError> {
    let safe_table = crate::untrusted::query_value(table_name)?;
    let safe_id = crate::untrusted::query_value(table_sys_id)?;
    let query = format!("table_name={safe_table}^table_sys_id={safe_id}");
    let resp: TableListResponse = client
        .get_json(
            "/api/now/table/sys_attachment",
            &[
                ("sysparm_query", query.as_str()),
                (
                    "sysparm_fields",
                    "sys_id,file_name,content_type,size_bytes,hash",
                ),
                ("sysparm_display_value", "all"),
                ("sysparm_exclude_reference_link", "true"),
                ("sysparm_no_count", "true"),
            ],
        )
        .await?;
    let mut items = Vec::with_capacity(resp.result.len());
    for row in &resp.result {
        let sys_id = extract_dv(row, "sys_id")
            .map(|(v, _)| v)
            .unwrap_or_default();
        if sys_id.is_empty() {
            continue;
        }
        let file_name = extract_dv(row, "file_name")
            .map(|(v, _)| v)
            .unwrap_or_default();
        let content_type = extract_dv(row, "content_type")
            .map(|(v, _)| v)
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let size_bytes = extract_dv(row, "size_bytes")
            .and_then(|(v, _)| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let hash = extract_dv(row, "hash")
            .map(|(v, _)| v)
            .filter(|s| !s.trim().is_empty());
        items.push(RemoteAttachment {
            sys_id,
            file_name,
            content_type,
            size_bytes,
            hash,
        });
    }
    items.sort_by(|a, b| a.sys_id.cmp(&b.sys_id));
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_row(sys_id: &str, version: &str, state: &str, latest: bool, kb_id: &str) -> KbVersionRow {
        KbVersionRow {
            sys_id: sys_id.into(),
            number: "KB0001234".into(),
            short_description: "VPN".into(),
            class: "kb_knowledge".into(),
            article_type: "html".into(),
            knowledge_base: format!("KB {kb_id}"),
            knowledge_base_sys_id: kb_id.into(),
            category: None,
            category_sys_id: None,
            version: version.into(),
            workflow_state: state.into(),
            latest: Some(latest),
            sys_mod_count: 1,
            sys_updated_on: "2026-11-30 17:04:11".into(),
            body: Some("<p>ok</p>".into()),
            extra_fields: BTreeMap::new(),
            read_restricted: ReadRestricted::False,
        }
    }

    /// CT-KB-31: Default picks published 2.0; `--version 2.01` picks draft; two published rows exit 2.
    #[test]
    fn ct_kb_31_version_resolution() {
        let rows = vec![
            mk_row("aaa", "1.0", "outdated", false, "kb1"),
            mk_row("bbb", "2.0", "published", true, "kb1"),
            mk_row("ccc", "2.01", "draft", false, "kb1"),
        ];
        let def = select_version(&rows, "KB0001234", None).unwrap();
        assert_eq!(def.version, "2.0");

        let draft = select_version(&rows, "KB0001234", Some("2.01")).unwrap();
        assert_eq!(draft.version, "2.01");

        let two_pub = vec![
            mk_row("aaa", "1.0", "published", false, "kb1"),
            mk_row("bbb", "2.0", "published", true, "kb1"),
        ];
        let err = select_version(&two_pub, "KB0001234", None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KbAmbiguousVersion);
    }

    /// CT-KB-31b: Two unrelated articles share `KB0001234` in different knowledge bases -> exit 2.
    #[test]
    fn ct_kb_31b_duplicate_number_across_knowledge_bases() {
        let rows = vec![
            mk_row("aaa", "1.0", "published", true, "kb1"),
            mk_row("bbb", "2.0", "published", true, "kb2"),
        ];
        let err = select_version(&rows, "KB0001234", None).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KbAmbiguousVersion);
        assert!(err.to_string().contains("different knowledge bases"));
    }
}
