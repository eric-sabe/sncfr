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
        // ADR-0006 (F-18): `version` is a reference to `kb_version`; `display_value` is the version number.
        version: disp("version"),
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

    // Step 3: Non-outdated rows in more than one knowledge base, or two rows with the same version
    // number (F-4, ADR-0006 Defect #4: moved articles may leave older `outdated` rows in the prior KB).
    let active_kbs: BTreeSet<&str> = rows
        .iter()
        .filter(|r| r.workflow_state != "outdated")
        .map(|r| r.knowledge_base_sys_id.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    if active_kbs.len() > 1 {
        let list = format_candidates(rows);
        return Err(SncfrError::KbError {
            code: ErrorCode::KbAmbiguousVersion,
            message: format!(
                "Article number {number_label} exists in {} different knowledge bases:\n{list}",
                active_kbs.len()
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

/// Fetches `kb_knowledge` versions for up to many article numbers in batches of 100 (KB-STAT-3, CT-KB-46b).
pub async fn fetch_versions_batched(
    client: &ReadOnlyClient,
    numbers: &[String],
    kb: &MergedKb,
    include_body: bool,
) -> Result<BTreeMap<String, Vec<KbVersionRow>>, SncfrError> {
    let mut by_number: BTreeMap<String, Vec<KbVersionRow>> = BTreeMap::new();
    let fields = kb_query_fields(kb, include_body);
    for chunk in numbers.chunks(100) {
        let mut safe = Vec::with_capacity(chunk.len());
        for n in chunk {
            safe.push(crate::untrusted::query_list_value(n)?.to_string());
        }
        let query = format!("numberIN{}^ORDERBYDESCsys_updated_on", safe.join(","));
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
        for row in &resp.result {
            let parsed = parse_kb_row(row, kb, None);
            by_number
                .entry(parsed.number.clone())
                .or_default()
                .push(parsed);
        }
    }
    Ok(by_number)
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

/// Checks KB-level user-criteria M2M tables (`kb_uc_can_read_mtom`, `kb_uc_cannot_read_mtom`)
/// per ADR-0006 (`read_restricted`, Defect #2).
///
/// Returns `ReadRestricted::True` if either table has a row for `kb_sys_id`,
/// `ReadRestricted::False` if both tables are readable and empty, and
/// `ReadRestricted::Unknown` if either table is unreadable (e.g. 403 for non-admins).
pub async fn check_kb_base_read_restricted(
    client: &ReadOnlyClient,
    kb_sys_id: &str,
) -> ReadRestricted {
    if kb_sys_id.trim().is_empty() {
        return ReadRestricted::Unknown;
    }
    let Ok(safe_kb) = crate::untrusted::query_value(kb_sys_id) else {
        return ReadRestricted::Unknown;
    };
    let query = format!("kb_knowledge_base={safe_kb}");
    let mut any_unreadable = false;
    for table in ["kb_uc_can_read_mtom", "kb_uc_cannot_read_mtom"] {
        let path = format!("/api/now/table/{table}");
        match client
            .get_json::<TableListResponse>(
                &path,
                &[
                    ("sysparm_query", query.as_str()),
                    ("sysparm_limit", "1"),
                    ("sysparm_fields", "sys_id"),
                    ("sysparm_no_count", "true"),
                ],
            )
            .await
        {
            Ok(resp) if !resp.result.is_empty() => return ReadRestricted::True,
            Ok(_) => {}
            Err(_) => any_unreadable = true,
        }
    }
    if any_unreadable {
        ReadRestricted::Unknown
    } else {
        ReadRestricted::False
    }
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

/// Resolves the unique editable draft push target for `baseline` (KB-PUSH-4, NA-KB-3, NA-KB-18, CT-KB-109).
pub fn resolve_push_target<'a>(
    baseline: &KbVersionRow,
    all_versions: &'a [KbVersionRow],
    editable_states: &[String],
) -> Result<&'a KbVersionRow, SncfrError> {
    let editable: BTreeSet<String> = editable_states
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "published")
        .collect();

    // Check for any editable record with the same number in a different knowledge base (CT-KB-85).
    let foreign: Vec<&KbVersionRow> = all_versions
        .iter()
        .filter(|r| {
            r.number == baseline.number
                && r.knowledge_base_sys_id != baseline.knowledge_base_sys_id
                && editable.contains(&r.workflow_state)
        })
        .collect();
    if !foreign.is_empty() {
        let list = foreign
            .iter()
            .map(|r| {
                format!(
                    "  - {} version {} ({}, kb={} [{}], sys_id={})",
                    r.number,
                    r.version,
                    r.workflow_state,
                    crate::untrusted::clean(&r.knowledge_base),
                    r.knowledge_base_sys_id,
                    r.sys_id
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        return Err(SncfrError::KbError {
            code: ErrorCode::KbIdentityMismatch,
            message: format!(
                "Found editable record(s) for {} in another knowledge base:\n{list}",
                baseline.number
            ),
            remediation: Some(
                "Check out a draft in the baseline article's own knowledge base.".to_string(),
            ),
        });
    }

    let candidates: Vec<&KbVersionRow> = all_versions
        .iter()
        .filter(|r| {
            r.number == baseline.number
                && r.knowledge_base_sys_id == baseline.knowledge_base_sys_id
                && r.class == baseline.class
                && r.article_type == baseline.article_type
                && r.workflow_state != "published"
                && editable.contains(&r.workflow_state)
        })
        .collect();

    match candidates.as_slice() {
        [one] => Ok(*one),
        [] => {
            let versions_summary = all_versions
                .iter()
                .filter(|r| r.knowledge_base_sys_id == baseline.knowledge_base_sys_id)
                .map(|r| format!("{} {}", r.version, r.workflow_state))
                .collect::<Vec<_>>()
                .join(", ");
            Err(SncfrError::KbError {
                code: ErrorCode::NoEditableVersion,
                message: format!(
                    "No editable draft of {}. Versions: {versions_summary}.\n\
                     A draft is created by Check out in ServiceNow, by the knowledge base owner or a manager\n\
                     (ask them if you cannot). If a version is in review, wait for it to be published or\n\
                     returned to draft.",
                    baseline.number
                ),
                remediation: Some(
                    "Check out a draft version in ServiceNow, then re-run `sncfr kb push`."
                        .to_string(),
                ),
            })
        }
        many => {
            let list = many
                .iter()
                .map(|r| {
                    format!(
                        "  - version {} ({}, sys_id={})",
                        r.version, r.workflow_state, r.sys_id
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Err(SncfrError::KbError {
                code: ErrorCode::KbAmbiguousVersion,
                message: format!(
                    "Multiple editable versions found for {}:\n{list}",
                    baseline.number
                ),
                remediation: Some(
                    "Resolve the duplicate draft in ServiceNow before pushing.".to_string(),
                ),
            })
        }
    }
}

/// Result of comparing a draft version against the baseline record (KB-PUSH-5, CT-KB-41b, CT-KB-106).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftComparison {
    pub body_changed: bool,
    pub metadata_changed: bool,
    pub matches_baseline: bool,
}

/// Maps draft attachment `sys_id`s back to baseline `sys_id`s when file name, size, and SHA-256
/// match (F-7 checkout copies attachments under new sys_ids; KB-PUSH-5, CT-KB-41b, CT-KB-106).
pub fn match_draft_attachments(
    draft_atts: &[RemoteAttachment],
    baseline_entries: &[crate::kb::model::AttachmentEntry],
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for d in draft_atts {
        let d_hash = match &d.hash {
            Some(h) if !h.is_empty() => h.as_str(),
            _ => continue,
        };
        if let Some(base) = baseline_entries.iter().find(|b| {
            let base_remote = b
                .remote_name
                .as_deref()
                .unwrap_or_else(|| b.local.strip_prefix("assets/").unwrap_or(&b.local));
            base_remote == d.file_name
                && b.size == d.size_bytes
                && b.sha256.as_deref() == Some(d_hash)
        }) {
            map.insert(
                d.sys_id.to_ascii_lowercase(),
                base.sys_id.to_ascii_lowercase(),
            );
        }
    }
    map
}

/// Compares `draft` against `baseline` after mapping checkout-copied attachment `sys_id`s (KB-PUSH-5).
pub fn compare_draft_against_baseline(
    draft: &KbVersionRow,
    baseline: &KbVersionRow,
    draft_to_base_att: &BTreeMap<String, String>,
) -> DraftComparison {
    let mut normalized_draft_body = draft.body.clone().unwrap_or_default();
    for (draft_id, base_id) in draft_to_base_att {
        normalized_draft_body = normalized_draft_body.replace(draft_id, base_id);
        normalized_draft_body =
            normalized_draft_body.replace(&draft_id.to_ascii_uppercase(), base_id);
    }
    let base_body = baseline.body.as_deref().unwrap_or("");
    let body_changed = crate::kb::canonical::canonical_hash(&normalized_draft_body)
        != crate::kb::canonical::canonical_hash(base_body);
    let metadata_changed = draft.short_description != baseline.short_description
        || draft.extra_fields != baseline.extra_fields;
    DraftComparison {
        body_changed,
        metadata_changed,
        matches_baseline: !body_changed && !metadata_changed,
    }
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

        // ADR-0006 Defect #4: moved article with older outdated version in prior KB resolves cleanly.
        let moved = vec![
            mk_row("aaa", "1.0", "outdated", false, "kb_old"),
            mk_row("bbb", "2.0", "published", true, "kb_new"),
        ];
        let picked = select_version(&moved, "KB0001234", None).unwrap();
        assert_eq!(picked.version, "2.0");
        assert_eq!(picked.knowledge_base_sys_id, "kb_new");
    }

    /// CT-KB-109: Push-target resolution: one draft; none; two; foreign draft in another KB.
    #[test]
    fn ct_kb_109_push_target_resolution() {
        let base = mk_row("bbb", "2.0", "published", true, "kb1");
        let draft = mk_row("ccc", "2.01", "draft", false, "kb1");
        let draft2 = mk_row("ddd", "2.02", "draft", false, "kb1");
        let foreign = mk_row("eee", "2.01", "draft", false, "kb2");
        let editable = vec!["draft".to_string()];

        // One draft -> ok
        let one_draft = [base.clone(), draft.clone()];
        let target = resolve_push_target(&base, &one_draft, &editable).unwrap();
        assert_eq!(target.sys_id, "ccc");

        // None -> exit 5 NO_EDITABLE_VERSION
        let none = resolve_push_target(&base, std::slice::from_ref(&base), &editable).unwrap_err();
        assert_eq!(none.code(), ErrorCode::NoEditableVersion);
        assert!(none.to_string().contains("2.0 published"));

        // Two drafts -> exit 2 KB_AMBIGUOUS_VERSION
        let two =
            resolve_push_target(&base, &[base.clone(), draft, draft2], &editable).unwrap_err();
        assert_eq!(two.code(), ErrorCode::KbAmbiguousVersion);

        // Foreign draft in another KB -> exit 2 KB_IDENTITY_MISMATCH
        let f_err = resolve_push_target(&base, &[base.clone(), foreign], &editable).unwrap_err();
        assert_eq!(f_err.code(), ErrorCode::KbIdentityMismatch);
    }

    /// CT-KB-41b (no conflict) & CT-KB-106: Checkout-copied attachments compare equal when hashes match,
    /// and different when bytes or `short_description` differ.
    #[test]
    fn ct_kb_41b_and_106_draft_comparison_with_attachment_mapping() {
        let mut base = mk_row("bbb", "2.0", "published", true, "kb1");
        base.body = Some(
            "<p><img src=\"/sys_attachment.do?sys_id=1a2b0000000000000000000000000001\"></p>"
                .into(),
        );

        let mut draft = mk_row("ccc", "2.01", "draft", false, "kb1");
        draft.body = Some(
            "<p><img src=\"/sys_attachment.do?sys_id=2a2b0000000000000000000000000001\"></p>"
                .into(),
        );

        let base_entries = vec![crate::kb::model::AttachmentEntry {
            sys_id: "1a2b0000000000000000000000000001".into(),
            local: "assets/net.png".into(),
            remote_name: None,
            content_type: "image/png".into(),
            size: 100,
            sha256: Some("deadbeef".into()),
            referenced: true,
            missing: None,
        }];
        let draft_atts_same = vec![RemoteAttachment {
            sys_id: "2a2b0000000000000000000000000001".into(),
            file_name: "net.png".into(),
            content_type: "image/png".into(),
            size_bytes: 100,
            hash: Some("deadbeef".into()),
        }];
        let map_same = match_draft_attachments(&draft_atts_same, &base_entries);
        let cmp_same = compare_draft_against_baseline(&draft, &base, &map_same);
        assert!(cmp_same.matches_baseline);

        // CT-KB-106: same name & size, different bytes (hash) -> does not map -> conflict!
        let draft_atts_diff = vec![RemoteAttachment {
            sys_id: "2a2b0000000000000000000000000001".into(),
            file_name: "net.png".into(),
            content_type: "image/png".into(),
            size_bytes: 100,
            hash: Some("cafebabe".into()),
        }];
        let map_diff = match_draft_attachments(&draft_atts_diff, &base_entries);
        let cmp_diff = compare_draft_against_baseline(&draft, &base, &map_diff);
        assert!(!cmp_diff.matches_baseline);
        assert!(cmp_diff.body_changed);

        // CT-KB-106: short_description edited -> metadata_changed!
        let mut draft_meta = draft.clone();
        draft_meta.short_description = "Edited by colleague".into();
        let cmp_meta = compare_draft_against_baseline(&draft_meta, &base, &map_same);
        assert!(!cmp_meta.matches_baseline);
        assert!(cmp_meta.metadata_changed);
    }
}
