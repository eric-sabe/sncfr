//! Bulk Knowledge Base export with keyset paging, incremental skip, restricted skip,
//! and resumable progress (KB-BULK-1..7, NA-KB-1, NA-KB-24).
//!
//! Holds `&ReadOnlyClient` only (KB-BULK-7).

use crate::client::ReadOnlyClient;
use crate::error::SncfrError;
use crate::kb::fsio::{ArticleDir, validate_kb_number};
use crate::kb::model::ReadRestricted;
use crate::kb::pull::{PullOptions, pull_resolved_row};
use crate::kb::remote::{
    KbVersionRow, check_kb_base_read_restricted, extract_dv, fetch_record_by_sys_id,
    kb_query_fields, parse_kb_row,
};
use crate::output::ResolvedOutputFormat;
use crate::pack::merged::MergedKb;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Bulk export selection parameters (stored in `.snkb-bulk.json` for `--resume` equality check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkSelection {
    pub knowledge_base: String,
    pub category: Option<String>,
    pub state: String,
    pub since: Option<String>,
    pub limit: Option<usize>,
    pub include_restricted: bool,
    pub no_attachments: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkArticleResult {
    pub number: String,
    pub sys_id: String,
    pub status: String, // "exported" | "skipped" | "restricted" | "failed"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkState {
    pub selection: BulkSelection,
    pub cursor: Option<String>,
    pub exported: usize,
    pub skipped: usize,
    pub restricted: usize,
    pub failed: usize,
    pub results: Vec<BulkArticleResult>,
}

#[derive(Debug, Clone)]
pub struct BulkOptions {
    pub root: PathBuf,
    pub selection: BulkSelection,
    pub resume: bool,
    pub page_size: usize,
}

#[derive(Debug, Deserialize)]
struct TableListResponse {
    result: Vec<Value>,
}

/// Resolves `--knowledge-base <sys_id|exact title>` to a 32-hex `kb_knowledge_base` sys_id (KB-BULK-1).
pub async fn resolve_knowledge_base(
    client: &ReadOnlyClient,
    kb_arg: &str,
) -> Result<String, SncfrError> {
    if crate::untrusted::is_sys_id(kb_arg) {
        return Ok(kb_arg.to_string());
    }
    let safe = crate::untrusted::query_value(kb_arg)?;
    let query = format!("title={safe}");
    let resp: TableListResponse = client
        .get_json(
            "/api/now/table/kb_knowledge_base",
            &[
                ("sysparm_query", query.as_str()),
                ("sysparm_fields", "sys_id,title"),
                ("sysparm_display_value", "all"),
                ("sysparm_exclude_reference_link", "true"),
                ("sysparm_no_count", "true"),
            ],
        )
        .await?;
    match resp.result.as_slice() {
        [] => Err(SncfrError::NotFound {
            identifier: kb_arg.to_string(),
            table: Some("kb_knowledge_base".to_string()),
        }),
        [one] => Ok(extract_dv(one, "sys_id")
            .map(|(v, _)| v)
            .unwrap_or_default()),
        many => {
            let list = many
                .iter()
                .map(|r| {
                    let id = extract_dv(r, "sys_id").map(|(v, _)| v).unwrap_or_default();
                    let title = extract_dv(r, "title").map(|(_, d)| d).unwrap_or_default();
                    format!("  - {} ({id})", crate::untrusted::inline(&title))
                })
                .collect::<Vec<_>>()
                .join("\n");
            Err(SncfrError::InvalidArgs {
                message: format!(
                    "Knowledge base title '{}' matched {} knowledge bases:\n{list}",
                    crate::untrusted::inline(kb_arg),
                    many.len()
                ),
                remediation: Some("Re-run with the exact knowledge base `sys_id`.".to_string()),
            })
        }
    }
}

/// Highest-precedence exit code among bulk failures (KB-BULK-6: 4, 10, 11, 2, 5, 7).
pub fn bulk_exit_precedence(codes: &[u8]) -> Option<u8> {
    const ORDER: &[u8] = &[4, 10, 11, 2, 5, 7];
    for &c in ORDER {
        if codes.contains(&c) {
            return Some(c);
        }
    }
    codes.first().copied()
}

/// Loads and validates `<root>/.snkb-bulk.json` for `--resume` before any network request
/// (KB-BULK-4, CT-KB-108).
pub fn load_resume_state(root: &Path, expected: &BulkSelection) -> Result<BulkState, SncfrError> {
    let path = root.join(".snkb-bulk.json");
    let raw = fs::read_to_string(&path).map_err(|e| SncfrError::InvalidArgs {
        message: format!(
            "Cannot resume bulk export: failed to read '{}': {e}",
            path.display()
        ),
        remediation: Some("Run without `--resume` to start a new bulk export.".to_string()),
    })?;
    let state: BulkState = serde_json::from_str(&raw).map_err(|e| SncfrError::InvalidArgs {
        message: format!("Invalid .snkb-bulk.json: {e}"),
        remediation: Some("Delete .snkb-bulk.json and run without `--resume`.".to_string()),
    })?;
    if &state.selection != expected {
        return Err(SncfrError::InvalidArgs {
            message: format!(
                "Bulk resume selection mismatch.\n  Stored: {:?}\n  CLI:    {:?}",
                state.selection, expected
            ),
            remediation: Some(
                "Pass the same filters as the interrupted run, or omit `--resume` to start fresh."
                    .to_string(),
            ),
        });
    }
    if let Some(ref cur) = state.cursor
        && !crate::untrusted::is_sys_id(cur)
    {
        return Err(SncfrError::InvalidArgs {
            message: format!(
                "Invalid bulk resume cursor '{}': expected a 32-hex sys_id.",
                crate::untrusted::inline(cur)
            ),
            remediation: Some("Delete .snkb-bulk.json and start a new bulk export.".to_string()),
        });
    }
    Ok(state)
}

fn save_bulk_state(root: &Path, state: &BulkState) -> Result<(), SncfrError> {
    if !root.exists() {
        fs::create_dir_all(root).map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to create root '{}': {e}", root.display()),
            remediation: None,
        })?;
    }
    let final_path = root.join(".snkb-bulk.json");
    let tmp_path = root.join(format!(".snkb-bulk.json.tmp.{}", std::process::id()));
    let mut json = serde_json::to_string_pretty(state).map_err(|e| SncfrError::InvalidArgs {
        message: format!("Failed to serialize bulk state: {e}"),
        remediation: None,
    })?;
    json.push('\n');
    fs::write(&tmp_path, json.as_bytes()).map_err(|e| SncfrError::InvalidArgs {
        message: format!("Failed to write '{}': {e}", tmp_path.display()),
        remediation: None,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, &final_path).map_err(|e| SncfrError::InvalidArgs {
        message: format!("Failed to commit '{}': {e}", final_path.display()),
        remediation: None,
    })?;
    Ok(())
}

/// Executes bulk keyset-paged export over a knowledge base (KB-BULK-1..7).
pub async fn execute_kb_bulk_pull(
    client: &ReadOnlyClient,
    opts: &BulkOptions,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<(String, Option<u8>), SncfrError> {
    if !kb.safety_key_conflicts.is_empty() {
        return Err(SncfrError::PackInvalid {
            pack: "merged".to_string(),
            problems: kb.safety_key_conflicts.clone(),
        });
    }

    // Validate resume state BEFORE any network request (CT-KB-108).
    let mut state = if opts.resume {
        load_resume_state(&opts.root, &opts.selection)?
    } else {
        BulkState {
            selection: opts.selection.clone(),
            cursor: None,
            exported: 0,
            skipped: 0,
            restricted: 0,
            failed: 0,
            results: Vec::new(),
        }
    };

    let kb_sys_id = resolve_knowledge_base(client, &opts.selection.knowledge_base).await?;
    let page_size = opts.page_size.clamp(1, 500);
    let mut cursor: Option<String> = state.cursor.clone();
    let mut last_progress = Instant::now();

    // Pass 1: collect metadata rows via keyset paging (`sys_id>` ordered by `sys_id`, KB-BULK-3)
    // without fetching bodies so incremental skips send zero body or attachment downloads (KB-BULK-5).
    let mut all_rows: Vec<KbVersionRow> = Vec::new();
    let meta_fields = kb_query_fields(kb, false);
    let safe_kb = crate::untrusted::query_value(&kb_sys_id)?;
    let safe_state = crate::untrusted::query_value(&opts.selection.state)?;

    loop {
        let mut terms = vec![
            format!("{}={safe_kb}", kb.field_names.knowledge_base),
            format!("{}={safe_state}", kb.field_names.workflow_state),
        ];
        if let Some(cat) = &opts.selection.category {
            let safe_cat = crate::untrusted::query_value(cat)?;
            terms.push(format!("{}={safe_cat}", kb.field_names.category));
        }
        if let Some(since) = &opts.selection.since {
            let safe_since = crate::untrusted::query_value(since)?;
            terms.push(format!("sys_updated_on>={safe_since}"));
        }
        if let Some(ref cur) = cursor {
            terms.push(format!("sys_id>{cur}"));
        }
        terms.push("ORDERBYsys_id".to_string());
        let query = terms.join("^");
        let limit_str = page_size.to_string();

        let resp: TableListResponse = client
            .get_json(
                "/api/now/table/kb_knowledge",
                &[
                    ("sysparm_query", query.as_str()),
                    ("sysparm_fields", meta_fields.as_str()),
                    ("sysparm_limit", limit_str.as_str()),
                    ("sysparm_display_value", "all"),
                    ("sysparm_exclude_reference_link", "true"),
                    ("sysparm_no_count", "true"),
                ],
            )
            .await?;

        let count = resp.result.len();
        if count == 0 {
            break;
        }
        for raw in &resp.result {
            let parsed = parse_kb_row(raw, kb, None);
            cursor = Some(parsed.sys_id.clone());
            all_rows.push(parsed);
            if let Some(lim) = opts.selection.limit
                && all_rows.len() >= lim
            {
                break;
            }
        }
        if opts
            .selection
            .limit
            .is_some_and(|lim| all_rows.len() >= lim)
            || count < page_size
        {
            break;
        }
    }

    // Detect duplicate article numbers in selection (F-4, KB-BULK-1, CT-KB-98).
    let mut number_counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in &all_rows {
        *number_counts.entry(r.number.clone()).or_insert(0) += 1;
    }
    let duplicate_numbers: BTreeSet<String> = number_counts
        .into_iter()
        .filter(|(_, c)| *c > 1)
        .map(|(n, _)| n)
        .collect();

    let mut failure_codes: Vec<u8> = Vec::new();
    let mut kb_level_restricted: Option<ReadRestricted> = None;
    for meta_row in all_rows {
        state.cursor = Some(meta_row.sys_id.clone());

        // Validate instance-sourced KB number (NA-KB-6, CT-KB-98).
        if validate_kb_number(&meta_row.number).is_err() {
            state.failed += 1;
            failure_codes.push(2);
            state.results.push(BulkArticleResult {
                number: meta_row.number,
                sys_id: meta_row.sys_id,
                status: "failed".to_string(),
                exit_code: Some(2),
                error: Some("KB_UNSAFE_PATH: invalid KB number".to_string()),
            });
            continue;
        }

        // Duplicate number in selection -> per-article failure, write neither (KB-BULK-1, CT-KB-98).
        if duplicate_numbers.contains(&meta_row.number) {
            state.failed += 1;
            failure_codes.push(2);
            state.results.push(BulkArticleResult {
                number: meta_row.number,
                sys_id: meta_row.sys_id,
                status: "failed".to_string(),
                exit_code: Some(2),
                error: Some("KB_AMBIGUOUS_VERSION: duplicate KB number in selection".to_string()),
            });
            continue;
        }

        // Incremental skip when local state already matches `sys_id` and `sys_mod_count` (KB-BULK-5, CT-KB-49b).
        let dir_path = opts.root.join(&meta_row.number);
        if dir_path.join(".snkb-state.json").exists()
            && let Ok(art) = ArticleDir::open(&dir_path)
            && let Ok(st) = art.check_consistency()
            && st.remote.sys_id == meta_row.sys_id
            && st.remote.sys_mod_count == meta_row.sys_mod_count
        {
            state.skipped += 1;
            state.results.push(BulkArticleResult {
                number: meta_row.number,
                sys_id: meta_row.sys_id,
                status: "skipped".to_string(),
                exit_code: None,
                error: None,
            });
            continue;
        }

        // Restricted skip unless `--include-restricted` (OQ-KB-10, CT-KB-103, ADR-0006):
        // probe `kb_uc_can_read_mtom` / `kb_uc_cannot_read_mtom` once per KB when article-level
        // fields are empty so `read_restricted: unknown` / `true` articles are skipped.
        if !opts.selection.include_restricted {
            let effective_restricted = if meta_row.read_restricted == ReadRestricted::False {
                if kb_level_restricted.is_none() {
                    kb_level_restricted =
                        Some(check_kb_base_read_restricted(client, &kb_sys_id).await);
                }
                kb_level_restricted.unwrap_or(ReadRestricted::Unknown)
            } else {
                meta_row.read_restricted
            };
            if effective_restricted != ReadRestricted::False {
                state.restricted += 1;
                state.results.push(BulkArticleResult {
                    number: meta_row.number,
                    sys_id: meta_row.sys_id,
                    status: "restricted".to_string(),
                    exit_code: None,
                    error: None,
                });
                continue;
            }
        }

        // Fetch full record body (and template table if needed) and export.
        let table = if meta_row.class.starts_with("kb_template_")
            && kb.templates.contains_key(&meta_row.class)
        {
            meta_row.class.as_str()
        } else {
            "kb_knowledge"
        };
        let extra_cols: Vec<String> = kb
            .templates
            .get(&meta_row.class)
            .map(|t| t.fields.clone())
            .unwrap_or_default();

        match fetch_record_by_sys_id(client, table, &meta_row.sys_id, kb, &extra_cols).await {
            Ok(full_row) => {
                let pull_opts = PullOptions {
                    root: opts.root.clone(),
                    version: None,
                    no_attachments: opts.selection.no_attachments,
                    force: false,
                };
                match pull_resolved_row(client, &full_row, &pull_opts, kb).await {
                    Ok(_) => {
                        state.exported += 1;
                        state.results.push(BulkArticleResult {
                            number: meta_row.number,
                            sys_id: meta_row.sys_id,
                            status: "exported".to_string(),
                            exit_code: None,
                            error: None,
                        });
                    }
                    Err(err) => {
                        let code = err.code().exit_code();
                        if code == 3 {
                            let _ = save_bulk_state(&opts.root, &state);
                            return Err(err);
                        }
                        state.failed += 1;
                        failure_codes.push(code);
                        state.results.push(BulkArticleResult {
                            number: meta_row.number,
                            sys_id: meta_row.sys_id,
                            status: "failed".to_string(),
                            exit_code: Some(code),
                            error: Some(err.to_string()),
                        });
                    }
                }
            }
            Err(err) => {
                let code = err.code().exit_code();
                if code == 3 {
                    let _ = save_bulk_state(&opts.root, &state);
                    return Err(err);
                }
                state.failed += 1;
                failure_codes.push(code);
                state.results.push(BulkArticleResult {
                    number: meta_row.number,
                    sys_id: meta_row.sys_id,
                    status: "failed".to_string(),
                    exit_code: Some(code),
                    error: Some(err.to_string()),
                });
            }
        }
        if last_progress.elapsed() >= Duration::from_secs(10) {
            eprintln!(
                "exported {}, skipped {}, failed {}",
                state.exported, state.skipped, state.failed
            );
            let _ = save_bulk_state(&opts.root, &state);
            last_progress = Instant::now();
        }
    }

    save_bulk_state(&opts.root, &state)?;

    let rendered = match fmt {
        ResolvedOutputFormat::Json => {
            serde_json::to_string_pretty(&state).unwrap_or_else(|_| "{}".into())
        }
        ResolvedOutputFormat::Yaml => {
            serde_yaml::to_string(&state).unwrap_or_else(|_| "---\n".into())
        }
        _ => format!(
            "Bulk pull complete: exported {}, skipped {}, restricted {}, failed {}",
            state.exported, state.skipped, state.restricted, state.failed
        ),
    };

    Ok((rendered, bulk_exit_precedence(&failure_codes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// CT-KB-108: `.snkb-bulk.json` selection mismatch or injected cursor exits 2 before any request.
    #[test]
    fn ct_kb_108_resume_selection_and_cursor_guards() {
        let tmp = TempDir::new().unwrap();
        let sel_a = BulkSelection {
            knowledge_base: "0a1b0000000000000000000000000001".into(),
            category: None,
            state: "published".into(),
            since: None,
            limit: None,
            include_restricted: false,
            no_attachments: false,
        };
        let mut sel_b = sel_a.clone();
        sel_b.knowledge_base = "0a1b0000000000000000000000000009".into();

        // Missing file -> exit 2
        assert_eq!(
            load_resume_state(tmp.path(), &sel_a)
                .unwrap_err()
                .code()
                .exit_code(),
            2
        );

        // Selection mismatch -> exit 2
        let st = BulkState {
            selection: sel_b,
            cursor: Some("b0000000000000000000000000000001".into()),
            exported: 1,
            skipped: 0,
            restricted: 0,
            failed: 0,
            results: vec![],
        };
        save_bulk_state(tmp.path(), &st).unwrap();
        assert_eq!(
            load_resume_state(tmp.path(), &sel_a)
                .unwrap_err()
                .code()
                .exit_code(),
            2
        );

        // Injected cursor -> exit 2
        let bad_cur = BulkState {
            selection: sel_a.clone(),
            cursor: Some("x^ORactive=true".into()),
            exported: 1,
            skipped: 0,
            restricted: 0,
            failed: 0,
            results: vec![],
        };
        save_bulk_state(tmp.path(), &bad_cur).unwrap();
        assert_eq!(
            load_resume_state(tmp.path(), &sel_a)
                .unwrap_err()
                .code()
                .exit_code(),
            2
        );
    }

    #[test]
    fn bulk_exit_precedence_order() {
        assert_eq!(bulk_exit_precedence(&[]), None);
        assert_eq!(bulk_exit_precedence(&[7, 5, 2, 11, 10, 4]), Some(4));
        assert_eq!(bulk_exit_precedence(&[7, 2, 10]), Some(10));
        assert_eq!(bulk_exit_precedence(&[7, 2, 11]), Some(11));
    }
}
