//! Conflict detection and `sncfr kb refresh [--mark-merged]` (KB-CONF-1..6, NA-KB-17,
//! CT-KB-40, 42, 44, 44b, 44c, 84c).
//!
//! Holds `&ReadOnlyClient` only (AN-KB-1, NA-KB-1).

use crate::client::ReadOnlyClient;
use crate::error::{ErrorCode, SncfrError};
use crate::kb::canonical::canonical_hash;
use crate::kb::convert::{CONVERTER_VERSION, HtmlToMdOptions, html_to_markdown};
use crate::kb::diff::unified_line_diff;
use crate::kb::fsio::ArticleDir;
use crate::kb::model::{
    MAX_METADATA_BYTES, MAX_STATE_BYTES, Metadata, RemoteState, ServiceNowIdentity, StateFinding,
    SyncState, sha256_hex,
};
use crate::kb::remote::{
    KbVersionRow, compare_draft_against_baseline, fetch_attachments, fetch_record_by_sys_id,
    fetch_versions_by_number, match_draft_attachments, resolve_push_target,
};
use crate::kb::validate::{map_fsio_error, resolve_article_dir};
use crate::output::ResolvedOutputFormat;
use crate::pack::merged::MergedKb;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Metadata stored inside `.snkb-remote/remote.json` by `kb refresh` (KB-CONF-4, KB-CONF-5).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshSnapshot {
    pub sys_id: String,
    pub class: String,
    pub number: String,
    pub version: String,
    pub workflow_state: String,
    pub sys_mod_count: u64,
    pub body_sha256_canonical: String,
}

/// Result of inspecting both the baseline record and push target (if any) for remote changes (KB-CONF-1).
#[derive(Debug, Clone)]
pub struct ConflictCheck {
    pub baseline_changed: bool,
    pub baseline_touched: bool,
    pub draft_changed: bool,
    pub draft_own_unconfirmed: bool,
    pub changed_record_label: Option<String>,
    pub target_to_fetch: KbVersionRow,
}

/// Evaluates KB-CONF-1 across the baseline record and (optional) push target draft.
pub async fn check_remote_conflicts(
    client: &ReadOnlyClient,
    state: &SyncState,
    kb: &MergedKb,
) -> Result<ConflictCheck, SncfrError> {
    let versions = fetch_versions_by_number(client, &state.remote.number, kb, true).await?;
    let baseline = versions
        .iter()
        .find(|r| r.sys_id == state.remote.sys_id)
        .cloned()
        .ok_or_else(|| SncfrError::NotFound {
            identifier: format!("{} ({})", state.remote.number, state.remote.sys_id),
            table: Some("kb_knowledge".to_string()),
        })?;

    let base_canon = canonical_hash(baseline.body.as_deref().unwrap_or(""));
    let baseline_changed = base_canon != state.remote.body_sha256_canonical;
    let baseline_touched =
        !baseline_changed && baseline.sys_mod_count != state.remote.sys_mod_count;

    let mut draft_changed = false;
    let mut draft_own_unconfirmed = false;
    let mut changed_record_label = None;
    let mut target_to_fetch = baseline.clone();

    if baseline_changed {
        changed_record_label = Some(format!(
            "baseline version {} ({}), body differs from sync state",
            baseline.version, baseline.workflow_state
        ));
    } else if let Ok(draft) = resolve_push_target(&baseline, &versions, &kb.editable_states)
        && draft.sys_id != baseline.sys_id
    {
        let draft_atts = fetch_attachments(client, &draft.class, &draft.sys_id)
            .await
            .unwrap_or_default();
        let att_map = match_draft_attachments(&draft_atts, &state.attachments);
        let cmp = compare_draft_against_baseline(draft, &baseline, &att_map);

        if !cmp.matches_baseline {
            let draft_canon = canonical_hash(draft.body.as_deref().unwrap_or(""));
            let is_own_pending = state.pending_push.as_ref().is_some_and(|pp| {
                pp.draft_sys_id == draft.sys_id
                    && (pp.returned_canonical_sha256.as_deref() == Some(draft_canon.as_str())
                        || pp.sent_canonical_sha256 == draft_canon)
            });
            if is_own_pending {
                draft_own_unconfirmed = true;
            } else {
                draft_changed = true;
                changed_record_label = Some(format!(
                    "draft {}, body {}, metadata {}",
                    draft.version,
                    if cmp.body_changed {
                        "differs from the baseline"
                    } else {
                        "unchanged"
                    },
                    if cmp.metadata_changed {
                        "differs from the baseline"
                    } else {
                        "unchanged"
                    }
                ));
                target_to_fetch = draft.clone();
            }
        }
    }

    Ok(ConflictCheck {
        baseline_changed,
        baseline_touched,
        draft_changed,
        draft_own_unconfirmed,
        changed_record_label,
        target_to_fetch,
    })
}

/// Executes `sncfr kb refresh <number|dir>` or `sncfr kb refresh --mark-merged <number|dir>` (KB-CONF-4, KB-CONF-5).
pub async fn execute_kb_refresh(
    client: &ReadOnlyClient,
    target: &str,
    mark_merged: bool,
    root: &Path,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    let dir = resolve_article_dir(target, root)?;
    if mark_merged {
        mark_merged_from_fresh_read(client, &dir, kb, fmt).await
    } else {
        fetch_into_snkb_remote(client, &dir, kb, fmt).await
    }
}

async fn fetch_into_snkb_remote(
    client: &ReadOnlyClient,
    dir: &Path,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    let article = ArticleDir::open(dir).map_err(map_fsio_error)?;
    let state = article.check_consistency().map_err(map_fsio_error)?;

    let check = check_remote_conflicts(client, &state, kb).await?;
    let row = check.target_to_fetch;

    let remote_html = row.body.clone().unwrap_or_default();
    let mut id_to_local = BTreeMap::new();
    for att in &state.attachments {
        if att.missing.is_none() {
            id_to_local.insert(att.sys_id.to_ascii_lowercase(), att.local.clone());
        }
    }
    let remote_md = html_to_markdown(
        &remote_html,
        &HtmlToMdOptions {
            attachment_map: id_to_local,
            max_body_bytes: kb.max_body_bytes,
        },
    )
    .output;

    let remote_meta = Metadata {
        servicenow: ServiceNowIdentity {
            number: row.number.clone(),
            sys_id: row.sys_id.clone(),
            class: row.class.clone(),
            article_type: row.article_type.clone(),
            knowledge_base: row.knowledge_base.clone(),
            knowledge_base_sys_id: row.knowledge_base_sys_id.clone(),
            category: row.category.clone(),
            category_sys_id: row.category_sys_id.clone(),
            version: row.version.clone(),
            workflow_state: row.workflow_state.clone(),
        },
        title: row.short_description.clone(),
        fields: row
            .extra_fields
            .iter()
            .map(|(k, v)| (k.clone(), serde_yaml::Value::String(v.clone())))
            .collect(),
        read_restricted: row.read_restricted,
        management: Default::default(),
        extra: BTreeMap::new(),
    };
    let remote_meta_yaml = remote_meta
        .to_yaml_string()
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;

    let snapshot = RefreshSnapshot {
        sys_id: row.sys_id.clone(),
        class: row.class.clone(),
        number: row.number.clone(),
        version: row.version.clone(),
        workflow_state: row.workflow_state.clone(),
        sys_mod_count: row.sys_mod_count,
        body_sha256_canonical: canonical_hash(&remote_html),
    };
    let mut snapshot_json =
        serde_json::to_string_pretty(&snapshot).map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;
    snapshot_json.push('\n');

    // Write `.snkb-remote/` without touching article.md, metadata.yaml, original.html, or sync state (KB-CONF-4).
    article
        .write_remote_file(".gitignore", b"*\n")
        .map_err(map_fsio_error)?;
    article
        .write_remote_file("remote.html", remote_html.as_bytes())
        .map_err(map_fsio_error)?;
    article
        .write_remote_file("remote.md", remote_md.as_bytes())
        .map_err(map_fsio_error)?;
    article
        .write_remote_file("remote-metadata.yaml", remote_meta_yaml.as_bytes())
        .map_err(map_fsio_error)?;
    article
        .write_remote_file("remote.json", snapshot_json.as_bytes())
        .map_err(map_fsio_error)?;

    match fmt {
        ResolvedOutputFormat::Json => Ok(serde_json::to_string_pretty(&serde_json::json!({
            "action": "refreshed",
            "number": row.number,
            "fetched_sys_id": row.sys_id,
            "fetched_version": row.version,
            "fetched_workflow_state": row.workflow_state,
            "remote_dir": dir.join(".snkb-remote").display().to_string(),
        }))
        .unwrap_or_else(|_| "{}".into())),
        _ => Ok(format!(
            "Fetched {} version {} ({}, sys_id {}) into {}/.snkb-remote/.\n\
             article.md, metadata.yaml, original.html, and .snkb-state.json were not modified.\n\
             Next: merge .snkb-remote/remote.md into article.md\n\
                   then run `sncfr kb refresh --mark-merged {}`.",
            crate::untrusted::inline(&row.number),
            crate::untrusted::inline(&row.version),
            crate::untrusted::inline(&row.workflow_state),
            row.sys_id,
            dir.display(),
            crate::untrusted::inline(&row.number),
        )),
    }
}

async fn mark_merged_from_fresh_read(
    client: &ReadOnlyClient,
    dir: &Path,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    let article = ArticleDir::open(dir).map_err(map_fsio_error)?;
    let old_state = article.check_consistency().map_err(map_fsio_error)?;

    // Require `.snkb-remote/remote.json` (KB-CONF-5, CT-KB-44c).
    let snap_bytes = article
        .read_remote_file("remote.json", MAX_STATE_BYTES)
        .map_err(|_| SncfrError::KbError {
            code: ErrorCode::KbRefreshStale,
            message: format!(
                "Missing .snkb-remote/remote.json in '{}'; run `sncfr kb refresh` first.",
                dir.display()
            ),
            remediation: Some(format!(
                "Run `sncfr kb refresh {}`, merge manually, then `--mark-merged`.",
                old_state.remote.number
            )),
        })?;
    let snap: RefreshSnapshot =
        serde_json::from_slice(&snap_bytes).map_err(|e| SncfrError::KbError {
            code: ErrorCode::KbRefreshStale,
            message: format!("Invalid .snkb-remote/remote.json: {e}"),
            remediation: Some("Re-run `sncfr kb refresh`.".to_string()),
        })?;

    // Re-read the record fresh from ServiceNow (NA-KB-17: never trust `.snkb-remote/*` as baseline!).
    let fresh = fetch_record_by_sys_id(client, &snap.class, &snap.sys_id, kb, &[]).await?;
    let fresh_html = fresh.body.clone().unwrap_or_default();
    let fresh_canon = canonical_hash(&fresh_html);
    if fresh.sys_mod_count != snap.sys_mod_count || fresh_canon != snap.body_sha256_canonical {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbRefreshStale,
            message: format!(
                "Remote record {} ({}) changed since `kb refresh` (sys_mod_count {} -> {}).",
                fresh.number, fresh.version, snap.sys_mod_count, fresh.sys_mod_count
            ),
            remediation: Some(format!(
                "Re-run `sncfr kb refresh {}` to inspect the latest remote version.",
                fresh.number
            )),
        });
    }

    // Print hunks of fresh read absent from `article.md` before advancing baseline (KB-CONF-5, CT-KB-44c).
    let mut id_to_local = BTreeMap::new();
    for att in &old_state.attachments {
        if att.missing.is_none() {
            id_to_local.insert(att.sys_id.to_ascii_lowercase(), att.local.clone());
        }
    }
    let fresh_conv = html_to_markdown(
        &fresh_html,
        &HtmlToMdOptions {
            attachment_map: id_to_local,
            max_body_bytes: kb.max_body_bytes,
        },
    );
    let local_md = article
        .read_top_file_opt("article.md", kb.max_body_bytes)
        .map_err(map_fsio_error)?
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let unmerged_hunks = unified_line_diff(&local_md, &fresh_conv.output);
    let removed_from_remote: Vec<&String> = unmerged_hunks
        .iter()
        .filter(|l| l.starts_with('+') || l.starts_with("@@"))
        .collect();
    if !removed_from_remote.is_empty() {
        eprintln!(
            "These remote changes are not in article.md; your next push will remove them from the draft."
        );
        for line in &removed_from_remote {
            eprintln!("  {}", crate::untrusted::inline(line));
        }
    }

    // Preserve local `article.md` and `management` block; update `original.html`, `metadata.yaml` identity, and `.snkb-state.json` from fresh read.
    let meta_bytes = article
        .read_top_file("metadata.yaml", MAX_METADATA_BYTES)
        .map_err(map_fsio_error)?;
    let mut meta = Metadata::from_yaml_str(std::str::from_utf8(&meta_bytes).unwrap_or_default())
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;
    meta.servicenow = ServiceNowIdentity {
        number: fresh.number.clone(),
        sys_id: fresh.sys_id.clone(),
        class: fresh.class.clone(),
        article_type: fresh.article_type.clone(),
        knowledge_base: fresh.knowledge_base.clone(),
        knowledge_base_sys_id: fresh.knowledge_base_sys_id.clone(),
        category: fresh.category.clone(),
        category_sys_id: fresh.category_sys_id.clone(),
        version: fresh.version.clone(),
        workflow_state: fresh.workflow_state.clone(),
    };
    let meta_hash = meta.non_management_hash();

    let new_state = SyncState {
        schema: old_state.schema,
        converter: CONVERTER_VERSION,
        remote: RemoteState {
            class: fresh.class.clone(),
            number: fresh.number.clone(),
            sys_id: fresh.sys_id.clone(),
            knowledge_base_sys_id: fresh.knowledge_base_sys_id.clone(),
            version: fresh.version.clone(),
            workflow_state: fresh.workflow_state.clone(),
            sys_mod_count: fresh.sys_mod_count,
            sys_updated_on: fresh.sys_updated_on.clone(),
            body_sha256_raw: sha256_hex(fresh_html.as_bytes()),
            body_sha256_canonical: fresh_canon,
            metadata_sha256: meta_hash.clone(),
        },
        local: old_state.local,
        findings: fresh_conv.findings.iter().map(StateFinding::from).collect(),
        attachments: old_state.attachments,
        attachments_unreadable: old_state.attachments_unreadable,
        unsupported_body: old_state.unsupported_body,
        pending_push: None,
    };

    let meta_yaml = meta.to_yaml_string().map_err(|e| SncfrError::InvalidArgs {
        message: e.to_string(),
        remediation: None,
    })?;
    let state_json = new_state
        .to_json_string()
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;

    let mut stage = article.begin_stage().map_err(map_fsio_error)?;
    stage
        .write_top_file("original.html", fresh_html.as_bytes(), false)
        .map_err(map_fsio_error)?;
    stage
        .write_top_file("metadata.yaml", meta_yaml.as_bytes(), false)
        .map_err(map_fsio_error)?;
    stage
        .write_top_file(".snkb-state.json", state_json.as_bytes(), false)
        .map_err(map_fsio_error)?;
    stage.commit().map_err(map_fsio_error)?;

    article.remove_remote_dir().map_err(map_fsio_error)?;

    match fmt {
        ResolvedOutputFormat::Json => Ok(serde_json::to_string_pretty(&serde_json::json!({
            "action": "marked_merged",
            "number": fresh.number,
            "baseline_sys_id": fresh.sys_id,
            "baseline_version": fresh.version,
            "baseline_workflow_state": fresh.workflow_state,
        }))
        .unwrap_or_else(|_| "{}".into())),
        _ => Ok(format!(
            "Baseline updated for {} to version {} ({}, sys_id {}). .snkb-remote/ removed; article.md kept.",
            crate::untrusted::inline(&fresh.number),
            crate::untrusted::inline(&fresh.version),
            crate::untrusted::inline(&fresh.workflow_state),
            fresh.sys_id
        )),
    }
}
