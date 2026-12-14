//! `sncfr kb status` — local/remote sync status, version list, freshness, converter drift,
//! and multi-article batching (KB-STAT-1..3, KB-PUSH-11, KB-CONV-9, CT-KB-46, 46b, 65, 99).

use crate::client::ReadOnlyClient;
use crate::error::SncfrError;
use crate::kb::canonical::canonical_hash;
use crate::kb::convert::CONVERTER_VERSION;
use crate::kb::fsio::{ArticleDir, FsioError};
use crate::kb::model::{
    MAX_METADATA_BYTES, ManagementMode, Metadata, PendingPush, ReadRestricted, SyncState,
    sha256_hex,
};
use crate::kb::remote::{KbVersionRow, fetch_versions_batched, resolve_push_target};
use crate::kb::validate::{map_fsio_error, resolve_article_dir};
use crate::output::ResolvedOutputFormat;
use crate::pack::merged::MergedKb;
use chrono::{Duration, NaiveDate};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Human-friendly label for ServiceNow KB workflow states (KB-PUSH-11, F-5).
pub fn workflow_state_label(state: &str) -> String {
    match state.trim().to_ascii_lowercase().as_str() {
        "draft" => "draft (saved, not submitted)".to_string(),
        "review" => "review (approval pending)".to_string(),
        "scheduled" | "scheduled_publish" | "scheduled_for_publish" => {
            "scheduled for publish".to_string()
        }
        "published" => "published".to_string(),
        "outdated" => "outdated".to_string(),
        "pending_retirement" => "pending retirement".to_string(),
        "retired" => "retired".to_string(),
        other => other.to_string(),
    }
}

/// Freshness calculation from `management.last_verified` and `review_cycle_days` (KB-STAT-2, CT-KB-46).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FreshnessStatus {
    pub last_verified: Option<String>,
    pub review_cycle_days: u32,
    pub due_on: Option<String>,
    pub overdue: bool,
}

/// Pure freshness computation with injectable `today` clock (CT-KB-46).
pub fn compute_freshness(
    last_verified: Option<&str>,
    review_cycle_days: u32,
    today: NaiveDate,
) -> FreshnessStatus {
    let parsed = last_verified.and_then(|s| NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok());
    match parsed {
        Some(lv) => {
            let due = lv + Duration::days(i64::from(review_cycle_days));
            FreshnessStatus {
                last_verified: Some(lv.format("%Y-%m-%d").to_string()),
                review_cycle_days,
                due_on: Some(due.format("%Y-%m-%d").to_string()),
                overdue: today > due,
            }
        }
        None => FreshnessStatus {
            last_verified: last_verified.map(str::to_string),
            review_cycle_days,
            due_on: None,
            overdue: false,
        },
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionSummary {
    pub version: String,
    pub workflow_state: String,
    pub sys_id: String,
    pub is_baseline: bool,
    pub is_push_target: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArticleStatus {
    pub number: String,
    pub untrusted_title: String,
    pub directory: String,
    pub inconsistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inconsistent_detail: Option<String>,
    pub mode: ManagementMode,
    pub baseline_version: String,
    pub baseline_state: String,
    pub local_changes: bool,
    pub remote_changes: bool,
    pub remote_touched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_record: Option<String>,
    pub versions: Vec<VersionSummary>,
    pub read_restricted: ReadRestricted,
    pub freshness: FreshnessStatus,
    pub converter_state: u32,
    pub converter_installed: u32,
    pub converter_drift: bool,
    pub assets_total: usize,
    pub assets_missing: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_push: Option<PendingPush>,
}

/// Discovers all article directories directly under `root` (for `--all`).
pub fn discover_article_dirs(root: &Path) -> Result<Vec<PathBuf>, SncfrError> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut dirs = Vec::new();
    for entry in fs::read_dir(root).map_err(|e| SncfrError::InvalidArgs {
        message: format!("Failed to read KB root '{}': {e}", root.display()),
        remediation: None,
    })? {
        let entry = entry.map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to read entry in '{}': {e}", root.display()),
            remediation: None,
        })?;
        let p = entry.path();
        if p.is_dir()
            && !entry.file_name().to_string_lossy().starts_with('.')
            && (p.join(".snkb-state.json").exists()
                || p.join(".snkb-commit-in-progress").exists()
                || p.join("metadata.yaml").exists())
        {
            dirs.push(p);
        }
    }
    dirs.sort();
    Ok(dirs)
}

struct LocalInspection {
    dir: PathBuf,
    number: String,
    inconsistent: Option<String>,
    state: Option<SyncState>,
    meta: Option<Metadata>,
    local_changes: bool,
}

fn inspect_local_dir(dir: &Path, kb: &MergedKb) -> Result<LocalInspection, SncfrError> {
    let dir_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let article = ArticleDir::open(dir).map_err(map_fsio_error)?;
    let state = match article.check_consistency() {
        Ok(st) => st,
        Err(FsioError::Inconsistent { detail, .. }) => {
            return Ok(LocalInspection {
                dir: dir.to_path_buf(),
                number: dir_name,
                inconsistent: Some(detail),
                state: None,
                meta: None,
                local_changes: false,
            });
        }
        Err(e) => return Err(map_fsio_error(e)),
    };

    let meta_bytes = article
        .read_top_file("metadata.yaml", MAX_METADATA_BYTES)
        .map_err(map_fsio_error)?;
    let meta = Metadata::from_yaml_str(std::str::from_utf8(&meta_bytes).unwrap_or_default())
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;

    // Local changes are determined strictly from hashes (KB-CONV-9).
    let article_changed = if let Some(expected) = &state.local.article_sha256 {
        article
            .read_top_file_opt("article.md", kb.max_body_bytes)
            .map_err(map_fsio_error)?
            .is_none_or(|b| sha256_hex(&b) != *expected)
    } else {
        false
    };
    let meta_changed = meta.non_management_hash() != state.local.metadata_sha256;

    Ok(LocalInspection {
        dir: dir.to_path_buf(),
        number: state.remote.number.clone(),
        inconsistent: None,
        state: Some(state),
        meta: Some(meta),
        local_changes: article_changed || meta_changed,
    })
}

/// Executes `sncfr kb status` across one or more directories or `--all`.
pub async fn execute_kb_status(
    client: &ReadOnlyClient,
    targets: &[String],
    all: bool,
    root: &Path,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    let dirs: Vec<PathBuf> = if all {
        discover_article_dirs(root)?
    } else {
        let mut v = Vec::with_capacity(targets.len());
        for t in targets {
            v.push(resolve_article_dir(t, root)?);
        }
        v
    };

    let mut local_inspections = Vec::with_capacity(dirs.len());
    let mut numbers_to_query = Vec::new();
    for dir in &dirs {
        let insp = inspect_local_dir(dir, kb)?;
        if insp.inconsistent.is_none() && !numbers_to_query.contains(&insp.number) {
            numbers_to_query.push(insp.number.clone());
        }
        local_inspections.push(insp);
    }

    let remote_map = if numbers_to_query.is_empty() {
        Default::default()
    } else {
        fetch_versions_batched(client, &numbers_to_query, kb, true).await?
    };

    let today = chrono::Utc::now().date_naive();
    let mut statuses = Vec::with_capacity(local_inspections.len());
    for insp in local_inspections {
        let rows = remote_map
            .get(&insp.number)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        statuses.push(build_article_status(insp, rows, kb, today));
    }

    Ok(format_statuses(&statuses, fmt))
}

fn build_article_status(
    insp: LocalInspection,
    remote_rows: &[KbVersionRow],
    kb: &MergedKb,
    today: NaiveDate,
) -> ArticleStatus {
    if let Some(detail) = insp.inconsistent {
        return ArticleStatus {
            number: insp.number,
            untrusted_title: String::new(),
            directory: insp.dir.display().to_string(),
            inconsistent: true,
            inconsistent_detail: Some(detail),
            mode: ManagementMode::Imported,
            baseline_version: String::new(),
            baseline_state: String::new(),
            local_changes: false,
            remote_changes: false,
            remote_touched: false,
            changed_record: None,
            versions: Vec::new(),
            read_restricted: ReadRestricted::Unknown,
            freshness: compute_freshness(None, 90, today),
            converter_state: CONVERTER_VERSION,
            converter_installed: CONVERTER_VERSION,
            converter_drift: false,
            assets_total: 0,
            assets_missing: 0,
            pending_push: None,
        };
    }

    let state = insp.state.expect("consistent has state");
    let meta = insp.meta.expect("consistent has meta");

    let baseline_row = remote_rows.iter().find(|r| r.sys_id == state.remote.sys_id);
    let push_target_id = baseline_row
        .and_then(|b| resolve_push_target(b, remote_rows, &kb.editable_states).ok())
        .map(|t| t.sys_id.clone());

    let mut remote_changes = false;
    let mut remote_touched = false;
    let mut changed_record = None;

    if let Some(b_row) = baseline_row {
        let remote_canon = canonical_hash(b_row.body.as_deref().unwrap_or(""));
        if remote_canon != state.remote.body_sha256_canonical {
            remote_changes = true;
            changed_record = Some(format!(
                "baseline {} ({})",
                b_row.version, b_row.workflow_state
            ));
        } else if b_row.sys_mod_count != state.remote.sys_mod_count {
            remote_touched = true;
        }
    }

    let versions: Vec<VersionSummary> = remote_rows
        .iter()
        .map(|r| VersionSummary {
            version: r.version.clone(),
            workflow_state: r.workflow_state.clone(),
            sys_id: r.sys_id.clone(),
            is_baseline: r.sys_id == state.remote.sys_id,
            is_push_target: push_target_id.as_deref() == Some(r.sys_id.as_str()),
        })
        .collect();

    let assets_total = state.attachments.len();
    let assets_missing = state
        .attachments
        .iter()
        .filter(|a| a.missing.is_some())
        .count();

    let freshness = compute_freshness(
        meta.management.last_verified.as_deref(),
        meta.management.review_cycle_days,
        today,
    );

    ArticleStatus {
        number: state.remote.number,
        untrusted_title: meta.title,
        directory: insp.dir.display().to_string(),
        inconsistent: false,
        inconsistent_detail: None,
        mode: meta.management.mode,
        baseline_version: state.remote.version,
        baseline_state: state.remote.workflow_state,
        local_changes: insp.local_changes,
        remote_changes,
        remote_touched,
        changed_record,
        versions,
        read_restricted: meta.read_restricted,
        freshness,
        converter_state: state.converter,
        converter_installed: CONVERTER_VERSION,
        converter_drift: state.converter != CONVERTER_VERSION,
        assets_total,
        assets_missing,
        pending_push: state.pending_push,
    }
}

/// Formats status entries for human md/TTY or `--json` output (KB-STAT-1, NA-KB-10, CT-KB-65).
pub fn format_statuses(statuses: &[ArticleStatus], fmt: ResolvedOutputFormat) -> String {
    match fmt {
        ResolvedOutputFormat::Json => {
            if statuses.len() == 1 {
                serde_json::to_string_pretty(&statuses[0]).unwrap_or_else(|_| "{}".into())
            } else {
                serde_json::to_string_pretty(statuses).unwrap_or_else(|_| "[]".into())
            }
        }
        ResolvedOutputFormat::Yaml => {
            serde_yaml::to_string(statuses).unwrap_or_else(|_| "---\n[]\n".into())
        }
        _ => {
            let mut out = String::new();
            for (idx, s) in statuses.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                if s.inconsistent {
                    out.push_str(&format!(
                        "{}  [inconsistent] {}\n",
                        crate::untrusted::clean(&s.number),
                        crate::untrusted::clean(s.inconsistent_detail.as_deref().unwrap_or(""))
                    ));
                    continue;
                }
                let clean_title = crate::untrusted::inline(&s.untrusted_title);
                out.push_str(&format!(
                    "{}  {}\n",
                    crate::untrusted::clean(&s.number),
                    clean_title
                ));
                out.push_str(&format!("Mode        {}\n", s.mode.as_str()));
                out.push_str(&format!(
                    "Baseline    {} ({})\n",
                    crate::untrusted::clean(&s.baseline_version),
                    workflow_state_label(&s.baseline_state)
                ));
                out.push_str(&format!(
                    "Local       {}\n",
                    if s.local_changes {
                        "changes present"
                    } else {
                        "no changes"
                    }
                ));
                let remote_str = if s.remote_changes {
                    format!(
                        "changed ({})",
                        s.changed_record.as_deref().unwrap_or("baseline")
                    )
                } else if s.remote_touched {
                    "remote_touched (sys_mod_count changed, content unchanged)".to_string()
                } else {
                    "unchanged".to_string()
                };
                out.push_str(&format!("Remote      {remote_str}\n"));
                if !s.versions.is_empty() {
                    let vlist: Vec<String> = s
                        .versions
                        .iter()
                        .map(|v| {
                            let mut tags = Vec::new();
                            if v.is_baseline {
                                tags.push("baseline");
                            }
                            if v.is_push_target {
                                tags.push("push target");
                            }
                            if tags.is_empty() {
                                format!("{} {}", v.version, v.workflow_state)
                            } else {
                                format!("{} {} ({})", v.version, v.workflow_state, tags.join(", "))
                            }
                        })
                        .collect();
                    out.push_str(&format!("Versions    {}\n", vlist.join(" · ")));
                }
                out.push_str(&format!("Restricted  {}\n", s.read_restricted.as_str()));
                if let Some(lv) = &s.freshness.last_verified {
                    let due = s.freshness.due_on.as_deref().unwrap_or("unknown");
                    let over = if s.freshness.overdue {
                        " (overdue)"
                    } else {
                        ""
                    };
                    out.push_str(&format!(
                        "Freshness   last verified {lv}, cycle {} days, due {due}{over}\n",
                        s.freshness.review_cycle_days
                    ));
                }
                if s.converter_drift {
                    out.push_str(&format!(
                        "Converter   {} (state), {} (installed); comparing against the baseline as converter {} renders it; nothing was written.\n",
                        s.converter_state, s.converter_installed, s.converter_installed
                    ));
                }
                if let Some(pp) = &s.pending_push {
                    out.push_str(&format!("PendingPush draft {}\n", pp.draft_sys_id));
                }
                let missing_desc = if s.assets_missing == 0 {
                    "none missing".to_string()
                } else {
                    format!("{} missing", s.assets_missing)
                };
                out.push_str(&format!("Assets      {}, {missing_desc}\n", s.assets_total));
            }
            out.trim_end().to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CT-KB-46: Freshness with `last_verified` 100 days before injected clock, cycle 90 -> overdue.
    #[test]
    fn ct_kb_46_freshness_overdue_with_injected_clock() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
        let f = compute_freshness(Some("2026-09-01"), 90, today);
        assert!(f.overdue);
        assert_eq!(f.due_on.as_deref(), Some("2026-11-30"));
    }

    /// CT-KB-65: Title containing ESC sequences and `\n## X` is cleaned in TTY/md output.
    #[test]
    fn ct_kb_65_untrusted_title_sanitized() {
        let s = ArticleStatus {
            number: "KB0001234".into(),
            untrusted_title: "VPN\x1b]52;evil\x07\n## Injected".into(),
            directory: "./knowledge/KB0001234".into(),
            inconsistent: false,
            inconsistent_detail: None,
            mode: ManagementMode::Managed,
            baseline_version: "2.0".into(),
            baseline_state: "published".into(),
            local_changes: false,
            remote_changes: false,
            remote_touched: false,
            changed_record: None,
            versions: vec![],
            read_restricted: ReadRestricted::False,
            freshness: compute_freshness(None, 90, NaiveDate::from_ymd_opt(2026, 12, 14).unwrap()),
            converter_state: 1,
            converter_installed: 1,
            converter_drift: false,
            assets_total: 0,
            assets_missing: 0,
            pending_push: None,
        };
        let rendered = format_statuses(&[s], ResolvedOutputFormat::Md);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains("\n## Injected"));
    }
}
