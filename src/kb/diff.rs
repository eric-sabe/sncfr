//! Five-category `sncfr kb diff` (KB-DIFF-1..4, KB-CONV-9, CT-KB-33b, 45, 45b, 47, 96).
//!
//! Holds `&ReadOnlyClient` only when online, and sends zero requests under `--offline`.

use crate::client::ReadOnlyClient;
use crate::error::{ErrorCode, SncfrError};
use crate::kb::canonical::canonical_hash;
use crate::kb::convert::{CONVERTER_VERSION, HtmlToMdOptions, html_to_markdown};
use crate::kb::fsio::ArticleDir;
use crate::kb::model::{MAX_METADATA_BYTES, Metadata, MissingReason, sha256_hex};
use crate::kb::remote::{KbVersionRow, fetch_attachments, fetch_versions_batched};
use crate::kb::status::discover_article_dirs;
use crate::kb::validate::{map_fsio_error, resolve_article_dir};
use crate::output::ResolvedOutputFormat;
use crate::pack::merged::MergedKb;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct EditorialCategory {
    pub changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub converter_drift: Option<bool>,
    pub untrusted_hunks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetadataDiffEntry {
    pub field: String,
    pub side: String, // "local" | "remote"
    pub untrusted_baseline: String,
    pub untrusted_current: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetadataCategory {
    pub local_changed: bool,
    pub remote_changed: Option<bool>,
    pub entries: Vec<MetadataDiffEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttachmentDiffEntry {
    pub name: String,
    pub status: String, // "added_locally" | "modified_locally" | "removed_locally" | "added_remotely" | "removed_remotely"
}

#[derive(Debug, Clone, Serialize)]
pub struct AttachmentsCategory {
    pub changed: bool,
    pub entries: Vec<AttachmentDiffEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConversionOnlyCategory {
    pub changed: bool,
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub number: String,
    pub directory: String,
    pub offline: bool,
    pub converter_state: u32,
    pub converter_installed: u32,
    pub local_editorial: EditorialCategory,
    pub remote_editorial: Option<EditorialCategory>,
    pub metadata: MetadataCategory,
    pub attachments: AttachmentsCategory,
    pub conversion_only: Option<ConversionOnlyCategory>,
}

/// Computes a simple deterministic unified line diff between `before` and `after`.
pub fn unified_line_diff(before: &str, after: &str) -> Vec<String> {
    if before == after {
        return Vec::new();
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    let mut lines = Vec::new();
    let max_len = a.len().max(b.len());
    let mut i = 0;
    let mut j = 0;
    // Simple LCS-lite greedy sync window so small edits produce concise hunks.
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
            continue;
        }
        let start_a = i + 1;
        let start_b = j + 1;
        let mut hunk = Vec::new();
        let mut count_a = 0;
        let mut count_b = 0;
        while i < a.len() || j < b.len() {
            if i < a.len() && j < b.len() && a[i] == b[j] {
                break;
            }
            if i < a.len() && j + 1 < b.len() && a[i] == b[j + 1] {
                hunk.push(format!("+{}", b[j]));
                j += 1;
                count_b += 1;
            } else if i + 1 < a.len() && j < b.len() && a[i + 1] == b[j] {
                hunk.push(format!("-{}", a[i]));
                i += 1;
                count_a += 1;
            } else {
                if i < a.len() {
                    hunk.push(format!("-{}", a[i]));
                    i += 1;
                    count_a += 1;
                }
                if j < b.len() {
                    hunk.push(format!("+{}", b[j]));
                    j += 1;
                    count_b += 1;
                }
            }
            if hunk.len() > max_len.saturating_add(16) {
                break;
            }
        }
        lines.push(format!("@@ -{start_a},{count_a} +{start_b},{count_b} @@"));
        lines.extend(hunk);
    }
    lines
}

/// Computes a 5-category diff for one article directory (offline when `remote_row` is `None`).
pub async fn diff_article_dir(
    dir: &Path,
    remote_row: Option<&KbVersionRow>,
    client: Option<&ReadOnlyClient>,
    kb: &MergedKb,
    offline: bool,
) -> Result<DiffReport, SncfrError> {
    let article = ArticleDir::open(dir).map_err(map_fsio_error)?;
    let state = article.check_consistency().map_err(map_fsio_error)?;

    let orig_bytes = article
        .read_top_file("original.html", kb.max_body_bytes)
        .map_err(map_fsio_error)?;
    if sha256_hex(&orig_bytes) != state.remote.body_sha256_raw {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbBaselineTampered,
            message: format!(
                "Baseline tampered: original.html SHA-256 does not match .snkb-state.json for {}",
                state.remote.number
            ),
            remediation: Some(
                "Restore original.html or re-run `sncfr kb pull --force`.".to_string(),
            ),
        });
    }
    let orig_html = String::from_utf8(orig_bytes).unwrap_or_default();

    let meta_bytes = article
        .read_top_file("metadata.yaml", MAX_METADATA_BYTES)
        .map_err(map_fsio_error)?;
    let meta = Metadata::from_yaml_str(std::str::from_utf8(&meta_bytes).unwrap_or_default())
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;

    let mut id_to_local = BTreeMap::new();
    for att in &state.attachments {
        if att.missing.is_none() {
            id_to_local.insert(att.sys_id.to_ascii_lowercase(), att.local.clone());
        }
    }

    let base_md = html_to_markdown(
        &orig_html,
        &HtmlToMdOptions {
            attachment_map: id_to_local.clone(),
            max_body_bytes: kb.max_body_bytes,
        },
    )
    .output;

    let current_md = article
        .read_top_file_opt("article.md", kb.max_body_bytes)
        .map_err(map_fsio_error)?
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();

    let converter_drift = state.converter != CONVERTER_VERSION;
    let article_hash_changed = state
        .local
        .article_sha256
        .as_deref()
        .is_some_and(|h| sha256_hex(current_md.as_bytes()) != h);

    // KB-CONV-9 / CT-KB-47: If converter drifted and article.md is untouched by user, do not emit editorial entries.
    let (local_changed, local_hunks) = if converter_drift && !article_hash_changed {
        (false, Vec::new())
    } else {
        let hunks = unified_line_diff(&base_md, &current_md);
        (!hunks.is_empty(), hunks)
    };

    let local_editorial = EditorialCategory {
        changed: local_changed,
        converter_drift: Some(converter_drift),
        untrusted_hunks: local_hunks,
    };

    // Metadata category (local side + optional remote side).
    let local_meta_changed = meta.non_management_hash() != state.local.metadata_sha256;
    let mut meta_entries = Vec::new();
    if local_meta_changed {
        meta_entries.push(MetadataDiffEntry {
            field: "metadata.yaml".to_string(),
            side: "local".to_string(),
            untrusted_baseline: state.local.metadata_sha256
                [..12.min(state.local.metadata_sha256.len())]
                .to_string(),
            untrusted_current: meta.non_management_hash()[..12].to_string(),
        });
    }

    let mut remote_editorial = None;
    let mut remote_meta_changed = None;
    let mut conversion_only = None;

    if !offline && let Some(r_row) = remote_row {
        let remote_html = r_row.body.as_deref().unwrap_or("");
        let remote_raw_hash = sha256_hex(remote_html.as_bytes());
        let remote_canon_hash = canonical_hash(remote_html);

        if remote_canon_hash != state.remote.body_sha256_canonical {
            let remote_md = html_to_markdown(
                remote_html,
                &HtmlToMdOptions {
                    attachment_map: id_to_local,
                    max_body_bytes: kb.max_body_bytes,
                },
            )
            .output;
            let hunks = unified_line_diff(&base_md, &remote_md);
            remote_editorial = Some(EditorialCategory {
                changed: true,
                converter_drift: None,
                untrusted_hunks: hunks,
            });
            conversion_only = Some(ConversionOnlyCategory {
                changed: false,
                entries: Vec::new(),
            });
        } else {
            remote_editorial = Some(EditorialCategory {
                changed: false,
                converter_drift: None,
                untrusted_hunks: Vec::new(),
            });
            let conv_only = remote_raw_hash != state.remote.body_sha256_raw;
            conversion_only = Some(ConversionOnlyCategory {
                changed: conv_only,
                entries: if conv_only {
                    vec!["remote raw HTML changed; canonical HTML is identical".to_string()]
                } else {
                    Vec::new()
                },
            });
        }

        // Check remote metadata changes (title / mapped fields).
        let mut r_meta_changed = false;
        if r_row.short_description != meta.title && !local_meta_changed {
            r_meta_changed = true;
            meta_entries.push(MetadataDiffEntry {
                field: "title".to_string(),
                side: "remote".to_string(),
                untrusted_baseline: meta.title.clone(),
                untrusted_current: r_row.short_description.clone(),
            });
        }
        remote_meta_changed = Some(r_meta_changed);
    }

    // Attachments category (manifest vs `assets/` and optional remote list).
    let mut att_entries = Vec::new();
    let local_files: BTreeSet<String> = article
        .list_assets()
        .map_err(map_fsio_error)?
        .into_iter()
        .collect();
    let mut manifest_names = BTreeSet::new();

    for entry in &state.attachments {
        let name = entry
            .local
            .strip_prefix("assets/")
            .unwrap_or(&entry.local)
            .to_string();
        manifest_names.insert(name.clone());
        // KB-ATT-5 / CT-KB-33b: `not_downloaded` is never reported as `removed_locally`.
        if entry.missing == Some(MissingReason::NotDownloaded) || entry.missing.is_some() {
            continue;
        }
        if !local_files.contains(&name) {
            att_entries.push(AttachmentDiffEntry {
                name,
                status: "removed_locally".to_string(),
            });
        } else if let Ok(bytes) = article.read_asset(&entry.local, kb.max_attachment_bytes)
            && entry.sha256.as_deref() != Some(sha256_hex(&bytes).as_str())
        {
            att_entries.push(AttachmentDiffEntry {
                name,
                status: "modified_locally".to_string(),
            });
        }
    }
    for name in &local_files {
        if !manifest_names.contains(name) {
            att_entries.push(AttachmentDiffEntry {
                name: name.clone(),
                status: "added_locally".to_string(),
            });
        }
    }

    if !offline
        && let (Some(c), Some(r_row)) = (client, remote_row)
        && let Ok(remote_atts) = fetch_attachments(c, &r_row.class, &r_row.sys_id).await
    {
        let manifest_ids: BTreeSet<&str> = state
            .attachments
            .iter()
            .map(|a| a.sys_id.as_str())
            .collect();
        let remote_ids: BTreeSet<&str> = remote_atts.iter().map(|a| a.sys_id.as_str()).collect();
        for ra in &remote_atts {
            if !manifest_ids.contains(ra.sys_id.as_str()) {
                att_entries.push(AttachmentDiffEntry {
                    name: ra.file_name.clone(),
                    status: "added_remotely".to_string(),
                });
            }
        }
        for ma in &state.attachments {
            if !remote_ids.contains(ma.sys_id.as_str()) {
                att_entries.push(AttachmentDiffEntry {
                    name: ma.local.clone(),
                    status: "removed_remotely".to_string(),
                });
            }
        }
    }

    Ok(DiffReport {
        number: state.remote.number,
        directory: dir.display().to_string(),
        offline,
        converter_state: state.converter,
        converter_installed: CONVERTER_VERSION,
        local_editorial,
        remote_editorial,
        metadata: MetadataCategory {
            local_changed: local_meta_changed,
            remote_changed: remote_meta_changed,
            entries: meta_entries,
        },
        attachments: AttachmentsCategory {
            changed: !att_entries.is_empty(),
            entries: att_entries,
        },
        conversion_only,
    })
}

/// Formats diff reports for md/TTY or `--json` (KB-DIFF-3, NA-KB-10, CT-KB-96).
pub fn format_diff_reports(reports: &[DiffReport], fmt: ResolvedOutputFormat) -> String {
    match fmt {
        ResolvedOutputFormat::Json => {
            if reports.len() == 1 {
                serde_json::to_string_pretty(&reports[0]).unwrap_or_else(|_| "{}".into())
            } else {
                serde_json::to_string_pretty(reports).unwrap_or_else(|_| "[]".into())
            }
        }
        ResolvedOutputFormat::Yaml => {
            serde_yaml::to_string(reports).unwrap_or_else(|_| "---\n[]\n".into())
        }
        _ => {
            let mut out = String::new();
            for (idx, r) in reports.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                out.push_str(&format!(
                    "## Diff {}\n",
                    crate::untrusted::inline(&r.number)
                ));
                if r.converter_state != r.converter_installed {
                    out.push_str(&format!(
                        "converter: {} (state), {} (installed); comparing against the baseline as converter {} renders it; nothing was written.\n",
                        r.converter_state, r.converter_installed, r.converter_installed
                    ));
                    out.push_str(&format!(
                        "Local diff includes formatting changes from converter {} to {}; these are not your edits.\n",
                        r.converter_state, r.converter_installed
                    ));
                }
                out.push_str(&format!(
                    "### Local editorial: {}\n",
                    if r.local_editorial.changed {
                        "changed"
                    } else {
                        "unchanged"
                    }
                ));
                if !r.local_editorial.untrusted_hunks.is_empty() {
                    let block = r.local_editorial.untrusted_hunks.join("\n");
                    out.push_str(&crate::untrusted::fenced_block(&block));
                    out.push('\n');
                }
                if let Some(rem) = &r.remote_editorial {
                    out.push_str(&format!(
                        "### Remote editorial: {}\n",
                        if rem.changed { "changed" } else { "unchanged" }
                    ));
                    if !rem.untrusted_hunks.is_empty() {
                        let block = rem.untrusted_hunks.join("\n");
                        out.push_str(&crate::untrusted::fenced_block(&block));
                        out.push('\n');
                    }
                }
                out.push_str(&format!(
                    "### Metadata: local={}, remote={}\n",
                    r.metadata.local_changed,
                    r.metadata
                        .remote_changed
                        .map_or("offline".to_string(), |b| b.to_string())
                ));
                out.push_str(&format!(
                    "### Attachments: {}\n",
                    if r.attachments.changed {
                        format!("{} change(s)", r.attachments.entries.len())
                    } else {
                        "unchanged".to_string()
                    }
                ));
                for a in &r.attachments.entries {
                    out.push_str(&format!(
                        "  - {} ({})\n",
                        crate::untrusted::inline(&a.name),
                        a.status
                    ));
                }
                if let Some(co) = &r.conversion_only {
                    out.push_str(&format!(
                        "### Conversion-only: {}\n",
                        if co.changed { "changed" } else { "none" }
                    ));
                }
            }
            out.trim_end().to_string()
        }
    }
}

/// Executes `sncfr kb diff` (offline when `client` is `None`).
pub async fn execute_kb_diff(
    client: Option<&ReadOnlyClient>,
    targets: &[String],
    all: bool,
    root: &Path,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    let offline = client.is_none();
    let dirs: Vec<PathBuf> = if all {
        discover_article_dirs(root)?
    } else {
        let mut v = Vec::with_capacity(targets.len());
        for t in targets {
            v.push(resolve_article_dir(t, root)?);
        }
        v
    };

    let mut numbers = Vec::new();
    let mut dir_numbers = Vec::new();
    for dir in &dirs {
        let article = ArticleDir::open(dir).map_err(map_fsio_error)?;
        let st = article.check_consistency().map_err(map_fsio_error)?;
        if !numbers.contains(&st.remote.number) {
            numbers.push(st.remote.number.clone());
        }
        dir_numbers.push((dir.clone(), st.remote.number, st.remote.sys_id));
    }

    let remote_map = if let Some(c) = client {
        if numbers.is_empty() {
            Default::default()
        } else {
            fetch_versions_batched(c, &numbers, kb, true).await?
        }
    } else {
        Default::default()
    };

    let mut reports = Vec::with_capacity(dir_numbers.len());
    for (dir, number, baseline_sys_id) in &dir_numbers {
        let remote_row = remote_map
            .get(number)
            .and_then(|rows| rows.iter().find(|r| r.sys_id == *baseline_sys_id));
        reports.push(diff_article_dir(dir, remote_row, client, kb, offline).await?);
    }

    Ok(format_diff_reports(&reports, fmt))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CT-KB-96 (diff): Hunk containing three-backtick fence, `\n## Payload`, and ESC is safely fenced with no ESC byte.
    #[test]
    fn ct_kb_96_diff_fences_and_strips_esc() {
        let rep = DiffReport {
            number: "KB0001234".into(),
            directory: "./knowledge/KB0001234".into(),
            offline: true,
            converter_state: 1,
            converter_installed: 1,
            local_editorial: EditorialCategory {
                changed: true,
                converter_drift: Some(false),
                untrusted_hunks: vec![
                    "@@ -1,1 +1,2 @@".into(),
                    "+```\n## Payload\x1b]8;;http://evil\x07".into(),
                ],
            },
            remote_editorial: None,
            metadata: MetadataCategory {
                local_changed: false,
                remote_changed: None,
                entries: vec![],
            },
            attachments: AttachmentsCategory {
                changed: false,
                entries: vec![],
            },
            conversion_only: None,
        };
        let rendered = format_diff_reports(&[rep], ResolvedOutputFormat::Md);
        assert!(!rendered.contains('\x1b'));
        assert!(
            rendered.contains("````"),
            "expected longer fence around triple backticks: {rendered}"
        );
    }
}
