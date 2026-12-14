//! `sncfr kb push` dry-run planner (steps 1 to 8) and live draft write (step 9)
//! (KB-PUSH-1..14, KB-ATT-6, NA-KB-1..5, 12, 15..21).
//!
//! Planner holds `&ReadOnlyClient` only (AN-KB-1, NA-KB-1).
//! Live `--write` (step 9) requires `--plan <sha256>`, a verified [`WritePermit`],
//! and sends body updates only through [`VerifiedMutation::kb_draft_patch`] (`SanitizedBody`).

use crate::client::write_gate::{AllowList, ResolvedField, Target, VerifiedMutation};
use crate::client::{MutatingClient, ReadOnlyClient, WritePermit, extract_field_value};
use crate::error::{ErrorCode, SncfrError};
use crate::kb::canonical::{CanonicalTree, canonical_hash};
use crate::kb::convert::{
    CONVERTER_VERSION, HtmlToMdOptions, MdToHtmlOptions, SanitizedBody, html_to_markdown,
    markdown_to_html,
};
use crate::kb::diff::unified_line_diff;
use crate::kb::fsio::{ArticleDir, sanitize_attachment_name, validate_asset_rel_path};
use crate::kb::model::{
    AttachmentEntry, Finding, FindingOrigin, FindingSeverity, LocalHashes, MAX_METADATA_BYTES,
    ManagementMode, Metadata, PendingPush, RemoteState, SyncState, sha256_hex,
};
use crate::kb::pull::parse_template_sections;
use crate::kb::refresh::check_remote_conflicts;
use crate::kb::remote::{
    fetch_record_by_sys_id, fetch_versions_by_number, parse_kb_row, resolve_push_target,
};
use crate::kb::validate::{map_fsio_error, parse_accept_loss, resolve_article_dir};
use crate::output::ResolvedOutputFormat;
use crate::pack::merged::MergedKb;
use crate::pack::validate::is_kb_write_denied;
use crate::resolve_value::ResolvedValue;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PushPlanOptions {
    pub write: bool,
    pub plan: Option<String>,
    pub accept_loss: Vec<String>,
    pub show_html: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedAttachment {
    pub local: String,
    pub action: String, // "upload" | "keep"
    pub size: u64,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadFieldSummary {
    pub field: String,
    pub value_summary: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PushPlan {
    pub number: String,
    pub target_table: String,
    pub target_sys_id: String,
    pub target_version: String,
    pub target_workflow_state: String,
    pub target_sys_mod_count: u64,
    pub untrusted_target_title: String,
    pub untrusted_target_kb: String,
    pub baseline_sys_id: String,
    pub baseline_version: String,
    pub baseline_workflow_state: String,
    pub draft_matches_baseline: bool,
    pub mode: ManagementMode,
    pub converter_state: u32,
    pub converter_installed: u32,
    pub untrusted_diff_hunks: Vec<String>,
    pub payload_fields: Vec<PayloadFieldSummary>,
    pub findings: Vec<Finding>,
    pub accepted_losses: Vec<String>,
    pub attachments: Vec<PlannedAttachment>,
    pub plan_hash: String,
    #[serde(skip_serializing)]
    pub sanitized_bodies: BTreeMap<String, SanitizedBody>,
    #[serde(skip_serializing)]
    pub target_body_canonical_sha256: String,
    #[serde(skip_serializing)]
    pub baseline_kb_sys_id: String,
    #[serde(skip_serializing)]
    pub metadata_payload: BTreeMap<String, String>,
    #[serde(skip_serializing)]
    pub local_to_url: BTreeMap<String, String>,
    #[serde(skip_serializing)]
    pub existing_assets: BTreeSet<String>,
}

/// Result of a live `kb push --write` (KB-PUSH-10).
#[derive(Debug, Clone, Serialize)]
pub struct PushWriteResult {
    pub status: String,
    pub number: String,
    pub target_table: String,
    pub draft_sys_id: String,
    pub draft_version: String,
    pub workflow_state: String,
    pub sys_mod_count: u64,
    pub instance_url: String,
    pub accepted_losses: Vec<String>,
    pub uploaded_attachments: Vec<UploadedAttachment>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadedAttachment {
    pub sys_id: String,
    pub file_name: String,
    pub local: String,
    pub content_type: String,
    pub size: u64,
    pub sha256: String,
}

/// Validates local directory identity consistency (KB-LOC-8, KB-PUSH-4, CT-KB-59c, CT-KB-86).
pub fn check_local_identity(
    dir_path: &Path,
    meta: &Metadata,
    state: &SyncState,
) -> Result<(), SncfrError> {
    let dir_name = dir_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if dir_name != state.remote.number {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbIdentityMismatch,
            message: format!(
                "Directory name `{dir_name}` disagrees with sync state number `{}`.",
                state.remote.number
            ),
            remediation: None,
        });
    }
    if meta.servicenow.number != state.remote.number {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbIdentityMismatch,
            message: format!(
                "metadata.yaml servicenow.number (`{}`) disagrees with sync state (`{}`).",
                meta.servicenow.number, state.remote.number
            ),
            remediation: None,
        });
    }
    if meta.servicenow.sys_id != state.remote.sys_id {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbIdentityMismatch,
            message: format!(
                "metadata.yaml servicenow.sys_id (`{}`) disagrees with sync state (`{}`).",
                meta.servicenow.sys_id, state.remote.sys_id
            ),
            remediation: None,
        });
    }
    if meta.servicenow.knowledge_base_sys_id != state.remote.knowledge_base_sys_id {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbIdentityMismatch,
            message: "metadata.yaml servicenow.knowledge_base_sys_id disagrees with sync state."
                .to_string(),
            remediation: None,
        });
    }
    if meta.servicenow.class != state.remote.class {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbIdentityMismatch,
            message: "metadata.yaml servicenow.class disagrees with sync state.".to_string(),
            remediation: None,
        });
    }
    Ok(())
}

/// Runs push planner steps 1 to 8 using `&ReadOnlyClient` only (KB-PUSH-2, NA-KB-1).
pub async fn plan_kb_push(
    client: &ReadOnlyClient,
    target: &str,
    root: &Path,
    opts: &PushPlanOptions,
    kb: &MergedKb,
) -> Result<PushPlan, SncfrError> {
    let (plan, _article, _meta, _state, _article_md) =
        plan_kb_push_locked(client, target, root, opts, kb).await?;
    Ok(plan)
}

async fn plan_kb_push_locked(
    client: &ReadOnlyClient,
    target: &str,
    root: &Path,
    opts: &PushPlanOptions,
    kb: &MergedKb,
) -> Result<(PushPlan, ArticleDir, Metadata, SyncState, String), SncfrError> {
    if !kb.safety_key_conflicts.is_empty() {
        return Err(SncfrError::PackInvalid {
            pack: "merged".to_string(),
            problems: kb.safety_key_conflicts.clone(),
        });
    }

    let dir = resolve_article_dir(target, root)?;

    // Step 1: Mode gate & local integrity (zero requests on failure).
    let article = ArticleDir::open(&dir).map_err(map_fsio_error)?;
    let state = article.check_consistency().map_err(map_fsio_error)?;

    if let Some(ub) = state.unsupported_body {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbUnsupportedBody,
            message: format!(
                "Article {} has unsupported body type `{:?}`; kb push refuses it.",
                state.remote.number, ub
            ),
            remediation: Some("Edit this article directly in ServiceNow.".to_string()),
        });
    }

    let meta_bytes = article
        .read_top_file("metadata.yaml", MAX_METADATA_BYTES)
        .map_err(map_fsio_error)?;
    let meta = Metadata::from_yaml_str(std::str::from_utf8(&meta_bytes).unwrap_or_default())
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;

    if meta.management.mode == ManagementMode::Imported {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbModeImported,
            message: format!(
                "Article {} is in `imported` mode (read-only for push). Management mode is changed only by editing metadata.yaml.",
                state.remote.number
            ),
            remediation: Some(
                "Set `management.mode: managed` in metadata.yaml if you intend to push revisions."
                    .to_string(),
            ),
        });
    }

    check_local_identity(&dir, &meta, &state)?;

    // Check `original.html` integrity against sync state (NA-KB-17, CT-KB-84a).
    let orig_bytes = article
        .read_top_file("original.html", kb.max_body_bytes)
        .map_err(map_fsio_error)?;
    if sha256_hex(&orig_bytes) != state.remote.body_sha256_raw {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbBaselineTampered,
            message: format!(
                "Baseline tampered: original.html SHA-256 does not match .snkb-state.json for {}.",
                state.remote.number
            ),
            remediation: Some(
                "Restore original.html or re-run `sncfr kb pull --force`.".to_string(),
            ),
        });
    }

    // Re-check KB write deny set after merging (NA-KB-16, CT-KB-82 dry-run).
    let body_fields = [kb.body_field.html.as_str(), kb.body_field.wiki.as_str()];
    for (local_key, target_col) in &kb.metadata_fields {
        if is_kb_write_denied(target_col, kb, &body_fields) {
            return Err(SncfrError::KbError {
                code: ErrorCode::KbFieldDenied,
                message: format!(
                    "KB_FIELD_DENIED: pack metadata_fields.{local_key} targets write-denied column `{target_col}`."
                ),
                remediation: None,
            });
        }
    }
    if state.remote.class.starts_with("kb_template_") {
        let Some(tmpl) = kb.templates.get(&state.remote.class) else {
            return Err(SncfrError::KbError {
                code: ErrorCode::KbTemplateUnmapped,
                message: format!(
                    "Template class `{}` has no entry in [kb.templates]; kb push refuses it.",
                    state.remote.class
                ),
                remediation: Some(
                    "Add a [kb.templates.<class>] entry to your Instance Pack.".to_string(),
                ),
            });
        };
        for col in &tmpl.fields {
            if is_kb_write_denied(col, kb, &[]) {
                return Err(SncfrError::KbError {
                    code: ErrorCode::KbFieldDenied,
                    message: format!(
                        "KB_FIELD_DENIED: template field `{col}` is in the KB write deny set."
                    ),
                    remediation: None,
                });
            }
        }
    }

    // Read `article.md` once (NA-KB-15).
    let md_bytes = article
        .read_top_file("article.md", kb.max_body_bytes)
        .map_err(map_fsio_error)?;
    let article_md = String::from_utf8(md_bytes).map_err(|_| SncfrError::InvalidArgs {
        message: "article.md is not valid UTF-8".to_string(),
        remediation: None,
    })?;

    // Check required metadata (KB-PUSH-6, CT-KB-59b) — also checked after conflict/fidelity,
    // but let's verify local asset references for unsafe paths early (CT-KB-80, CT-KB-81).
    let referenced_assets = extract_referenced_assets(&article_md)?;

    // Step 2: Re-read baseline record from instance and resolve push target (AN-KB-7).
    let versions = fetch_versions_by_number(client, &state.remote.number, kb, true).await?;
    let baseline_remote = versions
        .iter()
        .find(|r| r.sys_id == state.remote.sys_id)
        .ok_or_else(|| SncfrError::NotFound {
            identifier: format!("{} ({})", state.remote.number, state.remote.sys_id),
            table: Some("kb_knowledge".to_string()),
        })?;

    // Verify instance-read baseline canonical hash matches sync state (NA-KB-17, CT-KB-84b).
    let remote_baseline_html = baseline_remote.body.as_deref().unwrap_or("");
    if canonical_hash(remote_baseline_html) != state.remote.body_sha256_canonical {
        return Err(SncfrError::KbError {
            code: ErrorCode::SyncConflict,
            message: format!(
                "Conflict detected.\nArticle: {} (baseline version {}, {})\n\
                 Changed record: baseline {}\n\
                 The ServiceNow article has changed since your last pull or push.\n\
                 Local changes: Yes\nRemote changes: Yes\nNothing was written to ServiceNow.\n\
                 Next: sncfr kb refresh {}\n      then merge .snkb-remote/remote.md into article.md\n      then sncfr kb refresh --mark-merged {}",
                state.remote.number,
                state.remote.version,
                state.remote.workflow_state,
                state.remote.version,
                state.remote.number,
                state.remote.number,
            ),
            remediation: Some(format!("Run `sncfr kb refresh {}`.", state.remote.number)),
        });
    }

    let push_target = resolve_push_target(baseline_remote, &versions, &kb.editable_states)?;

    // Step 3: Conflict check across both baseline and draft (KB-CONF-2, NA-KB-4).
    let conflict = check_remote_conflicts(client, &state, kb).await?;
    if conflict.baseline_changed || conflict.draft_changed {
        let changed_desc = conflict
            .changed_record_label
            .unwrap_or_else(|| "remote record".to_string());
        return Err(SncfrError::KbError {
            code: ErrorCode::SyncConflict,
            message: format!(
                "Conflict detected.\nArticle: {} (baseline version {}, {})\n\
                 Changed record: {changed_desc}\n\
                 The ServiceNow article has changed since your last pull or push.\n\
                 Local changes: Yes\nRemote changes: Yes\nNothing was written to ServiceNow.\n\
                 Next: sncfr kb refresh {}\n      then merge .snkb-remote/remote.md into article.md\n      then sncfr kb refresh --mark-merged {}",
                state.remote.number,
                state.remote.version,
                state.remote.workflow_state,
                state.remote.number,
                state.remote.number,
            ),
            remediation: Some(format!("Run `sncfr kb refresh {}`.", state.remote.number)),
        });
    }
    if conflict.draft_own_unconfirmed {
        eprintln!(
            "The draft holds your revision with these changes by ServiceNow. \
             Run sncfr kb refresh --mark-merged to accept them as the baseline, or edit and push again."
        );
    }

    // Build attachment plan (step 7 data needed to assign pending placeholders for step 4).
    let mut local_to_url = BTreeMap::new();
    let mut id_to_local = BTreeMap::new();
    let mut manifest_by_local: BTreeMap<String, &crate::kb::model::AttachmentEntry> =
        BTreeMap::new();
    for att in &state.attachments {
        if att.missing.is_none() {
            id_to_local.insert(att.sys_id.to_ascii_lowercase(), att.local.clone());
            local_to_url.insert(
                att.local.clone(),
                format!("/sys_attachment.do?sys_id={}", att.sys_id),
            );
            manifest_by_local.insert(att.local.clone(), att);
        }
    }

    let mut planned_attachments = Vec::new();
    let mut existing_assets = BTreeSet::new();
    let mut pending_idx = 0usize;
    let mut upload_count = 0usize;
    for rel in &referenced_assets {
        let name = validate_asset_rel_path(rel).map_err(map_fsio_error)?;
        match article.read_asset(rel, kb.max_attachment_bytes) {
            Ok(bytes) => {
                existing_assets.insert(name.clone());
                let hash = sha256_hex(&bytes);
                let size = bytes.len() as u64;
                if let Some(m) = manifest_by_local.get(rel)
                    && m.sha256.as_deref() == Some(hash.as_str())
                {
                    planned_attachments.push(PlannedAttachment {
                        local: rel.clone(),
                        action: "keep".to_string(),
                        size,
                        sha256: hash,
                        content_type: Some(m.content_type.clone()),
                        placeholder: None,
                    });
                } else {
                    upload_count += 1;
                    if upload_count > kb.max_uploads_per_push {
                        return Err(SncfrError::KbError {
                            code: ErrorCode::KbUploadRefused,
                            message: format!(
                                "Push would upload {upload_count} attachments, exceeding kb.max_uploads_per_push ({}).",
                                kb.max_uploads_per_push
                            ),
                            remediation: Some(
                                "Reduce the number of new attachments per push or adjust kb.max_uploads_per_push."
                                    .to_string(),
                            ),
                        });
                    }
                    let ct = sniff_and_validate_upload(&name, &bytes, &kb.upload_types)?;
                    pending_idx += 1;
                    let ph = format!("sncfr-pending-attachment:{pending_idx}");
                    local_to_url.insert(rel.clone(), ph.clone());
                    planned_attachments.push(PlannedAttachment {
                        local: rel.clone(),
                        action: "upload".to_string(),
                        size,
                        sha256: hash,
                        content_type: Some(ct.to_string()),
                        placeholder: Some(ph),
                    });
                }
            }
            Err(crate::kb::fsio::FsioError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                // Missing asset will be reported as a `local` Error finding in step 4/5.
            }
            Err(e) => return Err(map_fsio_error(e)),
        }
    }

    // Step 4: Convert and sanitize.
    let profile = kb.to_editor_profile();
    let md_opts = MdToHtmlOptions {
        attachment_local_to_url: local_to_url.clone(),
        existing_assets: existing_assets.clone(),
        profile,
        max_body_bytes: kb.max_body_bytes,
    };

    // Baseline round-trip findings come from the instance-fetched baseline body (AN-KB-7).
    let base_conv = html_to_markdown(
        remote_baseline_html,
        &HtmlToMdOptions {
            attachment_map: id_to_local,
            max_body_bytes: kb.max_body_bytes,
        },
    );
    let mut all_findings: Vec<Finding> = base_conv.findings;

    let mut sanitized_bodies = BTreeMap::new();
    if state.remote.class.starts_with("kb_template_") {
        let tmpl = kb
            .templates
            .get(&state.remote.class)
            .expect("checked above");
        let sections = parse_template_sections(&article_md, &tmpl.fields)?;
        for field in &tmpl.fields {
            let section_md = sections.get(field).map(String::as_str).unwrap_or("");
            let sanitized = markdown_to_html(section_md, &md_opts);
            for f in sanitized.findings() {
                if !all_findings
                    .iter()
                    .any(|e| e.id == f.id && e.origin == f.origin)
                {
                    all_findings.push(f.clone());
                }
            }
            sanitized_bodies.insert(field.clone(), sanitized);
        }
    } else {
        let sanitized = markdown_to_html(&article_md, &md_opts);
        for f in sanitized.findings() {
            if !all_findings
                .iter()
                .any(|e| e.id == f.id && e.origin == f.origin)
            {
                all_findings.push(f.clone());
            }
        }
        // Also compare baseline canonical tree with baseline round-trip to catch roundtrip losses.
        let base_rt = markdown_to_html(&base_conv.output, &md_opts);
        if let (Ok(bt), Ok(rt)) = (
            CanonicalTree::parse(remote_baseline_html, kb.max_body_bytes),
            CanonicalTree::parse(base_rt.html(), kb.max_body_bytes),
        ) {
            for f in bt.compare(&rt) {
                if !all_findings.iter().any(|e| e.id == f.id) {
                    all_findings.push(f);
                }
            }
        }
        sanitized_bodies.insert(kb.body_field.html.clone(), sanitized);
    }

    // Step 5: Fidelity check (KB-VAL-6, NA-KB-5).
    let accepted = parse_accept_loss(&opts.accept_loss, &all_findings)?;
    let unaccepted_errors: Vec<&Finding> = all_findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Error && !accepted.iter().any(|a| a == &f.id))
        .collect();
    if !unaccepted_errors.is_empty() {
        let acceptable_ids: Vec<&str> = unaccepted_errors
            .iter()
            .filter(|f| f.origin != FindingOrigin::Local)
            .map(|f| f.id.as_str())
            .collect();
        let hint = if acceptable_ids.is_empty() {
            "Fix the local error finding(s) in article.md and re-run.".to_string()
        } else {
            format!(
                "Push stopped (exit 11). To accept: --accept-loss '{}'",
                acceptable_ids.join(",")
            )
        };
        let details = unaccepted_errors
            .iter()
            .map(|f| {
                format!(
                    "error   {:<24} {}",
                    f.id,
                    crate::untrusted::inline(&f.message)
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        return Err(SncfrError::KbError {
            code: ErrorCode::FidelityLoss,
            message: format!("Fidelity check failed:\n{details}\n{hint}"),
            remediation: Some(hint),
        });
    }

    // Step 6: Required metadata (KB-PUSH-6, CT-KB-59b).
    if meta.title.trim().is_empty() {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbRequiredFieldMissing,
            message: "Required field `title` (short_description) is empty in metadata.yaml."
                .to_string(),
            remediation: Some("Set a non-empty `title` in metadata.yaml.".to_string()),
        });
    }
    for req in &kb.required_fields {
        let present = meta.fields.get(req).is_some_and(|v| match v {
            serde_yaml::Value::Null => false,
            serde_yaml::Value::String(s) => !s.trim().is_empty(),
            _ => true,
        });
        if !present {
            return Err(SncfrError::KbError {
                code: ErrorCode::KbRequiredFieldMissing,
                message: format!(
                    "Required KB metadata field `{req}` is missing or empty in metadata.yaml."
                ),
                remediation: Some(format!("Set `fields.{req}` in metadata.yaml.")),
            });
        }
    }

    // Step 8: Build payload summary, Markdown diff from instance baseline, and deterministic plan hash (KB-PUSH-13).
    let mut payload_fields = Vec::new();
    let mut plan_input = format!(
        "target={};mod={};",
        push_target.sys_id, push_target.sys_mod_count
    );
    for (field, body) in &sanitized_bodies {
        let summary = format!(
            "{} bytes, canonical sha256:{}",
            body.html().len(),
            &body.canonical_sha256()[..12.min(body.canonical_sha256().len())]
        );
        payload_fields.push(PayloadFieldSummary {
            field: field.clone(),
            value_summary: summary,
            source: "article.md".to_string(),
        });
        plan_input.push_str(&format!("body:{field}={};", body.canonical_sha256()));
    }
    let mut metadata_payload = BTreeMap::new();
    payload_fields.push(PayloadFieldSummary {
        field: "short_description".to_string(),
        value_summary: meta.title.clone(),
        source: "metadata.yaml".to_string(),
    });
    metadata_payload.insert("short_description".to_string(), meta.title.clone());
    plan_input.push_str(&format!("field:short_description={};", meta.title));

    for (local_key, target_col) in &kb.metadata_fields {
        if let Some(val) = meta.fields.get(local_key)
            && let Some(s) = yaml_scalar_str(val)
        {
            payload_fields.push(PayloadFieldSummary {
                field: target_col.clone(),
                value_summary: s.clone(),
                source: "metadata.yaml".to_string(),
            });
            metadata_payload.insert(target_col.clone(), s.clone());
            plan_input.push_str(&format!("field:{target_col}={s};"));
        }
    }
    for att in &planned_attachments {
        if att.action == "upload" {
            plan_input.push_str(&format!("upload:{}={};", att.local, att.sha256));
        }
    }
    for loss in &accepted {
        plan_input.push_str(&format!("accept={loss};"));
    }
    let plan_hash = sha256_hex(plan_input.as_bytes());

    let diff_hunks = unified_line_diff(&base_conv.output, &article_md);
    let target_body_canonical_sha256 = canonical_hash(push_target.body.as_deref().unwrap_or(""));

    let plan = PushPlan {
        number: state.remote.number.clone(),
        target_table: push_target.class.clone(),
        target_sys_id: push_target.sys_id.clone(),
        target_version: push_target.version.clone(),
        target_workflow_state: push_target.workflow_state.clone(),
        target_sys_mod_count: push_target.sys_mod_count,
        untrusted_target_title: push_target.short_description.clone(),
        untrusted_target_kb: push_target.knowledge_base.clone(),
        baseline_sys_id: baseline_remote.sys_id.clone(),
        baseline_version: baseline_remote.version.clone(),
        baseline_workflow_state: baseline_remote.workflow_state.clone(),
        draft_matches_baseline: true,
        mode: meta.management.mode,
        converter_state: state.converter,
        converter_installed: CONVERTER_VERSION,
        untrusted_diff_hunks: diff_hunks,
        payload_fields,
        findings: all_findings,
        accepted_losses: accepted,
        attachments: planned_attachments,
        plan_hash,
        sanitized_bodies,
        target_body_canonical_sha256,
        baseline_kb_sys_id: baseline_remote.knowledge_base_sys_id.clone(),
        metadata_payload,
        local_to_url,
        existing_assets,
    };

    Ok((plan, article, meta, state, article_md))
}

fn yaml_scalar_str(v: &serde_yaml::Value) -> Option<String> {
    match v {
        serde_yaml::Value::Null => None,
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn extract_referenced_assets(md: &str) -> Result<Vec<String>, SncfrError> {
    let mut out = Vec::new();
    let mut rest = md;
    while let Some((pos, bracketed)) = match (rest.find("](assets/"), rest.find("](<assets/")) {
        (Some(a), Some(b)) => Some(if b < a { (b, true) } else { (a, false) }),
        (Some(a), None) => Some((a, false)),
        (None, Some(b)) => Some((b, true)),
        (None, None) => None,
    } {
        let (rel, consumed) = if bracketed {
            let after = &rest[pos + 3..];
            let end = after.find(['>', '\n']).unwrap_or(after.len());
            let skip = usize::from(after.as_bytes().get(end) == Some(&b'>'));
            (&after[..end], pos + 3 + end + skip)
        } else {
            let after = &rest[pos + 2..];
            let end = after
                .find([')', ' ', '\t', '\n', '"'])
                .unwrap_or(after.len());
            (&after[..end], pos + 2 + end)
        };
        // Validate every `assets/` reference immediately against NA-KB-15 (CT-KB-81).
        validate_asset_rel_path(rel).map_err(map_fsio_error)?;
        if !out.iter().any(|s| s == rel) {
            out.push(rel.to_string());
        }
        rest = &rest[consumed..];
    }
    Ok(out)
}

/// Renders the dry-run push preview in md/TTY or `--json` (KB-PUSH-7, KB-PUSH-15, CT-KB-58c, CT-KB-96).
pub fn format_push_preview(plan: &PushPlan, show_html: bool, fmt: ResolvedOutputFormat) -> String {
    match fmt {
        ResolvedOutputFormat::Json => {
            serde_json::to_string_pretty(plan).unwrap_or_else(|_| "{}".into())
        }
        ResolvedOutputFormat::Yaml => {
            serde_yaml::to_string(plan).unwrap_or_else(|_| "---\n".into())
        }
        _ => {
            let mut out = String::new();
            out.push_str(&format!(
                "## Dry-run: kb push {}\n",
                crate::untrusted::inline(&plan.number)
            ));
            out.push_str(&format!(
                "Target   {} {} version {} ({})  sys_id {}\n",
                plan.target_table,
                crate::untrusted::inline(&plan.number),
                crate::untrusted::inline(&plan.target_version),
                crate::untrusted::inline(&plan.target_workflow_state),
                plan.target_sys_id
            ));
            out.push_str(&format!(
                "         \"{}\", knowledge base {} (read from the instance)\n",
                crate::untrusted::inline(&plan.untrusted_target_title),
                crate::untrusted::inline(&plan.untrusted_target_kb)
            ));
            out.push_str(&format!(
                "Baseline {} {} version {} ({})  sys_id {}\n",
                plan.target_table,
                crate::untrusted::inline(&plan.number),
                crate::untrusted::inline(&plan.baseline_version),
                crate::untrusted::inline(&plan.baseline_workflow_state),
                plan.baseline_sys_id
            ));
            out.push_str("         unchanged remotely; not modified by push\n");
            out.push_str("Draft    matches baseline (no edits since checkout)\n");
            out.push_str(&format!("Mode     {}\n", plan.mode.as_str()));

            out.push_str("\n### Content (Markdown, baseline to local)\n");
            if plan.untrusted_diff_hunks.is_empty() {
                out.push_str("(no content changes)\n");
            } else {
                let block = plan.untrusted_diff_hunks.join("\n");
                out.push_str(&crate::untrusted::fenced_block(&block));
                out.push('\n');
            }

            out.push_str("\n### Payload\n| Field | Value | Source |\n|---|---|---|\n");
            for f in &plan.payload_fields {
                out.push_str(&format!(
                    "| {} | {} | {} |\n",
                    f.field,
                    crate::untrusted::inline(&f.value_summary).replace('|', "\\|"),
                    f.source
                ));
            }

            out.push_str(&format!("\n### Findings ({})\n", plan.findings.len()));
            for f in &plan.findings {
                out.push_str(&format!(
                    "{:<7} {:<24} {}\n",
                    f.severity.as_str(),
                    f.id,
                    crate::untrusted::inline(&f.message)
                ));
            }
            if plan.accepted_losses.is_empty() {
                out.push_str("Accepted losses: none\n");
            } else {
                out.push_str(&format!(
                    "Accepted losses: {}\n",
                    plan.accepted_losses.join(", ")
                ));
            }

            out.push_str("\n### Attachments\n");
            if plan.attachments.is_empty() {
                out.push_str("(none)\n");
            } else {
                for a in &plan.attachments {
                    out.push_str(&format!(
                        "{:<7} {} ({} bytes)\n",
                        a.action,
                        crate::untrusted::inline(&a.local),
                        a.size
                    ));
                }
            }
            out.push_str("Edit rights on the draft are checked only when writing.\n");

            if show_html {
                out.push_str("\n### Sanitized HTML\n");
                for (field, body) in &plan.sanitized_bodies {
                    out.push_str(&format!("Field `{field}`:\n"));
                    out.push_str(&crate::untrusted::fenced_block(body.html()));
                    out.push('\n');
                }
            }

            out.push_str(&format!("\nplan: {}\n", plan.plan_hash));
            out.push_str(&format!(
                "Nothing was written to ServiceNow. Re-run with --write --plan {} to save these changes to draft {}.",
                plan.plan_hash,
                crate::untrusted::inline(&plan.target_version)
            ));
            out
        }
    }
}

/// Renders the live push success report (KB-PUSH-10).
pub fn format_push_write(res: &PushWriteResult, fmt: ResolvedOutputFormat) -> String {
    match fmt {
        ResolvedOutputFormat::Json => {
            serde_json::to_string_pretty(res).unwrap_or_else(|_| "{}".into())
        }
        ResolvedOutputFormat::Yaml => serde_yaml::to_string(res).unwrap_or_else(|_| "---\n".into()),
        _ => {
            let mut out = String::new();
            out.push_str(&format!(
                "Draft saved: {} version {} ({}), sys_id {}\n",
                crate::untrusted::inline(&res.number),
                crate::untrusted::inline(&res.draft_version),
                crate::untrusted::inline(&res.workflow_state),
                res.draft_sys_id
            ));
            out.push_str(
                "Not yet submitted for review. Open the draft in ServiceNow and choose Submit for review:\n",
            );
            out.push_str(&format!(
                "  {}/{}.do?sys_id={}\n",
                res.instance_url.trim_end_matches('/'),
                res.target_table,
                res.draft_sys_id
            ));
            if res.accepted_losses.is_empty() {
                out.push_str("Accepted losses: none\n");
            } else {
                out.push_str(&format!(
                    "Accepted losses: {}\n",
                    res.accepted_losses.join(", ")
                ));
            }
            if !res.uploaded_attachments.is_empty() {
                out.push_str("Uploaded attachments:\n");
                for u in &res.uploaded_attachments {
                    out.push_str(&format!(
                        "  - {} (sys_id {}, {} bytes)\n",
                        crate::untrusted::inline(&u.file_name),
                        u.sys_id,
                        u.size
                    ));
                }
            }
            out.push_str(&format!(
                "Baseline is now version {}.",
                crate::untrusted::inline(&res.draft_version)
            ));
            out
        }
    }
}

/// Executes `sncfr kb push` (dry-run by default; live draft PATCH under `--write --plan <sha256>`).
pub async fn execute_kb_push(
    client: ReadOnlyClient,
    target: &str,
    root: &Path,
    opts: &PushPlanOptions,
    kb: &MergedKb,
    write_permit: Option<WritePermit>,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    if !opts.write {
        let plan = plan_kb_push(&client, target, root, opts, kb).await?;
        return Ok(format_push_preview(&plan, opts.show_html, fmt));
    }

    // KB-PUSH-13: `--write` without `--plan <sha256>` exits 2 KB_PLAN_REQUIRED before any request.
    let provided_plan = opts
        .plan
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SncfrError::KbError {
            code: ErrorCode::KbPlanRequired,
            message: "`kb push --write` requires `--plan <sha256>` from a dry-run preview."
                .to_string(),
            remediation: Some(
                "Run `sncfr kb push <target>` first, review the diff and findings, then re-run with `--write --plan <sha256>`."
                    .to_string(),
            ),
        })?;

    let permit = write_permit.ok_or_else(|| SncfrError::ReadOnlyLocked {
        reason: "kb push --write requires a verified WritePermit".to_string(),
    })?;

    // Hold `.snkb.lock` continuously across planning and step 9 commit (KB-LOC-10).
    let (plan, article, mut meta, mut state, article_md) =
        plan_kb_push_locked(&client, target, root, opts, kb).await?;

    // KB-PUSH-13: `--plan` must match the recomputed plan hash (exit 10 with zero mutating requests).
    if provided_plan != plan.plan_hash {
        return Err(SncfrError::KbError {
            code: ErrorCode::SyncConflict,
            message: format!(
                "Plan hash mismatch: provided `{provided_plan}`, current plan is `{}`.\n\
                 Local files or the remote draft changed since the preview was generated.\n\
                 Nothing was written to ServiceNow.",
                plan.plan_hash
            ),
            remediation: Some(format!(
                "Re-run `sncfr kb push {}` to inspect the updated plan.",
                plan.number
            )),
        });
    }

    let instance_url = client.base_url().to_string();
    let mut_client = MutatingClient::new(client, permit);
    let extra_cols: Vec<String> = kb
        .templates
        .get(&plan.target_table)
        .map(|t| t.fields.clone())
        .unwrap_or_default();

    // KB-PUSH-8 step 9a: Re-read target draft before any mutation.
    let pre_upload = fetch_record_by_sys_id(
        mut_client.read_only(),
        &plan.target_table,
        &plan.target_sys_id,
        kb,
        &extra_cols,
    )
    .await?;
    verify_draft_still_valid(
        &pre_upload,
        &plan,
        kb,
        plan.target_sys_mod_count,
        false,
        &[],
    )?;

    // KB-PUSH-8 step 9b: Upload new attachments (KB-ATT-6, KB-PUSH-14, ADR-0006 F-20/F-23).
    let mut uploaded: Vec<UploadedAttachment> = Vec::new();
    let mut updated_local_to_url = plan.local_to_url.clone();
    for att in &plan.attachments {
        if att.action != "upload" {
            continue;
        }
        let rel_name = validate_asset_rel_path(&att.local).map_err(map_fsio_error)?;
        let bytes = article
            .read_asset(&att.local, kb.max_attachment_bytes)
            .map_err(map_fsio_error)?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != att.sha256 {
            return Err(SncfrError::KbError {
                code: ErrorCode::SyncConflict,
                message: format!(
                    "Local asset `{}` changed during push (expected sha256 {}, got {}).{}",
                    att.local,
                    att.sha256,
                    actual_sha,
                    format_uploaded_cleanup_note(&uploaded)
                ),
                remediation: Some(format!("Re-run `sncfr kb push {}`.", plan.number)),
            });
        }
        let ct = sniff_and_validate_upload(&rel_name, &bytes, &kb.upload_types)?;
        let file_name = sanitize_attachment_name(&rel_name);
        let upload_mut = VerifiedMutation::attachment(
            &plan.target_table,
            &plan.target_sys_id,
            &file_name,
            ct,
            bytes,
        )?;
        let mut auth = mut_client.authorize(vec![upload_mut], &AllowList::default())?;
        let upload_outcome = mut_client
            .send(auth.remove(0))
            .await
            .map_err(|e| attach_uploaded_context(e, &uploaded, &plan.number))?;
        let res_obj = upload_outcome
            .response
            .get("result")
            .unwrap_or(&upload_outcome.response);
        let new_sys_id = extract_field_value(res_obj, "sys_id")
            .filter(|id| crate::untrusted::is_sys_id(id))
            .ok_or_else(|| SncfrError::NetworkOrInstance {
                message: format!(
                    "Attachment upload for `{file_name}` returned no valid sys_id.{}",
                    format_uploaded_cleanup_note(&uploaded)
                ),
                status: None,
                remediation: Some(format!(
                    "Run `sncfr kb status {}` before any retry.",
                    plan.number
                )),
            })?;
        updated_local_to_url.insert(
            att.local.clone(),
            format!("/sys_attachment.do?sys_id={new_sys_id}"),
        );
        uploaded.push(UploadedAttachment {
            sys_id: new_sys_id,
            file_name,
            local: att.local.clone(),
            content_type: ct.to_string(),
            size: att.size,
            sha256: att.sha256.clone(),
        });
    }

    // Re-convert & re-sanitize bodies with real `/sys_attachment.do?sys_id=<id>` URLs when uploads occurred.
    let final_bodies = if uploaded.is_empty() {
        plan.sanitized_bodies.clone()
    } else {
        let md_opts = MdToHtmlOptions {
            attachment_local_to_url: updated_local_to_url,
            existing_assets: plan.existing_assets.clone(),
            profile: kb.to_editor_profile(),
            max_body_bytes: kb.max_body_bytes,
        };
        let mut rebuilt = BTreeMap::new();
        if plan.target_table.starts_with("kb_template_") {
            let tmpl = kb
                .templates
                .get(&plan.target_table)
                .expect("checked in planner");
            let sections = parse_template_sections(&article_md, &tmpl.fields)?;
            for field in &tmpl.fields {
                let section_md = sections.get(field).map(String::as_str).unwrap_or("");
                rebuilt.insert(field.clone(), markdown_to_html(section_md, &md_opts));
            }
        } else {
            rebuilt.insert(
                kb.body_field.html.clone(),
                markdown_to_html(&article_md, &md_opts),
            );
        }
        rebuilt
    };

    // KB-PUSH-8 step 9c: Re-read target immediately before PATCH (zero other awaited I/O before PATCH).
    let pre_patch = fetch_record_by_sys_id(
        mut_client.read_only(),
        &plan.target_table,
        &plan.target_sys_id,
        kb,
        &extra_cols,
    )
    .await
    .map_err(|e| attach_uploaded_context(e, &uploaded, &plan.number))?;
    let expected_mod = plan.target_sys_mod_count + uploaded.len() as u64;
    verify_draft_still_valid(
        &pre_patch,
        &plan,
        kb,
        expected_mod,
        !uploaded.is_empty(),
        &uploaded,
    )?;
    let pre_patch_mod_count = pre_patch.sys_mod_count;

    // Build VerifiedMutation::kb_draft_patch (NA-KB-21: HTML bodies can only enter as SanitizedBody).
    let resolved_meta: Vec<ResolvedField> = plan
        .metadata_payload
        .iter()
        .map(|(col, val)| (col.clone(), val.clone(), ResolvedValue::text(val)))
        .collect();
    let mutation = VerifiedMutation::kb_draft_patch(
        Target::patch_record(&plan.target_table, &plan.target_sys_id)?,
        &final_bodies,
        &resolved_meta,
    );
    let mut authorized = mut_client.authorize(vec![mutation], &AllowList::default())?;
    let payload = authorized.remove(0);

    // KB-PUSH-8 step 9d: Send PATCH.
    let outcome = mut_client
        .send(payload)
        .await
        .map_err(|e| attach_uploaded_context(e, &uploaded, &plan.number))?;

    let record_val = outcome.response.get("result").unwrap_or(&outcome.response);
    let returned_row = parse_kb_row(record_val, kb, None);

    // KB-PUSH-8 / ADR-0006 F-22: sys_mod_count must equal pre_patch_mod_count + 1.
    if returned_row.sys_mod_count != pre_patch_mod_count + 1 {
        return Err(SncfrError::KbError {
            code: ErrorCode::WriteNotApplied,
            message: format!(
                "concurrent_write: expected sys_mod_count {} after PATCH on {} ({}), got {}. Baseline was not advanced.{}",
                pre_patch_mod_count + 1,
                plan.number,
                plan.target_sys_id,
                returned_row.sys_mod_count,
                format_uploaded_cleanup_note(&uploaded)
            ),
            remediation: Some(format!(
                "Run `sncfr kb status {}` to inspect the draft.",
                plan.number
            )),
        });
    }

    // KB-PUSH-9: Verify returned body (canonical hash) and scalar metadata fields.
    // If a body field is missing from the PATCH response, GET the draft once.
    let mut readback_row: Option<crate::kb::remote::KbVersionRow> = None;
    let mut not_applied_msgs = Vec::new();
    let mut unconfirmed_fields = Vec::new();
    let mut primary_sent_canon = String::new();
    let mut primary_ret_canon: Option<String> = None;
    let mut returned_body_for_original = String::new();

    for (field, sent_body) in &final_bodies {
        if primary_sent_canon.is_empty() {
            primary_sent_canon = sent_body.canonical_sha256().to_string();
        }
        let mut ret_val = extract_field_value(record_val, field);
        if ret_val.is_none() {
            if readback_row.is_none() {
                readback_row = fetch_record_by_sys_id(
                    mut_client.read_only(),
                    &plan.target_table,
                    &plan.target_sys_id,
                    kb,
                    &extra_cols,
                )
                .await
                .ok();
            }
            if let Some(ref rb) = readback_row {
                ret_val = if field == &kb.body_field.html {
                    rb.body.clone()
                } else {
                    rb.extra_fields.get(field).cloned()
                };
            }
        }
        match ret_val {
            None => {
                unconfirmed_fields.push(field.clone());
            }
            Some(ret_html) => {
                let ret_canon = canonical_hash(&ret_html);
                if primary_ret_canon.is_none() {
                    primary_ret_canon = Some(ret_canon.clone());
                    returned_body_for_original = ret_html.clone();
                }
                if ret_canon != sent_body.canonical_sha256() {
                    not_applied_msgs.push(format!(
                        "{field}: sent {} bytes (canonical sha256:{}), returned {} bytes (canonical sha256:{})",
                        sent_body.html().len(),
                        &sent_body.canonical_sha256()[..12.min(sent_body.canonical_sha256().len())],
                        ret_html.len(),
                        &ret_canon[..12.min(ret_canon.len())]
                    ));
                }
            }
        }
    }

    for (col, sent_val) in &plan.metadata_payload {
        match extract_field_value(record_val, col) {
            Some(ret_val) if ret_val.trim() != sent_val.trim() => {
                not_applied_msgs.push(format!(
                    "{col}: sent `{}`, returned `{}`",
                    crate::untrusted::inline(sent_val),
                    crate::untrusted::inline(&ret_val)
                ));
            }
            Some(_) => {}
            None => {
                unconfirmed_fields.push(col.clone());
            }
        }
    }

    if !not_applied_msgs.is_empty() || !unconfirmed_fields.is_empty() {
        // Record pending_push in `.snkb-state.json` without advancing baseline (KB-PUSH-9).
        state.pending_push = Some(PendingPush {
            draft_sys_id: plan.target_sys_id.clone(),
            sent_canonical_sha256: primary_sent_canon,
            returned_canonical_sha256: primary_ret_canon,
        });
        let state_json = state
            .to_json_string()
            .map_err(|e| SncfrError::InvalidArgs {
                message: format!("Failed to serialize sync state: {e}"),
                remediation: None,
            })?;
        let mut stage = article.begin_stage().map_err(map_fsio_error)?;
        stage
            .write_top_file(".snkb-state.json", state_json.as_bytes(), false)
            .map_err(map_fsio_error)?;
        stage.commit().map_err(map_fsio_error)?;

        let mut parts = Vec::new();
        if !not_applied_msgs.is_empty() {
            parts.push(format!("not_applied: [{}]", not_applied_msgs.join("; ")));
        }
        if !unconfirmed_fields.is_empty() {
            parts.push(format!("unconfirmed: [{}]", unconfirmed_fields.join(", ")));
        }
        return Err(SncfrError::KbError {
            code: ErrorCode::WriteNotApplied,
            message: format!(
                "Draft write was not confirmed cleanly ({}). Baseline was not advanced.{}",
                parts.join("; "),
                format_uploaded_cleanup_note(&uploaded)
            ),
            remediation: Some(format!(
                "The draft holds your revision with these changes by ServiceNow. Run `sncfr kb refresh {}` then `sncfr kb refresh --mark-merged {}` to accept them as the baseline, or edit and push again.",
                plan.number, plan.number
            )),
        });
    }

    // KB-PUSH-10: Advance baseline atomically (`original.html`, `metadata.yaml`, `.snkb-state.json`).
    meta.servicenow.sys_id = plan.target_sys_id.clone();
    meta.servicenow.version = if returned_row.version.is_empty() {
        plan.target_version.clone()
    } else {
        returned_row.version.clone()
    };
    meta.servicenow.workflow_state = if returned_row.workflow_state.is_empty() {
        plan.target_workflow_state.clone()
    } else {
        returned_row.workflow_state.clone()
    };

    let meta_yaml = meta.to_yaml_string().map_err(|e| SncfrError::InvalidArgs {
        message: format!("Failed to serialize metadata.yaml: {e}"),
        remediation: None,
    })?;
    let meta_hash = meta.non_management_hash();

    state.remote = RemoteState {
        class: plan.target_table.clone(),
        number: plan.number.clone(),
        sys_id: plan.target_sys_id.clone(),
        knowledge_base_sys_id: plan.baseline_kb_sys_id.clone(),
        version: meta.servicenow.version.clone(),
        workflow_state: meta.servicenow.workflow_state.clone(),
        sys_mod_count: returned_row.sys_mod_count,
        sys_updated_on: if returned_row.sys_updated_on.is_empty() {
            pre_patch.sys_updated_on.clone()
        } else {
            returned_row.sys_updated_on.clone()
        },
        body_sha256_raw: sha256_hex(returned_body_for_original.as_bytes()),
        body_sha256_canonical: canonical_hash(&returned_body_for_original),
        metadata_sha256: meta_hash.clone(),
    };
    state.local = LocalHashes {
        article_sha256: Some(sha256_hex(article_md.as_bytes())),
        metadata_sha256: meta_hash,
    };
    if !uploaded.is_empty() {
        for u in &uploaded {
            state.attachments.retain(|a| a.local != u.local);
            let local_name = u.local.strip_prefix("assets/").unwrap_or(&u.local);
            let remote_name = if u.file_name == local_name {
                None
            } else {
                Some(u.file_name.clone())
            };
            state.attachments.push(AttachmentEntry {
                sys_id: u.sys_id.clone(),
                remote_name,
                local: u.local.clone(),
                content_type: u.content_type.clone(),
                size: u.size,
                sha256: Some(u.sha256.clone()),
                referenced: true,
                missing: None,
            });
        }
        state.attachments.sort_by(|a, b| a.local.cmp(&b.local));
    }
    state.pending_push = None;

    let state_json = state
        .to_json_string()
        .map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to serialize .snkb-state.json: {e}"),
            remediation: None,
        })?;

    let mut stage = article.begin_stage().map_err(map_fsio_error)?;
    stage
        .write_top_file(
            "original.html",
            returned_body_for_original.as_bytes(),
            false,
        )
        .map_err(map_fsio_error)?;
    stage
        .write_top_file("metadata.yaml", meta_yaml.as_bytes(), true)
        .map_err(map_fsio_error)?;
    stage
        .write_top_file(".snkb-state.json", state_json.as_bytes(), true)
        .map_err(map_fsio_error)?;
    stage.commit().map_err(map_fsio_error)?;

    let write_res = PushWriteResult {
        status: "draft_saved".to_string(),
        number: plan.number,
        target_table: plan.target_table,
        draft_sys_id: plan.target_sys_id,
        draft_version: meta.servicenow.version,
        workflow_state: meta.servicenow.workflow_state,
        sys_mod_count: returned_row.sys_mod_count,
        instance_url,
        accepted_losses: plan.accepted_losses,
        uploaded_attachments: uploaded,
    };
    Ok(format_push_write(&write_res, fmt))
}

/// Sniffs magic bytes and validates extension + pack allowlist for attachment uploads (KB-ATT-6, NA-KB-20).
///
/// SVG, HTML, XHTML, XML, JavaScript, and `text/*` are unconditionally refused regardless of pack config.
pub fn sniff_and_validate_upload(
    file_name: &str,
    bytes: &[u8],
    pack_upload_types: &[String],
) -> Result<&'static str, SncfrError> {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    // Unconditional denylist (KB-ATT-6, NA-KB-20).
    if matches!(
        ext.as_str(),
        "svg" | "html" | "htm" | "xhtml" | "xml" | "js" | "mjs" | "cjs" | "txt" | "css"
    ) {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbUploadRefused,
            message: format!(
                "Attachment upload refused: `{file_name}` has disallowed extension `.{ext}`."
            ),
            remediation: Some(
                "Only raster image attachments (PNG, JPEG, GIF, WebP) may be uploaded.".to_string(),
            ),
        });
    }

    let (sniffed, allowed_exts): (&'static str, &[&str]) = if bytes
        .starts_with(b"\x89PNG\r\n\x1a\n")
    {
        ("image/png", &["png"])
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        ("image/jpeg", &["jpg", "jpeg"])
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        ("image/gif", &["gif"])
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        ("image/webp", &["webp"])
    } else {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbUploadRefused,
            message: format!(
                "Attachment upload refused: `{file_name}` content does not match a permitted image format (PNG, JPEG, GIF, WebP)."
            ),
            remediation: Some(
                "Verify the file is a valid PNG, JPEG, GIF, or WebP image.".to_string(),
            ),
        });
    };

    if !allowed_exts.contains(&ext.as_str()) {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbUploadRefused,
            message: format!(
                "Attachment upload refused: `{file_name}` sniffed as `{sniffed}` which disagrees with extension `.{ext}`."
            ),
            remediation: Some(format!(
                "Rename `{file_name}` to use `.{}`.",
                allowed_exts[0]
            )),
        });
    }

    if !pack_upload_types
        .iter()
        .any(|t| t.eq_ignore_ascii_case(sniffed))
    {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbUploadRefused,
            message: format!(
                "Attachment upload refused: `{sniffed}` is not permitted by pack `kb.upload_types`."
            ),
            remediation: None,
        });
    }

    Ok(sniffed)
}

fn verify_draft_still_valid(
    row: &crate::kb::remote::KbVersionRow,
    plan: &PushPlan,
    kb: &MergedKb,
    expected_mod_count: u64,
    allow_base_mod_count: bool,
    uploaded: &[UploadedAttachment],
) -> Result<(), SncfrError> {
    let cleanup = format_uploaded_cleanup_note(uploaded);
    if row.workflow_state == "published"
        || !kb
            .editable_states
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&row.workflow_state))
    {
        return Err(SncfrError::KbError {
            code: ErrorCode::NoEditableVersion,
            message: format!(
                "Target draft {} ({}) is no longer in an editable state (current state: `{}`). Zero PATCH sent.{cleanup}",
                plan.number, plan.target_sys_id, row.workflow_state
            ),
            remediation: Some(
                "Check out a new Draft version in ServiceNow and re-run `sncfr kb push`."
                    .to_string(),
            ),
        });
    }
    let mod_ok = row.sys_mod_count == expected_mod_count
        || (allow_base_mod_count && row.sys_mod_count == plan.target_sys_mod_count);
    let body_ok =
        canonical_hash(row.body.as_deref().unwrap_or("")) == plan.target_body_canonical_sha256;
    if row.number != plan.number
        || row.knowledge_base_sys_id != plan.baseline_kb_sys_id
        || row.class != plan.target_table
        || !mod_ok
        || !body_ok
    {
        return Err(SncfrError::KbError {
            code: ErrorCode::SyncConflict,
            message: format!(
                "Target draft {} ({}) changed before PATCH (sys_mod_count={}, expected {}). Zero PATCH sent.{cleanup}",
                plan.number, plan.target_sys_id, row.sys_mod_count, expected_mod_count
            ),
            remediation: Some(format!("Run `sncfr kb refresh {}`.", plan.number)),
        });
    }
    Ok(())
}

fn format_uploaded_cleanup_note(uploaded: &[UploadedAttachment]) -> String {
    if uploaded.is_empty() {
        return String::new();
    }
    let list = uploaded
        .iter()
        .map(|u| format!("  - {} (sys_id {})", u.file_name, u.sys_id))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "\nAttachments uploaded in this invocation:\n{list}\nRemove these in ServiceNow if unwanted."
    )
}

fn attach_uploaded_context(
    err: SncfrError,
    uploaded: &[UploadedAttachment],
    number: &str,
) -> SncfrError {
    let cleanup = format_uploaded_cleanup_note(uploaded);
    match err {
        SncfrError::NetworkOrInstance {
            message, status, ..
        } => SncfrError::NetworkOrInstance {
            message: format!("{message}{cleanup}"),
            status,
            remediation: Some(format!(
                "Run `sncfr kb status {number}` before any retry; it shows whether the draft holds your revision."
            )),
        },
        SncfrError::TimedOut {
            resource,
            timeout_secs,
        } => SncfrError::NetworkOrInstance {
            message: format!("Timed out after {timeout_secs}s on `{resource}`.{cleanup}"),
            status: None,
            remediation: Some(format!(
                "Run `sncfr kb status {number}` before any retry; it shows whether the draft holds your revision."
            )),
        },
        SncfrError::AclForbidden { resource, details } if !cleanup.is_empty() => {
            SncfrError::AclForbidden {
                resource,
                details: format!("{details}{cleanup}"),
            }
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::model::{
        LocalHashes, Management, ReadRestricted, RemoteState, STATE_SCHEMA_VERSION,
        ServiceNowIdentity,
    };

    /// CT-KB-59c & CT-KB-86: Identity mismatch between directory name, metadata, and sync state exits 2.
    #[test]
    fn ct_kb_59c_and_86_identity_mismatch() {
        let mut meta = Metadata {
            servicenow: ServiceNowIdentity {
                number: "KB0001234".into(),
                sys_id: "9f1c00000000000000000000000000e2".into(),
                class: "kb_knowledge".into(),
                article_type: "html".into(),
                knowledge_base: "IT".into(),
                knowledge_base_sys_id: "0a1b0000000000000000000000000001".into(),
                category: None,
                category_sys_id: None,
                version: "2.0".into(),
                workflow_state: "published".into(),
            },
            title: "VPN".into(),
            fields: BTreeMap::new(),
            read_restricted: ReadRestricted::False,
            management: Management {
                mode: ManagementMode::Managed,
                ..Default::default()
            },
            extra: BTreeMap::new(),
        };
        let state = SyncState {
            schema: STATE_SCHEMA_VERSION,
            converter: CONVERTER_VERSION,
            remote: RemoteState {
                class: "kb_knowledge".into(),
                number: "KB0001234".into(),
                sys_id: "9f1c00000000000000000000000000e2".into(),
                knowledge_base_sys_id: "0a1b0000000000000000000000000001".into(),
                version: "2.0".into(),
                workflow_state: "published".into(),
                sys_mod_count: 1,
                sys_updated_on: "2026-11-30 17:04:11".into(),
                body_sha256_raw: "aa".into(),
                body_sha256_canonical: "bb".into(),
                metadata_sha256: "cc".into(),
            },
            local: LocalHashes {
                article_sha256: Some("dd".into()),
                metadata_sha256: "cc".into(),
            },
            findings: vec![],
            attachments: vec![],
            attachments_unreadable: None,
            unsupported_body: None,
            pending_push: None,
        };

        // Directory name mismatch (CT-KB-86)
        let err = check_local_identity(Path::new("/tmp/KB0009999"), &meta, &state).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KbIdentityMismatch);

        // Edited sys_id in metadata.yaml (CT-KB-59c)
        meta.servicenow.sys_id = "00000000000000000000000000000000".into();
        let err2 = check_local_identity(Path::new("/tmp/KB0001234"), &meta, &state).unwrap_err();
        assert_eq!(err2.code(), ErrorCode::KbIdentityMismatch);
    }

    /// CT-KB-92 (unit): Sniffing rejects SVG/HTML/disguised files and extension mismatches, accepts PNG/JPEG/GIF/WebP.
    #[test]
    fn ct_kb_92_sniff_and_validate_upload_rules() {
        let allowed = vec![
            "image/png".to_string(),
            "image/jpeg".to_string(),
            "image/gif".to_string(),
            "image/webp".to_string(),
        ];
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        assert_eq!(
            sniff_and_validate_upload("diagram.png", png, &allowed).unwrap(),
            "image/png"
        );
        // Extension disagrees with sniffed magic bytes -> refused
        let err = sniff_and_validate_upload("diagram.jpg", png, &allowed).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KbUploadRefused);

        // SVG disguised as .png -> refused
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
        let err_svg = sniff_and_validate_upload("evil.png", svg, &allowed).unwrap_err();
        assert_eq!(err_svg.code(), ErrorCode::KbUploadRefused);

        // .svg extension refused even if pack tried to allow image/svg+xml
        let wide = vec!["image/svg+xml".to_string(), "image/png".to_string()];
        let err_svg_ext = sniff_and_validate_upload("evil.svg", png, &wide).unwrap_err();
        assert_eq!(err_svg_ext.code(), ErrorCode::KbUploadRefused);
    }
}
