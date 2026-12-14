//! `sncfr kb push` dry-run planner (steps 1 to 8, KB-PUSH-1..7, 13..15, NA-KB-1..5, 15..18, 21).
//!
//! Planner holds `&ReadOnlyClient` only (AN-KB-1, NA-KB-1).
//! Live `--write` (step 9) is gated until S.1 / P7 (KB-PUSH-15, CT-KB-68).

use crate::client::ReadOnlyClient;
use crate::error::{ErrorCode, SncfrError};
use crate::kb::canonical::{CanonicalTree, canonical_hash};
use crate::kb::convert::{
    CONVERTER_VERSION, HtmlToMdOptions, MdToHtmlOptions, SanitizedBody, html_to_markdown,
    markdown_to_html,
};
use crate::kb::diff::unified_line_diff;
use crate::kb::fsio::{ArticleDir, validate_asset_rel_path};
use crate::kb::model::{
    Finding, FindingOrigin, FindingSeverity, MAX_METADATA_BYTES, ManagementMode, Metadata,
    SyncState, sha256_hex,
};
use crate::kb::pull::parse_template_sections;
use crate::kb::refresh::check_remote_conflicts;
use crate::kb::remote::{fetch_versions_by_number, resolve_push_target};
use crate::kb::validate::{map_fsio_error, parse_accept_loss, resolve_article_dir};
use crate::output::ResolvedOutputFormat;
use crate::pack::merged::MergedKb;
use crate::pack::validate::is_kb_write_denied;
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
    // Pre-P7 guard (KB-PUSH-15, CT-KB-68): `--write` exits 2 KB_PUSH_WRITE_UNAVAILABLE before any request.
    if opts.write {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbPushWriteUnavailable,
            message: "Live `kb push --write` is unavailable in this version of sncfr (gated on S.1/P7)."
                .to_string(),
            remediation: Some(
                "Run without `--write` to preview the revision, or pass `--show-html` to copy the HTML."
                    .to_string(),
            ),
        });
    }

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
    for rel in &referenced_assets {
        let name = validate_asset_rel_path(rel).map_err(map_fsio_error)?;
        match article.read_asset(rel, kb.max_attachment_bytes) {
            Ok(bytes) => {
                existing_assets.insert(name);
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
                        placeholder: None,
                    });
                } else {
                    pending_idx += 1;
                    let ph = format!("sncfr-pending-attachment:{pending_idx}");
                    local_to_url.insert(rel.clone(), ph.clone());
                    planned_attachments.push(PlannedAttachment {
                        local: rel.clone(),
                        action: "upload".to_string(),
                        size,
                        sha256: hash,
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
        attachment_local_to_url: local_to_url,
        existing_assets,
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
    payload_fields.push(PayloadFieldSummary {
        field: "short_description".to_string(),
        value_summary: meta.title.clone(),
        source: "metadata.yaml".to_string(),
    });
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

    Ok(PushPlan {
        number: state.remote.number,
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
    })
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
    while let Some(pos) = rest.find("](assets/") {
        let after = &rest[pos + 2..];
        let end = after
            .find([')', ' ', '\t', '\n', '"'])
            .unwrap_or(after.len());
        let rel = &after[..end];
        // Validate every `assets/` reference immediately against NA-KB-15 (CT-KB-81).
        validate_asset_rel_path(rel).map_err(map_fsio_error)?;
        if !out.iter().any(|s| s == rel) {
            out.push(rel.to_string());
        }
        rest = &after[end..];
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
            out.push_str("Nothing was written to ServiceNow. This version of sncfr cannot save drafts; copy the HTML with --show-html.");
            out
        }
    }
}

/// Executes `sncfr kb push` (dry-run only until P7).
pub async fn execute_kb_push(
    client: &ReadOnlyClient,
    target: &str,
    root: &Path,
    opts: &PushPlanOptions,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    let plan = plan_kb_push(client, target, root, opts, kb).await?;
    Ok(format_push_preview(&plan, opts.show_html, fmt))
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
}
