//! Single-article `sncfr kb pull` (KB-EXP-1..11, KB-LOC-1..10, KB-MODE-1..4, KB-CONF-3, 7).
//!
//! Holds `&ReadOnlyClient` only (AN-KB-1, NA-KB-1).

use crate::client::ReadOnlyClient;
use crate::error::{ErrorCode, SncfrError};
use crate::kb::canonical::canonical_hash;
use crate::kb::convert::{CONVERTER_VERSION, HtmlToMdOptions, html_to_markdown};
use crate::kb::fsio::{
    ArticleDir, assign_attachment_names, maybe_append_download_suffix, validate_kb_number,
};
use crate::kb::model::{
    AttachmentEntry, LocalHashes, MAX_METADATA_BYTES, Management, ManagementMode, Metadata,
    MissingReason, ReadRestricted, RemoteState, STATE_SCHEMA_VERSION, ServiceNowIdentity,
    StateFinding, SyncState, UnsupportedBody, sha256_hex,
};
use crate::kb::remote::{
    KbVersionRow, check_kb_base_read_restricted, fetch_attachments, resolve_article,
};
use crate::kb::validate::map_fsio_error;
use crate::output::ResolvedOutputFormat;
use crate::pack::merged::MergedKb;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Options for a single-article pull.
#[derive(Debug, Clone)]
pub struct PullOptions {
    pub root: PathBuf,
    pub version: Option<String>,
    pub no_attachments: bool,
    pub force: bool,
}

/// Result of pulling one article.
#[derive(Debug, Clone, Serialize)]
pub struct PullResult {
    pub number: String,
    pub sys_id: String,
    pub version: String,
    pub workflow_state: String,
    pub directory: String,
    pub status: String,
    pub read_restricted: ReadRestricted,
    pub first_export: bool,
    pub findings_count: usize,
    pub attachments_count: usize,
}

/// Validates a CLI pull target before any network request (CT-KB-62).
///
/// Pull accepts only a valid KB article number or a 32-hex `sys_id` — never a path.
pub fn validate_pull_identifier(identifier: &str) -> Result<(), SncfrError> {
    if crate::untrusted::is_sys_id(identifier) {
        return Ok(());
    }
    validate_kb_number(identifier).map_err(map_fsio_error)?;
    Ok(())
}

/// Exports one article into `<root>/<number>/` atomically and deterministically.
pub async fn pull_single_article(
    client: &ReadOnlyClient,
    identifier: &str,
    opts: &PullOptions,
    kb: &MergedKb,
) -> Result<PullResult, SncfrError> {
    validate_pull_identifier(identifier)?;

    if !kb.safety_key_conflicts.is_empty() {
        return Err(SncfrError::PackInvalid {
            pack: "merged".to_string(),
            problems: kb.safety_key_conflicts.clone(),
        });
    }

    let row = resolve_article(client, identifier, opts.version.as_deref(), kb).await?;
    pull_resolved_row(client, &row, opts, kb).await
}

/// Exports an already-resolved [`KbVersionRow`] into `<root>/<number>/`.
pub async fn pull_resolved_row(
    client: &ReadOnlyClient,
    row: &KbVersionRow,
    opts: &PullOptions,
    kb: &MergedKb,
) -> Result<PullResult, SncfrError> {
    validate_kb_number(&row.number).map_err(map_fsio_error)?;
    let root_was_new = !opts.root.exists();
    let dir_path = opts.root.join(&row.number);
    eprintln!("Article directory: {}", dir_path.display());

    let dir_existed = dir_path.join(".snkb-state.json").exists();
    let article = ArticleDir::create_or_open(&opts.root, &row.number).map_err(map_fsio_error)?;

    // Read existing metadata/state if this directory was previously exported.
    let (existing_state, existing_meta) = if dir_existed {
        let st = article.check_consistency().map_err(map_fsio_error)?;
        let meta_bytes = article
            .read_top_file("metadata.yaml", MAX_METADATA_BYTES)
            .map_err(map_fsio_error)?;
        let meta_str = std::str::from_utf8(&meta_bytes).map_err(|_| SncfrError::InvalidArgs {
            message: "metadata.yaml is not valid UTF-8".to_string(),
            remediation: None,
        })?;
        let meta = Metadata::from_yaml_str(meta_str).map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;
        (Some(st), Some(meta))
    } else {
        (None, None)
    };

    let preserved_management = existing_meta
        .as_ref()
        .map(|m| m.management.clone())
        .unwrap_or_else(Management::default);
    let preserved_extra = existing_meta
        .as_ref()
        .map(|m| m.extra.clone())
        .unwrap_or_default();

    let raw_body = row.body.clone().unwrap_or_default();
    let raw_body_hash = sha256_hex(raw_body.as_bytes());
    let canonical_body_hash = canonical_hash(&raw_body);

    let mut mapped_fields: BTreeMap<String, serde_yaml::Value> = BTreeMap::new();
    for local_key in kb.metadata_fields.keys() {
        if let Some(val) = row.extra_fields.get(local_key) {
            mapped_fields.insert(local_key.clone(), serde_yaml::Value::String(val.clone()));
        }
    }

    // ADR-0006 (read_restricted, Defect #2): if article-level fields are empty, check KB-level M2M tables.
    let effective_read_restricted = match row.read_restricted {
        ReadRestricted::True => ReadRestricted::True,
        ReadRestricted::Unknown => ReadRestricted::Unknown,
        ReadRestricted::False => {
            check_kb_base_read_restricted(client, &row.knowledge_base_sys_id).await
        }
    };

    let metadata = Metadata {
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
        fields: mapped_fields,
        read_restricted: effective_read_restricted,
        management: preserved_management.clone(),
        extra: preserved_extra,
    };
    let remote_meta_hash = metadata.non_management_hash();

    // Check overwrite & conflict rules when updating an existing directory without `--force`.
    if let (Some(st), Some(old_meta)) = (&existing_state, &existing_meta)
        && !opts.force
    {
        // KB-CONF-7: Resolved version is a different record than the baseline.
        if st.remote.sys_id != row.sys_id {
            return Err(SncfrError::KbError {
                code: ErrorCode::SyncConflict,
                message: format!(
                    "Conflict detected: version resolution picked {} version {} ({}, sys_id {}), \
                     but the local baseline is version {} ({}, sys_id {}). Nothing was written.",
                    row.number,
                    row.version,
                    row.workflow_state,
                    row.sys_id,
                    st.remote.version,
                    st.remote.workflow_state,
                    st.remote.sys_id
                ),
                remediation: Some(format!(
                    "Pass `--version {}` to stay on the baseline, or `--force` to switch to version {}.",
                    st.remote.version, row.version
                )),
            });
        }

        let local_article_changed = if let Some(expected_hash) = &st.local.article_sha256 {
            article
                .read_top_file_opt("article.md", kb.max_body_bytes)
                .map_err(map_fsio_error)?
                .is_none_or(|b| sha256_hex(&b) != *expected_hash)
        } else {
            false
        };
        let local_meta_changed = old_meta.non_management_hash() != st.local.metadata_sha256;
        let local_changed = local_article_changed || local_meta_changed;

        let remote_changed = canonical_body_hash != st.remote.body_sha256_canonical
            || remote_meta_hash != st.remote.metadata_sha256;

        // KB-MODE-2: `git-managed` never rewrites `article.md` without `--force`.
        if preserved_management.mode == ManagementMode::GitManaged {
            if remote_changed {
                return Err(SncfrError::KbError {
                    code: ErrorCode::SyncConflict,
                    message: format!(
                        "Conflict detected.\nArticle: {} (baseline version {}, {})\n\
                         Changed record: baseline {}\n\
                         The ServiceNow article has changed since your last pull or push.\n\
                         Local changes: {}\nRemote changes: Yes\nNothing was written to ServiceNow.\n\
                         Next: sncfr kb refresh {}",
                        row.number,
                        st.remote.version,
                        st.remote.workflow_state,
                        st.remote.version,
                        if local_changed { "Yes" } else { "No" },
                        row.number
                    ),
                    remediation: Some(format!("Run `sncfr kb refresh {}`.", row.number)),
                });
            }
            if st.converter != CONVERTER_VERSION {
                eprintln!(
                    "converter: {} (state), {CONVERTER_VERSION} (installed); git-managed directory left untouched.",
                    st.converter
                );
            }
            eprintln!("Up to date.");
            return Ok(PullResult {
                number: row.number.clone(),
                sys_id: row.sys_id.clone(),
                version: row.version.clone(),
                workflow_state: row.workflow_state.clone(),
                directory: dir_path.display().to_string(),
                status: "up_to_date".to_string(),
                read_restricted: row.read_restricted,
                first_export: false,
                findings_count: st.findings.len(),
                attachments_count: st.attachments.len(),
            });
        }

        // KB-CONF-3: Local edits present -> write nothing.
        if local_changed {
            if remote_changed {
                return Err(SncfrError::KbError {
                    code: ErrorCode::SyncConflict,
                    message: format!(
                        "Conflict detected.\nArticle: {} (baseline version {}, {})\n\
                         Changed record: baseline {}\n\
                         The ServiceNow article has changed since your last pull or push.\n\
                         Local changes: Yes\nRemote changes: Yes\nNothing was written to ServiceNow.\n\
                         Next: sncfr kb refresh {}\n      then merge .snkb-remote/remote.md into article.md\n      then sncfr kb refresh --mark-merged {}",
                        row.number,
                        st.remote.version,
                        st.remote.workflow_state,
                        st.remote.version,
                        row.number,
                        row.number
                    ),
                    remediation: Some(format!(
                        "Run `sncfr kb refresh {}`, merge manually, then `sncfr kb refresh --mark-merged {}`.",
                        row.number, row.number
                    )),
                });
            }
            eprintln!("Already up to date; local changes kept.");
            return Ok(PullResult {
                number: row.number.clone(),
                sys_id: row.sys_id.clone(),
                version: row.version.clone(),
                workflow_state: row.workflow_state.clone(),
                directory: dir_path.display().to_string(),
                status: "kept_local_changes".to_string(),
                read_restricted: row.read_restricted,
                first_export: false,
                findings_count: st.findings.len(),
                attachments_count: st.attachments.len(),
            });
        }
    }

    // Fetch attachments & build manifest before converting HTML -> Markdown (KB-ATT-1..5).
    let mut attachments_unreadable: Option<String> = None;
    let mut attachments: Vec<AttachmentEntry> = Vec::new();
    let mut attachment_map: BTreeMap<String, String> = BTreeMap::new();
    let mut staged_assets: Vec<(String, Vec<u8>)> = Vec::new();

    match fetch_attachments(client, &row.class, &row.sys_id).await {
        Err(SncfrError::AclForbidden { .. }) => {
            attachments_unreadable = Some("acl".to_string());
        }
        Err(SncfrError::NotFound { .. }) => {}
        Err(e) => return Err(e),
        Ok(remote_atts) => {
            let name_pairs: Vec<(String, String)> = remote_atts
                .iter()
                .map(|a| (a.sys_id.clone(), a.file_name.clone()))
                .collect();
            let assigned = assign_attachment_names(&name_pairs);
            let raw_body_lower = raw_body.to_ascii_lowercase();

            for att in remote_atts {
                let base_local = assigned
                    .get(&att.sys_id)
                    .cloned()
                    .unwrap_or_else(|| "attachment".to_string());
                let (local_name, suffix_warned) =
                    maybe_append_download_suffix(&base_local, &att.content_type, &kb.upload_types);
                if suffix_warned {
                    eprintln!(
                        "Warning: attachment '{}' ({}) saved as 'assets/{local_name}'",
                        crate::untrusted::clean(&att.file_name),
                        crate::untrusted::clean(&att.content_type)
                    );
                }
                let local_rel = format!("assets/{local_name}");
                let remote_name_opt = if local_name == att.file_name {
                    None
                } else {
                    Some(att.file_name.clone())
                };
                let referenced = raw_body_lower.contains(&att.sys_id.to_ascii_lowercase());

                if opts.no_attachments {
                    attachments.push(AttachmentEntry {
                        sys_id: att.sys_id,
                        local: local_rel,
                        remote_name: remote_name_opt,
                        content_type: att.content_type,
                        size: att.size_bytes,
                        sha256: None,
                        referenced,
                        missing: Some(MissingReason::NotDownloaded),
                    });
                    continue;
                }

                if att.size_bytes > kb.max_attachment_bytes {
                    attachments.push(AttachmentEntry {
                        sys_id: att.sys_id,
                        local: local_rel,
                        remote_name: remote_name_opt,
                        content_type: att.content_type,
                        size: att.size_bytes,
                        sha256: None,
                        referenced,
                        missing: Some(MissingReason::TooLarge),
                    });
                    continue;
                }

                let dl_path = format!("/api/now/attachment/{}/file", att.sys_id);
                match client
                    .get_bytes_capped(&dl_path, &[], kb.max_attachment_bytes)
                    .await
                {
                    Ok(Ok(bytes)) => {
                        let hash = sha256_hex(&bytes);
                        let actual_size = bytes.len() as u64;
                        attachment_map.insert(att.sys_id.to_ascii_lowercase(), local_rel.clone());
                        staged_assets.push((local_name, bytes));
                        attachments.push(AttachmentEntry {
                            sys_id: att.sys_id,
                            local: local_rel,
                            remote_name: remote_name_opt,
                            content_type: att.content_type,
                            size: actual_size,
                            sha256: Some(hash),
                            referenced,
                            missing: None,
                        });
                    }
                    Ok(Err(actual_size)) => {
                        attachments.push(AttachmentEntry {
                            sys_id: att.sys_id,
                            local: local_rel,
                            remote_name: remote_name_opt,
                            content_type: att.content_type,
                            size: actual_size,
                            sha256: None,
                            referenced,
                            missing: Some(MissingReason::TooLarge),
                        });
                    }
                    Err(SncfrError::AclForbidden { .. }) => {
                        attachments.push(AttachmentEntry {
                            sys_id: att.sys_id,
                            local: local_rel,
                            remote_name: remote_name_opt,
                            content_type: att.content_type,
                            size: att.size_bytes,
                            sha256: None,
                            referenced,
                            missing: Some(MissingReason::Acl),
                        });
                    }
                    Err(SncfrError::NotFound { .. }) => {
                        attachments.push(AttachmentEntry {
                            sys_id: att.sys_id,
                            local: local_rel,
                            remote_name: remote_name_opt,
                            content_type: att.content_type,
                            size: att.size_bytes,
                            sha256: None,
                            referenced,
                            missing: Some(MissingReason::NotFound),
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    // Handle unsupported body types (wiki, markdown: KB-EXP-7, KB-EXP-9).
    let unsupported_body = match row.article_type.as_str() {
        "wiki" => {
            eprintln!(
                "Unsupported body type: wiki. Exported read-only; kb push will refuse this article."
            );
            Some(UnsupportedBody::Wiki)
        }
        "markdown" => {
            eprintln!(
                "Unsupported body type: markdown. Exported read-only; kb push will refuse this article."
            );
            Some(UnsupportedBody::Markdown)
        }
        _ => None,
    };

    // Handle template class field sections (KB-EXP-6) or standard HTML body.
    let mut all_findings = Vec::new();
    let article_md_opt: Option<String> = if unsupported_body.is_some() {
        None
    } else if row.class.starts_with("kb_template_") {
        if let Some(tmpl) = kb.templates.get(&row.class) {
            let mut combined = String::new();
            for (idx, field) in tmpl.fields.iter().enumerate() {
                if idx > 0 {
                    combined.push('\n');
                }
                combined.push_str(&format!("<!-- sncfr:field {field} -->\n"));
                let field_html = row
                    .extra_fields
                    .get(field)
                    .map(String::as_str)
                    .unwrap_or("");
                let conv = html_to_markdown(
                    field_html,
                    &HtmlToMdOptions {
                        attachment_map: attachment_map.clone(),
                        max_body_bytes: kb.max_body_bytes,
                    },
                );
                all_findings.extend(conv.findings);
                combined.push_str(&conv.output);
            }
            Some(combined)
        } else {
            eprintln!(
                "Warning: template class `{}` has no pack entry in [kb.templates]; body fields were not exported as sections.",
                crate::untrusted::clean(&row.class)
            );
            let conv = html_to_markdown(
                &raw_body,
                &HtmlToMdOptions {
                    attachment_map,
                    max_body_bytes: kb.max_body_bytes,
                },
            );
            all_findings.extend(conv.findings);
            Some(conv.output)
        }
    } else {
        let conv = html_to_markdown(
            &raw_body,
            &HtmlToMdOptions {
                attachment_map,
                max_body_bytes: kb.max_body_bytes,
            },
        );
        all_findings.extend(conv.findings);
        Some(conv.output)
    };

    let state_findings: Vec<StateFinding> = all_findings.iter().map(StateFinding::from).collect();
    let attachments_count = attachments.len();

    let state = SyncState {
        schema: STATE_SCHEMA_VERSION,
        converter: CONVERTER_VERSION,
        remote: RemoteState {
            class: row.class.clone(),
            number: row.number.clone(),
            sys_id: row.sys_id.clone(),
            knowledge_base_sys_id: row.knowledge_base_sys_id.clone(),
            version: row.version.clone(),
            workflow_state: row.workflow_state.clone(),
            sys_mod_count: row.sys_mod_count,
            sys_updated_on: row.sys_updated_on.clone(),
            body_sha256_raw: raw_body_hash,
            body_sha256_canonical: canonical_body_hash,
            metadata_sha256: remote_meta_hash.clone(),
        },
        local: LocalHashes {
            article_sha256: article_md_opt.as_ref().map(|m| sha256_hex(m.as_bytes())),
            metadata_sha256: remote_meta_hash,
        },
        findings: state_findings,
        attachments,
        attachments_unreadable,
        unsupported_body,
        pending_push: None,
    };

    let meta_yaml = metadata
        .to_yaml_string()
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;
    let state_json = state
        .to_json_string()
        .map_err(|e| SncfrError::InvalidArgs {
            message: e.to_string(),
            remediation: None,
        })?;

    // Atomic staged write; skip_if_unchanged preserves mtimes on unchanged re-pulls (KB-LOC-5, CT-KB-30).
    let mut stage = article.begin_stage().map_err(map_fsio_error)?;
    for (asset_name, bytes) in &staged_assets {
        stage
            .write_asset(asset_name, bytes)
            .map_err(map_fsio_error)?;
    }
    match unsupported_body {
        Some(UnsupportedBody::Wiki) => {
            stage
                .write_top_file("original.wiki", raw_body.as_bytes(), true)
                .map_err(map_fsio_error)?;
        }
        Some(UnsupportedBody::Markdown) => {
            // Until S.1 establishes Markdown-type storage, write metadata & sync state only (KB-EXP-9).
        }
        None => {
            stage
                .write_top_file("original.html", raw_body.as_bytes(), true)
                .map_err(map_fsio_error)?;
            if let Some(md) = &article_md_opt {
                stage
                    .write_top_file("article.md", md.as_bytes(), true)
                    .map_err(map_fsio_error)?;
            }
        }
    }
    stage
        .write_top_file("metadata.yaml", meta_yaml.as_bytes(), true)
        .map_err(map_fsio_error)?;
    stage
        .write_top_file(".snkb-state.json", state_json.as_bytes(), true)
        .map_err(map_fsio_error)?;
    stage.commit().map_err(map_fsio_error)?;

    let first_export = !dir_existed;
    if first_export {
        eprintln!(
            "Mode: imported (read-only for push). To push revisions, set management.mode: managed in metadata.yaml."
        );
    }
    if root_was_new {
        eprintln!(
            "Tip: add `**/.snkb-remote/`, `**/.snkb.lock`, and `.snkb-bulk.json` to .gitignore."
        );
    }
    match effective_read_restricted {
        ReadRestricted::True => {
            eprintln!(
                "Restricted: {} is readable only by selected users. Do not commit it to a shared repository.",
                row.number
            );
        }
        ReadRestricted::Unknown => {
            eprintln!("Could not determine whether these articles are restricted.");
        }
        ReadRestricted::False => {}
    }

    Ok(PullResult {
        number: row.number.clone(),
        sys_id: row.sys_id.clone(),
        version: row.version.clone(),
        workflow_state: row.workflow_state.clone(),
        directory: dir_path.display().to_string(),
        status: if first_export {
            "exported".to_string()
        } else {
            "updated".to_string()
        },
        read_restricted: effective_read_restricted,
        first_export,
        findings_count: all_findings.len(),
        attachments_count,
    })
}

/// Formats pull results for md/TTY or JSON output.
pub fn format_pull_results(results: &[PullResult], fmt: ResolvedOutputFormat) -> String {
    match fmt {
        ResolvedOutputFormat::Json => {
            if results.len() == 1 {
                serde_json::to_string_pretty(&results[0]).unwrap_or_else(|_| "{}".into())
            } else {
                serde_json::to_string_pretty(results).unwrap_or_else(|_| "[]".into())
            }
        }
        ResolvedOutputFormat::Yaml => {
            serde_yaml::to_string(results).unwrap_or_else(|_| "---\n[]\n".into())
        }
        _ => {
            let mut out = String::new();
            for r in results {
                out.push_str(&format!(
                    "{} version {} ({}) -> {} [{}]\n",
                    crate::untrusted::clean(&r.number),
                    crate::untrusted::clean(&r.version),
                    crate::untrusted::clean(&r.workflow_state),
                    r.directory,
                    r.status
                ));
            }
            out
        }
    }
}

/// Executes `sncfr kb pull <number|sys_id>...` for one or more articles.
pub async fn execute_kb_pull(
    client: &ReadOnlyClient,
    targets: &[String],
    opts: &PullOptions,
    kb: &MergedKb,
    fmt: ResolvedOutputFormat,
) -> Result<String, SncfrError> {
    if opts.version.is_some() && targets.len() != 1 {
        return Err(SncfrError::InvalidArgs {
            message: "`--version` is allowed only when pulling exactly one article.".to_string(),
            remediation: Some("Specify a single KB number with `--version <v>`.".to_string()),
        });
    }
    let mut results = Vec::with_capacity(targets.len());
    for target in targets {
        results.push(pull_single_article(client, target, opts, kb).await?);
    }
    Ok(format_pull_results(&results, fmt).trim_end().to_string())
}

/// Parses `<!-- sncfr:field <name> -->` sections from a templated `article.md` (KB-EXP-6, CT-KB-36, CT-KB-83).
///
/// Requires each pack-listed marker to appear exactly once, in pack order, with no text before
/// the first marker and no unknown markers.
pub fn parse_template_sections(
    md: &str,
    expected_fields: &[String],
) -> Result<BTreeMap<String, String>, SncfrError> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut current_field: Option<String> = None;
    let mut current_buf = String::new();

    for line in md.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("<!--")
            .and_then(|s| s.strip_suffix("-->"))
        {
            let inner = rest.trim();
            if let Some(name) = inner.strip_prefix("sncfr:field ") {
                let field_name = name.trim();
                if let Some(prev) = current_field.take() {
                    sections.push((prev, current_buf.trim().to_string()));
                    current_buf.clear();
                } else if !current_buf.trim().is_empty() {
                    return Err(SncfrError::KbError {
                        code: ErrorCode::KbTemplateMarkers,
                        message: "Text found before the first `<!-- sncfr:field ... -->` marker."
                            .to_string(),
                        remediation: Some(
                            "Move all content under its `<!-- sncfr:field <name> -->` marker."
                                .to_string(),
                        ),
                    });
                }
                if !expected_fields.iter().any(|f| f == field_name) {
                    return Err(SncfrError::KbError {
                        code: ErrorCode::KbTemplateMarkers,
                        message: format!(
                            "Unknown template field marker `sncfr:field {field_name}`."
                        ),
                        remediation: None,
                    });
                }
                current_field = Some(field_name.to_string());
                continue;
            }
        }
        current_buf.push_str(line);
        current_buf.push('\n');
    }

    if let Some(prev) = current_field.take() {
        sections.push((prev, current_buf.trim().to_string()));
    }

    let seen_order: Vec<&str> = sections.iter().map(|(k, _)| k.as_str()).collect();
    let expected_order: Vec<&str> = expected_fields.iter().map(String::as_str).collect();
    if seen_order != expected_order {
        return Err(SncfrError::KbError {
            code: ErrorCode::KbTemplateMarkers,
            message: format!(
                "Template markers in article.md ({seen_order:?}) do not match pack order ({expected_order:?})."
            ),
            remediation: Some(
                "Ensure every pack-listed `<!-- sncfr:field <name> -->` marker appears once in pack order."
                    .to_string(),
            ),
        });
    }

    Ok(sections.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CT-KB-36 / CT-KB-83: Template marker parsing enforces exact set, order, and no leading text.
    #[test]
    fn ct_kb_36_template_markers_validation() {
        let fields = vec!["u_intro".into(), "u_steps".into()];
        let valid =
            "<!-- sncfr:field u_intro -->\nHello\n\n<!-- sncfr:field u_steps -->\n1. Step\n";
        let map = parse_template_sections(valid, &fields).unwrap();
        assert_eq!(map["u_intro"], "Hello");
        assert_eq!(map["u_steps"], "1. Step");

        // Out of order
        let ooo = "<!-- sncfr:field u_steps -->\nA\n<!-- sncfr:field u_intro -->\nB\n";
        assert_eq!(
            parse_template_sections(ooo, &fields).unwrap_err().code(),
            ErrorCode::KbTemplateMarkers
        );
        // Unknown marker
        let unk = "<!-- sncfr:field workflow_state -->\npublished\n";
        assert_eq!(
            parse_template_sections(unk, &fields).unwrap_err().code(),
            ErrorCode::KbTemplateMarkers
        );
        // Leading text
        let lead = "oops\n<!-- sncfr:field u_intro -->\nA\n<!-- sncfr:field u_steps -->\nB\n";
        assert_eq!(
            parse_template_sections(lead, &fields).unwrap_err().code(),
            ErrorCode::KbTemplateMarkers
        );
    }
}
