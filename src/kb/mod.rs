//! Knowledge Base Markdown synchronization (`sncfr kb`, release 0.3.0).
//!
//! See `docs/specs/kb-markdown-sync.md` and `docs/adr/0005-kb-markdown-sync.md`.

pub mod bulk;
pub mod canonical;
pub mod convert;
pub mod diff;
pub mod fsio;
pub mod model;
pub mod pull;
pub mod push;
pub mod refresh;
pub mod remote;
pub mod status;
pub mod validate;

use crate::cli::{KbConvertArgs, KbConvertTarget};
use crate::error::{ErrorCode, SncfrError};
use crate::kb::convert::{
    EditorProfile, HtmlToMdOptions, MdToHtmlOptions, html_to_markdown, markdown_to_html,
};
use crate::kb::model::{DEFAULT_MAX_BODY_BYTES, Finding, FindingSeverity, SyncState};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Executes `sncfr kb convert <path> --to markdown|html [--out <file>]` offline (KB-CONV-8).
pub fn execute_kb_convert(args: &KbConvertArgs, is_stdout_tty: bool) -> Result<(), SncfrError> {
    let raw_bytes = fs::read(&args.path).map_err(|e| SncfrError::InvalidArgs {
        message: format!("Failed to read '{}': {e}", args.path.display()),
        remediation: Some("Verify the file path exists and is readable.".to_string()),
    })?;

    if raw_bytes.len() > DEFAULT_MAX_BODY_BYTES {
        return Err(SncfrError::KbError {
            code: ErrorCode::FidelityLoss,
            message: format!(
                "KB_INPUT_TOO_LARGE: '{}' ({} bytes) exceeds max_body_bytes ({DEFAULT_MAX_BODY_BYTES})",
                args.path.display(),
                raw_bytes.len()
            ),
            remediation: None,
        });
    }

    let input = String::from_utf8(raw_bytes).map_err(|_| SncfrError::InvalidArgs {
        message: format!("Input file '{}' is not valid UTF-8", args.path.display()),
        remediation: None,
    })?;

    let (output, findings): (String, Vec<Finding>) = match args.to {
        KbConvertTarget::Markdown => {
            let mut opts = HtmlToMdOptions::default();
            if let Some(map) = load_sibling_attachment_map(&args.path) {
                opts.attachment_map = map.0;
            }
            let conv = html_to_markdown(&input, &opts);
            (conv.output, conv.findings)
        }
        KbConvertTarget::Html => {
            let mut opts = MdToHtmlOptions {
                profile: EditorProfile::default(),
                ..Default::default()
            };
            if let Some((_id_to_local, local_to_url)) = load_sibling_attachment_map(&args.path) {
                opts.attachment_local_to_url = local_to_url;
            }
            opts.existing_assets = list_sibling_assets(&args.path);
            let sanitized = markdown_to_html(&input, &opts);
            (sanitized.html().to_string(), sanitized.findings().to_vec())
        }
    };

    for f in &findings {
        eprintln!(
            "{:<7} {:<24} {}",
            f.severity.as_str(),
            f.id,
            crate::untrusted::clean(&f.message)
        );
    }

    if let Some(out_path) = &args.out {
        fs::write(out_path, output.as_bytes()).map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to write '{}': {e}", out_path.display()),
            remediation: None,
        })?;
    } else if is_stdout_tty {
        print!("{}", crate::untrusted::clean(&output));
    } else {
        print!("{output}");
    }

    let error_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Error)
        .collect();
    if !error_findings.is_empty() {
        let summary = error_findings
            .iter()
            .map(|f| format!("{} ({})", f.id, crate::untrusted::clean(&f.message)))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(SncfrError::KbError {
            code: ErrorCode::FidelityLoss,
            message: format!(
                "Conversion completed with {} error finding(s): {summary}",
                error_findings.len()
            ),
            remediation: None,
        });
    }

    Ok(())
}

fn load_sibling_attachment_map(
    input_path: &Path,
) -> Option<(BTreeMap<String, String>, BTreeMap<String, String>)> {
    let dir = input_path.parent()?;
    let state_path = dir.join(".snkb-state.json");
    let raw = fs::read_to_string(state_path).ok()?;
    let state = SyncState::from_json_str(&raw).ok()?;
    let mut id_to_local = BTreeMap::new();
    let mut local_to_url = BTreeMap::new();
    for att in state.attachments {
        if att.missing.is_none() {
            id_to_local.insert(att.sys_id.to_ascii_lowercase(), att.local.clone());
            local_to_url.insert(
                att.local,
                format!("/sys_attachment.do?sys_id={}", att.sys_id),
            );
        }
    }
    Some((id_to_local, local_to_url))
}

fn list_sibling_assets(input_path: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(dir) = input_path.parent() else {
        return out;
    };
    let assets_dir = dir.join("assets");
    let Ok(entries) = fs::read_dir(assets_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') {
            out.insert(name);
        }
    }
    out
}
