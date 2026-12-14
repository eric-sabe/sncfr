//! Offline KB fidelity validation (`sncfr kb validate`, KB-VAL-1..7).

use crate::error::{ErrorCode, SncfrError};
use crate::kb::canonical::{CanonicalTree, InternalLink};
use crate::kb::convert::{
    EditorProfile, HtmlToMdOptions, MdToHtmlOptions, html_to_markdown, markdown_to_html,
};
use crate::kb::fsio::{ArticleDir, FsioError};
use crate::kb::model::{
    DEFAULT_MAX_BODY_BYTES, Finding, FindingOrigin, FindingSeverity, sha256_hex,
};
use crate::output::ResolvedOutputFormat;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Resolves the KB root directory per precedence: `--root` / `SNCFR_KB_ROOT` -> profile `kb_root` -> `./knowledge`.
pub fn resolve_kb_root(cli_root: Option<&Path>, profile_kb_root: Option<&str>) -> PathBuf {
    if let Some(r) = cli_root {
        return r.to_path_buf();
    }
    if let Some(p) = profile_kb_root
        && !p.trim().is_empty()
    {
        return PathBuf::from(p.trim());
    }
    PathBuf::from("./knowledge")
}

/// Resolves a `<number|dir>` argument to an existing article directory path, printing the
/// resolved directory on stderr as required by the spec.
pub fn resolve_article_dir(arg: &str, root: &Path) -> Result<PathBuf, SncfrError> {
    let dir = if arg == "." || arg.contains('/') || arg.contains('\\') {
        PathBuf::from(arg)
    } else {
        root.join(arg)
    };
    eprintln!("Article directory: {}", dir.display());
    if !dir.exists() {
        return Err(SncfrError::InvalidArgs {
            message: format!(
                "No article directory for {} under {}. Run sncfr kb pull {}, or pass --root.",
                crate::untrusted::clean(arg),
                root.display(),
                crate::untrusted::clean(arg)
            ),
            remediation: Some(format!("Run `sncfr kb pull {arg}` or pass `--root <dir>`.")),
        });
    }
    Ok(dir)
}

/// Maps a [`FsioError`] to the corresponding structured [`SncfrError`] code.
pub fn map_fsio_error(err: FsioError) -> SncfrError {
    match err {
        FsioError::UnsafePath { .. } => SncfrError::KbError {
            code: ErrorCode::KbUnsafePath,
            message: err.to_string(),
            remediation: None,
        },
        FsioError::Locked { .. } => SncfrError::KbError {
            code: ErrorCode::KbLocked,
            message: err.to_string(),
            remediation: Some("Wait for the other sncfr process to finish.".to_string()),
        },
        FsioError::Inconsistent { .. } => SncfrError::KbError {
            code: ErrorCode::KbInconsistent,
            message: err.to_string(),
            remediation: Some("Run `sncfr kb pull --force` to repair.".to_string()),
        },
        FsioError::InputTooLarge { .. } => SncfrError::KbError {
            code: ErrorCode::KbInputTooLarge,
            message: err.to_string(),
            remediation: None,
        },
        FsioError::InvalidKbNumber { .. } => SncfrError::InvalidArgs {
            message: err.to_string(),
            remediation: Some("Pass a valid KB article number (e.g. KB0001234).".to_string()),
        },
        FsioError::Io { .. } => SncfrError::InvalidArgs {
            message: err.to_string(),
            remediation: None,
        },
    }
}

/// Validation report for a single article directory.
#[derive(Debug, Clone, Serialize)]
pub struct ValidateReport {
    pub number: String,
    pub directory: String,
    pub valid: bool,
    pub findings: Vec<Finding>,
    pub internal_links: Vec<InternalLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_loss_hint: Option<String>,
}

/// Validates `--accept-loss` IDs against `findings` (KB-VAL-6, CT-KB-23).
///
/// Rejects `'*'` and any `local`-origin finding ID with exit 2 `KB_ACCEPT_LOSS_INVALID`.
pub fn parse_accept_loss(
    raw_ids: &[String],
    findings: &[Finding],
) -> Result<Vec<String>, SncfrError> {
    let mut accepted = Vec::new();
    for raw in raw_ids {
        for part in raw.split(',') {
            let id = part.trim();
            if id.is_empty() {
                continue;
            }
            if id == "*" || id.contains('*') {
                return Err(SncfrError::KbError {
                    code: ErrorCode::KbAcceptLossInvalid,
                    message: "Wildcard `*` is not allowed in `--accept-loss`; name each finding ID explicitly.".to_string(),
                    remediation: Some("Run `sncfr kb validate` to list exact finding IDs.".to_string()),
                });
            }
            if let Some(f) = findings.iter().find(|f| f.id == id)
                && f.origin == FindingOrigin::Local
            {
                return Err(SncfrError::KbError {
                    code: ErrorCode::KbAcceptLossInvalid,
                    message: format!(
                        "`--accept-loss` cannot accept local finding `{id}`; fix article.md instead."
                    ),
                    remediation: Some(
                        "Fix the issue in `article.md` (e.g. missing asset) and re-run."
                            .to_string(),
                    ),
                });
            }
            if !accepted.iter().any(|existing| existing == id) {
                accepted.push(id.to_string());
            }
        }
    }
    Ok(accepted)
}

/// Runs offline validation on an article directory (KB-VAL-1..7).
pub fn validate_article_dir(
    dir_path: &Path,
    profile: &EditorProfile,
    max_body_bytes: usize,
) -> Result<ValidateReport, SncfrError> {
    let article = ArticleDir::open(dir_path).map_err(map_fsio_error)?;
    let state = article.check_consistency().map_err(map_fsio_error)?;

    let orig_bytes = article
        .read_top_file("original.html", max_body_bytes)
        .map_err(|e| match e {
            FsioError::InputTooLarge { .. } => SncfrError::KbError {
                code: ErrorCode::FidelityLoss,
                message: format!("KB_INPUT_TOO_LARGE: {e}"),
                remediation: None,
            },
            other => map_fsio_error(other),
        })?;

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

    let orig_html = String::from_utf8(orig_bytes).map_err(|_| SncfrError::KbError {
        code: ErrorCode::KbBaselineTampered,
        message: "original.html is not valid UTF-8".to_string(),
        remediation: None,
    })?;

    let mut id_to_local = BTreeMap::new();
    let mut local_to_url = BTreeMap::new();
    for att in &state.attachments {
        if att.missing.is_none() {
            id_to_local.insert(att.sys_id.to_ascii_lowercase(), att.local.clone());
            local_to_url.insert(
                att.local.clone(),
                format!("/sys_attachment.do?sys_id={}", att.sys_id),
            );
        }
    }
    let existing_assets: BTreeSet<String> = article
        .list_assets()
        .map_err(map_fsio_error)?
        .into_iter()
        .collect();

    let mut findings = Vec::new();
    let mut internal_links = Vec::new();

    // 1. Round-trip baseline: original.html -> Markdown -> HTML -> Canonical compare.
    let base_md = html_to_markdown(
        &orig_html,
        &HtmlToMdOptions {
            attachment_map: id_to_local,
            max_body_bytes,
        },
    );
    findings.extend(base_md.findings);

    let md_opts = MdToHtmlOptions {
        attachment_local_to_url: local_to_url.clone(),
        existing_assets: existing_assets.clone(),
        profile: profile.clone(),
        max_body_bytes,
    };
    let roundtrip_html = markdown_to_html(&base_md.output, &md_opts);
    // Keep sanitizer findings on the baseline round trip if not already duplicated.
    for f in roundtrip_html.findings() {
        if !findings
            .iter()
            .any(|e| e.id == f.id && e.origin == f.origin)
        {
            findings.push(f.clone());
        }
    }

    match (
        CanonicalTree::parse(&orig_html, max_body_bytes),
        CanonicalTree::parse(roundtrip_html.html(), max_body_bytes),
    ) {
        (Ok(base_tree), Ok(rec_tree)) => {
            internal_links = base_tree.internal_links();
            for f in base_tree.compare(&rec_tree) {
                if !findings.iter().any(|e| e.id == f.id) {
                    findings.push(f);
                }
            }
        }
        (Err(e), _) | (_, Err(e)) => findings.push(e),
    }

    // 2. Local article.md -> HTML through sanitizer (origins `local` and `sanitizer`, KB-VAL-4).
    if let Some(md_bytes) = article
        .read_top_file_opt("article.md", max_body_bytes)
        .map_err(|e| match e {
            FsioError::InputTooLarge { .. } => SncfrError::KbError {
                code: ErrorCode::FidelityLoss,
                message: format!("KB_INPUT_TOO_LARGE: {e}"),
                remediation: None,
            },
            other => map_fsio_error(other),
        })?
    {
        let article_md = String::from_utf8(md_bytes).map_err(|_| SncfrError::InvalidArgs {
            message: "article.md is not valid UTF-8".to_string(),
            remediation: None,
        })?;
        // Detect hidden content in local article.md (KB-VAL-7).
        scan_markdown_hidden_content(&article_md, &mut findings);

        let local_html = markdown_to_html(&article_md, &md_opts);
        for f in local_html.findings() {
            if !findings
                .iter()
                .any(|e| e.id == f.id && e.origin == f.origin)
            {
                findings.push(f.clone());
            }
        }
    }

    let has_errors = findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Error);

    let acceptable_error_ids: Vec<&str> = findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Error && f.origin != FindingOrigin::Local)
        .map(|f| f.id.as_str())
        .collect();

    let accept_loss_hint = if !acceptable_error_ids.is_empty() {
        Some(format!(
            "--accept-loss '{}'",
            acceptable_error_ids.join(",")
        ))
    } else {
        None
    };

    Ok(ValidateReport {
        number: state.remote.number,
        directory: dir_path.display().to_string(),
        valid: !has_errors,
        findings,
        internal_links,
        accept_loss_hint,
    })
}

fn scan_markdown_hidden_content(md: &str, findings: &mut Vec<Finding>) {
    let mut comment_idx = 0usize;
    let mut rest = md;
    while let Some(pos) = rest.find("<!--") {
        comment_idx += 1;
        let after = &rest[pos + 4..];
        let body = after.split("-->").next().unwrap_or("");
        // Template field markers (`<!-- sncfr:field ... -->`) are structural, not hidden content.
        if !body.trim_start().starts_with("sncfr:field ") {
            let id = format!("hidden-content:local-comment.{comment_idx}");
            if !findings.iter().any(|f| f.id == id) {
                findings.push(Finding {
                    id,
                    severity: FindingSeverity::Warning,
                    origin: FindingOrigin::Local,
                    message: "HTML comment in article.md contains hidden content".to_string(),
                });
            }
        }
        rest = after;
    }
    let mut zw_idx = 0usize;
    for c in md.chars() {
        if matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{061C}'
        ) {
            zw_idx += 1;
            let id = format!("hidden-content:local-char.{zw_idx}");
            if !findings.iter().any(|f| f.id == id) {
                findings.push(Finding {
                    id,
                    severity: FindingSeverity::Warning,
                    origin: FindingOrigin::Local,
                    message: format!(
                        "zero-width or bidi control character U+{:04X} in article.md",
                        c as u32
                    ),
                });
            }
        }
    }
}

/// Formats one or more validation reports for md/TTY or JSON output (KB-VAL-5).
pub fn format_validate_reports(reports: &[ValidateReport], fmt: ResolvedOutputFormat) -> String {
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
                let status = if r.valid { "PASS" } else { "FAIL" };
                out.push_str(&format!(
                    "## Validate {} ({})\n",
                    crate::untrusted::clean(&r.number),
                    status
                ));
                if r.findings.is_empty() {
                    out.push_str("Findings (0): clean\n");
                } else {
                    out.push_str(&format!("Findings ({}):\n", r.findings.len()));
                    for f in &r.findings {
                        out.push_str(&format!(
                            "{:<7} {:<10} {:<28} {}\n",
                            f.severity.as_str(),
                            f.origin.as_str(),
                            f.id,
                            crate::untrusted::clean(&f.message)
                        ));
                    }
                }
                if !r.internal_links.is_empty() {
                    out.push_str(&format!(
                        "Internal KB links ({}): {}\n",
                        r.internal_links.len(),
                        r.internal_links
                            .iter()
                            .map(|l| crate::untrusted::clean(&l.href))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                if !r.valid
                    && let Some(hint) = &r.accept_loss_hint
                {
                    out.push_str(&format!("To accept acceptable findings: {hint}\n"));
                }
            }
            out
        }
    }
}

/// Executes `sncfr kb validate <number|dir>...` offline.
pub fn execute_kb_validate(
    targets: &[String],
    root: &Path,
    fmt: ResolvedOutputFormat,
) -> Result<(), SncfrError> {
    let profile = EditorProfile::default();
    let mut reports = Vec::with_capacity(targets.len());
    let mut any_error = false;

    for target in targets {
        let dir = resolve_article_dir(target, root)?;
        let report = validate_article_dir(&dir, &profile, DEFAULT_MAX_BODY_BYTES)?;
        if !report.valid {
            any_error = true;
        }
        reports.push(report);
    }

    print!("{}", format_validate_reports(&reports, fmt));

    if any_error {
        return Err(SncfrError::KbError {
            code: ErrorCode::FidelityLoss,
            message: "Validation failed with one or more error findings.".to_string(),
            remediation: Some(
                "Fix local findings in article.md, or review roundtrip/sanitizer findings before passing --accept-loss."
                    .to_string(),
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CT-KB-23 (parsing): `--accept-loss` accepts explicit roundtrip/sanitizer ids; rejects `*` and `local` ids.
    #[test]
    fn ct_kb_23_accept_loss_parsing() {
        let findings = vec![
            Finding {
                id: "sanitized:details.1".into(),
                severity: FindingSeverity::Error,
                origin: FindingOrigin::Sanitizer,
                message: "removed".into(),
            },
            Finding {
                id: "missing-asset:x.png".into(),
                severity: FindingSeverity::Error,
                origin: FindingOrigin::Local,
                message: "missing".into(),
            },
        ];

        let ok = parse_accept_loss(&["sanitized:details.1".into()], &findings).unwrap();
        assert_eq!(ok, vec!["sanitized:details.1"]);

        let star = parse_accept_loss(&["*".into()], &findings).unwrap_err();
        assert_eq!(star.code(), ErrorCode::KbAcceptLossInvalid);

        let local = parse_accept_loss(&["missing-asset:x.png".into()], &findings).unwrap_err();
        assert_eq!(local.code(), ErrorCode::KbAcceptLossInvalid);
    }
}
