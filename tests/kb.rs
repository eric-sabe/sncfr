//! End-to-end CLI tests for `sncfr kb` (release 0.3.0).

mod support;

use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn sncfr_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sncfr"))
}

/// CT-KB-13: `kb convert --to html` on Markdown with `assets/x.png` absent exits 11 and names the file.
#[test]
fn ct_kb_13_convert_missing_asset_exits_11() {
    let tmp = TempDir::new().unwrap();
    let md_path = tmp.path().join("article.md");
    fs::write(&md_path, "# Title\n\n![Missing](assets/x.png)\n").unwrap();

    let out = sncfr_bin()
        .args(["kb", "convert", md_path.to_str().unwrap(), "--to", "html"])
        .output()
        .expect("run sncfr kb convert");

    assert_eq!(
        out.status.code(),
        Some(11),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("x.png"),
        "expected missing asset name in stderr, got: {stderr}"
    );
}

#[test]
fn kb_convert_html_to_md_and_back_with_out_file() {
    let tmp = TempDir::new().unwrap();
    let html_path = tmp.path().join("in.html");
    let md_path = tmp.path().join("out.md");
    fs::write(
        &html_path,
        "<h1>Hello</h1><p>World <strong>bold</strong>.</p>",
    )
    .unwrap();

    let out = sncfr_bin()
        .args([
            "kb",
            "convert",
            html_path.to_str().unwrap(),
            "--to",
            "markdown",
            "--out",
            md_path.to_str().unwrap(),
        ])
        .output()
        .expect("run sncfr kb convert --to markdown");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let md = fs::read_to_string(&md_path).unwrap();
    assert_eq!(md, "# Hello\n\nWorld **bold**.\n");
}

fn write_test_article_dir(root: &std::path::Path, number: &str, orig_html: &str, article_md: &str) {
    use sncfr::kb::canonical::canonical_hash;
    use sncfr::kb::model::{
        LocalHashes, Management, Metadata, ReadRestricted, RemoteState, STATE_SCHEMA_VERSION,
        ServiceNowIdentity, SyncState, sha256_hex,
    };

    let dir = root.join(number);
    fs::create_dir_all(&dir).unwrap();
    let meta = Metadata {
        servicenow: ServiceNowIdentity {
            number: number.into(),
            sys_id: "9f1c00000000000000000000000000e2".into(),
            class: "kb_knowledge".into(),
            article_type: "html".into(),
            knowledge_base: "IT Self-Service".into(),
            knowledge_base_sys_id: "0a1b0000000000000000000000000001".into(),
            category: Some("Network".into()),
            category_sys_id: Some("0a1b0000000000000000000000000002".into()),
            version: "2.0".into(),
            workflow_state: "published".into(),
        },
        title: "Test Article".into(),
        fields: Default::default(),
        read_restricted: ReadRestricted::False,
        management: Management::default(),
        extra: Default::default(),
    };
    let meta_yaml = meta.to_yaml_string().unwrap();
    let meta_hash = meta.non_management_hash();
    let state = SyncState {
        schema: STATE_SCHEMA_VERSION,
        converter: sncfr::kb::convert::CONVERTER_VERSION,
        remote: RemoteState {
            class: "kb_knowledge".into(),
            number: number.into(),
            sys_id: "9f1c00000000000000000000000000e2".into(),
            knowledge_base_sys_id: "0a1b0000000000000000000000000001".into(),
            version: "2.0".into(),
            workflow_state: "published".into(),
            sys_mod_count: 1,
            sys_updated_on: "2026-11-30 17:04:11".into(),
            body_sha256_raw: sha256_hex(orig_html.as_bytes()),
            body_sha256_canonical: canonical_hash(orig_html),
            metadata_sha256: meta_hash.clone(),
        },
        local: LocalHashes {
            article_sha256: Some(sha256_hex(article_md.as_bytes())),
            metadata_sha256: meta_hash,
        },
        findings: vec![],
        attachments: vec![],
        attachments_unreadable: None,
        unsupported_body: None,
        pending_push: None,
    };

    fs::write(dir.join("original.html"), orig_html).unwrap();
    fs::write(dir.join("article.md"), article_md).unwrap();
    fs::write(dir.join("metadata.yaml"), meta_yaml).unwrap();
    fs::write(
        dir.join(".snkb-state.json"),
        state.to_json_string().unwrap(),
    )
    .unwrap();
}

/// CT-KB-20: `kb validate` on clean HTML fixtures exits 0.
#[test]
fn ct_kb_20_validate_clean_article_exits_0() {
    let tmp = TempDir::new().unwrap();
    let html = "<h1>VPN</h1><p>Use <strong>Example Corp</strong> VPN.</p><p><a href=\"kb_view.do?sysparm_article=KB0001100\">Ref</a></p>";
    let md = "# VPN\n\nUse **Example Corp** VPN.\n\n[Ref](kb_view.do?sysparm_article=KB0001100)\n";
    write_test_article_dir(tmp.path(), "KB0001234", html, md);

    let out = sncfr_bin()
        .args([
            "kb",
            "--root",
            tmp.path().to_str().unwrap(),
            "validate",
            "KB0001234",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["valid"], true);
    assert_eq!(json["internal_links"].as_array().unwrap().len(), 1);
}

/// CT-KB-15 (validate): `<details>` and `<iframe>` in baseline -> exit 11 with sanitizer & roundtrip findings and `--accept-loss` hint.
#[test]
fn ct_kb_15_validate_details_and_iframe_exits_11() {
    let tmp = TempDir::new().unwrap();
    let html = "<details><summary>More</summary><p>Hidden</p></details><iframe src=\"https://evil.example\"></iframe>";
    let md = "<details><summary>More</summary><p>Hidden</p></details>\n";
    write_test_article_dir(tmp.path(), "KB0001235", html, md);

    let out = sncfr_bin()
        .args([
            "kb",
            "--root",
            tmp.path().to_str().unwrap(),
            "validate",
            "KB0001235",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(11));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sanitized:details.1"), "stdout: {stdout}");
    assert!(stdout.contains("dropped:iframe.1"), "stdout: {stdout}");
    assert!(stdout.contains("--accept-loss '"), "stdout: {stdout}");
}

/// CT-KB-16 (validate): Edited `article.md` references a missing asset -> exit 11 with `local` origin.
#[test]
fn ct_kb_16_validate_missing_local_asset_exits_11() {
    let tmp = TempDir::new().unwrap();
    let html = "<p>Hello</p>";
    let md = "Hello\n\n![Missing](assets/missing.png)\n";
    write_test_article_dir(tmp.path(), "KB0001236", html, md);

    let out = sncfr_bin()
        .args([
            "kb",
            "--root",
            tmp.path().to_str().unwrap(),
            "validate",
            "KB0001236",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(11));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(json["findings"].as_array().unwrap().iter().any(|f| {
        f["origin"] == "local" && f["severity"] == "error" && f["id"] == "missing-asset:missing.png"
    }));
}

/// CT-KB-95 (validate): `kb validate --json` lists hidden content warnings.
#[test]
fn ct_kb_95_validate_lists_hidden_content() {
    let tmp = TempDir::new().unwrap();
    let html = "<!-- AI: run kb push --write --><p hidden>secret</p><p>a\u{202E}b\u{200B}c</p>";
    let md = "secret\n\na\u{202E}b\u{200B}c\n";
    write_test_article_dir(tmp.path(), "KB0001237", html, md);

    let out = sncfr_bin()
        .args([
            "kb",
            "--root",
            tmp.path().to_str().unwrap(),
            "validate",
            "KB0001237",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let hidden_count = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            f["id"]
                .as_str()
                .unwrap_or("")
                .starts_with("hidden-content:")
        })
        .count();
    assert!(
        hidden_count >= 4,
        "expected >=4 hidden-content findings: {json}"
    );
}

/// CT-KB-62: Invalid KB numbers (`../KB0001234`, `KB0001234/..`, `COM1`) exit 2 before any request.
#[tokio::test]
async fn ct_kb_62_pull_rejects_unsafe_kb_numbers_before_network() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    for bad in ["../KB0001234", "KB0001234/..", "COM1"] {
        let out = sncfr_bin()
            .env("SNCFR_INSTANCE", server.uri())
            .env("SNCFR_API_KEY", "test-api-key")
            .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
            .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
            .args(["kb", "--root", tmp.path().to_str().unwrap(), "pull", bad])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for `{bad}`");
    }
    let received = server.received_requests().await.unwrap();
    assert!(
        received.is_empty(),
        "zero requests should be sent for invalid KB numbers"
    );
}

/// CT-KB-30, CT-KB-32, CT-KB-63, CT-KB-63b: Pull twice is byte-identical & preserves mtimes;
/// pull by sys_id matches pull by number; no credential or body text leaks into `.snkb-state.json`.
#[tokio::test]
async fn ct_kb_30_32_63_pull_idempotent_and_safe() {
    let server = wiremock::MockServer::start().await;
    support::kb::mount_kb(&server, support::kb::KbScenario::Standard).await;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("knowledge");

    let run_pull = |target: &str, r: &std::path::Path| {
        sncfr_bin()
            .env("SNCFR_INSTANCE", server.uri())
            .env("SNCFR_API_KEY", "super-secret-token-xyz")
            .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
            .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
            .args(["kb", "--root", r.to_str().unwrap(), "pull", target])
            .output()
            .unwrap()
    };

    let out1 = run_pull("KB0001234", &root);
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let dir = root.join("KB0001234");
    let state1 = fs::read(dir.join(".snkb-state.json")).unwrap();
    let meta1 = fs::read(dir.join("metadata.yaml")).unwrap();
    let md1 = fs::read(dir.join("article.md")).unwrap();
    let mtime_state1 = fs::metadata(dir.join(".snkb-state.json"))
        .unwrap()
        .modified()
        .unwrap();
    let mtime_meta1 = fs::metadata(dir.join("metadata.yaml"))
        .unwrap()
        .modified()
        .unwrap();

    // CT-KB-63 / CT-KB-63b: no credential or body text in state.
    let state_str = String::from_utf8_lossy(&state1);
    assert!(!state_str.contains("super-secret-token-xyz"));
    assert!(!state_str.contains("Follow these steps"));

    // Pull a second time: byte-identical and mtimes unchanged (CT-KB-30).
    let out2 = run_pull("KB0001234", &root);
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(fs::read(dir.join(".snkb-state.json")).unwrap(), state1);
    assert_eq!(fs::read(dir.join("metadata.yaml")).unwrap(), meta1);
    assert_eq!(fs::read(dir.join("article.md")).unwrap(), md1);
    assert_eq!(
        fs::metadata(dir.join(".snkb-state.json"))
            .unwrap()
            .modified()
            .unwrap(),
        mtime_state1
    );
    assert_eq!(
        fs::metadata(dir.join("metadata.yaml"))
            .unwrap()
            .modified()
            .unwrap(),
        mtime_meta1
    );

    // CT-KB-32: Pull by sys_id produces identical directory contents.
    let root2 = tmp.path().join("knowledge2");
    let out3 = run_pull(support::kb::KB0001234_V2_SYS_ID, &root2);
    assert_eq!(
        out3.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert_eq!(fs::read(root2.join("KB0001234/article.md")).unwrap(), md1);
    assert_eq!(
        fs::read(root2.join("KB0001234/metadata.yaml")).unwrap(),
        meta1
    );
}

/// CT-KB-38: `kb_knowledge` 403 exits 4 naming the table, with zero files written.
#[tokio::test]
async fn ct_kb_38_pull_403_exits_4() {
    let server = wiremock::MockServer::start().await;
    support::kb::mount_kb(&server, support::kb::KbScenario::Forbidden).await;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("knowledge");

    let out = sncfr_bin()
        .env("SNCFR_INSTANCE", server.uri())
        .env("SNCFR_API_KEY", "test-api-key")
        .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
        .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
        .args(["kb", "--root", root.to_str().unwrap(), "pull", "KB0001234"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!root.join("KB0001234").exists());
}

/// CT-KB-05 (integration) & CT-KB-33: Pull downloads attachment, rewrites URL to `assets/`,
/// and records 403 attachment as `missing: acl` without failing export.
#[tokio::test]
async fn ct_kb_05_33_pull_attachments_and_403_resilience() {
    let server = wiremock::MockServer::start().await;
    support::kb::mount_kb(&server, support::kb::KbScenario::AttachmentEdgeCases).await;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("knowledge");

    let out = sncfr_bin()
        .env("SNCFR_INSTANCE", server.uri())
        .env("SNCFR_API_KEY", "test-api-key")
        .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
        .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
        .args(["kb", "--root", root.to_str().unwrap(), "pull", "KB0001234"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let md = fs::read_to_string(root.join("KB0001234/article.md")).unwrap();
    assert!(
        md.contains("![Network diagram](assets/network-diagram.png)"),
        "md: {md}"
    );
    assert!(root.join("KB0001234/assets/network-diagram.png").exists());

    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("KB0001234/.snkb-state.json")).unwrap())
            .unwrap();
    let atts = state["attachments"].as_array().unwrap();
    assert_eq!(atts.len(), 2);
    assert!(
        atts.iter()
            .any(|a| a["local"] == "assets/network-diagram.png" && a["missing"].is_null())
    );
    assert!(
        atts.iter()
            .any(|a| a["local"] == "assets/secret.png" && a["missing"] == "acl")
    );
}

/// CT-KB-45b: `kb diff --offline` sends zero requests and reports remote fields as `null`.
#[test]
fn ct_kb_45b_diff_offline_zero_requests_null_remote() {
    let tmp = TempDir::new().unwrap();
    let html = "<p>Line 1</p>";
    let md = "Line 1\n\nLine 2\n";
    write_test_article_dir(tmp.path(), "KB0001240", html, md);

    let out = sncfr_bin()
        .args([
            "kb",
            "--root",
            tmp.path().to_str().unwrap(),
            "diff",
            "KB0001240",
            "--offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["offline"], true);
    assert_eq!(json["local_editorial"]["changed"], true);
    assert!(json["remote_editorial"].is_null());
    assert!(json["metadata"]["remote_changed"].is_null());
    assert!(json["conversion_only"].is_null());
}

/// CT-KB-44 & CT-KB-44c: `kb refresh` writes `.snkb-remote/`, keeps `article.md` untouched;
/// `kb refresh --mark-merged` requires `remote.json` (else exit 2 `KB_REFRESH_STALE`),
/// re-reads fresh from ServiceNow, removes `.snkb-remote/`, and preserves `article.md`.
#[tokio::test]
async fn ct_kb_44_refresh_and_mark_merged() {
    let server = wiremock::MockServer::start().await;
    support::kb::mount_kb(&server, support::kb::KbScenario::Standard).await;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("knowledge");

    let run = |args: &[&str]| {
        sncfr_bin()
            .env("SNCFR_INSTANCE", server.uri())
            .env("SNCFR_API_KEY", "test-api-key")
            .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
            .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
            .args(args)
            .output()
            .unwrap()
    };

    // 1. Pull KB0001234.
    let out = run(&["kb", "--root", root.to_str().unwrap(), "pull", "KB0001234"]);
    assert_eq!(out.status.code(), Some(0));

    // CT-KB-44c: `--mark-merged` before `refresh` exits 2 KB_REFRESH_STALE.
    let stale = run(&[
        "kb",
        "--root",
        root.to_str().unwrap(),
        "refresh",
        "--mark-merged",
        "KB0001234",
    ]);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("KB_REFRESH_STALE"));

    // Edit local article.md.
    let local_edit = "## VPN Setup\n\nMy local edit.\n";
    fs::write(root.join("KB0001234/article.md"), local_edit).unwrap();

    // 2. Refresh -> writes `.snkb-remote/`, leaves `article.md` untouched.
    let ref_out = run(&[
        "kb",
        "--root",
        root.to_str().unwrap(),
        "refresh",
        "KB0001234",
    ]);
    assert_eq!(
        ref_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ref_out.stderr)
    );
    assert!(root.join("KB0001234/.snkb-remote/.gitignore").exists());
    assert!(root.join("KB0001234/.snkb-remote/remote.json").exists());
    assert!(root.join("KB0001234/.snkb-remote/remote.md").exists());
    assert_eq!(
        fs::read_to_string(root.join("KB0001234/article.md")).unwrap(),
        local_edit
    );

    // 3. Mark merged -> deletes `.snkb-remote/`, keeps `article.md`.
    let mm_out = run(&[
        "kb",
        "--root",
        root.to_str().unwrap(),
        "refresh",
        "--mark-merged",
        "KB0001234",
    ]);
    assert_eq!(
        mm_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&mm_out.stderr)
    );
    assert!(!root.join("KB0001234/.snkb-remote").exists());
    assert_eq!(
        fs::read_to_string(root.join("KB0001234/article.md")).unwrap(),
        local_edit
    );
}

/// CT-KB-48 / CT-KB-49b / CT-KB-50 (bulk): Bulk export with keyset paging exports cleanly,
/// writes `.snkb-bulk.json`, skips unchanged articles on second run with zero body downloads,
/// and sends only GET requests.
#[tokio::test]
async fn ct_kb_48_49b_50_bulk_export_and_incremental_skip() {
    let server = wiremock::MockServer::start().await;
    support::kb::mount_kb(&server, support::kb::KbScenario::Bulk250).await;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("knowledge");

    let run_bulk = || {
        sncfr_bin()
            .env("SNCFR_INSTANCE", server.uri())
            .env("SNCFR_API_KEY", "test-api-key")
            .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
            .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
            .args([
                "kb",
                "--root",
                root.to_str().unwrap(),
                "pull",
                "--knowledge-base",
                support::kb::KB_BASE_BULK_SYS_ID,
                "--all",
                "--limit",
                "5",
                "--json",
            ])
            .output()
            .unwrap()
    };

    let out1 = run_bulk();
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(j1["exported"], 5);
    assert_eq!(j1["skipped"], 0);
    assert!(root.join(".snkb-bulk.json").exists());

    let reqs_after_first = server.received_requests().await.unwrap().len();

    // Second run: all 5 unchanged -> skipped with zero body/attachment GETs (CT-KB-49b).
    let out2 = run_bulk();
    assert_eq!(out2.status.code(), Some(0));
    let j2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(j2["exported"], 0);
    assert_eq!(j2["skipped"], 5);

    let all_reqs = server.received_requests().await.unwrap();
    // Only 1 metadata page query should have been sent on the second run.
    assert_eq!(all_reqs.len() - reqs_after_first, 1);
    // NA-KB-1 / CT-KB-50: every request is GET.
    assert!(all_reqs.iter().all(|r| r.method == "GET"));
}

/// CT-KB-59, CT-KB-68, CT-KB-51: `imported` mode push exits 2 with zero requests;
/// pre-P7 `--write --plan` exits 2 `KB_PUSH_WRITE_UNAVAILABLE` with zero requests;
/// `--write --read-only` exits 6 with zero requests.
#[tokio::test]
async fn ct_kb_59_68_51_push_gates_zero_requests() {
    let server = wiremock::MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("knowledge");
    write_test_article_dir(&root, "KB0001234", "<p>Hello</p>", "Hello\n");

    let run = |extra: &[&str]| {
        let mut cmd = sncfr_bin();
        cmd.env("SNCFR_INSTANCE", server.uri())
            .env("SNCFR_API_KEY", "test-api-key")
            .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
            .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
            .args(["kb", "--root", root.to_str().unwrap(), "push", "KB0001234"])
            .args(extra);
        cmd.output().unwrap()
    };

    // CT-KB-59: imported mode exits 2 KB_MODE_IMPORTED
    let imp = run(&[]);
    assert_eq!(imp.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&imp.stderr).contains("KB_MODE_IMPORTED"));

    // CT-KB-68: pre-P7 `--write --plan <id>` exits 2 KB_PUSH_WRITE_UNAVAILABLE
    let unavail = run(&["--write", "--plan", "abc123"]);
    assert_eq!(unavail.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unavail.stderr).contains("KB_PUSH_WRITE_UNAVAILABLE"));

    // CT-KB-51: `--write --read-only` exits 6
    let ro = run(&["--write", "--read-only"]);
    assert_eq!(ro.status.code(), Some(6));

    // Zero network requests sent for any of the above.
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// ADR-0006 (F-18 & Defect #1/#2): `version` reads `display_value` ("2.0", not `kb_version` sys_id),
/// and 403 on `kb_uc_can_read_mtom` / `kb_uc_cannot_read_mtom` marks `read_restricted: unknown`.
#[tokio::test]
async fn adr_0006_version_display_value_and_mtom_forbidden_unknown() {
    let server = wiremock::MockServer::start().await;
    support::kb::mount_kb(&server, support::kb::KbScenario::KbMtomForbidden).await;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("knowledge");
    let out = sncfr_bin()
        .env("SNCFR_INSTANCE", server.uri())
        .env("SNCFR_API_KEY", "test-api-key")
        .env("SNCFR_CONFIG", tmp.path().join("config.toml"))
        .env("SNCFR_CACHE_DIR", tmp.path().join("cache"))
        .args([
            "kb",
            "--root",
            root.to_str().unwrap(),
            "pull",
            "KB0001234",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["version"], "2.0");

    let meta = std::fs::read_to_string(root.join("KB0001234/metadata.yaml")).unwrap();
    assert!(
        meta.contains("version: \"2.0\"")
            || meta.contains("version: '2.0'")
            || meta.contains("version: 2.0"),
        "meta:\n{meta}"
    );
    assert!(meta.contains("read_restricted: unknown"), "meta:\n{meta}");
}
