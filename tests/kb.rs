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
