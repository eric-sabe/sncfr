//! End-to-end checks for Instance Pack loading through the real binary (ADR-0004).

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::{TempDir, tempdir};

const PROFILE_PACK: &str = r#"schema_version = 1
pack_version = "1"
name = "example-corp"
instances = ["example.service-now.com"]

[auth]
allow_credentials_file = false
"#;

const OVERRIDE_PACK_WITHOUT_AUTH: &str = r#"schema_version = 1
pack_version = "1"
name = "override"
instances = ["example.service-now.com"]
"#;

/// A config dir whose `prod` profile points at `profile.pack.toml` by a *relative* path, which
/// must resolve against the config directory rather than the current directory.
fn setup(extra_profile_toml: &str) -> TempDir {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("config.toml"),
        format!(
            "default_profile = \"prod\"\n\n[profiles.prod]\ninstance = \"https://example.service-now.com\"\npack = \"profile.pack.toml\"\n{extra_profile_toml}"
        ),
    )
    .expect("write config");
    fs::write(dir.path().join("profile.pack.toml"), PROFILE_PACK).expect("write pack");
    fs::write(
        dir.path().join("override.pack.toml"),
        OVERRIDE_PACK_WITHOUT_AUTH,
    )
    .expect("write override");
    dir
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sncfr"))
        .args(args)
        // Run from elsewhere so a CWD-relative pack path would not be found.
        .current_dir(std::env::temp_dir())
        .env("SNCFR_CONFIG", dir.join("config.toml"))
        .env("SNCFR_CACHE_DIR", dir.join("cache"))
        .env("SNCFR_CREDENTIALS_FILE", dir.join("creds.json"))
        .env_remove("SNCFR_PACK")
        .env_remove("SNCFR_INSTANCE")
        .env_remove("SNCFR_PROFILE")
        .output()
        .expect("run sncfr")
}

const COMMANDS: &[&[&str]] = &[
    &[
        "--no-interactive",
        "auth",
        "import",
        "--cookie",
        "JSESSIONID=x",
        "--user-token",
        "t",
    ],
    &["--no-interactive", "auth", "status"],
    &["--no-interactive", "auth", "logout"],
    &["--no-interactive", "auth", "login"],
    &["--no-interactive", "list"],
];

#[test]
fn pack_forbidding_credential_files_stops_every_command_before_the_file_is_touched() {
    // CT-41 (NA-5)
    let dir = setup("");
    for args in COMMANDS {
        let out = run(dir.path(), args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("allow_credentials_file = false"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !dir.path().join("creds.json").exists(),
            "{args:?} created the credentials file"
        );
    }
}

#[test]
fn an_override_pack_cannot_drop_the_profile_packs_credential_file_ban() {
    // CT-41b (NA-4, NA-5)
    let dir = setup("");
    let over = dir.path().join("override.pack.toml");
    let over = over.to_str().expect("utf8 path");
    for args in COMMANDS {
        let mut with_override = vec!["--pack", over];
        with_override.extend_from_slice(args);
        let out = run(dir.path(), &with_override);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !dir.path().join("creds.json").exists(),
            "{args:?} created the credentials file"
        );
    }
}

#[test]
fn pack_locked_profile_rejects_overrides() {
    let dir = setup("pack_locked = true\n");
    let over = dir.path().join("override.pack.toml");
    let out = run(
        dir.path(),
        &[
            "--pack",
            over.to_str().expect("utf8"),
            "--no-interactive",
            "list",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("pack_locked"));
}

#[test]
fn invalid_pack_fails_with_pack_invalid_and_location() {
    let dir = setup("");
    fs::write(
        dir.path().join("profile.pack.toml"),
        "schema_version = 1\npack_version = \"1\"\nname = \"x\"\nbogus = 1\n",
    )
    .expect("write bad pack");
    let out = run(dir.path(), &["--json", "--no-interactive", "list"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("PACK_INVALID"), "{stderr}");
    assert!(stderr.contains("profile.pack.toml:4:"), "{stderr}");
}

#[test]
fn pack_show_and_validate_work_without_authentication() {
    // PACK-5 / PACK-6: both run before any credential lookup, so the credentials-file ban does
    // not block them.
    let dir = setup("");
    let out = run(dir.path(), &["--json", "pack", "show"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shown: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(shown["name"], "example-corp");
    assert!(
        shown["hash"]
            .as_str()
            .unwrap_or_default()
            .starts_with("sha256:")
    );
    assert_eq!(shown["safety"]["allow_credentials_file"], false);
    assert_eq!(shown["layers"][1]["origin"], "profile");

    let pack = dir.path().join("profile.pack.toml");
    let out = run(
        dir.path(),
        &["pack", "validate", pack.to_str().expect("utf8")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("valid (0 warnings)"));

    // `pack validate` still runs when the *profile's* pack is broken.
    fs::write(
        &pack,
        "schema_version = 1\npack_version = \"1\"\nname = \"x\"\n[groups]\nsuffixes = [\"work\"]\n",
    )
    .expect("break pack");
    let out = run(
        dir.path(),
        &["pack", "validate", pack.to_str().expect("utf8")],
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("suffix `work`"), "{stderr}");
    assert!(stderr.contains("profile.pack.toml:5:"), "{stderr}");
}

#[test]
fn multi_layer_profile_packs_load_in_order_and_respect_pack_locked() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("config.toml"),
        "default_profile = \"dev\"\n\n[profiles.dev]\ninstance = \"https://dev.example.service-now.com\"\npack = [\"org.pack.toml\", \"dev.pack.toml\"]\npack_locked = true\n",
    )
    .expect("write config");
    fs::write(
        dir.path().join("org.pack.toml"),
        "schema_version = 1\npack_version = \"1.0\"\nname = \"example-org\"\ninstances = [\"example.service-now.com\", \"dev.example.service-now.com\"]\n[prefixes]\nORG = \"u_org\"\n",
    )
    .expect("write org pack");
    fs::write(
        dir.path().join("dev.pack.toml"),
        "schema_version = 1\npack_version = \"1.0-dev\"\nname = \"example-dev\"\ninstances = [\"dev.example.service-now.com\"]\n[prefixes]\nDEV = \"u_dev\"\n",
    )
    .expect("write dev pack");
    fs::write(
        dir.path().join("override.pack.toml"),
        OVERRIDE_PACK_WITHOUT_AUTH,
    )
    .expect("write override");

    // `pack show --json` loads ootb + both profile layers in order.
    let out = run(dir.path(), &["--json", "pack", "show"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shown: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(shown["name"], "example-dev");
    assert_eq!(shown["layers"].as_array().map(Vec::len), Some(3));
    assert_eq!(shown["layers"][0]["origin"], "ootb");
    assert_eq!(shown["layers"][1]["name"], "example-org");
    assert_eq!(shown["layers"][2]["name"], "example-dev");
    assert_eq!(
        shown["safety"]["instances"],
        serde_json::json!(["dev.example.service-now.com"])
    );
    assert_eq!(shown["prefixes"]["ORG"]["value"], "u_org");
    assert_eq!(shown["prefixes"]["DEV"]["value"], "u_dev");

    // `pack_locked = true` still rejects `--pack` and `SNCFR_PACK` overrides.
    let over = dir.path().join("override.pack.toml");
    let blocked_flag = run(
        dir.path(),
        &[
            "--pack",
            over.to_str().expect("utf8"),
            "--no-interactive",
            "pack",
            "show",
        ],
    );
    assert_eq!(blocked_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked_flag.stderr).contains("pack_locked"));

    let blocked_env = Command::new(env!("CARGO_BIN_EXE_sncfr"))
        .args(["--no-interactive", "pack", "show"])
        .current_dir(std::env::temp_dir())
        .env("SNCFR_CONFIG", dir.path().join("config.toml"))
        .env("SNCFR_CACHE_DIR", dir.path().join("cache"))
        .env("SNCFR_PACK", &over)
        .output()
        .expect("run sncfr");
    assert_eq!(blocked_env.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked_env.stderr).contains("pack_locked"));
}
