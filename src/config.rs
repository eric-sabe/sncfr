use crate::cli::Cli;
use crate::error::SncfrError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use url::Url;

/// Authentication method configured for a ServiceNow profile (`docs/SPEC.md` Section 3.1 & 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMethod {
    /// Corporate SSO via isolated browser `--app` window (CDP) or imported session cookies + `g_ck`.
    #[default]
    Sso,
    /// ServiceNow inbound REST API Key (`x-sn-apikey`).
    #[serde(alias = "api_key")]
    ApiKey,
    /// HTTP Basic authentication (`username` + `password`).
    Basic,
    /// OAuth 2.0 Bearer token.
    Oauth,
}

impl AuthMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sso => "sso",
            Self::ApiKey => "api-key",
            Self::Basic => "basic",
            Self::Oauth => "oauth",
        }
    }
}

/// Reusable saved ticket view/filter (`[profiles.<name>.views.<view>]` in `config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedView {
    /// Target table name (defaults to `"task"` when omitted).
    #[serde(default = "default_view_table")]
    pub table: String,
    /// ServiceNow encoded query string (`sysparm_query`).
    pub query: String,
    /// Optional human/agent description of what this view monitors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional custom default columns for `list` when using this view.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

fn default_view_table() -> String {
    "task".to_string()
}

/// Automatic SSO session refresh policy on `AUTH_EXPIRED` (ADR-0001 amendment, SPEC §3.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AutoRefreshMode {
    /// Never auto-launch any browser on `AuthRequired` or `AuthExpired`, even in a TTY.
    Never,
    /// Interactive TTY auto-reauth only (`is_stdin_tty && is_stdout_tty && !no_interactive`).
    #[default]
    Interactive,
    /// Attempt one bounded headless (`--headless=new`) refresh on `AuthExpired` using the
    /// existing isolated browser profile, even when `!isatty` or `--no-interactive`.
    Silent,
}

impl AutoRefreshMode {
    pub const fn is_interactive(&self) -> bool {
        matches!(self, Self::Interactive)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Interactive => "interactive",
            Self::Silent => "silent",
        }
    }
}

/// Profile `pack` setting in `config.toml`: either a single path string or an ordered non-empty
/// array of path strings layered over `ootb` (ADR-0004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PackConfig {
    Single(String),
    Multiple(Vec<String>),
}

impl PackConfig {
    /// Returns the configured pack path strings in declared order.
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::Single(p) => std::slice::from_ref(p),
            Self::Multiple(paths) => paths.as_slice(),
        }
    }
}

impl<'de> Deserialize<'de> for PackConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawPackConfig {
            Single(String),
            Multiple(Vec<String>),
        }

        match RawPackConfig::deserialize(deserializer)? {
            RawPackConfig::Single(path) => {
                if path.trim().is_empty() {
                    return Err(serde::de::Error::custom(
                        "`pack` path cannot be empty; omit `pack` or specify a pack file path",
                    ));
                }
                Ok(Self::Single(path))
            }
            RawPackConfig::Multiple(paths) => {
                if paths.is_empty() {
                    return Err(serde::de::Error::custom(
                        "`pack` array cannot be empty; omit `pack` or specify at least one pack path",
                    ));
                }
                if paths.iter().any(|p| p.trim().is_empty()) {
                    return Err(serde::de::Error::custom(
                        "`pack` array cannot contain an empty path",
                    ));
                }
                Ok(Self::Multiple(paths))
            }
        }
    }
}

/// Per-instance connection profile (`[profiles.<name>]` in `config.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    /// Target ServiceNow instance URL or shorthand name (e.g., `https://mycompany.service-now.com`).
    pub instance: String,
    /// Authentication method (defaults to `sso`).
    #[serde(default)]
    pub auth_method: AuthMethod,
    /// Automatic SSO session refresh policy (`never | interactive | silent`; default `interactive`).
    #[serde(default, skip_serializing_if = "AutoRefreshMode::is_interactive")]
    pub auto_refresh: AutoRefreshMode,
    /// Optional username hint for `basic` auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Hard-lock this profile to read-only mode (blocks `--write` with exit code 6).
    #[serde(default)]
    pub read_only: bool,
    /// Named saved views (`sncfr list @<view>`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub views: BTreeMap<String, SavedView>,
    /// Instance Pack(s) for this profile (ADR-0004): a single path or an ordered list of paths.
    /// `~` is expanded; relative paths resolve against the directory that contains `config.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackConfig>,
    /// Forbid `--pack` / `SNCFR_PACK` overrides on this profile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pack_locked: bool,
    /// Per-request timeout in seconds (1-300); `--timeout` / `SNCFR_TIMEOUT` override it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// `"always"` applies the pack's agent write marker even in interactive use (SAFE-8).
    #[serde(default, skip_serializing_if = "AgentMarkerMode::is_auto")]
    pub agent_marker: AgentMarkerMode,
    /// Default `skill install --overlay` file (SKILL-1); `~` and relative paths as for `pack`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_overlay: Option<String>,
    /// Default root directory for `sncfr kb` commands (SPEC §7.4); overridden by `SNCFR_KB_ROOT` / `--root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb_root: Option<String>,
}

/// When the pack's `audit.agent_write_marker` is applied (SAFE-8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentMarkerMode {
    /// Only for non-interactive invocations.
    #[default]
    Auto,
    /// On every comment and work note.
    Always,
}

impl AgentMarkerMode {
    pub const fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }
}

/// Top-level `config.toml` representation (`docs/SPEC.md` Section 7.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Default profile name when `--profile` / `SNCFR_PROFILE` is not specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
    /// Named connection profiles.
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

/// Concrete resolved profile and safety settings for a single CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProfile {
    /// Profile name (`"adhoc"` when constructed solely from `--instance` without a config profile).
    pub name: String,
    /// Canonical normalized base URL (e.g., `https://mycompany.service-now.com`).
    pub instance_url: Url,
    /// Hostname used for OS Keychain and cache namespace (e.g., `mycompany.service-now.com` or `127.0.0.1_8080`).
    pub instance_key: String,
    /// Authentication method to use.
    pub auth_method: AuthMethod,
    /// Effective profile `auto_refresh` policy (`never | interactive | silent`).
    pub auto_refresh: AutoRefreshMode,
    /// Optional username for Basic auth.
    pub username: Option<String>,
    /// Whether mutations (`--write`) are hard-locked for this invocation, and why.
    pub read_only_lock_reason: Option<String>,
    /// Saved views available on this profile.
    pub views: BTreeMap<String, SavedView>,
    /// Resolved paths of the profile's Instance Pack(s) in declared order.
    pub pack_paths: Vec<PathBuf>,
    /// Whether `--pack` / `SNCFR_PACK` overrides are forbidden on this profile.
    pub pack_locked: bool,
    /// Profile `timeout_secs`, if set.
    pub timeout_secs: Option<u64>,
    /// Profile `agent_marker`.
    pub agent_marker: AgentMarkerMode,
    /// Resolved profile `skill_overlay`, if any.
    pub skill_overlay: Option<PathBuf>,
    /// Default KB root directory from profile config, if any.
    pub kb_root: Option<String>,
}

impl ResolvedProfile {
    /// Returns `true` if a hard read-only lock is active via CLI/env or profile config.
    pub const fn is_read_only_locked(&self) -> bool {
        self.read_only_lock_reason.is_some()
    }

    /// Resolves a `@<view>` (or `<view>`) reference against this profile's saved views.
    pub fn resolve_saved_view(&self, view_ref: &str) -> Result<&SavedView, SncfrError> {
        let key = view_ref.strip_prefix('@').unwrap_or(view_ref);
        self.views.get(key).ok_or_else(|| {
            let available: Vec<String> = self.views.keys().map(|k| format!("@{k}")).collect();
            let remediation = if available.is_empty() {
                format!(
                    "No saved views are defined under `[profiles.{}.views]` in config.toml.",
                    self.name
                )
            } else {
                format!("Available saved views: {}", available.join(", "))
            };
            SncfrError::InvalidArgs {
                message: format!("Unknown saved view '@{key}' on profile '{}'", self.name),
                remediation: Some(remediation),
            }
        })
    }
}

/// Resolves a profile `pack =` path: expands a leading `~/` and makes relative paths relative to
/// the directory containing `config.toml` (not the current directory).
pub fn resolve_pack_path(raw: &str) -> Result<PathBuf, SncfrError> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = directories::BaseDirs::new().ok_or_else(|| SncfrError::InvalidArgs {
            message: "Cannot expand `~` in profile `pack` path: home directory not found"
                .to_string(),
            remediation: Some("Use an absolute path for `pack =` in config.toml.".to_string()),
        })?;
        return Ok(home.home_dir().join(rest));
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        return Ok(path);
    }
    let config_path = default_config_path()?;
    Ok(config_path
        .parent()
        .map_or_else(|| path.clone(), |dir| dir.join(&path)))
}

/// Returns the default configuration file path (`SNCFR_CONFIG` or `~/.config/sncfr/config.toml`).
pub fn default_config_path() -> Result<PathBuf, SncfrError> {
    if let Ok(custom) = std::env::var("SNCFR_CONFIG")
        && !custom.trim().is_empty()
    {
        return Ok(PathBuf::from(custom));
    }

    let base_dirs = directories::BaseDirs::new().ok_or_else(|| SncfrError::InvalidArgs {
        message: "Unable to determine user home directory for config.toml".to_string(),
        remediation: Some("Set `SNCFR_CONFIG=/path/to/config.toml` explicitly.".to_string()),
    })?;

    Ok(base_dirs
        .home_dir()
        .join(".config")
        .join("sncfr")
        .join("config.toml"))
}

/// Normalizes a user-supplied ServiceNow instance string into a canonical base [`Url`] and cache/keychain key.
///
/// Accepts:
/// - Full URL: `https://mycompany.service-now.com/` -> `https://mycompany.service-now.com`
/// - Domain without scheme: `mycompany.service-now.com` -> `https://mycompany.service-now.com`
/// - Instance shorthand: `mycompany` -> `https://mycompany.service-now.com`
/// - Localhost HTTP URLs (`http://127.0.0.1:1234` or `http://localhost:1234`) for local wiremock testing.
pub fn normalize_instance_url(raw: &str) -> Result<(Url, String), SncfrError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SncfrError::InvalidArgs {
            message: "Instance URL or hostname cannot be empty".to_string(),
            remediation: Some(
                "Pass `--instance https://<name>.service-now.com` or configure a profile in `~/.config/sncfr/config.toml`."
                    .to_string(),
            ),
        });
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else if trimmed.contains('.')
        || trimmed.starts_with("localhost")
        || trimmed.starts_with("127.0.0.1")
    {
        format!("https://{trimmed}")
    } else {
        format!("https://{trimmed}.service-now.com")
    };

    let mut parsed = Url::parse(&candidate).map_err(|e| SncfrError::InvalidArgs {
        message: format!("Invalid ServiceNow instance URL '{raw}': {e}"),
        remediation: Some(
            "Expected a URL like `https://mycompany.service-now.com` or instance name `mycompany`."
                .to_string(),
        ),
    })?;

    let host = parsed
        .host_str()
        .ok_or_else(|| SncfrError::InvalidArgs {
            message: format!("Instance URL '{raw}' is missing a hostname"),
            remediation: None,
        })?
        .to_lowercase();

    let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "::1";
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        other => {
            return Err(SncfrError::InvalidArgs {
                message: format!(
                    "Unsupported URL scheme '{other}' for instance '{raw}' (HTTPS is required)"
                ),
                remediation: Some(format!("Use `https://{host}` instead.")),
            });
        }
    }

    // Strip any path, query, or fragment so base URL is strictly scheme://host[:port]
    parsed.set_path("");
    parsed.set_query(None);
    parsed.set_fragment(None);

    let instance_key = match parsed.port() {
        Some(port) => format!("{host}_{port}"),
        None => host,
    };

    Ok((parsed, instance_key))
}

impl AppConfig {
    /// Loads [`AppConfig`] from the default path (`~/.config/sncfr/config.toml` or `SNCFR_CONFIG`).
    /// Returns `Ok(AppConfig::default())` if the file does not exist yet.
    pub fn load_default() -> Result<Self, SncfrError> {
        let path = default_config_path()?;
        Self::load_from_path(&path)
    }

    /// Loads [`AppConfig`] from a specific file path. Returns an empty default config if the file is absent.
    pub fn load_from_path(path: &Path) -> Result<Self, SncfrError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path).map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to read config file '{}': {e}", path.display()),
            remediation: None,
        })?;
        toml::from_str(&content).map_err(|e| SncfrError::InvalidArgs {
            message: format!("Invalid TOML in config file '{}': {e}", path.display()),
            remediation: Some(
                "Check `~/.config/sncfr/config.toml` syntax against `docs/SPEC.md` Section 7.1."
                    .to_string(),
            ),
        })
    }

    /// Saves [`AppConfig`] atomically to the specified path, creating parent directories if needed.
    pub fn save_to_path(&self, path: &Path) -> Result<(), SncfrError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| SncfrError::InvalidArgs {
                message: format!(
                    "Failed to create config directory '{}': {e}",
                    parent.display()
                ),
                remediation: None,
            })?;
        }
        let serialized = toml::to_string_pretty(self).map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to serialize config to TOML: {e}"),
            remediation: None,
        })?;
        let tmp_path = path.with_extension("toml.tmp");
        fs::write(&tmp_path, serialized).map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to write config file '{}': {e}", tmp_path.display()),
            remediation: None,
        })?;
        fs::rename(&tmp_path, path).map_err(|e| SncfrError::InvalidArgs {
            message: format!("Failed to finalize config file '{}': {e}", path.display()),
            remediation: None,
        })?;
        Ok(())
    }

    /// Inserts or updates a profile in `self.profiles` and sets `default_profile` if none was set.
    pub fn upsert_profile(&mut self, name: &str, instance_url: &Url, auth_method: AuthMethod) {
        let target_name = if name == "adhoc" { "default" } else { name };
        let entry = self
            .profiles
            .entry(target_name.to_string())
            .or_insert_with(|| ProfileConfig {
                instance: instance_url.as_str().trim_end_matches('/').to_string(),
                auth_method,
                username: None,
                ..ProfileConfig::default()
            });
        entry.instance = instance_url.as_str().trim_end_matches('/').to_string();
        entry.auth_method = auth_method;

        if self.default_profile.is_none() {
            self.default_profile = Some(target_name.to_string());
        }
    }

    /// Resolves the active [`ResolvedProfile`] for the given [`Cli`] flags and config state.
    pub fn resolve_profile(&self, cli: &Cli) -> Result<ResolvedProfile, SncfrError> {
        // Determine target profile name if any exist in config
        let requested_profile_name = cli
            .profile
            .as_deref()
            .or(self.default_profile.as_deref())
            .or_else(|| {
                if self.profiles.contains_key("default") {
                    Some("default")
                } else if self.profiles.len() == 1 {
                    self.profiles.keys().next().map(String::as_str)
                } else {
                    None
                }
            });

        if let Some(profile_name) = requested_profile_name {
            if let Some(profile_cfg) = self.profiles.get(profile_name) {
                let raw_instance = cli.instance.as_deref().unwrap_or(&profile_cfg.instance);
                let (instance_url, instance_key) = normalize_instance_url(raw_instance)?;
                let read_only_lock_reason = if cli.read_only {
                    Some("`--read-only` / `SNCFR_READ_ONLY` is active".to_string())
                } else if profile_cfg.read_only {
                    Some(format!(
                        "profile '{profile_name}' has `read_only = true` in config.toml"
                    ))
                } else {
                    None
                };

                return Ok(ResolvedProfile {
                    name: profile_name.to_string(),
                    instance_url,
                    instance_key,
                    auth_method: profile_cfg.auth_method,
                    auto_refresh: profile_cfg.auto_refresh,
                    username: profile_cfg.username.clone(),
                    read_only_lock_reason,
                    views: profile_cfg.views.clone(),
                    pack_paths: profile_cfg
                        .pack
                        .as_ref()
                        .map(|p| {
                            p.as_slice()
                                .iter()
                                .map(|raw| resolve_pack_path(raw))
                                .collect::<Result<Vec<_>, _>>()
                        })
                        .transpose()?
                        .unwrap_or_default(),
                    pack_locked: profile_cfg.pack_locked,
                    timeout_secs: profile_cfg.timeout_secs,
                    agent_marker: profile_cfg.agent_marker,
                    skill_overlay: profile_cfg
                        .skill_overlay
                        .as_deref()
                        .map(resolve_pack_path)
                        .transpose()?,
                    kb_root: profile_cfg.kb_root.clone(),
                });
            } else if cli.profile.is_some() && cli.instance.is_none() {
                let available: Vec<&str> = self.profiles.keys().map(String::as_str).collect();
                let remediation = if available.is_empty() {
                    "No profiles are configured in `~/.config/sncfr/config.toml`. Run `sncfr auth login --instance <instance>`.".to_string()
                } else {
                    format!("Configured profiles: {}", available.join(", "))
                };
                return Err(SncfrError::InvalidArgs {
                    message: format!("Profile '{profile_name}' not found in config.toml"),
                    remediation: Some(remediation),
                });
            }
        }

        // Fallback: new or ad-hoc profile when `--instance` / `SNCFR_INSTANCE` is supplied directly
        if let Some(raw_instance) = cli.instance.as_deref() {
            let (instance_url, instance_key) = normalize_instance_url(raw_instance)?;
            let read_only_lock_reason = if cli.read_only {
                Some("`--read-only` / `SNCFR_READ_ONLY` is active".to_string())
            } else {
                None
            };
            return Ok(ResolvedProfile {
                name: cli.profile.clone().unwrap_or_else(|| "adhoc".to_string()),
                instance_url,
                instance_key,
                auth_method: AuthMethod::Sso,
                auto_refresh: AutoRefreshMode::Interactive,
                username: None,
                read_only_lock_reason,
                views: BTreeMap::new(),
                pack_paths: Vec::new(),
                pack_locked: false,
                timeout_secs: None,
                agent_marker: AgentMarkerMode::Auto,
                skill_overlay: None,
                kb_root: None,
            });
        }

        Err(SncfrError::InvalidArgs {
            message: "No ServiceNow profile or instance configured".to_string(),
            remediation: Some(
                "Pass `--instance https://<name>.service-now.com` or configure a profile in `~/.config/sncfr/config.toml`."
                    .to_string(),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tempfile::tempdir;

    #[test]
    fn normalizes_instance_urls_and_rejects_non_https_remote() {
        let (url, key) = normalize_instance_url("example").expect("shorthand");
        assert_eq!(url.as_str(), "https://example.service-now.com/");
        assert_eq!(key, "example.service-now.com");

        let (url2, key2) =
            normalize_instance_url("https://example.service-now.com/now/nav/ui").expect("full url");
        assert_eq!(url2.as_str(), "https://example.service-now.com/");
        assert_eq!(key2, "example.service-now.com");

        // Loopback HTTP allowed for wiremock tests
        let (mock_url, mock_key) =
            normalize_instance_url("http://127.0.0.1:45678").expect("loopback http");
        assert_eq!(mock_url.as_str(), "http://127.0.0.1:45678/");
        assert_eq!(mock_key, "127.0.0.1_45678");

        // Remote HTTP rejected
        let err = normalize_instance_url("http://example.service-now.com").unwrap_err();
        assert_eq!(err.code().exit_code(), 2);
    }

    #[test]
    fn parses_spec_config_toml_and_resolves_profile_and_views() {
        let toml_str = r#"
default_profile = "prod"

[profiles.prod]
instance = "https://mycompany.service-now.com"
auth_method = "sso"
read_only = true

[profiles.prod.views]
my-active = { table = "task", query = "assigned_toDYNAMIC90d1921e5f510100a9ad2572f2b477fe^active=true" }
team-triage = { table = "incident", query = "assignment_group.name=Cloud Platform^active=true^priorityIN1,2" }
"#;
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(&path, toml_str).expect("write config");

        let cfg = AppConfig::load_from_path(&path).expect("load config");
        let cli = Cli::try_parse_from(["sncfr", "list", "@team-triage"]).expect("parse cli");
        let resolved = cfg.resolve_profile(&cli).expect("resolve profile");

        assert_eq!(resolved.name, "prod");
        assert_eq!(resolved.instance_key, "mycompany.service-now.com");
        assert_eq!(resolved.auth_method, AuthMethod::Sso);
        assert!(resolved.is_read_only_locked());

        let view = resolved
            .resolve_saved_view("@team-triage")
            .expect("resolve saved view");
        assert_eq!(view.table, "incident");
        assert_eq!(
            view.query,
            "assignment_group.name=Cloud Platform^active=true^priorityIN1,2"
        );

        let missing_view_err = resolved.resolve_saved_view("@nonexistent").unwrap_err();
        assert_eq!(missing_view_err.code().exit_code(), 2);
        assert!(
            missing_view_err
                .remediation()
                .unwrap_or_default()
                .contains("@my-active")
        );
    }

    #[test]
    fn roundtrips_config_save_and_adhoc_instance_override() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("config.toml");

        let mut cfg = AppConfig {
            default_profile: Some("dev".to_string()),
            profiles: BTreeMap::new(),
        };
        cfg.profiles.insert(
            "dev".to_string(),
            ProfileConfig {
                instance: "dev12345".to_string(),
                auth_method: AuthMethod::ApiKey,
                username: None,
                read_only: false,
                views: BTreeMap::new(),
                ..Default::default()
            },
        );
        cfg.save_to_path(&path).expect("save config");

        let loaded = AppConfig::load_from_path(&path).expect("reload config");
        assert_eq!(loaded, cfg);

        // Ad-hoc instance when config is empty
        let empty = AppConfig::default();
        let cli = Cli::try_parse_from(["sncfr", "--instance", "mycompany", "doctor"])
            .expect("parse adhoc");
        let resolved = empty.resolve_profile(&cli).expect("resolve adhoc");
        assert_eq!(resolved.name, "adhoc");
        assert_eq!(resolved.instance_key, "mycompany.service-now.com");
        assert!(!resolved.is_read_only_locked());

        // Passing both `--profile <new_name>` and `--instance <url>` succeeds for initial `auth login`
        let new_profile_cli = Cli::try_parse_from([
            "sncfr",
            "auth",
            "login",
            "--instance",
            "https://example.service-now.com",
            "--profile",
            "prod",
        ])
        .expect("parse auth login with new profile");
        let new_resolved = empty
            .resolve_profile(&new_profile_cli)
            .expect("resolve new profile with explicit instance");
        assert_eq!(new_resolved.name, "prod");
        assert_eq!(new_resolved.instance_key, "example.service-now.com");
    }

    #[test]
    fn pack_config_accepts_single_string_or_array_and_rejects_empty_array() {
        let dir = tempdir().expect("tempdir");

        // Single string (backwards compatible)
        let single_path = dir.path().join("single.toml");
        fs::write(
            &single_path,
            "default_profile = \"prod\"\n[profiles.prod]\ninstance = \"https://example.service-now.com\"\npack = \"packs/org.pack.toml\"\n",
        )
        .expect("write single");
        let single_cfg = AppConfig::load_from_path(&single_path).expect("load single");
        assert_eq!(
            single_cfg.profiles["prod"].pack,
            Some(PackConfig::Single("packs/org.pack.toml".to_string()))
        );

        // Ordered array of paths
        let multi_path = dir.path().join("multi.toml");
        fs::write(
            &multi_path,
            "default_profile = \"dev\"\n[profiles.dev]\ninstance = \"https://dev.example.service-now.com\"\npack = [\"packs/org.pack.toml\", \"packs/dev.pack.toml\"]\n",
        )
        .expect("write multi");
        let multi_cfg = AppConfig::load_from_path(&multi_path).expect("load multi");
        assert_eq!(
            multi_cfg.profiles["dev"].pack,
            Some(PackConfig::Multiple(vec![
                "packs/org.pack.toml".to_string(),
                "packs/dev.pack.toml".to_string(),
            ]))
        );

        // Empty array rejected with clear error
        let empty_path = dir.path().join("empty.toml");
        fs::write(
            &empty_path,
            "default_profile = \"dev\"\n[profiles.dev]\ninstance = \"https://dev.example.service-now.com\"\npack = []\n",
        )
        .expect("write empty");
        let err = AppConfig::load_from_path(&empty_path).unwrap_err();
        assert_eq!(err.code().exit_code(), 2);
        assert!(err.to_string().contains("cannot be empty"), "{err}");
    }

    #[test]
    fn auto_refresh_mode_parsing_and_cli_precedence() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            r#"default_profile = "agent"

[profiles.agent]
instance = "https://example.service-now.com"
auto_refresh = "silent"

[profiles.locked]
instance = "https://example.service-now.com"
auto_refresh = "never"

[profiles.default_mode]
instance = "https://example.service-now.com"
"#,
        )
        .expect("write config");

        let cfg = AppConfig::load_from_path(&path).expect("load config");
        assert_eq!(cfg.profiles["agent"].auto_refresh, AutoRefreshMode::Silent);
        assert_eq!(cfg.profiles["locked"].auto_refresh, AutoRefreshMode::Never);
        assert_eq!(
            cfg.profiles["default_mode"].auto_refresh,
            AutoRefreshMode::Interactive
        );

        // Profile default applies when CLI flags are omitted
        let cli_default = Cli::try_parse_from(["sncfr", "list"]).expect("cli");
        let prof_agent = cfg.resolve_profile(&cli_default).expect("resolve agent");
        assert_eq!(
            cli_default.effective_auto_refresh(Some(&prof_agent)),
            AutoRefreshMode::Silent
        );

        // `--auto-refresh` overrides profile
        let cli_override =
            Cli::try_parse_from(["sncfr", "--auto-refresh", "interactive", "list"]).expect("cli");
        assert_eq!(
            cli_override.effective_auto_refresh(Some(&prof_agent)),
            AutoRefreshMode::Interactive
        );

        // `--no-auto-refresh` takes highest precedence
        let cli_no = Cli::try_parse_from([
            "sncfr",
            "--auto-refresh",
            "silent",
            "--no-auto-refresh",
            "list",
        ])
        .expect("cli");
        assert_eq!(
            cli_no.effective_auto_refresh(Some(&prof_agent)),
            AutoRefreshMode::Never
        );

        // `auth refresh --timeout 20 --force` parses cleanly via global `--timeout`
        let cli_refresh =
            Cli::try_parse_from(["sncfr", "auth", "refresh", "--timeout", "20", "--force"])
                .expect("cli auth refresh");
        assert_eq!(cli_refresh.timeout, Some(20));
    }
}
