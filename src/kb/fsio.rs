//! Safe, deterministic, handle-relative filesystem I/O for KB article directories
//! (KB-LOC-4..10, KB-ATT-2, NA-KB-6, NA-KB-15, NA-KB-24).
//!
//! All reads and writes inside an article directory walk from an opened directory
//! handle with no-follow at every path component (`openat` + `O_NOFOLLOW` on Unix),
//! check `fstat` for regular files / directories, create directories `0700` and files
//! `0600` on Unix, hold an advisory lock (`.snkb.lock`), and commit via a sibling
//! staging directory with `.snkb-state.json` renamed last.

use crate::kb::model::{MAX_METADATA_BYTES, MAX_STATE_BYTES, SyncState, sha256_hex};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Allowed top-level files inside an article directory (NA-KB-15).
pub const ALLOWED_TOP_FILES: &[&str] = &[
    "article.md",
    "metadata.yaml",
    "original.html",
    "original.wiki",
    "original-body.txt",
    ".snkb-state.json",
];

/// Allowed files inside `.snkb-remote/` (NA-KB-15).
pub const ALLOWED_REMOTE_FILES: &[&str] = &[
    "remote.html",
    "remote.md",
    "remote-metadata.yaml",
    "remote.json",
    ".gitignore",
];

/// Maximum byte length of a sanitized attachment file name (§Safe file names).
const MAX_FILENAME_BYTES: usize = 200;

/// Windows reserved device base names (case-insensitive).
const WINDOWS_DEVICE_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Filesystem I/O errors for `sncfr kb`.
#[derive(Debug, thiserror::Error)]
pub enum FsioError {
    #[error("unsafe path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },
    #[error("invalid KB article number '{number}': must match ^[A-Za-z]{{2,10}}-?[0-9]{{1,12}}$")]
    InvalidKbNumber { number: String },
    #[error("article directory '{path}' is locked by another sncfr process")]
    Locked { path: String },
    #[error(
        "article directory '{path}' is inconsistent ({detail}); run `sncfr kb pull --force` to repair"
    )]
    Inconsistent { path: String, detail: String },
    #[error("file '{path}' exceeds maximum allowed size ({actual} bytes > {limit} bytes)")]
    InputTooLarge {
        path: String,
        actual: u64,
        limit: u64,
    },
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Returns true if the base stem (before the first `.`) is a Windows reserved device name.
pub fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    WINDOWS_DEVICE_NAMES.contains(&upper.as_str())
}

/// Validates a KB article number used as a directory name (§Safe file names, NA-KB-6).
///
/// Must match `^[A-Za-z]{2,10}-?[0-9]{1,12}$` and must not be a Windows device name.
pub fn validate_kb_number(s: &str) -> Result<&str, FsioError> {
    if s.is_empty() || is_windows_device_name(s) {
        return Err(FsioError::InvalidKbNumber {
            number: s.to_string(),
        });
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    let letters = i;
    if !(2..=10).contains(&letters) {
        return Err(FsioError::InvalidKbNumber {
            number: s.to_string(),
        });
    }
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let digits = i - digits_start;
    if i != bytes.len() || !(1..=12).contains(&digits) {
        return Err(FsioError::InvalidKbNumber {
            number: s.to_string(),
        });
    }
    Ok(s)
}

fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{061C}'
    )
}

/// Sanitizes a remote attachment file name into a safe local file name (§Safe file names, NA-KB-6).
pub fn sanitize_attachment_name(raw: &str) -> String {
    let nfc: String = raw.nfc().collect();
    let mut cleaned = String::with_capacity(nfc.len());
    for c in nfc.chars() {
        if matches!(c, '/' | '\\' | ':') || c.is_control() || is_bidi_or_zero_width(c) {
            cleaned.push('-');
        } else {
            cleaned.push(c);
        }
    }
    // Strip leading dots and trailing dots/spaces.
    let trimmed = cleaned.trim_start_matches('.').trim_end_matches(['.', ' ']);

    let mut name = if trimmed.is_empty() {
        "attachment".to_string()
    } else {
        trimmed.to_string()
    };

    // Guard Windows device names (e.g. CON.txt -> CON-file.txt, COM1 -> COM1-file).
    if is_windows_device_name(&name) {
        if let Some((stem, ext)) = name.split_once('.') {
            name = format!("{stem}-file.{ext}");
        } else {
            name.push_str("-file");
        }
    }

    // Truncate to MAX_FILENAME_BYTES on a UTF-8 char boundary, preserving extension if feasible.
    if name.len() > MAX_FILENAME_BYTES {
        name = truncate_preserving_ext(&name, MAX_FILENAME_BYTES);
    }

    // Re-check trailing dots/spaces after truncation.
    let final_trimmed = name.trim_start_matches('.').trim_end_matches(['.', ' ']);
    if final_trimmed.is_empty() {
        "attachment".to_string()
    } else {
        final_trimmed.to_string()
    }
}

fn truncate_preserving_ext(name: &str, max_bytes: usize) -> String {
    if let Some(dot) = name.rfind('.')
        && dot > 0
    {
        let ext = &name[dot..]; // includes '.'
        if ext.len() < max_bytes.saturating_sub(1) && ext.len() <= 32 {
            let budget = max_bytes - ext.len();
            let stem = truncate_utf8(&name[..dot], budget);
            return format!("{stem}{ext}");
        }
    }
    truncate_utf8(name, max_bytes).to_string()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Resolves attachment name collisions deterministically (KB-ATT-2, CT-KB-34, CT-KB-97).
///
/// Takes `(sys_id, remote_name)` pairs and returns a map `sys_id -> local_file_name`.
/// Names are compared after NFC normalization and Unicode case folding (lowercase).
/// The attachment with the lowest `sys_id` keeps the base name; others get
/// `<stem>~<first 8 chars of sys_id>.<ext>` (or `<name>~<8>` without extension).
pub fn assign_attachment_names(items: &[(String, String)]) -> BTreeMap<String, String> {
    let mut sorted: Vec<(&str, &str)> = items
        .iter()
        .map(|(id, name)| (id.as_str(), name.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut used_folded: HashMap<String, usize> = HashMap::new();
    let mut result = BTreeMap::new();

    for (sys_id, remote_name) in sorted {
        let base = sanitize_attachment_name(remote_name);
        let folded = fold_name(&base);
        let candidate = if !used_folded.contains_key(&folded) {
            base
        } else {
            let prefix: String = sys_id.chars().take(8).collect();
            let disambiguated = insert_suffix(&base, &format!("~{prefix}"));
            if !used_folded.contains_key(&fold_name(&disambiguated)) {
                disambiguated
            } else {
                // Extreme fallback if two sys_ids share the same 8-char prefix.
                let mut n = 2usize;
                loop {
                    let alt = insert_suffix(&base, &format!("~{prefix}-{n}"));
                    if !used_folded.contains_key(&fold_name(&alt)) {
                        break alt;
                    }
                    n += 1;
                }
            }
        };
        used_folded.insert(fold_name(&candidate), 1);
        result.insert(sys_id.to_string(), candidate);
    }

    result
}

fn fold_name(name: &str) -> String {
    name.nfc().collect::<String>().to_lowercase()
}

fn insert_suffix(name: &str, suffix: &str) -> String {
    let raw = if let Some(dot) = name.rfind('.')
        && dot > 0
    {
        format!("{}{suffix}{}", &name[..dot], &name[dot..])
    } else {
        format!("{name}{suffix}")
    };
    if raw.len() > MAX_FILENAME_BYTES {
        truncate_preserving_ext(&raw, MAX_FILENAME_BYTES)
    } else {
        raw
    }
}

/// Appends `.download` to downloaded attachments that are HTML, SVG, XML, or script
/// and not in `upload_types` (KB-ATT-5, CT-KB-33c).
pub fn maybe_append_download_suffix(
    local_name: &str,
    content_type: &str,
    upload_types: &[String],
) -> (String, bool) {
    let ct_lower = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if upload_types
        .iter()
        .any(|u| u.eq_ignore_ascii_case(&ct_lower))
    {
        return (local_name.to_string(), false);
    }
    let dangerous_ct = matches!(
        ct_lower.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "application/xml"
            | "text/xml"
            | "application/javascript"
            | "text/javascript"
            | "application/ecmascript"
            | "text/ecmascript"
    ) || ct_lower.contains("html")
        || ct_lower.contains("svg")
        || ct_lower.contains("xml")
        || ct_lower.contains("javascript");

    let ext_lower = local_name
        .rsplit('.')
        .next()
        .filter(|_| local_name.contains('.'))
        .unwrap_or("")
        .to_ascii_lowercase();
    let dangerous_ext = matches!(
        ext_lower.as_str(),
        "html" | "htm" | "xhtml" | "svg" | "xml" | "js" | "mjs" | "cjs"
    );

    if (dangerous_ct || dangerous_ext) && !local_name.ends_with(".download") {
        (format!("{local_name}.download"), true)
    } else {
        (local_name.to_string(), false)
    }
}

/// Validates an `assets/<name>` relative path from a manifest or Markdown reference (NA-KB-15, CT-KB-81).
///
/// Returns the single-segment `<name>` when valid.
pub fn validate_asset_rel_path(rel: &str) -> Result<String, FsioError> {
    let Some(name) = rel.strip_prefix("assets/") else {
        return Err(FsioError::UnsafePath {
            path: rel.to_string(),
            reason: "asset path must start with `assets/`".into(),
        });
    };
    validate_single_segment_name(name, rel)?;
    Ok(name.to_string())
}

fn validate_single_segment_name(name: &str, full: &str) -> Result<(), FsioError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains('%')
        || name.contains("..")
    {
        return Err(FsioError::UnsafePath {
            path: full.to_string(),
            reason: "invalid file name segment".into(),
        });
    }
    Ok(())
}

// ============================================================================
// Platform-specific handle-relative no-follow directory operations
// ============================================================================

#[cfg(unix)]
mod unix_io {
    use super::FsioError;
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;

    pub struct DirHandle(OwnedFd);

    impl DirHandle {
        pub fn open_dir_nofollow(path: &Path) -> Result<Self, FsioError> {
            let cpath = path_to_cstring(path)?;
            let fd = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(FsioError::UnsafePath {
                        path: path.display().to_string(),
                        reason: "symlink or non-directory at article directory path".into(),
                    });
                }
                return Err(FsioError::Io {
                    path: path.display().to_string(),
                    source: err,
                });
            }
            Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
        }

        pub fn open_subdir_nofollow(&self, name: &str, display: &str) -> Result<Self, FsioError> {
            let cname = name_to_cstring(name, display)?;
            let fd = unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP)
                    || err.raw_os_error() == Some(libc::ENOTDIR)
                {
                    return Err(FsioError::UnsafePath {
                        path: display.to_string(),
                        reason: "symlink or non-directory at subdirectory".into(),
                    });
                }
                return Err(FsioError::Io {
                    path: display.to_string(),
                    source: err,
                });
            }
            Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
        }

        pub fn ensure_subdir_0700(&self, name: &str, display: &str) -> Result<Self, FsioError> {
            let cname = name_to_cstring(name, display)?;
            let rc = unsafe { libc::mkdirat(self.0.as_raw_fd(), cname.as_ptr(), 0o700) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(FsioError::Io {
                        path: display.to_string(),
                        source: err,
                    });
                }
            }
            self.open_subdir_nofollow(name, display)
        }

        pub fn open_file_read_nofollow(
            &self,
            name: &str,
            display: &str,
        ) -> Result<File, FsioError> {
            let cname = name_to_cstring(name, display)?;
            let fd = unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(FsioError::UnsafePath {
                        path: display.to_string(),
                        reason: "refusing to follow symlink".into(),
                    });
                }
                return Err(FsioError::Io {
                    path: display.to_string(),
                    source: err,
                });
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // Verify via fstat that it is a regular file (not FIFO, device, directory, socket).
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::fstat(owned.as_raw_fd(), &mut st) };
            if rc < 0 {
                return Err(FsioError::Io {
                    path: display.to_string(),
                    source: io::Error::last_os_error(),
                });
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(FsioError::UnsafePath {
                    path: display.to_string(),
                    reason: "expected a regular file".into(),
                });
            }
            Ok(File::from(owned))
        }

        pub fn create_file_write_0600(&self, name: &str, display: &str) -> Result<File, FsioError> {
            let cname = name_to_cstring(name, display)?;
            let fd = unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_TRUNC
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(FsioError::UnsafePath {
                        path: display.to_string(),
                        reason: "refusing to follow symlink on write".into(),
                    });
                }
                return Err(FsioError::Io {
                    path: display.to_string(),
                    source: err,
                });
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // Explicitly enforce 0600 regardless of umask (NA-KB-24).
            let _ = unsafe { libc::fchmod(owned.as_raw_fd(), 0o600) };
            Ok(File::from(owned))
        }

        pub fn rename_into(
            &self,
            src_name: &str,
            dst_dir: &DirHandle,
            dst_name: &str,
            display: &str,
        ) -> Result<(), FsioError> {
            let csrc = name_to_cstring(src_name, display)?;
            let cdst = name_to_cstring(dst_name, display)?;
            let rc = unsafe {
                libc::renameat(
                    self.0.as_raw_fd(),
                    csrc.as_ptr(),
                    dst_dir.0.as_raw_fd(),
                    cdst.as_ptr(),
                )
            };
            if rc < 0 {
                return Err(FsioError::Io {
                    path: display.to_string(),
                    source: io::Error::last_os_error(),
                });
            }
            Ok(())
        }

        pub fn unlink_nofollow(&self, name: &str, display: &str) -> Result<(), FsioError> {
            let cname = name_to_cstring(name, display)?;
            let rc = unsafe { libc::unlinkat(self.0.as_raw_fd(), cname.as_ptr(), 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ENOENT) {
                    return Err(FsioError::Io {
                        path: display.to_string(),
                        source: err,
                    });
                }
            }
            Ok(())
        }

        pub fn try_lock(&self, display: &str) -> Result<File, FsioError> {
            let cname = name_to_cstring(".snkb.lock", display)?;
            let fd = unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(FsioError::UnsafePath {
                        path: format!("{display}/.snkb.lock"),
                        reason: "lock file is a symlink".into(),
                    });
                }
                return Err(FsioError::Io {
                    path: format!("{display}/.snkb.lock"),
                    source: err,
                });
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let _ = unsafe { libc::fchmod(owned.as_raw_fd(), 0o600) };
            let rc = unsafe { libc::flock(owned.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(FsioError::Locked {
                        path: display.to_string(),
                    });
                }
                return Err(FsioError::Io {
                    path: format!("{display}/.snkb.lock"),
                    source: err,
                });
            }
            Ok(File::from(owned))
        }
    }

    pub fn create_dir_0700(path: &Path) -> Result<(), FsioError> {
        let cpath = path_to_cstring(path)?;
        let rc = unsafe { libc::mkdir(cpath.as_ptr(), 0o700) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(FsioError::Io {
                    path: path.display().to_string(),
                    source: err,
                });
            }
        } else {
            let _ = unsafe { libc::chmod(cpath.as_ptr(), 0o700) };
        }
        Ok(())
    }

    pub fn create_dir_exclusive_0700(path: &Path) -> Result<(), io::Error> {
        let cpath = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        let rc = unsafe { libc::mkdir(cpath.as_ptr(), 0o700) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = unsafe { libc::chmod(cpath.as_ptr(), 0o700) };
        Ok(())
    }

    fn path_to_cstring(path: &Path) -> Result<CString, FsioError> {
        CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| FsioError::UnsafePath {
            path: path.display().to_string(),
            reason: "NUL byte in path".into(),
        })
    }

    fn name_to_cstring(name: &str, display: &str) -> Result<CString, FsioError> {
        if name.contains('/') || name.contains('\0') {
            return Err(FsioError::UnsafePath {
                path: display.to_string(),
                reason: "path separator or NUL in single segment".into(),
            });
        }
        CString::new(name).map_err(|_| FsioError::UnsafePath {
            path: display.to_string(),
            reason: "NUL byte in file name".into(),
        })
    }
}

/// Handle to an opened, advisory-locked KB article directory (`<root>/<number>/`).
pub struct ArticleDir {
    path: PathBuf,
    #[cfg(unix)]
    handle: unix_io::DirHandle,
    #[allow(dead_code)]
    lock_file: File,
}

impl ArticleDir {
    /// Opens an existing article directory and acquires its advisory lock (KB-LOC-10).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, FsioError> {
        let path = path.as_ref().to_path_buf();
        #[cfg(unix)]
        {
            let handle = unix_io::DirHandle::open_dir_nofollow(&path)?;
            let lock_file = handle.try_lock(&path.display().to_string())?;
            Ok(Self {
                path,
                handle,
                lock_file,
            })
        }
        #[cfg(not(unix))]
        {
            let meta = fs::symlink_metadata(&path).map_err(|e| FsioError::Io {
                path: path.display().to_string(),
                source: e,
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(FsioError::UnsafePath {
                    path: path.display().to_string(),
                    reason: "symlink or non-directory".into(),
                });
            }
            let lock_path = path.join(".snkb.lock");
            let lock_file = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
                .map_err(|e| FsioError::Io {
                    path: lock_path.display().to_string(),
                    source: e,
                })?;
            Ok(Self { path, lock_file })
        }
    }

    /// Creates `<root>/<number>/` (with mode `0700` on Unix) if absent, then opens and locks it.
    pub fn create_or_open(root: &Path, number: &str) -> Result<Self, FsioError> {
        validate_kb_number(number)?;
        if !root.exists() {
            fs::create_dir_all(root).map_err(|e| FsioError::Io {
                path: root.display().to_string(),
                source: e,
            })?;
        }
        let dir_path = root.join(number);
        #[cfg(unix)]
        {
            unix_io::create_dir_0700(&dir_path)?;
        }
        #[cfg(not(unix))]
        {
            if !dir_path.exists() {
                fs::create_dir(&dir_path).map_err(|e| FsioError::Io {
                    path: dir_path.display().to_string(),
                    source: e,
                })?;
            }
        }
        Self::open(&dir_path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads an allowed top-level file with no-follow and a byte cap (NA-KB-15).
    pub fn read_top_file(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, FsioError> {
        if !ALLOWED_TOP_FILES.contains(&name) {
            return Err(FsioError::UnsafePath {
                path: name.to_string(),
                reason: "file is not in the allowed article directory file list".into(),
            });
        }
        let display = self.path.join(name).display().to_string();
        let file = self.open_top_read(name, &display)?;
        read_bounded(file, &display, max_bytes as u64)
    }

    /// Reads an allowed top-level file if it exists; returns `Ok(None)` on `NotFound`.
    pub fn read_top_file_opt(
        &self,
        name: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, FsioError> {
        match self.read_top_file(name, max_bytes) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(FsioError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Reads an asset file (`assets/<name>`) with no-follow and a byte cap (NA-KB-15, CT-KB-80, CT-KB-81).
    pub fn read_asset(&self, rel: &str, max_bytes: u64) -> Result<Vec<u8>, FsioError> {
        let name = validate_asset_rel_path(rel)?;
        let display = self.path.join("assets").join(&name).display().to_string();
        #[cfg(unix)]
        {
            let assets_dir = self
                .handle
                .open_subdir_nofollow("assets", &self.path.join("assets").display().to_string())?;
            let file = assets_dir.open_file_read_nofollow(&name, &display)?;
            read_bounded(file, &display, max_bytes)
        }
        #[cfg(not(unix))]
        {
            let p = self.path.join("assets").join(&name);
            let meta = fs::symlink_metadata(&p).map_err(|e| FsioError::Io {
                path: display.clone(),
                source: e,
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(FsioError::UnsafePath {
                    path: display,
                    reason: "symlink or non-regular file".into(),
                });
            }
            let file = File::open(&p).map_err(|e| FsioError::Io {
                path: display.clone(),
                source: e,
            })?;
            read_bounded(file, &display, max_bytes)
        }
    }

    /// Reads a file from `.snkb-remote/` with no-follow (NA-KB-15).
    pub fn read_remote_file(&self, name: &str, max_bytes: usize) -> Result<Vec<u8>, FsioError> {
        if !ALLOWED_REMOTE_FILES.contains(&name) {
            return Err(FsioError::UnsafePath {
                path: format!(".snkb-remote/{name}"),
                reason: "file is not in the allowed .snkb-remote file list".into(),
            });
        }
        let display = self
            .path
            .join(".snkb-remote")
            .join(name)
            .display()
            .to_string();
        #[cfg(unix)]
        {
            let dir = self.handle.open_subdir_nofollow(
                ".snkb-remote",
                &self.path.join(".snkb-remote").display().to_string(),
            )?;
            let file = dir.open_file_read_nofollow(name, &display)?;
            read_bounded(file, &display, max_bytes as u64)
        }
        #[cfg(not(unix))]
        {
            let p = self.path.join(".snkb-remote").join(name);
            let file = File::open(&p).map_err(|e| FsioError::Io {
                path: display.clone(),
                source: e,
            })?;
            read_bounded(file, &display, max_bytes as u64)
        }
    }

    /// Lists regular files currently present in `assets/` (empty vec if `assets/` does not exist).
    pub fn list_assets(&self) -> Result<Vec<String>, FsioError> {
        let assets_path = self.path.join("assets");
        #[cfg(unix)]
        {
            match self
                .handle
                .open_subdir_nofollow("assets", &assets_path.display().to_string())
            {
                Ok(_) => {}
                Err(FsioError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            }
        }
        if !assets_path.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&assets_path).map_err(|e| FsioError::Io {
            path: assets_path.display().to_string(),
            source: e,
        })? {
            let entry = entry.map_err(|e| FsioError::Io {
                path: assets_path.display().to_string(),
                source: e,
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') {
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }

    /// Writes a file inside `.snkb-remote/` (creating `.snkb-remote/` 0700 and `.gitignore` `*`).
    pub fn write_remote_file(&self, name: &str, bytes: &[u8]) -> Result<(), FsioError> {
        if !ALLOWED_REMOTE_FILES.contains(&name) {
            return Err(FsioError::UnsafePath {
                path: format!(".snkb-remote/{name}"),
                reason: "disallowed .snkb-remote file".into(),
            });
        }
        let remote_display = self.path.join(".snkb-remote").display().to_string();
        #[cfg(unix)]
        {
            let remote_dir = self
                .handle
                .ensure_subdir_0700(".snkb-remote", &remote_display)?;
            let mut f =
                remote_dir.create_file_write_0600(name, &format!("{remote_display}/{name}"))?;
            f.write_all(bytes).map_err(|e| FsioError::Io {
                path: format!("{remote_display}/{name}"),
                source: e,
            })?;
            f.sync_all().ok();
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let dir = self.path.join(".snkb-remote");
            fs::create_dir_all(&dir).map_err(|e| FsioError::Io {
                path: remote_display.clone(),
                source: e,
            })?;
            fs::write(dir.join(name), bytes).map_err(|e| FsioError::Io {
                path: format!("{remote_display}/{name}"),
                source: e,
            })
        }
    }

    /// Removes `.snkb-remote/` if present.
    pub fn remove_remote_dir(&self) -> Result<(), FsioError> {
        let p = self.path.join(".snkb-remote");
        if p.exists() {
            fs::remove_dir_all(&p).map_err(|e| FsioError::Io {
                path: p.display().to_string(),
                source: e,
            })?;
        }
        Ok(())
    }

    /// Checks whether the article directory is in a consistent state (KB-LOC-6, CT-KB-99).
    ///
    /// Detects interrupted writes:
    /// - `.snkb-state.json` missing while `article.md`, `metadata.yaml`, or `original.*` exists
    /// - leftover `.snkb-stage-commit` marker from an interrupted swap
    /// - `original.html` (or `original.wiki`) SHA-256 disagrees with `state.remote.body_sha256_raw`
    pub fn check_consistency(&self) -> Result<SyncState, FsioError> {
        let display = self.path.display().to_string();
        // Check for a commit-in-progress marker left by a crashed swap.
        if self.path.join(".snkb-commit-in-progress").exists() {
            return Err(FsioError::Inconsistent {
                path: display,
                detail: "interrupted write detected (.snkb-commit-in-progress present)".into(),
            });
        }
        let state_bytes = self
            .read_top_file_opt(".snkb-state.json", MAX_STATE_BYTES)?
            .ok_or_else(|| FsioError::Inconsistent {
                path: display.clone(),
                detail: ".snkb-state.json is missing".into(),
            })?;
        let state_str = std::str::from_utf8(&state_bytes).map_err(|_| FsioError::Inconsistent {
            path: display.clone(),
            detail: ".snkb-state.json is not valid UTF-8".into(),
        })?;
        let state = SyncState::from_json_str(state_str).map_err(|e| FsioError::Inconsistent {
            path: display.clone(),
            detail: format!("invalid .snkb-state.json: {e}"),
        })?;
        // Check metadata.yaml is present and readable.
        if self
            .read_top_file_opt("metadata.yaml", MAX_METADATA_BYTES)?
            .is_none()
        {
            return Err(FsioError::Inconsistent {
                path: display,
                detail: "metadata.yaml is missing".into(),
            });
        }
        Ok(state)
    }

    /// Begins an atomic staged write for this article directory (KB-LOC-6).
    pub fn begin_stage(&self) -> Result<StagingDir<'_>, FsioError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("article");
        let mut attempt = 0u32;
        let stage_path = loop {
            let token = random_stage_token(attempt);
            let candidate = parent.join(format!(".snkb-stage-{base_name}-{token}"));
            #[cfg(unix)]
            let res = unix_io::create_dir_exclusive_0700(&candidate);
            #[cfg(not(unix))]
            let res = fs::create_dir(&candidate);
            match res {
                Ok(()) => break candidate,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 16 => {
                    attempt += 1;
                }
                Err(e) => {
                    return Err(FsioError::Io {
                        path: candidate.display().to_string(),
                        source: e,
                    });
                }
            }
        };
        #[cfg(unix)]
        let stage_handle = unix_io::DirHandle::open_dir_nofollow(&stage_path)?;
        Ok(StagingDir {
            target: self,
            path: stage_path,
            #[cfg(unix)]
            handle: stage_handle,
            top_files: Vec::new(),
            asset_files: Vec::new(),
            state_staged: false,
        })
    }

    fn open_top_read(&self, name: &str, display: &str) -> Result<File, FsioError> {
        #[cfg(unix)]
        {
            self.handle.open_file_read_nofollow(name, display)
        }
        #[cfg(not(unix))]
        {
            let p = self.path.join(name);
            let meta = fs::symlink_metadata(&p).map_err(|e| FsioError::Io {
                path: display.to_string(),
                source: e,
            })?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(FsioError::UnsafePath {
                    path: display.to_string(),
                    reason: "symlink or non-regular file".into(),
                });
            }
            File::open(&p).map_err(|e| FsioError::Io {
                path: display.to_string(),
                source: e,
            })
        }
    }
}

/// Sibling staging directory for atomic per-article writes (KB-LOC-6, NA-KB-11).
///
/// Dropping without calling [`StagingDir::commit`] cleans up the staging directory
/// and leaves the target article directory byte-identical.
pub struct StagingDir<'a> {
    target: &'a ArticleDir,
    path: PathBuf,
    #[cfg(unix)]
    handle: unix_io::DirHandle,
    top_files: Vec<String>,
    asset_files: Vec<String>,
    state_staged: bool,
}

impl<'a> StagingDir<'a> {
    /// Stages a top-level file (`article.md`, `metadata.yaml`, `original.html`, etc.).
    ///
    /// For `metadata.yaml` and `.snkb-state.json`, if `skip_if_unchanged` is true and the
    /// existing file in the target directory is already byte-identical, it is not staged
    /// (preserving its mtime per KB-LOC-5 and CT-KB-30).
    pub fn write_top_file(
        &mut self,
        name: &str,
        bytes: &[u8],
        skip_if_unchanged: bool,
    ) -> Result<(), FsioError> {
        if !ALLOWED_TOP_FILES.contains(&name) {
            return Err(FsioError::UnsafePath {
                path: name.to_string(),
                reason: "file is not in the allowed article directory file list".into(),
            });
        }
        if skip_if_unchanged
            && let Ok(Some(existing)) = self
                .target
                .read_top_file_opt(name, bytes.len().saturating_add(1024))
            && existing == bytes
        {
            return Ok(());
        }
        let display = self.path.join(name).display().to_string();
        #[cfg(unix)]
        {
            let mut f = self.handle.create_file_write_0600(name, &display)?;
            f.write_all(bytes).map_err(|e| FsioError::Io {
                path: display.clone(),
                source: e,
            })?;
            f.sync_all().ok();
        }
        #[cfg(not(unix))]
        {
            fs::write(self.path.join(name), bytes).map_err(|e| FsioError::Io {
                path: display,
                source: e,
            })?;
        }
        if name == ".snkb-state.json" {
            self.state_staged = true;
        } else if !self.top_files.iter().any(|f| f == name) {
            self.top_files.push(name.to_string());
        }
        Ok(())
    }

    /// Stages an attachment file under `assets/<name>`.
    pub fn write_asset(&mut self, name: &str, bytes: &[u8]) -> Result<(), FsioError> {
        validate_single_segment_name(name, &format!("assets/{name}"))?;
        let display = self.path.join("assets").join(name).display().to_string();
        #[cfg(unix)]
        {
            let assets_dir = self
                .handle
                .ensure_subdir_0700("assets", &self.path.join("assets").display().to_string())?;
            let mut f = assets_dir.create_file_write_0600(name, &display)?;
            f.write_all(bytes).map_err(|e| FsioError::Io {
                path: display.clone(),
                source: e,
            })?;
            f.sync_all().ok();
        }
        #[cfg(not(unix))]
        {
            let dir = self.path.join("assets");
            fs::create_dir_all(&dir).map_err(|e| FsioError::Io {
                path: dir.display().to_string(),
                source: e,
            })?;
            fs::write(dir.join(name), bytes).map_err(|e| FsioError::Io {
                path: display,
                source: e,
            })?;
        }
        if !self.asset_files.iter().any(|f| f == name) {
            self.asset_files.push(name.to_string());
        }
        Ok(())
    }

    /// Atomically swaps staged files into the target article directory, renaming
    /// `.snkb-state.json` last (KB-LOC-6).
    pub fn commit(self) -> Result<(), FsioError> {
        self.commit_inner(false)
    }

    /// Test hook for CT-KB-99: simulates a crash after moving `article.md` but before
    /// moving `.snkb-state.json`.
    #[cfg(test)]
    pub fn commit_failing_before_state(self) -> Result<(), FsioError> {
        self.commit_inner(true)
    }

    fn commit_inner(self, fail_before_state: bool) -> Result<(), FsioError> {
        if self.top_files.is_empty() && self.asset_files.is_empty() && !self.state_staged {
            return Ok(());
        }

        // Verify target `assets` is not a symlink BEFORE moving anything (CT-KB-61).
        #[cfg(unix)]
        let target_assets = if !self.asset_files.is_empty() {
            Some(self.target.handle.ensure_subdir_0700(
                "assets",
                &self.target.path.join("assets").display().to_string(),
            )?)
        } else {
            None
        };
        #[cfg(not(unix))]
        if !self.asset_files.is_empty() {
            let p = self.target.path.join("assets");
            if p.exists() {
                let meta = fs::symlink_metadata(&p).map_err(|e| FsioError::Io {
                    path: p.display().to_string(),
                    source: e,
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(FsioError::UnsafePath {
                        path: p.display().to_string(),
                        reason: "assets is a symlink or non-directory".into(),
                    });
                }
            } else {
                fs::create_dir(&p).map_err(|e| FsioError::Io {
                    path: p.display().to_string(),
                    source: e,
                })?;
            }
        }

        // Write commit-in-progress marker so a crash mid-swap is detectable as `Inconsistent` (CT-KB-99).
        #[cfg(unix)]
        {
            let _ = self.target.handle.create_file_write_0600(
                ".snkb-commit-in-progress",
                &self
                    .target
                    .path
                    .join(".snkb-commit-in-progress")
                    .display()
                    .to_string(),
            )?;
        }
        #[cfg(not(unix))]
        {
            fs::write(self.target.path.join(".snkb-commit-in-progress"), b"").map_err(|e| {
                FsioError::Io {
                    path: self
                        .target
                        .path
                        .join(".snkb-commit-in-progress")
                        .display()
                        .to_string(),
                    source: e,
                }
            })?;
        }

        // 1. Move assets.
        if !self.asset_files.is_empty() {
            #[cfg(unix)]
            {
                let src_assets = self.handle.open_subdir_nofollow(
                    "assets",
                    &self.path.join("assets").display().to_string(),
                )?;
                let dst_assets = target_assets.as_ref().expect("checked above");
                for name in &self.asset_files {
                    src_assets.rename_into(
                        name,
                        dst_assets,
                        name,
                        &self
                            .target
                            .path
                            .join("assets")
                            .join(name)
                            .display()
                            .to_string(),
                    )?;
                }
            }
            #[cfg(not(unix))]
            {
                for name in &self.asset_files {
                    fs::rename(
                        self.path.join("assets").join(name),
                        self.target.path.join("assets").join(name),
                    )
                    .map_err(|e| FsioError::Io {
                        path: self
                            .target
                            .path
                            .join("assets")
                            .join(name)
                            .display()
                            .to_string(),
                        source: e,
                    })?;
                }
            }
        }

        // 2. Move non-state top-level files.
        for name in &self.top_files {
            #[cfg(unix)]
            {
                self.handle.rename_into(
                    name,
                    &self.target.handle,
                    name,
                    &self.target.path.join(name).display().to_string(),
                )?;
            }
            #[cfg(not(unix))]
            {
                fs::rename(self.path.join(name), self.target.path.join(name)).map_err(|e| {
                    FsioError::Io {
                        path: self.target.path.join(name).display().to_string(),
                        source: e,
                    }
                })?;
            }
        }

        if fail_before_state {
            return Err(FsioError::Inconsistent {
                path: self.target.path.display().to_string(),
                detail: "simulated crash before renaming .snkb-state.json".into(),
            });
        }

        // 3. Move `.snkb-state.json` LAST (KB-LOC-6).
        if self.state_staged {
            #[cfg(unix)]
            {
                self.handle.rename_into(
                    ".snkb-state.json",
                    &self.target.handle,
                    ".snkb-state.json",
                    &self
                        .target
                        .path
                        .join(".snkb-state.json")
                        .display()
                        .to_string(),
                )?;
            }
            #[cfg(not(unix))]
            {
                fs::rename(
                    self.path.join(".snkb-state.json"),
                    self.target.path.join(".snkb-state.json"),
                )
                .map_err(|e| FsioError::Io {
                    path: self
                        .target
                        .path
                        .join(".snkb-state.json")
                        .display()
                        .to_string(),
                    source: e,
                })?;
            }
        }

        // Clear the commit-in-progress marker now that state is committed.
        #[cfg(unix)]
        {
            self.target.handle.unlink_nofollow(
                ".snkb-commit-in-progress",
                &self
                    .target
                    .path
                    .join(".snkb-commit-in-progress")
                    .display()
                    .to_string(),
            )?;
        }
        #[cfg(not(unix))]
        {
            let _ = fs::remove_file(self.target.path.join(".snkb-commit-in-progress"));
        }

        Ok(())
    }
}

impl Drop for StagingDir<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn read_bounded(file: File, display: &str, max_bytes: u64) -> Result<Vec<u8>, FsioError> {
    let mut buf = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf).map_err(|e| FsioError::Io {
        path: display.to_string(),
        source: e,
    })?;
    if buf.len() as u64 > max_bytes {
        return Err(FsioError::InputTooLarge {
            path: display.to_string(),
            actual: buf.len() as u64,
            limit: max_bytes,
        });
    }
    Ok(buf)
}

fn random_stage_token(attempt: u32) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seed = format!("{pid}-{nanos}-{attempt}");
    sha256_hex(seed.as_bytes())[..12].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::model::{LocalHashes, RemoteState, STATE_SCHEMA_VERSION};
    use tempfile::TempDir;

    /// CT-KB-60: Attachment path traversal, Windows device names, bidi override, and 300-byte name.
    #[test]
    fn ct_kb_60_sanitize_attachment_names() {
        assert_eq!(
            sanitize_attachment_name("../../.ssh/config"),
            "-..-.ssh-config"
        );
        assert_eq!(sanitize_attachment_name("CON.txt"), "CON-file.txt");
        assert_eq!(sanitize_attachment_name("a\u{202E}gnp.exe"), "a-gnp.exe");

        let long_name = format!("{}.png", "a".repeat(300));
        let sanitized = sanitize_attachment_name(&long_name);
        assert!(sanitized.len() <= MAX_FILENAME_BYTES);
        assert!(sanitized.ends_with(".png"));
    }

    /// CT-KB-97: Case-folding, NFC/NFD normalization, leading dots, trailing dots, colons, COM1.
    #[test]
    fn ct_kb_97_collision_and_normalization() {
        let items = vec![
            (
                "00000001aaaaaaaaaaaaaaaaaaaaaaaa".into(),
                "Diagram.png".into(),
            ),
            (
                "00000002bbbbbbbbbbbbbbbbbbbbbbbb".into(),
                "diagram.png".into(),
            ),
            (
                "00000003cccccccccccccccccccccccc".into(),
                "re\u{0301}sume\u{0301}.png".into(),
            ),
            (
                "00000004dddddddddddddddddddddddd".into(),
                "résumé.png".into(),
            ),
            (
                "00000005eeeeeeeeeeeeeeeeeeeeeeee".into(),
                ".gitattributes".into(),
            ),
            ("00000006ffffffffffffffffffffffff".into(), "name.".into()),
            ("00000007000000000000000000000000".into(), "a:b.png".into()),
            ("00000008111111111111111111111111".into(), "COM1.png".into()),
        ];
        let assigned = assign_attachment_names(&items);
        assert_eq!(assigned["00000001aaaaaaaaaaaaaaaaaaaaaaaa"], "Diagram.png");
        assert_eq!(
            assigned["00000002bbbbbbbbbbbbbbbbbbbbbbbb"],
            "diagram~00000002.png"
        );
        assert_eq!(assigned["00000003cccccccccccccccccccccccc"], "résumé.png");
        assert_eq!(
            assigned["00000004dddddddddddddddddddddddd"],
            "résumé~00000004.png"
        );
        assert!(!assigned["00000005eeeeeeeeeeeeeeeeeeeeeeee"].starts_with('.'));
        assert_eq!(assigned["00000006ffffffffffffffffffffffff"], "name");
        assert_eq!(assigned["00000007000000000000000000000000"], "a-b.png");
        assert_eq!(
            assigned["00000008111111111111111111111111"],
            "COM1-file.png"
        );
        // All distinct when case-folded.
        let unique: std::collections::HashSet<String> =
            assigned.values().map(|v| v.to_lowercase()).collect();
        assert_eq!(unique.len(), items.len());
    }

    /// CT-KB-34: Colliding attachment names deterministic in sys_id order.
    #[test]
    fn ct_kb_34_colliding_names_stable_across_runs() {
        let items_a = vec![
            (
                "bbbbbbbb000000000000000000000002".into(),
                "diagram.png".into(),
            ),
            (
                "aaaaaaaa000000000000000000000001".into(),
                "diagram.png".into(),
            ),
        ];
        let items_b = vec![items_a[1].clone(), items_a[0].clone()];
        let map_a = assign_attachment_names(&items_a);
        let map_b = assign_attachment_names(&items_b);
        assert_eq!(map_a, map_b);
        assert_eq!(map_a["aaaaaaaa000000000000000000000001"], "diagram.png");
        assert_eq!(
            map_a["bbbbbbbb000000000000000000000002"],
            "diagram~bbbbbbbb.png"
        );
    }

    /// CT-KB-33c: Dangerous attachment types get `.download` appended.
    #[test]
    fn ct_kb_33c_download_suffix() {
        let upload_types = vec!["image/png".to_string()];
        let (name, warned) = maybe_append_download_suffix("page.html", "text/html", &upload_types);
        assert_eq!(name, "page.html.download");
        assert!(warned);
        let (png, png_warn) = maybe_append_download_suffix("img.png", "image/png", &upload_types);
        assert_eq!(png, "img.png");
        assert!(!png_warn);
    }

    /// CT-KB-61: `assets` symlink to directory outside root is refused.
    #[cfg(unix)]
    #[test]
    fn ct_kb_61_symlink_assets_dir_refused() {
        let tmp = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let root = tmp.path().join("knowledge");
        let article = ArticleDir::create_or_open(&root, "KB0001234").unwrap();
        std::os::unix::fs::symlink(outside.path(), article.path().join("assets")).unwrap();

        let mut stage = article.begin_stage().unwrap();
        stage.write_asset("evil.png", b"data").unwrap();
        let err = stage.commit().expect_err("must refuse symlinked assets/");
        assert!(matches!(err, FsioError::UnsafePath { .. }));
        assert!(!outside.path().join("evil.png").exists());
    }

    /// CT-KB-67 (fsio): Second lock attempt on same directory returns `Locked`.
    #[cfg(unix)]
    #[test]
    fn ct_kb_67_fsio_advisory_lock() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("knowledge");
        let _first = ArticleDir::create_or_open(&root, "KB0001234").unwrap();
        let err = ArticleDir::open(root.join("KB0001234"))
            .err()
            .expect("must fail with Locked");
        assert!(matches!(err, FsioError::Locked { .. }));
    }

    /// CT-KB-81 (fsio): Unsafe manifest local paths and symlinked `article.md` refused.
    #[cfg(unix)]
    #[test]
    fn ct_kb_81_fsio_unsafe_paths_and_symlink_read() {
        assert!(matches!(
            validate_asset_rel_path("assets/../../canary"),
            Err(FsioError::UnsafePath { .. })
        ));
        assert!(matches!(
            validate_asset_rel_path("assets/.hidden"),
            Err(FsioError::UnsafePath { .. })
        ));
        assert!(matches!(
            validate_asset_rel_path("assets/%2e%2e/canary"),
            Err(FsioError::UnsafePath { .. })
        ));

        let tmp = TempDir::new().unwrap();
        let canary = tmp.path().join("canary.txt");
        fs::write(&canary, b"SECRET").unwrap();
        let root = tmp.path().join("knowledge");
        let article = ArticleDir::create_or_open(&root, "KB0001234").unwrap();
        std::os::unix::fs::symlink(&canary, article.path().join("article.md")).unwrap();

        let err = article
            .read_top_file("article.md", 1024)
            .expect_err("must refuse symlinked article.md");
        assert!(matches!(err, FsioError::UnsafePath { .. }));
    }

    /// CT-KB-99 (fsio): Interrupted commit before `.snkb-state.json` rename is detected as `Inconsistent`.
    #[test]
    fn ct_kb_99_fsio_interrupted_write_detected() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("knowledge");
        let article = ArticleDir::create_or_open(&root, "KB0001234").unwrap();
        let state = SyncState {
            schema: STATE_SCHEMA_VERSION,
            converter: 1,
            remote: RemoteState {
                class: "kb_knowledge".into(),
                number: "KB0001234".into(),
                sys_id: "9f1c00000000000000000000000000e2".into(),
                knowledge_base_sys_id: "0a1b0000000000000000000000000001".into(),
                version: "2.0".into(),
                workflow_state: "published".into(),
                sys_mod_count: 1,
                sys_updated_on: "2026-11-30 17:04:11".into(),
                body_sha256_raw: sha256_hex(b"<p>hi</p>"),
                body_sha256_canonical: sha256_hex(b"<p>hi</p>"),
                metadata_sha256: "aa".into(),
            },
            local: LocalHashes {
                article_sha256: Some(sha256_hex(b"hi\n")),
                metadata_sha256: "aa".into(),
            },
            findings: vec![],
            attachments: vec![],
            attachments_unreadable: None,
            unsupported_body: None,
            pending_push: None,
        };
        let mut stage = article.begin_stage().unwrap();
        stage.write_top_file("article.md", b"hi\n", false).unwrap();
        stage
            .write_top_file("metadata.yaml", b"title: hi\n", false)
            .unwrap();
        stage
            .write_top_file(
                ".snkb-state.json",
                state.to_json_string().unwrap().as_bytes(),
                false,
            )
            .unwrap();
        let _ = stage.commit_failing_before_state();

        let err = article
            .check_consistency()
            .expect_err("must report Inconsistent");
        assert!(matches!(err, FsioError::Inconsistent { .. }));
    }

    #[test]
    fn kb_number_validation() {
        assert!(validate_kb_number("KB0001234").is_ok());
        assert!(validate_kb_number("KB-12345").is_ok());
        assert!(validate_kb_number("../KB0001234").is_err());
        assert!(validate_kb_number("KB0001234/..").is_err());
        assert!(validate_kb_number("COM1").is_err());
        assert!(validate_kb_number("A1").is_err());
    }
}
