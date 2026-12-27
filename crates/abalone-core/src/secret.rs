//! Secret material held in memory.
//!
//! Every secret Abalone reads (keys, client secrets, passwords) lives in one of these
//! wrappers: the memory is wiped on drop and `Debug` never prints the content, so a
//! secret cannot reach a log line through `{:?}` (audit-events.md §4).

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

/// Placeholder printed instead of secret content.
pub const REDACTED: &str = "[redacted]";

/// Secret bytes of any length, wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes ownership of `bytes`; the caller's buffer is moved, not copied.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The secret content. Callers must not copy it into unwrapped buffers.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes (not secret).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// A secret UTF-8 string (client secret, Redis password), wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Takes ownership of `value`.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The secret content.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Exactly 32 secret bytes: the `[secrets]` keys (configuration.md §2.6) and HKDF subkeys.
#[derive(Clone, PartialEq, Eq)]
pub struct Key32(Box<[u8; 32]>);

impl Key32 {
    /// Wraps 32 bytes. The argument is wiped after copying.
    #[must_use]
    pub fn new(mut bytes: [u8; 32]) -> Self {
        let key = Self(Box::new(bytes));
        bytes.zeroize();
        key
    }

    /// Copies from a slice of exactly 32 bytes.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let array: [u8; 32] = bytes.try_into().ok()?;
        Some(Self::new(array))
    }

    /// The key bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Enforce purpose separation on decoded material, including during rotation.
/// The two encryption slots serve the same purpose and may overlap.
pub fn check_key_roles(
    current: Option<&Key32>,
    previous: Option<&Key32>,
    sid: Option<&Key32>,
    log: Option<&Key32>,
) -> Result<(), String> {
    let encryption = "session_encryption_key_file";
    let old = "session_encryption_key_previous_file";
    let session_id = "sid_key_file";
    let log_hash = "log_hash_key_file";
    for (a, b, left, right) in [
        (current, sid, encryption, session_id),
        (current, log, encryption, log_hash),
        (previous, sid, old, session_id),
        (previous, log, old, log_hash),
        (sid, log, session_id, log_hash),
    ] {
        if let (Some(a), Some(b)) = (a, b)
            && a.expose() == b.expose()
        {
            return Err(format!(
                "secrets.{left} and secrets.{right} must use different key material"
            ));
        }
    }
    Ok(())
}

/// Why a secret file was refused (configuration.md §1, §2.6, validation rule 13). The
/// message names the problem, never the content.
#[derive(Debug, thiserror::Error)]
pub enum SecretFileError {
    #[error("path is not absolute")]
    NotAbsolute,
    #[error("cannot read: {0}")]
    Unreadable(std::io::ErrorKind),
    #[error("not a regular file")]
    NotAFile,
    #[error(
        "mode {0:o}: world-readable, group-writable or world-writable (use defaultMode 0400 or 0440)"
    )]
    Permissions(u32),
    #[error(
        "mode {0:o}: group-writable or world-writable (use a read-only mount, mode 0444 or 0644)"
    )]
    Writable(u32),
    #[error("empty")]
    Empty,
    #[error("larger than {0} bytes")]
    TooLarge(u64),
    #[error("must hold exactly 32 bytes, raw or standard padded base64")]
    WrongLength,
}

/// Largest secret file read (keys, PEM chains of a client key): a bound, not a format.
pub const MAX_SECRET_FILE_BYTES: u64 = 1024 * 1024;

/// Permission bits a secret file must not have: world-readable (0o004), group-writable
/// (0o020) and world-writable (0o002). A writable key file lets a local principal replace
/// the secret before the next restart (wave C review CX-JWT-01).
pub const REFUSED_SECRET_MODE_BITS: u32 = 0o026;

/// Permission bits a trusted file (configuration, CA and certificate files, the page
/// stylesheet) must not have: group- and world-writable. They are not secret, but whoever
/// can replace one before the next restart changes policy or whom Abalone trusts.
pub const REFUSED_TRUSTED_MODE_BITS: u32 = 0o022;

/// Reads a secret file: absolute path, a regular file (symlinks followed, as Kubernetes
/// Secret volumes use them), not world-readable, not group- or world-writable, not empty,
/// at most [`MAX_SECRET_FILE_BYTES`], read into zeroizing memory.
pub fn read_secret_file(path: &std::path::Path) -> Result<SecretBytes, SecretFileError> {
    use std::io::Read;

    if !path.is_absolute() {
        return Err(SecretFileError::NotAbsolute);
    }
    // Refuse anything but a regular file before opening it, so a FIFO or a device named by
    // mistake is never opened at all (opening some devices has side effects) (wave C
    // review CX-FX-01). The path can change after this check: `open_checked` opens
    // without blocking and checks the descriptor it got.
    let pre = std::fs::metadata(path).map_err(|e| SecretFileError::Unreadable(e.kind()))?;
    if !pre.is_file() {
        return Err(SecretFileError::NotAFile);
    }
    let (mut file, meta) = open_checked(path, REFUSED_SECRET_MODE_BITS)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(
        usize::try_from(meta.len()).unwrap_or_default(),
    ));
    (&mut file)
        .take(MAX_SECRET_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SecretFileError::Unreadable(e.kind()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_SECRET_FILE_BYTES {
        return Err(SecretFileError::TooLarge(MAX_SECRET_FILE_BYTES));
    }
    if buf.is_empty() {
        return Err(SecretFileError::Empty);
    }
    Ok(SecretBytes(buf))
}

/// Reads a trusted, non-secret file (configuration, CA or certificate PEM, stylesheet):
/// absolute path, a regular file (symlinks followed), not group- or world-writable, not
/// empty, at most [`MAX_SECRET_FILE_BYTES`]. World-readable is fine.
pub fn read_trusted_file(path: &std::path::Path) -> Result<Vec<u8>, SecretFileError> {
    use std::io::Read;

    if !path.is_absolute() {
        return Err(SecretFileError::NotAbsolute);
    }
    let pre = std::fs::metadata(path).map_err(|e| SecretFileError::Unreadable(e.kind()))?;
    if !pre.is_file() {
        return Err(SecretFileError::NotAFile);
    }
    let (file, _) = open_checked(path, REFUSED_TRUSTED_MODE_BITS)?;
    let mut buf = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SecretFileError::Unreadable(e.kind()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_SECRET_FILE_BYTES {
        return Err(SecretFileError::TooLarge(MAX_SECRET_FILE_BYTES));
    }
    if buf.is_empty() {
        return Err(SecretFileError::Empty);
    }
    Ok(buf)
}

/// Opens `path` for reading, following symlinks, and checks the opened descriptor: a
/// regular file, without the `refused` mode bits, at most
/// [`MAX_SECRET_FILE_BYTES`]. The open never blocks: with `O_NONBLOCK`, opening a FIFO
/// without a writer returns at once, so a symlink or file replaced by a FIFO after
/// [`read_secret_file`]'s first check is refused here instead of hanging startup and
/// `abalone keys status` (wave C review CX-F2-02). Reads of a regular file ignore
/// `O_NONBLOCK`. `O_NOCTTY` keeps a terminal device from becoming the controlling
/// terminal.
fn open_checked(
    path: &std::path::Path,
    refused: u32,
) -> Result<(std::fs::File, std::fs::Metadata), SecretFileError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| SecretFileError::Unreadable(e.kind()))?;
    let meta = file
        .metadata()
        .map_err(|e| SecretFileError::Unreadable(e.kind()))?;
    if !meta.is_file() {
        return Err(SecretFileError::NotAFile);
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & refused != 0 {
        return Err(if refused == REFUSED_SECRET_MODE_BITS {
            SecretFileError::Permissions(mode)
        } else {
            SecretFileError::Writable(mode)
        });
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretFileError::TooLarge(MAX_SECRET_FILE_BYTES));
    }
    Ok((file, meta))
}

/// Reads a `[secrets]` key file: exactly 32 raw bytes, or their standard padded base64
/// (44 characters). Anything else is refused (configuration.md §2.6).
pub fn read_key32(path: &std::path::Path) -> Result<Key32, SecretFileError> {
    use base64::Engine as _;

    let content = read_secret_file(path)?;
    let bytes = content.expose();
    if let Some(key) = Key32::from_slice(bytes) {
        return Ok(key);
    }
    if bytes.len() != 44 {
        return Err(SecretFileError::WrongLength);
    }
    let mut out = Zeroizing::new([0u8; 33]);
    let n = base64::engine::general_purpose::STANDARD
        .decode_slice(bytes, &mut out[..])
        .map_err(|_| SecretFileError::WrongLength)?;
    out.get(..n)
        .and_then(Key32::from_slice)
        .ok_or(SecretFileError::WrongLength)
}

/// Containers reuse process IDs. Never overwrite an earlier run's read-only fixtures.
#[cfg(test)]
pub(crate) fn fixture_dir(label: &str) -> std::path::PathBuf {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-files");
    std::fs::create_dir_all(&base).unwrap();
    for index in 0..1024 {
        let dir = base.join(format!("{label}-{}-{index}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => panic!("could not create test directory: {e}"),
        }
    }
    panic!("no unused test directory for {label}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, content: &[u8], mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        static DIR: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        let dir = DIR.get_or_init(|| fixture_dir("core-secret"));
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn key_files() {
        let raw = temp_file("raw", &[7u8; 32], 0o400);
        assert_eq!(read_key32(&raw).unwrap().expose(), &[7u8; 32]);
        let b64 = temp_file(
            "b64",
            b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            0o440,
        );
        assert_eq!(read_key32(&b64).unwrap().expose(), &[7u8; 32]);
        for (name, content) in [
            ("short", &[1u8; 31][..]),
            ("long", &[1u8; 33][..]),
            ("b64-nl", b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n"),
            ("b64-nopad", b"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"),
            ("b64-url", b"_wcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="),
        ] {
            let p = temp_file(name, content, 0o400);
            assert!(
                matches!(read_key32(&p), Err(SecretFileError::WrongLength)),
                "{name}"
            );
        }
    }

    #[test]
    fn trusted_files() {
        for mode in [0o444, 0o644, 0o640, 0o400] {
            let p = temp_file(&format!("trusted-{mode:o}"), b"pem", mode);
            assert_eq!(read_trusted_file(&p).unwrap(), b"pem", "{mode:o}");
        }
        for mode in [0o664, 0o666, 0o646, 0o622] {
            let p = temp_file(&format!("trusted-w-{mode:o}"), b"pem", mode);
            assert!(
                matches!(read_trusted_file(&p), Err(SecretFileError::Writable(m)) if m == mode),
                "{mode:o}"
            );
        }
        let empty = temp_file("trusted-empty", b"", 0o644);
        assert!(matches!(
            read_trusted_file(&empty),
            Err(SecretFileError::Empty)
        ));
        assert!(matches!(
            read_trusted_file(std::path::Path::new("relative.pem")),
            Err(SecretFileError::NotAbsolute)
        ));
        let dir = empty.parent().unwrap();
        assert!(matches!(
            read_trusted_file(dir),
            Err(SecretFileError::NotAFile)
        ));
    }

    #[test]
    fn file_checks() {
        let world = temp_file("world", &[1u8; 32], 0o644);
        assert!(matches!(
            read_key32(&world),
            Err(SecretFileError::Permissions(0o644))
        ));
        let group_w = temp_file("groupw", &[1u8; 32], 0o460);
        assert!(matches!(
            read_secret_file(&group_w),
            Err(SecretFileError::Permissions(_))
        ));
        // CX-JWT-01: world-writable without world-readable, and with every other bit clear.
        for (name, mode) in [("worldw", 0o402), ("worldw-only-owner", 0o602)] {
            let p = temp_file(name, &[1u8; 32], mode);
            assert!(
                matches!(read_secret_file(&p), Err(SecretFileError::Permissions(m)) if m == mode),
                "{mode:o}"
            );
        }
        // Accepted modes: owner-only, and group-readable for an `fsGroup`.
        for (name, mode) in [
            ("o400", 0o400),
            ("o600", 0o600),
            ("o440", 0o440),
            ("o640", 0o640),
        ] {
            let p = temp_file(name, &[1u8; 32], mode);
            assert!(read_secret_file(&p).is_ok(), "{mode:o}");
        }
        let empty = temp_file("empty", b"", 0o400);
        assert!(matches!(
            read_secret_file(&empty),
            Err(SecretFileError::Empty)
        ));
        assert!(matches!(
            read_secret_file(std::path::Path::new("relative")),
            Err(SecretFileError::NotAbsolute)
        ));
        assert!(matches!(
            read_secret_file(std::path::Path::new("/nonexistent/abalone")),
            Err(SecretFileError::Unreadable(_))
        ));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(read_secret_file(dir).is_err());
        let err = read_key32(&world).unwrap_err().to_string();
        assert!(!err.contains("\u{1}"));
    }

    #[test]
    fn debug_never_prints_content() {
        let bytes = SecretBytes::new(b"canary-bytes".to_vec());
        let string = SecretString::new("canary-string".to_owned());
        let key = Key32::new([0x41; 32]);
        let rendered = format!(
            "{bytes:?} {string:?} {key:?} {:#?}",
            (&bytes, &string, &key)
        );
        assert!(!rendered.contains("canary"));
        assert!(!rendered.contains("AAAA"));
        assert!(!rendered.contains("65"));
        assert!(rendered.contains(REDACTED));
    }

    /// A FIFO without a writer (mode 0400) and a symlink to it, next to a regular file.
    fn fifo_and_link(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let file = temp_file(&format!("{name}-neighbour"), &[1u8; 32], 0o400);
        let fifo = file.with_file_name(name);
        let _ = std::fs::remove_file(&fifo);
        let made = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("400")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let link = file.with_file_name(format!("{name}-link"));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        (fifo, link)
    }

    /// CX-F2-02: the open itself never blocks on a FIFO without a writer, also through a
    /// symlink. A symlink or file swapped to a FIFO between `read_secret_file`'s first
    /// check and its open cannot be timed deterministically in a test; whatever the timing,
    /// that open finds a FIFO at the path, which is exactly what this test gives it by
    /// calling the open without the first check.
    #[test]
    fn opening_a_fifo_does_not_block() {
        let (fifo, link) = fifo_and_link("fifo-open");
        for path in [fifo, link] {
            let (tx, rx) = std::sync::mpsc::channel();
            let p = path.clone();
            std::thread::spawn(move || {
                let _ = tx.send(matches!(
                    open_checked(&p, REFUSED_SECRET_MODE_BITS),
                    Err(SecretFileError::NotAFile)
                ));
            });
            let refused = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("opening {} blocked", path.display()));
            assert!(refused, "{}", path.display());
        }
    }

    /// A FIFO without a writer is refused at once, not opened (opening it would block).
    #[test]
    fn fifo_is_refused_without_blocking() {
        let (fifo, link) = fifo_and_link("fifo");
        let (tx, rx) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(matches!(
                read_secret_file(&path),
                Err(SecretFileError::NotAFile)
            ));
        });
        let refused = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("read_secret_file blocked on a FIFO");
        assert!(refused);
        // Through a symlink, as Kubernetes Secret volumes present files.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(matches!(
                read_secret_file(&link),
                Err(SecretFileError::NotAFile)
            ));
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
        // Trusted (CA, configuration) files get the same refusal.
        let (fifo, _) = fifo_and_link("fifo-trusted");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(matches!(
                read_trusted_file(&fifo),
                Err(SecretFileError::NotAFile)
            ));
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
    }

    #[test]
    fn key32_requires_exact_length() {
        assert!(Key32::from_slice(&[0; 31]).is_none());
        assert!(Key32::from_slice(&[0; 33]).is_none());
        assert!(Key32::from_slice(&[0; 32]).is_some());
    }
}
