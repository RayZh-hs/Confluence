//! Pure zero-privilege [`ScopeKeypair`] generation and `0600` secret-file persistence.
//!
//! Never prints or logs [`confluence_core::SecretHex`] when writing a secret file; refuses to
//! clobber existing files unless `force` is explicitly enabled.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use confluence_core::{PublicKey, ScopeKeypair, ScopeKid};

use crate::error::HostError;

/// Result of generating or inspecting a Confluence Trust Scope keypair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedKeypair {
    /// 32-byte X25519 public key.
    pub public_key: PublicKey,
    /// Unlinkable 8-byte `ScopeKid`.
    pub scope_kid: ScopeKid,
}

impl GeneratedKeypair {
    /// Formats the 64-character lowercase hexadecimal public key.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        encode_hex(self.public_key.as_bytes())
    }

    /// Formats the 16-character lowercase hexadecimal `ScopeKid`.
    #[must_use]
    pub fn scope_kid_hex(&self) -> String {
        encode_hex(self.scope_kid.as_bytes())
    }
}

/// Generates a fresh [`ScopeKeypair`], optionally writing its `SecretHex` to `out_path` with
/// owner-only (`0600` on Unix) permissions.
///
/// Refuses to overwrite an existing file at `out_path` unless `force` is `true`.
pub fn generate_scope_keypair_file(
    out_path: Option<&Path>,
    force: bool,
) -> Result<(ScopeKeypair, GeneratedKeypair), HostError> {
    let keypair = ScopeKeypair::generate();
    let summary = GeneratedKeypair {
        public_key: keypair.public_key(),
        scope_kid: keypair.scope_kid(),
    };

    if let Some(path) = out_path {
        write_secret_hex_file(path, keypair.to_secret_hex().as_str(), force)?;
    }

    Ok((keypair, summary))
}

/// Reads an existing secret hex keyfile and returns its derived public metadata (`PublicKey` and
/// `ScopeKid`) without returning or printing the secret material.
pub fn inspect_scope_keypair_file(path: &Path) -> Result<GeneratedKeypair, HostError> {
    let raw = fs::read_to_string(path).map_err(|source| HostError::Io {
        context: "reading secret key file",
        path: Some(path.to_path_buf()),
        source,
    })?;
    let trimmed = raw.trim();
    let kp = ScopeKeypair::from_secret_hex(trimmed)?;
    Ok(GeneratedKeypair {
        public_key: kp.public_key(),
        scope_kid: kp.scope_kid(),
    })
}

fn write_secret_hex_file(path: &Path, secret_hex: &str, force: bool) -> Result<(), HostError> {
    if path.as_os_str().is_empty() {
        return Err(HostError::Validation(
            "output key path must not be empty".into(),
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| HostError::Io {
            context: "creating keyfile parent directory",
            path: Some(parent.to_path_buf()),
            source,
        })?;
    }

    if !force && path.exists() {
        return Err(HostError::FileExists(path.to_path_buf()));
    }

    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = match opts.open(path) {
        Ok(file) => file,
        Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists && !force => {
            return Err(HostError::FileExists(path.to_path_buf()));
        }
        Err(source) => {
            return Err(HostError::Io {
                context: "opening secret key file",
                path: Some(path.to_path_buf()),
                source,
            });
        }
    };

    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        HostError::Io {
            context: "setting 0600 permissions on secret key file",
            path: Some(path.to_path_buf()),
            source,
        }
    })?;

    writeln!(file, "{secret_hex}").map_err(|source| HostError::Io {
        context: "writing secret key file",
        path: Some(path.to_path_buf()),
        source,
    })?;
    file.sync_all().map_err(|source| HostError::Io {
        context: "flushing secret key file",
        path: Some(path.to_path_buf()),
        source,
    })?;

    Ok(())
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Decodes a fixed-length lowercase or uppercase hex string into a `[u8; N]` array.
pub fn decode_hex_array<const N: usize>(input: &str) -> Result<[u8; N], HostError> {
    let trimmed = input.trim();
    if trimmed.len() != N * 2 {
        return Err(HostError::Validation(format!(
            "expected {} hex characters, got {}",
            N * 2,
            trimmed.len()
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, HostError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(HostError::Validation("invalid hexadecimal digit".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "confluence-keygen-{tag}-{}-{nanos}.key",
            std::process::id()
        ))
    }

    #[test]
    fn keygen_creates_0600_refuses_clobber_and_supports_force() {
        let path = temp_path("clobber");
        let _ = fs::remove_file(&path);

        let (kp1, sum1) = generate_scope_keypair_file(Some(&path), false).unwrap();
        assert_eq!(sum1.public_key_hex().len(), 64);
        assert_eq!(sum1.scope_kid_hex().len(), 16);

        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let inspected = inspect_scope_keypair_file(&path).unwrap();
        assert_eq!(inspected.public_key, kp1.public_key());
        assert_eq!(inspected.scope_kid, kp1.scope_kid());

        let err = generate_scope_keypair_file(Some(&path), false).unwrap_err();
        assert!(matches!(err, HostError::FileExists(_)));

        let (kp2, sum2) = generate_scope_keypair_file(Some(&path), true).unwrap();
        assert_ne!(kp1.public_key(), kp2.public_key());
        let inspected2 = inspect_scope_keypair_file(&path).unwrap();
        assert_eq!(inspected2, sum2);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn keygen_without_out_path_prints_no_file_and_valid_lengths() {
        let (_kp, summary) = generate_scope_keypair_file(None, false).unwrap();
        assert_eq!(summary.public_key_hex().len(), 64);
        assert_eq!(summary.scope_kid_hex().len(), 16);
    }
}
