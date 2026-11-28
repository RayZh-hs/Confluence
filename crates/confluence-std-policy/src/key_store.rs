//! Safe key management helpers for [`ScopeKeypair`] persistence and zero-secret logging.

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use confluence_core::ScopeKeypair;
use parking_lot::Mutex;
use zeroize::Zeroizing;

use crate::error::PolicyError;

/// Pluggable persistence backend for [`ScopeKeypair`] identity material.
///
/// Implementations MUST never log [`confluence_core::SecretHex`] or raw private key bytes and
/// should enforce owner-only permissions (`0600` on Unix) when persisting keys on disk.
pub trait KeyStore: Send + Sync + 'static {
    /// Loads an existing keypair if present, or generates, persists, and returns a new one.
    fn load_or_generate(&self) -> Result<ScopeKeypair, PolicyError>;

    /// Loads an existing keypair if present, returning `Ok(None)` if no key has been stored yet.
    fn load(&self) -> Result<Option<ScopeKeypair>, PolicyError>;

    /// Persists `keypair` using its zeroizing [`confluence_core::SecretHex`] representation.
    fn save(&self, keypair: &ScopeKeypair) -> Result<(), PolicyError>;
}

/// In-memory [`KeyStore`] storing key material in a zeroizing [`Zeroizing<String>`] buffer.
#[derive(Default)]
pub struct MemoryKeyStore {
    secret_hex: Mutex<Option<Zeroizing<String>>>,
}

impl MemoryKeyStore {
    /// Creates an empty `MemoryKeyStore`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            secret_hex: Mutex::new(None),
        }
    }

    /// Creates a `MemoryKeyStore` pre-populated with `keypair`.
    #[must_use]
    pub fn with_keypair(keypair: &ScopeKeypair) -> Self {
        let hex = keypair.to_secret_hex();
        Self {
            secret_hex: Mutex::new(Some(Zeroizing::new(hex.as_str().to_owned()))),
        }
    }
}

impl KeyStore for MemoryKeyStore {
    fn load_or_generate(&self) -> Result<ScopeKeypair, PolicyError> {
        let mut slot = self.secret_hex.lock();
        if let Some(ref hex) = *slot {
            return ScopeKeypair::from_secret_hex(hex.as_str())
                .map_err(|_| PolicyError::KeyStore("stored secret hex is invalid".into()));
        }
        let kp = ScopeKeypair::generate();
        let hex = kp.to_secret_hex();
        *slot = Some(Zeroizing::new(hex.as_str().to_owned()));
        tracing::debug!(scope_kid = %kp.scope_kid(), "generated new in-memory scope keypair");
        Ok(kp)
    }

    fn load(&self) -> Result<Option<ScopeKeypair>, PolicyError> {
        let slot = self.secret_hex.lock();
        match slot.as_ref() {
            Some(hex) => {
                let kp = ScopeKeypair::from_secret_hex(hex.as_str())
                    .map_err(|_| PolicyError::KeyStore("stored secret hex is invalid".into()))?;
                Ok(Some(kp))
            }
            None => Ok(None),
        }
    }

    fn save(&self, keypair: &ScopeKeypair) -> Result<(), PolicyError> {
        let hex = keypair.to_secret_hex();
        *self.secret_hex.lock() = Some(Zeroizing::new(hex.as_str().to_owned()));
        tracing::debug!(scope_kid = %keypair.scope_kid(), "saved scope keypair in memory");
        Ok(())
    }
}

impl fmt::Debug for MemoryKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKeyStore")
            .field("has_key", &self.secret_hex.lock().is_some())
            .finish()
    }
}

/// Filesystem [`KeyStore`] persisting a [`ScopeKeypair`] as a `0600` hex file on Unix.
///
/// Secrets are read into and written from [`Zeroizing<String>`] buffers and are never emitted into
/// `Debug` output or `tracing` logs.
pub struct FileKeyStore {
    path: PathBuf,
    io_lock: Mutex<()>,
}

impl FileKeyStore {
    /// Creates a `FileKeyStore` targeting `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            io_lock: Mutex::new(()),
        }
    }

    /// Returns the filesystem path managed by this store.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_locked(&self) -> Result<Option<ScopeKeypair>, PolicyError> {
        let mut file = match fs::File::open(&self.path) {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PolicyError::Io(err)),
        };

        let mut buf = Zeroizing::new(String::new());
        // Bound read size to avoid unbounded allocation on malformed files.
        let mut limited = (&mut file).take(256);
        limited.read_to_string(&mut buf)?;
        let kp = ScopeKeypair::from_secret_hex(buf.as_str())
            .map_err(|_| PolicyError::KeyStore("invalid secret hex in keyfile".into()))?;
        Ok(Some(kp))
    }

    fn write_locked(&self, keypair: &ScopeKeypair) -> Result<(), PolicyError> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }

        let hex = keypair.to_secret_hex();
        let mut line = Zeroizing::new(String::with_capacity(hex.len() + 1));
        line.push_str(hex.as_str());
        line.push('\n');

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(&self.path, perms)?;
        }

        tracing::debug!(
            scope_kid = %keypair.scope_kid(),
            path = %self.path.display(),
            "persisted scope keypair"
        );
        Ok(())
    }
}

impl KeyStore for FileKeyStore {
    fn load_or_generate(&self) -> Result<ScopeKeypair, PolicyError> {
        let _guard = self.io_lock.lock();
        if let Some(existing) = self.read_locked()? {
            return Ok(existing);
        }
        let kp = ScopeKeypair::generate();
        self.write_locked(&kp)?;
        Ok(kp)
    }

    fn load(&self) -> Result<Option<ScopeKeypair>, PolicyError> {
        let _guard = self.io_lock.lock();
        self.read_locked()
    }

    fn save(&self, keypair: &ScopeKeypair) -> Result<(), PolicyError> {
        let _guard = self.io_lock.lock();
        self.write_locked(keypair)
    }
}

impl fmt::Debug for FileKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKeyStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_key_store_secret_hex_roundtrip_and_zero_secret_debug() {
        let store = MemoryKeyStore::new();
        assert!(store.load().unwrap().is_none());

        let kp1 = store.load_or_generate().unwrap();
        let kp2 = store.load_or_generate().unwrap();
        assert_eq!(kp1.public_key(), kp2.public_key());
        assert_eq!(kp1.scope_kid(), kp2.scope_kid());
        assert_eq!(kp1.to_secret_hex().as_str(), kp2.to_secret_hex().as_str());

        let dbg = format!("{store:?}");
        assert!(!dbg.contains(kp1.to_secret_hex().as_str()));

        let kp3 = ScopeKeypair::generate();
        store.save(&kp3).unwrap();
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded.public_key(), kp3.public_key());
    }

    #[test]
    fn file_key_store_persists_0600_on_unix_and_roundtrips_secret_hex() {
        let unique = format!(
            "confluence-keystore-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        );
        let dir = std::env::temp_dir().join(unique);
        let path = dir.join("scope.key");

        let store = FileKeyStore::new(&path);
        assert!(store.load().unwrap().is_none());

        let kp1 = store.load_or_generate().unwrap();
        let kp2 = store.load_or_generate().unwrap();
        assert_eq!(kp1.public_key(), kp2.public_key());
        assert_eq!(kp1.to_secret_hex().as_str(), kp2.to_secret_hex().as_str());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let dbg = format!("{store:?}");
        assert!(!dbg.contains(kp1.to_secret_hex().as_str()));

        let _ = fs::remove_dir_all(&dir);
    }
}
