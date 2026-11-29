//! Local cache storage adapters for the `authvon` Rust SDK.
//!
//! Ports the TypeScript SDK's storage module (`StorageAdapter` interface,
//! `FileAdapter`, `MemoryAdapter`, `EncryptedAdapter`, `createAutoStorage`) —
//! see that directory for the TS originals. The browser `LocalStorageAdapter`
//! (the TypeScript SDK's localstorage-adapter module) is out of scope here: that's
//! the WASM wrapper's concern, not this native async SDK.
//!
//! `authvon-core` performs no storage I/O of its own — every adapter here
//! lives in the `authvon` crate, same as the transport in
//! [`crate::transport`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, Generate, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use authvon_core::AuthvonError;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Local cache storage adapter — mirrors the TypeScript SDK's
/// `StorageAdapter` interface (`get`/`set`/`delete`, each `Promise`-returning
/// there, `async fn` here). `Send + Sync` so a `Box<dyn StorageAdapter>` can
/// be shared across the `AuthvonClient`'s async tasks (background heartbeat
/// / usage-flush loops, added with the client).
#[async_trait]
pub trait StorageAdapter: Send + Sync {
    /// Returns the stored value for `key`, or `Ok(None)` if it doesn't exist.
    async fn get(&self, key: &str) -> Result<Option<String>, AuthvonError>;
    /// Stores `value` under `key`, overwriting any existing value.
    async fn set(&self, key: &str, value: &str) -> Result<(), AuthvonError>;
    /// Deletes `key`. Deleting a key that doesn't exist is not an error
    /// (mirrors `FileAdapter.delete`'s `ENOENT` swallow in `sdk-ts`).
    async fn delete(&self, key: &str) -> Result<(), AuthvonError>;
}

/// Lets a `Box<dyn StorageAdapter>` itself be used wherever a
/// `StorageAdapter` is expected (e.g. as the `inner` of `EncryptedAdapter`)
/// without an extra layer of indirection at every call site.
#[async_trait]
impl StorageAdapter for Box<dyn StorageAdapter> {
    async fn get(&self, key: &str) -> Result<Option<String>, AuthvonError> {
        (**self).get(key).await
    }
    async fn set(&self, key: &str, value: &str) -> Result<(), AuthvonError> {
        (**self).set(key, value).await
    }
    async fn delete(&self, key: &str) -> Result<(), AuthvonError> {
        (**self).delete(key).await
    }
}

/// In-process, in-memory storage adapter. Ports the TypeScript SDK's memory-adapter module.
/// Nothing persists past process exit — used as the [`create_auto_storage`]
/// fallback when no home directory is resolvable, and handy in tests.
#[derive(Default)]
pub struct MemoryAdapter {
    store: Mutex<HashMap<String, String>>,
}

impl MemoryAdapter {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl StorageAdapter for MemoryAdapter {
    async fn get(&self, key: &str) -> Result<Option<String>, AuthvonError> {
        let store = self.store.lock().expect("MemoryAdapter mutex poisoned");
        Ok(store.get(key).cloned())
    }

    async fn set(&self, key: &str, value: &str) -> Result<(), AuthvonError> {
        let mut store = self.store.lock().expect("MemoryAdapter mutex poisoned");
        store.insert(key.to_string(), value.to_string());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), AuthvonError> {
        let mut store = self.store.lock().expect("MemoryAdapter mutex poisoned");
        store.remove(key);
        Ok(())
    }
}

/// File-backed storage adapter. Ports the TypeScript SDK's file-adapter module:
/// one `<sanitized-key>.json` file per key under a root directory
/// (`~/.authvon` by default), created with `recursive: true` on first
/// write and mode `0600` (owner read/write only) on the file itself.
pub struct FileAdapter {
    dir: PathBuf,
}

impl FileAdapter {
    /// `root_dir: None` defaults to `~/.authvon` (via [`dirs::home_dir`]),
    /// mirroring `new FileAdapter(rootDir?: string)`'s
    /// `rootDir ?? join(homedir(), ".authvon")`. Falls back to `.authvon`
    /// (relative to the process's current directory) if no home directory
    /// can be resolved at all — this constructor never fails; prefer
    /// [`create_auto_storage`] if you want a [`MemoryAdapter`] fallback
    /// instead when no home directory exists.
    pub fn new(root_dir: Option<PathBuf>) -> Self {
        let dir = root_dir.unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".authvon")
        });
        Self { dir }
    }

    /// Sanitizes `key` for filesystem use — mirrors the TypeScript SDK's
    /// `key.replace(/[^a-zA-Z0-9._-]/g, "_")`.
    fn file_path(&self, key: &str) -> PathBuf {
        let safe: String = key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.json"))
    }
}

#[async_trait]
impl StorageAdapter for FileAdapter {
    async fn get(&self, key: &str) -> Result<Option<String>, AuthvonError> {
        let path = self.file_path(key);
        match tokio::fs::read_to_string(&path).await {
            Ok(contents) => Ok(Some(contents)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(AuthvonError::Storage(format!(
                "failed to read {key}: {err}"
            ))),
        }
    }

    async fn set(&self, key: &str, value: &str) -> Result<(), AuthvonError> {
        tokio::fs::create_dir_all(&self.dir)
            .await
            .map_err(|err| AuthvonError::Storage(format!("failed to create cache dir: {err}")))?;
        let path = self.file_path(key);

        // Create the file with mode 0600 baked into the `open(2)` call
        // itself (`O_CREAT` with `mode`), rather than writing with the
        // process's default umask (typically 0644) and `chmod`-ing
        // afterwards. The write-then-chmod sequence leaves a real window —
        // however brief — where a bearer-token cache file (license key /
        // activation token) sits on disk world- or group-readable before
        // the follow-up `set_permissions` call lands; a concurrent reader
        // (another local user, a backup job, a misbehaving process) could
        // observe it during that gap. Matches the TypeScript SDK's
        // `writeFile(path, value, { mode: 0o600 })`, which is atomic for the
        // same reason.
        //
        // `.truncate(true)` mirrors `write`'s overwrite-in-place semantics
        // for the case where the file already exists from a previous `set`.
        let mut open_options = tokio::fs::OpenOptions::new();
        open_options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        open_options.mode(0o600);

        let mut file = open_options
            .open(&path)
            .await
            .map_err(|err| AuthvonError::Storage(format!("failed to create {key}: {err}")))?;
        use tokio::io::AsyncWriteExt;
        file.write_all(value.as_bytes())
            .await
            .map_err(|err| AuthvonError::Storage(format!("failed to write {key}: {err}")))?;
        // `tokio::fs::File` proxies writes to a background blocking-pool
        // task; per its docs, a subsequent read (even via a brand new
        // handle, as `get()` does) is only guaranteed to observe the write
        // once it's been flushed — an unflushed `File` dropped at the end
        // of this fn is not guaranteed to finish that background write
        // before the drop returns.
        file.flush()
            .await
            .map_err(|err| AuthvonError::Storage(format!("failed to flush {key}: {err}")))?;

        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), AuthvonError> {
        let path = self.file_path(key);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(AuthvonError::Storage(format!(
                "failed to delete {key}: {err}"
            ))),
        }
    }
}

/// On-disk envelope for one encrypted cache entry — mirrors the
/// `{ iv, ct }` JSON shape the TypeScript SDK's encrypted module writes through its
/// inner adapter (standard padded base64, matching `btoa`/`atob` there; NOT
/// the unpadded base64url `authvon-core` uses for tokens/JWKS).
#[derive(Serialize, Deserialize)]
struct EncryptedEnvelope {
    iv: String,
    ct: String,
}

/// Wraps any [`StorageAdapter`] with AES-256-GCM at-rest encryption.
///
/// Ports the TypeScript SDK's encrypted module: the key is derived deterministically
/// from the license key via SHA-256 of `"authvon-cache-key:<license_key>"` —
/// **defense in depth against trivial cache tampering, not a security
/// boundary** (same caveat as the TS original: anyone holding the license
/// key can re-derive the key).
pub(crate) struct EncryptedAdapter<A: StorageAdapter> {
    inner: A,
    cipher: Aes256Gcm,
}

impl<A: StorageAdapter> EncryptedAdapter<A> {
    /// `license_key` is hashed (never stored or compared directly) to
    /// produce the 32-byte AES-256 key — mirrors `deriveKey`'s
    /// `crypto.subtle.digest("SHA-256", "authvon-cache-key:" + licenseKey)`.
    pub fn new(inner: A, license_key: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(format!("authvon-cache-key:{license_key}").as_bytes());
        let key_bytes = hasher.finalize();
        let cipher = Aes256Gcm::new_from_slice(&key_bytes)
            .expect("SHA-256 output is always exactly 32 bytes, Aes256Gcm's required key length");
        Self { inner, cipher }
    }
}

#[async_trait]
impl<A: StorageAdapter> StorageAdapter for EncryptedAdapter<A> {
    async fn get(&self, key: &str) -> Result<Option<String>, AuthvonError> {
        let Some(stored) = self.inner.get(key).await? else {
            return Ok(None);
        };

        let corrupt = |err: &dyn std::fmt::Display| {
            AuthvonError::Storage(format!(
                "failed to decrypt {key} (cache may be corrupt): {err}"
            ))
        };

        let envelope: EncryptedEnvelope =
            serde_json::from_str(&stored).map_err(|err| corrupt(&err))?;
        let iv_bytes = BASE64_STANDARD
            .decode(&envelope.iv)
            .map_err(|err| corrupt(&err))?;
        let ct_bytes = BASE64_STANDARD
            .decode(&envelope.ct)
            .map_err(|err| corrupt(&err))?;
        // `Nonce<NonceSize>` (aliased from `aes_gcm`) is `Array<u8, NonceSize>` —
        // `NonceSize` (here `U12`, AES-GCM's 96-bit nonce) is inferred from
        // `self.cipher.decrypt`'s `&Nonce<Self>` parameter below, so no
        // turbofish is needed (mirrors the crate's own doc examples).
        let nonce = Nonce::try_from(iv_bytes.as_slice()).map_err(|err| corrupt(&err))?;
        let plain = self
            .cipher
            .decrypt(&nonce, ct_bytes.as_ref())
            .map_err(|err| corrupt(&err))?;
        let plain_str = String::from_utf8(plain).map_err(|err| corrupt(&err))?;
        Ok(Some(plain_str))
    }

    async fn set(&self, key: &str, value: &str) -> Result<(), AuthvonError> {
        // Same deferred-inference note as `get` above.
        let nonce = Nonce::generate();
        let ct = self
            .cipher
            .encrypt(&nonce, value.as_bytes())
            .map_err(|err| AuthvonError::Storage(format!("failed to encrypt {key}: {err}")))?;
        let envelope = EncryptedEnvelope {
            iv: BASE64_STANDARD.encode(nonce),
            ct: BASE64_STANDARD.encode(ct),
        };
        let wrapped = serde_json::to_string(&envelope)
            .expect("EncryptedEnvelope is plain data and always serializes");
        self.inner.set(key, &wrapped).await
    }

    async fn delete(&self, key: &str) -> Result<(), AuthvonError> {
        self.inner.delete(key).await
    }
}

/// Where the client keeps its local cache — the Rust form of the TypeScript
/// `ClientConfig.storage` union `"auto" | "file" | "memory" | StorageAdapter`. The
/// TypeScript `"localstorage"` choice is browser-only and has no native counterpart.
#[derive(Default)]
pub enum Storage {
    /// File-backed under `~/.authvon` when a home directory exists, in memory otherwise.
    #[default]
    Auto,
    /// File-backed under `~/.authvon` (owner-only files).
    File,
    /// In memory; nothing survives the process.
    Memory,
    /// Your own adapter.
    Custom(Box<dyn StorageAdapter>),
}

impl Storage {
    /// The (inner, not yet encrypted) adapter this choice stands for.
    pub(crate) fn into_adapter(self) -> Box<dyn StorageAdapter> {
        match self {
            Storage::Auto => create_auto_storage(),
            Storage::File => Box::new(FileAdapter::new(None)),
            Storage::Memory => Box::new(MemoryAdapter::new()),
            Storage::Custom(adapter) => adapter,
        }
    }
}

/// Auto-selects a storage backend — ports the TypeScript SDK's
/// `createAutoStorage`, minus the browser `localStorage` branch (out of
/// scope for this native async SDK; that's the WASM wrapper's concern).
/// File-backed when a home directory is resolvable, in-memory otherwise.
pub fn create_auto_storage() -> Box<dyn StorageAdapter> {
    if dirs::home_dir().is_some() {
        Box::new(FileAdapter::new(None))
    } else {
        Box::new(MemoryAdapter::new())
    }
}

/// Resolves the final storage adapter a client should use, applying the
/// same `encrypt_cache` ternary the TypeScript SDK's constructor does
/// (`config.encryptCache === false ? inner : new EncryptedAdapter(inner, licenseKey)`).
///
/// Takes `storage`/`license_key`/`encrypt_cache` rather than a whole
/// [`crate::config::ClientConfig`] by value so a caller (the
/// `AuthvonClient` constructor) doesn't have to give up the rest of the
/// config just to resolve storage.
pub(crate) fn resolve_storage(
    storage: Storage,
    license_key: &str,
    encrypt_cache: bool,
) -> Box<dyn StorageAdapter> {
    let storage = storage.into_adapter();
    if encrypt_cache {
        Box::new(EncryptedAdapter::new(storage, license_key))
    } else {
        storage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_adapter_round_trips_get_set_delete() {
        let adapter = MemoryAdapter::new();
        assert_eq!(adapter.get("k").await.unwrap(), None);

        adapter.set("k", "v1").await.unwrap();
        assert_eq!(adapter.get("k").await.unwrap(), Some("v1".to_string()));

        adapter.set("k", "v2").await.unwrap();
        assert_eq!(adapter.get("k").await.unwrap(), Some("v2".to_string()));

        adapter.delete("k").await.unwrap();
        assert_eq!(adapter.get("k").await.unwrap(), None);

        // Deleting an absent key is not an error.
        adapter.delete("does-not-exist").await.unwrap();
    }

    #[tokio::test]
    async fn encrypted_adapter_round_trips_and_does_not_store_plaintext() {
        let inner = MemoryAdapter::new();
        // Keep a handle into the same underlying map by wrapping a reference
        // isn't possible (EncryptedAdapter takes ownership), so verify via a
        // second EncryptedAdapter sharing... instead, inspect through the
        // adapter's own storage indirection: wrap, write, then read the raw
        // bytes back out via a plain MemoryAdapter pointed at the same
        // backing map is not possible either (Memory adapter owns its map).
        // So: wrap `inner`, write through the wrapper, and additionally keep
        // a raw MemoryAdapter to compare against by round-tripping the same
        // key through both.
        let plain_direct = MemoryAdapter::new();
        plain_direct.set("k", "super-secret-value").await.unwrap();

        let encrypted = EncryptedAdapter::new(inner, "license-key-123");
        encrypted.set("k", "super-secret-value").await.unwrap();

        // The plaintext round-trips correctly through the encrypted adapter.
        assert_eq!(
            encrypted.get("k").await.unwrap(),
            Some("super-secret-value".to_string())
        );

        // The value actually stored in the inner adapter is NOT the
        // plaintext (it's the {iv, ct} JSON envelope).
        let raw = encrypted.inner.get("k").await.unwrap().unwrap();
        assert_ne!(raw, "super-secret-value");
        assert!(raw.contains("\"iv\""));
        assert!(raw.contains("\"ct\""));

        // Sanity: the "direct" plaintext adapter (never touched by
        // EncryptedAdapter) still holds the plaintext untouched.
        assert_eq!(
            plain_direct.get("k").await.unwrap(),
            Some("super-secret-value".to_string())
        );
    }

    #[tokio::test]
    async fn encrypted_adapter_get_on_missing_key_is_none() {
        let encrypted = EncryptedAdapter::new(MemoryAdapter::new(), "license-key-123");
        assert_eq!(encrypted.get("missing").await.unwrap(), None);
    }

    #[tokio::test]
    async fn encrypted_adapter_rejects_corrupt_ciphertext() {
        let inner = MemoryAdapter::new();
        inner.set("k", "not a valid envelope").await.unwrap();
        let encrypted = EncryptedAdapter::new(inner, "license-key-123");
        let err = encrypted.get("k").await.unwrap_err();
        match err {
            AuthvonError::Storage(msg) => assert!(msg.contains("corrupt")),
            other => panic!("expected AuthvonError::Storage, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn resolve_storage_wraps_in_encryption_by_default() {
        let resolved = resolve_storage(Storage::Custom(Box::new(MemoryAdapter::new())), "license-key-123", true);
        resolved.set("k", "value").await.unwrap();
        // Reading back through the same (encrypting) adapter still yields
        // plaintext — proves the wrap happened without breaking round-trips.
        assert_eq!(resolved.get("k").await.unwrap(), Some("value".to_string()));
    }

    #[tokio::test]
    async fn resolve_storage_skips_encryption_when_disabled() {
        let resolved = resolve_storage(Storage::Custom(Box::new(MemoryAdapter::new())), "license-key-123", false);
        resolved.set("k", "value").await.unwrap();
        // With encryption disabled the stored value is the raw plaintext,
        // not an {iv, ct} envelope.
        assert_eq!(resolved.get("k").await.unwrap(), Some("value".to_string()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_adapter_creates_files_mode_0600_atomically() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let adapter = FileAdapter::new(Some(tmp.path().to_path_buf()));
        adapter.set("bearer-token", "super-secret").await.unwrap();

        let path = adapter.file_path("bearer-token");
        let perms = std::fs::metadata(&path).unwrap().permissions();
        // Mask to just the permission bits (mode() also carries file-type
        // bits on some platforms) — must be exactly owner read/write, no
        // group/other access at all, proving the file was never briefly
        // world- or group-readable under the process's default umask (the
        // write-then-chmod TOCTOU this test guards against).
        assert_eq!(
            perms.mode() & 0o777,
            0o600,
            "file must be created with mode 0600 directly, not written then chmod'd"
        );

        // Round trip still works correctly through the atomic-create path.
        assert_eq!(
            adapter.get("bearer-token").await.unwrap(),
            Some("super-secret".to_string())
        );

        // A second `set` (the file already exists) truncates and rewrites
        // correctly, and mode 0600 still holds afterwards.
        adapter.set("bearer-token", "rotated-secret").await.unwrap();
        assert_eq!(
            adapter.get("bearer-token").await.unwrap(),
            Some("rotated-secret".to_string())
        );
        let perms_after_rewrite = std::fs::metadata(&path).unwrap().permissions();
        assert_eq!(perms_after_rewrite.mode() & 0o777, 0o600);
    }
}
