//! Integration tests for storage adapters
//! (`authvon::storage`) that need real filesystem / environment interaction
//! rather than in-memory fakes.
//!
//! Unit tests for `MemoryAdapter`/`EncryptedAdapter`/`resolve_storage` (pure,
//! no filesystem) live inline in `authvon/src/storage.rs`.

use authvon::{create_auto_storage, FileAdapter, StorageAdapter};

#[tokio::test]
async fn file_adapter_round_trips_and_sets_owner_only_permissions() {
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    let adapter = FileAdapter::new(Some(dir.path().to_path_buf()));

    assert_eq!(adapter.get("activation").await.unwrap(), None);

    adapter
        .set("activation", "{\"token\":\"abc\"}")
        .await
        .unwrap();
    assert_eq!(
        adapter.get("activation").await.unwrap(),
        Some("{\"token\":\"abc\"}".to_string())
    );

    // The file lands directly under the given root dir, sanitized + `.json`.
    let path = dir.path().join("activation.json");
    assert!(path.exists(), "expected {path:?} to exist after set()");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected owner-only (0600) permissions");
    }

    adapter
        .set("activation", "{\"token\":\"xyz\"}")
        .await
        .unwrap();
    assert_eq!(
        adapter.get("activation").await.unwrap(),
        Some("{\"token\":\"xyz\"}".to_string())
    );

    adapter.delete("activation").await.unwrap();
    assert_eq!(adapter.get("activation").await.unwrap(), None);
    assert!(!path.exists());

    // Deleting an already-absent key is not an error.
    adapter.delete("activation").await.unwrap();
}

/// Sanitizes an unsafe key the same way the TypeScript SDK's file-adapter module
/// does (`key.replace(/[^a-zA-Z0-9._-]/g, "_")`), so a caller can't escape
/// the storage root dir via a key like `"../../etc/passwd"`.
#[tokio::test]
async fn file_adapter_sanitizes_path_traversal_in_keys() {
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    let adapter = FileAdapter::new(Some(dir.path().to_path_buf()));

    adapter
        .set("../../etc/passwd", "not-actually-passwd")
        .await
        .unwrap();

    // The sanitized filename lands inside the root dir, not outside it.
    // `.` is in the allowed charset (needed for legitimate keys), so only
    // the `/` separators become `_` — the result is a single path
    // component with no separators, so it can't escape `dir`.
    let sanitized_path = dir.path().join(".._.._etc_passwd.json");
    assert!(sanitized_path.exists());
    assert_eq!(
        adapter.get("../../etc/passwd").await.unwrap(),
        Some("not-actually-passwd".to_string())
    );
}

/// Exercises the `~/.authvon` default (root_dir = None) and
/// `create_auto_storage`'s file-backed branch. Both resolve the home
/// directory via `$HOME` on Unix (through the `dirs` crate) — this test is
/// the only one in the crate that mutates `$HOME`, so there's no race with
/// any other test reading it concurrently.
#[tokio::test]
async fn file_adapter_and_auto_storage_default_to_home_authvon_dir() {
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    let original_home = std::env::var_os("HOME");

    // SAFETY: `set_var`/`remove_var` are only unsafe because mutating the
    // environment races with concurrent reads from other threads; this is
    // the only test in this crate that touches `$HOME`, and it restores the
    // original value before returning, so no other test observes the
    // mutated value.
    unsafe {
        std::env::set_var("HOME", dir.path());
    }

    let adapter = FileAdapter::new(None);
    adapter.set("license_id", "lic_abc123").await.unwrap();
    let expected_path = dir.path().join(".authvon").join("license_id.json");
    assert!(
        expected_path.exists(),
        "expected FileAdapter::new(None) to resolve to $HOME/.authvon, got {expected_path:?}"
    );

    let auto = create_auto_storage();
    auto.set("lease", "lease-token").await.unwrap();
    let auto_path = dir.path().join(".authvon").join("lease.json");
    assert!(
        auto_path.exists(),
        "expected create_auto_storage() to be file-backed under $HOME when a home dir exists"
    );

    unsafe {
        match original_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
    }
}
