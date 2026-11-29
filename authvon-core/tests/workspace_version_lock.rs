//! Pins the one duplicated version string in the workspace manifest.
//!
//! `[workspace.package] version` is what every crate publishes as, and
//! `[workspace.dependencies] authvon-core.version` is the requirement the
//! sibling crates carry into their published manifests. Cargo offers no way to
//! inherit the former into the latter, so the string exists twice by necessity.
//!
//! Left unguarded that is a silent-drift hazard of the worst kind: bump the
//! workspace version, publish, and `authvon` on crates.io now asks for a core
//! version that is no longer the one it was built and tested against. Nothing
//! fails locally, because the path dependency resolves regardless — the
//! `version` field is only consulted when publishing.
//!
//! One side of this comparison is authoritative: `CARGO_PKG_VERSION` is handed
//! to the compiler by cargo itself, after workspace inheritance is resolved.
//! The other is read back out of the manifest text.
//!
//! This test also fails if the dependency line is reformatted (split across
//! lines, reordered keys). That is deliberate — a loud false failure costs a
//! minute, and the alternative it protects against is a published crate
//! pointing at the wrong core.

use std::fs;
use std::path::PathBuf;

/// `[workspace.dependencies] authvon-core = { ..., version = "X" }` → `X`.
fn declared_core_version(manifest: &str) -> Option<String> {
    let line = manifest
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("authvon-core") && l.contains("version"))?;
    let after = line.split("version").nth(1)?;
    let mut parts = after.split('"');
    parts.next()?; // up to the opening quote
    parts.next().map(str::to_owned)
}

#[test]
fn workspace_dependency_version_matches_the_published_package_version() {
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("authvon-core sits directly under the workspace root")
        .join("Cargo.toml");

    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", manifest_path.display()));

    let declared = declared_core_version(&manifest).unwrap_or_else(|| {
        panic!(
            "could not find an `authvon-core = {{ ..., version = \"..\" }}` line in {}. \
             If the dependency was reformatted, update this test to match — do not delete it: \
             it is the only thing stopping the published version requirement from drifting.",
            manifest_path.display()
        )
    });

    assert_eq!(
        declared,
        env!("CARGO_PKG_VERSION"),
        "\n[workspace.dependencies] authvon-core.version is {declared}, but the crates publish \
         as {}. Bump both in {} — a mismatch only shows up after publishing, when `authvon` \
         resolves a core it was never tested against.\n",
        env!("CARGO_PKG_VERSION"),
        manifest_path.display(),
    );
}
