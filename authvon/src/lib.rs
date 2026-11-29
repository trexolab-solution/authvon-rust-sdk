//! # authvon
//!
//! Official Rust SDK for the Authvon licensing engine: activation and validation
//! (with an offline fallback), transfers, floating seats, metered usage, update checks
//! and signed artifact downloads, plus offline domain-token verification.
//!
//! The SDK is an async client ([`AuthvonClient`], configured by [`ClientConfig`]) over
//! the network-agnostic `authvon-core` crate, which does every signature check. Its
//! public surface is the same as the TypeScript SDK's — operations, inputs and their
//! defaults, result fields and error codes — differing only in language idiom. Transport, storage, scheduling and attestation
//! plumbing are internal.
#![forbid(unsafe_code)]

mod attest;
mod client;
mod config;
mod device;
mod domain;
mod download;
mod heartbeat;
mod storage;
mod transport;
mod usage_queue;

// The public surface — the same operations, inputs and results as the TypeScript SDK
// (checked against `fixtures/sdk_surface.json` by
// `tests/sdk_surface.rs`). Everything else is internal.
pub use attest::JwksKey;
pub use authvon_core::wire::{
    Activation, Artifact, DownloadUrl as DownloadUrlResult, LatestArtifactResult, LeaseResult,
    LicenseSummary, MeterState, Product, TransferResult, UsageReportResult, ValidationCode,
    ValidationResult,
};
pub use authvon_core::{AuthvonError, DomainVerifyResult};
pub use client::{
    AcquireSeatOptions, ActivateInput, AuthvonClient, CheckUpdateOptions, TransferOptions,
    ValidateOptions,
};
pub use config::ClientConfig;
pub use device::{HostFacts, HostProbe};
pub use domain::{report_domain_usage, verify_domain_token, DomainVerifyOptions};
pub use download::{DownloadOptions, DownloadProgress, DownloadResult};
pub use storage::{Storage, StorageAdapter};

// Not public surface: the integration tests under `tests/` build clients on these
// adapters directly. Listed in the manifest's `rustHidden`.
#[doc(hidden)]
pub use storage::{create_auto_storage, FileAdapter, MemoryAdapter};
