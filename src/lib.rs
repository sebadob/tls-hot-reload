// Copyright 2026 Sebastian Dobe <sebastiandobe@mailbox.org>

#![forbid(unsafe_code)]

use crate::error::Error;
use rustls::crypto::CryptoProvider;
use std::sync::Arc;
use std::time::Duration;

pub use certified_key::CertifiedKeyWatched;
pub use certified_keys::{BundleCert, CertifiedKeysWatched};
#[cfg(feature = "metadata")]
pub use metadata::{CertMetadata, CertifiedKeyMetadata};

mod certified_key;
mod certified_keys;
pub mod error;
#[cfg(feature = "metadata")]
mod metadata;

/// Creates a simple `rustls::ServerConfig` with automatic hot-reloading of TLS certificates
/// whenever the given `key_path` / `cert_path` are updated.
///
/// If you want to create a custom config:
///
/// ```rust,notest
/// let ck = tls_hot_reload::CertifiedKeyWatched::new(key_path, cert_path).await?;
/// rustls::ServerConfig::builder_with_provider(tls_hot_reload::crypto_provider())
///     .with_safe_default_protocol_versions()?
///     .with_no_client_auth()
///     .with_cert_resolver(ck)
/// ```
///
/// # Errors
///
/// If the given paths or key + cert combination are invalid.
pub async fn load_server_config<K, C>(
    key_path: K,
    cert_path: C,
) -> Result<rustls::ServerConfig, Error>
where
    K: Into<String>,
    C: Into<String>,
{
    let ck = CertifiedKeyWatched::new(key_path, cert_path).await?;

    Ok(
        rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(ck),
    )
}

/// The same as `load_server_config`, but will use a polling file watcher as the backend. This will
/// detect changes not instantly, but fix issues on filesystems like NFS, where `inotify` event do
/// not work.
///
/// # Errors
///
/// If the given paths or key + cert combination are invalid.
pub async fn load_server_config_polling<K, C>(
    key_path: K,
    cert_path: C,
    poll_interval: Duration,
) -> Result<rustls::ServerConfig, Error>
where
    K: Into<String>,
    C: Into<String>,
{
    let ck = CertifiedKeyWatched::new_polling(key_path, cert_path, poll_interval).await?;

    Ok(
        rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(ck),
    )
}

/// Returns the crypto provider used by this crate, backed by aws-lc-rs. Use it with
/// `rustls::ServerConfig::builder_with_provider()` when building a custom config. A new provider
/// is constructed on every call.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}
