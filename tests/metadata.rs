#![cfg(feature = "metadata")]

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::Once;
use std::time::Duration;
use tls_hot_reload::{BundleCert, CertifiedKeyWatched, CertifiedKeysWatched};
use tokio::time::{Instant, sleep};

const KEY: &[u8] = include_bytes!("../test_data/key.pem");
const CERTS: [&[u8]; 2] = [
    include_bytes!("../test_data/certs.pem"),
    include_bytes!("../test_data/reload-a.pem"),
];

static CRYPTO: Once = Once::new();

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_pair(directory: &Path, cert: &[u8]) -> TestResult {
    fs::create_dir_all(directory)?;
    fs::write(directory.join("tls.key"), KEY)?;
    fs::write(directory.join("tls.crt"), cert)?;
    Ok(())
}

async fn reader(directory: &Path) -> Result<Arc<CertifiedKeyWatched>, Box<dyn std::error::Error>> {
    CRYPTO.call_once(tls_hot_reload::install_crypto_provider);
    Ok(CertifiedKeyWatched::new(
        directory.join("tls.key").to_string_lossy().into_owned(),
        directory.join("tls.crt").to_string_lossy().into_owned(),
    )
    .await?)
}

#[tokio::test]
async fn cert_metadata_reports_chain_and_next_expiry() -> TestResult {
    let tmp = tempfile::tempdir()?;
    write_pair(tmp.path(), CERTS[0])?;
    let watched = reader(tmp.path()).await?;

    let metadata = watched.metadata().cert_metadata()?;
    assert_eq!(metadata.len(), 2, "chain should expose both certificates");
    assert_eq!(metadata[0].cn.as_deref(), Some("hot-reload.localhost"));
    assert_eq!(metadata[0].not_after, 2083064897);
    assert_eq!(metadata[1].cn.as_deref(), Some("hot.reload.localhost"));
    assert_eq!(metadata[1].not_after, 1925384813);

    let next = watched
        .metadata()
        .next_expiry()?
        .expect("chain holds certificates");
    assert_eq!(next.cn.as_deref(), Some("hot.reload.localhost"));
    assert_eq!(next.not_before, 1767704813);
    assert_eq!(next.not_after, 1925384813);
    Ok(())
}

#[tokio::test]
async fn next_expiry_follows_hot_reload() -> TestResult {
    let tmp = tempfile::tempdir()?;
    write_pair(tmp.path(), CERTS[0])?;
    let watched = reader(tmp.path()).await?;
    let handle = watched.metadata();
    assert!(
        handle
            .next_expiry()?
            .is_some_and(|m| m.cn.as_deref() == Some("hot.reload.localhost"))
    );

    write_pair(tmp.path(), CERTS[1])?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !handle
        .next_expiry()?
        .is_some_and(|m| m.cn.as_deref() == Some("reload-a.invalid"))
        && Instant::now() < deadline
    {
        sleep(Duration::from_millis(20)).await;
    }

    let next = handle
        .next_expiry()?
        .expect("reloaded chain holds a certificate");
    assert_eq!(next.cn.as_deref(), Some("reload-a.invalid"));
    assert_eq!(next.not_before, 1792164755);
    assert_eq!(next.not_after, 4945764755);
    Ok(())
}

#[tokio::test]
async fn keys_cert_metadata_groups_by_sni() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir_a = tmp.path().join("a");
    let dir_b = tmp.path().join("b");
    write_pair(&dir_a, CERTS[0])?;
    write_pair(&dir_b, CERTS[1])?;
    tls_hot_reload::install_crypto_provider();
    let bundle = CertifiedKeysWatched::new(vec![
        BundleCert {
            sni: "b.example".into(),
            cert_path: dir_b.join("tls.crt").to_string_lossy().into_owned(),
            key_path: dir_b.join("tls.key").to_string_lossy().into_owned(),
        },
        BundleCert {
            sni: "a.example".into(),
            cert_path: dir_a.join("tls.crt").to_string_lossy().into_owned(),
            key_path: dir_a.join("tls.key").to_string_lossy().into_owned(),
        },
    ])
    .await?;

    let metadata = bundle.cert_metadata()?;
    assert_eq!(metadata.len(), 2, "one entry per SNI");
    assert_eq!(metadata[0].0, "a.example", "entries are sorted by SNI");
    assert_eq!(metadata[0].1[0].cn.as_deref(), Some("hot-reload.localhost"));
    assert_eq!(metadata[1].0, "b.example");
    assert_eq!(metadata[1].1.len(), 1);
    assert_eq!(metadata[1].1[0].cn.as_deref(), Some("reload-a.invalid"));

    let next = bundle.next_expiry()?;
    assert_eq!(
        next.map(|(sni, cert)| (sni, cert.not_after)),
        Some(("a.example".to_owned(), 1925384813)),
        "the soonest expiry across all SNIs wins"
    );
    let empty = CertifiedKeysWatched::new(vec![]).await?;
    assert_eq!(empty.next_expiry()?, None);
    Ok(())
}
