use crate::certified_key::CertifiedKeyWatched;
use crate::certified_keys::CertifiedKeysWatched;
use crate::error::Error;
use rustls_pki_types::CertificateDer;
use std::sync::Arc;
use x509_parser::parse_x509_certificate;

/// Metadata of a single certificate in the served chain. Timestamps are UTC seconds since the
/// Unix epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertMetadata {
    pub cn: Option<String>,
    pub not_before: i64,
    pub not_after: i64,
}

/// Lean metadata handle for one watched key / certificate pair. Queries read the live
/// certificate store, so results always reflect the latest hot-reload.
#[derive(Debug, Clone)]
pub struct CertifiedKeyMetadata {
    watched: Arc<CertifiedKeyWatched>,
}

impl CertifiedKeyWatched {
    /// Returns a lean metadata handle that reads the live certificate store on every query.
    pub fn metadata(self: &Arc<Self>) -> CertifiedKeyMetadata {
        CertifiedKeyMetadata {
            watched: self.clone(),
        }
    }
}

impl CertifiedKeyMetadata {
    /// Metadata of every certificate in the served chain, leaf first.
    pub fn cert_metadata(&self) -> Result<Vec<CertMetadata>, Error> {
        let guard = self.watched.cert_key.load();
        guard.cert.iter().map(parse_cert_metadata).collect()
    }

    /// The certificate that expires next in the served chain, or `None` when the chain holds
    /// no certificates.
    pub fn next_expiry(&self) -> Result<Option<CertMetadata>, Error> {
        let guard = self.watched.cert_key.load();
        let mut earliest: Option<CertMetadata> = None;
        for cert in &guard.cert {
            let meta = parse_cert_metadata(cert)?;
            let dominated = earliest
                .as_ref()
                .is_some_and(|best| meta.not_after >= best.not_after);
            if !dominated {
                earliest = Some(meta);
            }
        }
        Ok(earliest)
    }
}

impl CertifiedKeysWatched {
    /// Metadata of every certificate in every served chain, as `(sni, certs)` pairs sorted by
    /// SNI, leaf first within each chain.
    pub fn cert_metadata(&self) -> Result<Vec<(String, Vec<CertMetadata>)>, Error> {
        self.keys
            .iter()
            .map(|(sni, watched)| {
                let guard = watched.cert_key.load();
                let certs = guard
                    .cert
                    .iter()
                    .map(parse_cert_metadata)
                    .collect::<Result<Vec<_>, Error>>()?;
                Ok((sni.clone(), certs))
            })
            .collect()
    }

    /// The certificate that expires next across all served chains, paired with its SNI, or
    /// `None` when the bundle is empty. Ties keep the alphabetically first SNI.
    pub fn next_expiry(&self) -> Result<Option<(String, CertMetadata)>, Error> {
        let mut earliest: Option<(String, CertMetadata)> = None;
        for (sni, watched) in &self.keys {
            let guard = watched.cert_key.load();
            for cert in &guard.cert {
                let meta = parse_cert_metadata(cert)?;
                let dominated = earliest
                    .as_ref()
                    .is_some_and(|(_, best)| meta.not_after >= best.not_after);
                if !dominated {
                    earliest = Some((sni.clone(), meta));
                }
            }
        }
        Ok(earliest)
    }
}

fn parse_cert_metadata(cert: &CertificateDer<'_>) -> Result<CertMetadata, Error> {
    let (_, parsed) =
        parse_x509_certificate(cert.as_ref()).map_err(|err| Error::InvalidData(err.to_string()))?;
    let validity = parsed.validity();
    Ok(CertMetadata {
        cn: parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned),
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
    })
}
