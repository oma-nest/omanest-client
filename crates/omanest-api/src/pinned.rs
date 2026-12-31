//! Experimental transport, deliberately disconnected from the preview and its state.
use crate::{Credentials, Error, key};
use omanest_core::Policy;
use reqwest::blocking::{Client, Response};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{io::Read, sync::Arc, time::Duration};

/// Opt-in experimental HTTPS enrollment/policy transport; no state or enforcement.
///
/// The caller must independently authenticate the trust DER, exact leaf-DER SHA256
/// pin and port. This API does not supply trust bootstrap or certificate rotation.
/// Only `https://127.0.0.1:<port>` is representable. The existing HTTP `Hub` and
/// CLI do not use this type. See `docs/experimental-pinned-hub.md` for limitations.
pub struct PinnedHub {
    client: Client,
    base: String,
}

impl PinnedHub {
    /// Construct without network I/O. Trust is exactly one supplied DER certificate
    /// (a root CA or self-signed server certificate), never system roots. The pin
    /// must be exactly 32 raw bytes: SHA256 of the complete leaf certificate DER,
    /// not PEM, SPKI, or hexadecimal text. Port zero and malformed inputs deny.
    pub fn new(port: u16, trusted_der: &[u8], leaf_sha256: &[u8]) -> Result<Self, Error> {
        let pin: [u8; 32] = leaf_sha256.try_into().map_err(|_| Error::Invalid)?;
        if port == 0 {
            return Err(Error::Invalid);
        }
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(trusted_der.to_vec()))
            .map_err(|_| Error::Invalid)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let standard =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|_| Error::Invalid)?;
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| Error::Invalid)?
            // rustls's custom-verifier hook is necessary for handshake pinning.
            // It ADDS a pin to standard WebPKI verification; it never bypasses it.
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(LeafPin { standard, pin }))
            .with_no_client_auth();
        tls.enable_early_data = false;
        // Every request must verify the presented certificate, even after a prior success.
        tls.resumption = rustls::client::Resumption::disabled();
        let client = Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| Error::Invalid)?;
        Ok(Self {
            client,
            base: format!("https://127.0.0.1:{port}"),
        })
    }

    /// Exchange one invitation for the existing bearer credential. Never retries.
    pub fn enroll(&self, invite: &str) -> Result<Credentials, Error> {
        if !key(invite) {
            return Err(Error::Invalid);
        }
        let body = serde_json::json!({"invite": invite}).to_string();
        let credentials: Credentials = decode(
            self.client
                .post(format!("{}/api/enroll", self.base))
                .header("Content-Type", "application/json")
                .body(body)
                .send(),
        )?;
        if !credentials.valid() {
            return Err(Error::Invalid);
        }
        Ok(credentials)
    }

    /// Download schema-1 policy. The caller still owns semantic/revision validation;
    /// TLS is neither policy freshness nor parent/account authority.
    pub fn policy(&self, token: &str) -> Result<Policy, Error> {
        if !key(token) {
            return Err(Error::Invalid);
        }
        decode(
            self.client
                .get(format!("{}/api/policy", self.base))
                .bearer_auth(token)
                .send(),
        )
    }
}

fn decode<T: DeserializeOwned>(response: Result<Response, reqwest::Error>) -> Result<T, Error> {
    let response = response.map_err(|_| Error::Offline)?;
    match response.status().as_u16() {
        200 => {
            const LIMIT: u64 = 1024 * 1024;
            let mut bytes = Vec::new();
            response
                .take(LIMIT + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Invalid)?;
            if bytes.len() as u64 > LIMIT {
                return Err(Error::Invalid);
            }
            serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
        }
        401 | 403 => Err(Error::Denied),
        500..=599 => Err(Error::Offline),
        _ => Err(Error::Invalid),
    }
}

#[derive(Debug)]
struct LeafPin {
    standard: Arc<WebPkiServerVerifier>,
    pin: [u8; 32],
}

impl ServerCertVerifier for LeafPin {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self
            .standard
            .verify_server_cert(leaf, intermediates, name, ocsp, now)?;
        let digest: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        if digest != self.pin {
            return Err(rustls::Error::General(
                "leaf certificate pin mismatch".into(),
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.standard.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}
