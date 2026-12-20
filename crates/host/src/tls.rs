// SPDX-License-Identifier: Apache-2.0
//! mTLS for the authenticated endpoints (47984). The host trusts exactly the
//! client certs that completed the /pair ladder - no CA, because GameStream is
//! a self-signed peer-to-peer trust model.

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};

use crate::identity::ServerIdentity;
use crate::pairing::TrustedCerts;

#[allow(deprecated)] // ring provider is fine for TLS <=1.3 here; PQ is out of scope
pub fn server_config(
    identity: &ServerIdentity,
    trusted: Arc<TrustedCerts>,
) -> Result<Arc<ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let normalized_cert_pem = identity.normalized_cert_pem();
    let certs = CertificateDer::pem_slice_iter(normalized_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("host cert: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes())
        .map_err(|e| format!("host key: {e}"))?;

    let verifier = Arc::new(TrustedClientVerifier {
        trusted,
        provider: Arc::clone(&provider),
        schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
    });

    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS cert/key: {e}"))?;

    Ok(Arc::new(config))
}

struct TrustedClientVerifier {
    trusted: Arc<TrustedCerts>,
    provider: Arc<CryptoProvider>,
    schemes: Vec<SignatureScheme>,
}

impl std::fmt::Debug for TrustedClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedClientVerifier")
            .field("trusted", &self.trusted.len())
            .finish()
    }
}

impl ClientCertVerifier for TrustedClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Deliberately ignore certificate expiry / not-yet-valid times, matching
        // the C++ host's openssl_verify_cb: embedded clients may have wrong
        // clocks, and GeForce Experience accepts them too.
        if self.trusted.contains(end_entity.as_ref()) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "client certificate has not completed pairing".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::ServerIdentity;

    #[test]
    fn server_config_accepts_indented_identity_and_uses_leaf() {
        let generated = ServerIdentity::generate("apollo-rs-test").unwrap();
        let indented = generated
            .cert_pem
            .replacen(
                "-----BEGIN CERTIFICATE-----",
                "  -----BEGIN CERTIFICATE-----",
                1,
            )
            .replacen(
                "-----END CERTIFICATE-----",
                "  -----END CERTIFICATE-----",
                1,
            );
        let identity =
            ServerIdentity::from_pem(indented.clone(), generated.key_pem.clone()).unwrap();
        assert_eq!(identity.cert_pem, indented);

        let _config = server_config(&identity, Arc::new(TrustedCerts::default())).unwrap();
        let normalized = identity.normalized_cert_pem();
        let certs = CertificateDer::pem_slice_iter(normalized.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), identity.cert_der.as_slice());
    }
}
