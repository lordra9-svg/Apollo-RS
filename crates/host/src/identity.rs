// SPDX-License-Identifier: Apache-2.0
//! The host's self-signed identity (cert + key) and the signature checks the
//! pairing ladder needs. Mirrors the client-side identity from
//! starfire-protocol, but the host must also verify client signatures, and
//! real Moonlight/Artemis clients use RSA while Starfire uses P-256 - so both
//! are accepted here.

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use x509_parser::prelude::FromDer;

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("certificate parse failed: {0}")]
    Cert(String),
    #[error("private key error: {0}")]
    Key(String),
    #[error("signature verification failed: {0}")]
    Verify(String),
    #[error("unsupported client key algorithm {0}")]
    UnsupportedKey(String),
    #[error("identity file error: {0}")]
    Io(#[from] std::io::Error),
}

/// A host identity: the PEM cert/key pair, the cert's DER, and the X.509
/// signatureValue bytes that feed the pairing hash chain.
#[derive(Debug, Clone)]
pub struct ServerIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: Vec<u8>,
    pub cert_signature: Vec<u8>,
}

impl ServerIdentity {
    pub fn generate(common_name: &str) -> Result<Self, IdentityError> {
        // rcgen 0.14 changed KeyPair::generate()'s default to P-384; the pairing
        // protocol and the client verify P-256, and the cert doc below promises it.
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        let cert = params.self_signed(&key_pair)?;

        let cert_pem = cert.pem();
        let cert_der = cert.der().to_vec();
        let key_pem = key_pair.serialize_pem();
        let cert_signature = cert_signature(&cert_der)?;

        Ok(Self {
            cert_pem,
            key_pem,
            cert_der,
            cert_signature,
        })
    }

    /// Build an identity from an existing PEM cert/key pair.
    pub fn from_pem(cert_pem: String, key_pem: String) -> Result<Self, IdentityError> {
        let der = cert_der(cert_pem.as_bytes())?;
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der)
            .map_err(|e| IdentityError::Cert(e.to_string()))?;
        let cert_signature = cert.signature_value.data.to_vec();
        SigningKey::from_pkcs8_pem(&key_pem).map_err(|e| IdentityError::Key(e.to_string()))?;
        Ok(Self {
            cert_pem,
            key_pem,
            cert_der: der,
            cert_signature,
        })
    }

    /// Load the persisted cert.pem/key.pem from `dir`, generating and saving a
    /// new identity when neither exists. The C++ host persists its identity the
    /// same way so clients keep trusting the pinned server cert across restarts.
    pub fn load_or_generate(
        dir: &std::path::Path,
        common_name: &str,
    ) -> Result<Self, IdentityError> {
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        if cert_path.exists() || key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path).map_err(|e| {
                IdentityError::Cert(format!("{}: {e}", cert_path.display()))
            })?;
            let key_pem = std::fs::read_to_string(&key_path)
                .map_err(|e| IdentityError::Key(format!("{}: {e}", key_path.display())))?;
            return Self::from_pem(cert_pem, key_pem);
        }
        let identity = Self::generate(common_name)?;
        std::fs::create_dir_all(dir)?;
        write_private(&key_path, identity.key_pem.as_bytes())?;
        std::fs::write(&cert_path, identity.cert_pem.as_bytes())?;
        Ok(identity)
    }

    /// ECDSA-P256/SHA-256, DER-encoded - the form Sunshine/OpenSSL verifies.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let key = SigningKey::from_pkcs8_pem(&self.key_pem)
            .map_err(|e| IdentityError::Key(e.to_string()))?;
        let sig: Signature = key.sign(msg);
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(data)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)
    }
}

/// The X.509 signatureValue of a cert (PEM or DER) - the bytes the pairing
/// hash chain commits to.
pub fn cert_signature(cert_bytes: &[u8]) -> Result<Vec<u8>, IdentityError> {
    let der = cert_der(cert_bytes)?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der)
        .map_err(|e| IdentityError::Cert(e.to_string()))?;
    Ok(cert.signature_value.data.to_vec())
}

/// PEM -> DER (or pass DER through).
pub fn cert_der(cert_bytes: &[u8]) -> Result<Vec<u8>, IdentityError> {
    match x509_parser::pem::parse_x509_pem(cert_bytes) {
        Ok((_, pem)) => Ok(pem.contents),
        Err(_) => Ok(cert_bytes.to_vec()),
    }
}

/// Verify a client's signature over msg. Accepts ECDSA-P256 and RSA
/// PKCS#1 v1.5/SHA-256 identities so Starfire and Moonlight/Artemis clients can
/// both pair.
pub fn verify_cert_signature(
    cert_bytes: &[u8],
    msg: &[u8],
    sig_der: &[u8],
) -> Result<(), IdentityError> {
    let der = cert_der(cert_bytes)?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der)
        .map_err(|e| IdentityError::Cert(e.to_string()))?;

    let oid = cert.public_key().algorithm.algorithm.to_id_string();
    let spki = cert.public_key().subject_public_key.data.as_ref();

    match oid.as_str() {
        // id-ecPublicKey (P-256 SEC1 point)
        "1.2.840.10045.2.1" => {
            let vk = VerifyingKey::from_sec1_bytes(spki)
                .map_err(|e| IdentityError::Verify(e.to_string()))?;
            let sig = DerSignature::try_from(sig_der)
                .map_err(|e| IdentityError::Verify(e.to_string()))?;
            vk.verify(msg, &sig)
                .map_err(|e| IdentityError::Verify(e.to_string()))
        }
        // rsaEncryption (PKCS#1 RSAPublicKey inside the BIT STRING)
        "1.2.840.113549.1.1.1" => {
            use rsa::pkcs1::DecodeRsaPublicKey;
            use rsa::pkcs1v15::Signature as RsaSignature;
            use rsa::signature::Verifier as _;

            let key = rsa::PublicKey::from_pkcs1_der(spki)
                .map_err(|e| IdentityError::Verify(e.to_string()))?;
            let vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key);
            let sig = RsaSignature::try_from(sig_der)
                .map_err(|e| IdentityError::Verify(e.to_string()))?;
            vk.verify(msg, &sig)
                .map_err(|e| IdentityError::Verify(e.to_string()))
        }
        other => Err(IdentityError::UnsupportedKey(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identity_signs_and_verifies() {
        let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
        let message = b"pairing-challenge";
        let signature = identity.sign(message).unwrap();
        verify_cert_signature(identity.cert_pem.as_bytes(), message, &signature).unwrap();
        assert!(verify_cert_signature(identity.cert_pem.as_bytes(), b"other", &signature).is_err());
    }
    fn temp_identity_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "apollo-rs-id-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn identity_round_trips_through_files() {
        let dir = temp_identity_dir("roundtrip");
        let first = ServerIdentity::load_or_generate(&dir, "host-a").unwrap();
        assert!(dir.join("cert.pem").exists());
        assert!(dir.join("key.pem").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("key.pem"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let second = ServerIdentity::load_or_generate(&dir, "host-b").unwrap();
        assert_eq!(first.cert_der, second.cert_der);
        assert_eq!(first.cert_signature, second.cert_signature);
        assert_eq!(first.key_pem, second.key_pem);
        assert_eq!(
            second.cert_pem,
            std::fs::read_to_string(dir.join("cert.pem")).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_identity_signs_and_rejects_partial_files() {
        let dir = temp_identity_dir("partial");
        let generated = ServerIdentity::load_or_generate(&dir, "host").unwrap();
        let cert_pem = std::fs::read_to_string(dir.join("cert.pem")).unwrap();
        let key_pem = std::fs::read_to_string(dir.join("key.pem")).unwrap();
        let loaded = ServerIdentity::from_pem(cert_pem, key_pem).unwrap();
        let sig = loaded.sign(b"persisted").unwrap();
        verify_cert_signature(loaded.cert_pem.as_bytes(), b"persisted", &sig).unwrap();
        assert_eq!(generated.cert_der, loaded.cert_der);

        // A half-written pair is an error rather than silently regenerating.
        std::fs::remove_file(dir.join("key.pem")).unwrap();
        assert!(ServerIdentity::load_or_generate(&dir, "host").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

}
