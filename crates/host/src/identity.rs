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
#[derive(Clone)]
pub struct ServerIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: Vec<u8>,
    pub cert_signature: Vec<u8>,
}

impl std::fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("cert_pem", &self.cert_pem)
            .field("key_pem", &"<redacted>")
            .field("cert_der", &self.cert_der)
            .field("cert_signature", &self.cert_signature)
            .finish()
    }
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
        let cert_pem = certificate_pem_blocks_only(&cert_pem)?;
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
            return Self::load_existing(&cert_path, &key_path);
        }
        let identity = Self::generate(common_name)?;
        std::fs::create_dir_all(dir)?;

        // Claim ownership of the new pair by creating the key exclusively. If a
        // concurrent initializer won the race, load its pair instead of writing.
        match write_new_private(&key_path, identity.key_pem.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Self::load_existing(&cert_path, &key_path);
            }
            Err(e) => return Err(e.into()),
        }
        if let Err(e) = write_new(&cert_path, identity.cert_pem.as_bytes()) {
            // Roll back our key so a retry after a transient failure is not stuck
            // with a partial key-only identity.
            let _ = std::fs::remove_file(&key_path);
            return Err(e.into());
        }
        Ok(identity)
    }

    fn load_existing(
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> Result<Self, IdentityError> {
        let cert_pem = std::fs::read_to_string(cert_path)
            .map_err(|e| IdentityError::Cert(format!("{}: {e}", cert_path.display())))?;
        let key_pem = std::fs::read_to_string(key_path)
            .map_err(|e| IdentityError::Key(format!("{}: {e}", key_path.display())))?;
        Self::from_pem(cert_pem, key_pem)
    }

    /// Parser-friendly PEM copy (LF endings, plain delimiters, normalized body
    /// whitespace) for consumers such as rustls that require unindented markers.
    pub(crate) fn normalized_cert_pem(&self) -> String {
        normalize_pem_for_parser(&self.cert_pem)
    }

    /// ECDSA-P256/SHA-256, DER-encoded - the form Sunshine/OpenSSL verifies.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let key = SigningKey::from_pkcs8_pem(&self.key_pem)
            .map_err(|e| IdentityError::Key(e.to_string()))?;
        let sig: Signature = key.sign(msg);
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

const CERTIFICATE_PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERTIFICATE_PEM_END: &str = "-----END CERTIFICATE-----";

/// Split PEM text on CR, LF, or CRLF boundaries while retaining each line's
/// original terminator bytes.
fn split_pem_lines(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'\n' {
                    i += 1;
                }
                lines.push(&input[start..i]);
                start = i;
            }
            b'\n' => {
                i += 1;
                lines.push(&input[start..i]);
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < input.len() {
        lines.push(&input[start..]);
    }
    lines
}

/// Build a parser copy with LF line endings, plain CERTIFICATE delimiters,
/// and ASCII whitespace removed from body lines. The TLS PEM reader ignores
/// ASCII whitespace inside base64 body lines but requires unindented markers.
fn normalize_pem_for_parser(pem: &str) -> String {
    let mut normalized = String::with_capacity(pem.len());
    for line in split_pem_lines(pem) {
        let content = line.trim_end_matches(['\r', '\n']);
        let had_eol = content.len() != line.len();
        let trimmed = content.trim();
        if trimmed == CERTIFICATE_PEM_BEGIN || trimmed == CERTIFICATE_PEM_END {
            normalized.push_str(trimmed);
        } else if trimmed.starts_with("-----BEGIN ") || trimmed.starts_with("-----END ") {
            normalized.push_str(trimmed);
        } else {
            normalized.extend(content.chars().filter(|ch| !ch.is_ascii_whitespace()));
        }
        if had_eol {
            normalized.push('\n');
        }
    }
    normalized
}

/// Validate one CERTIFICATE PEM block: reject trailing framing/data, decode
/// base64, and parse the X.509 DER content.
fn validate_certificate_pem_block(block: &str) -> Result<(), IdentityError> {
    let normalized = normalize_pem_for_parser(block);
    let (rest, pem) = x509_parser::pem::parse_x509_pem(normalized.as_bytes())
        .map_err(|e| IdentityError::Cert(format!("invalid certificate PEM block: {e}")))?;
    if !rest.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Err(IdentityError::Cert(
            "trailing data after certificate PEM block".to_string(),
        ));
    }
    if pem.label != "CERTIFICATE" {
        return Err(IdentityError::Cert(format!(
            "unexpected PEM block label {:?}",
            pem.label
        )));
    }
    let (rest, _) = x509_parser::certificate::X509Certificate::from_der(&pem.contents)
        .map_err(|e| IdentityError::Cert(format!("invalid certificate DER: {e}")))?;
    if !rest.is_empty() {
        return Err(IdentityError::Cert(
            "trailing data after certificate DER".to_string(),
        ));
    }
    Ok(())
}

/// Keep only CERTIFICATE PEM blocks so cert_pem cannot retain appended
/// private-key or other non-certificate blocks. Lines outside CERTIFICATE
/// blocks (comments, extra blocks) are discarded; malformed certificate blocks
/// are rejected before being appended.
fn certificate_pem_blocks_only(cert_pem: &str) -> Result<String, IdentityError> {
    let mut out = String::with_capacity(cert_pem.len());
    let mut current: Option<String> = None;
    let mut saw_certificate = false;

    for line in split_pem_lines(cert_pem) {
        let trimmed = line.trim_end_matches(['\r', '\n']).trim();
        if trimmed == CERTIFICATE_PEM_BEGIN {
            if current.is_some() {
                return Err(IdentityError::Cert(
                    "nested CERTIFICATE PEM block".to_string(),
                ));
            }
            current = Some(line.to_string());
        } else if trimmed == CERTIFICATE_PEM_END {
            let Some(mut block) = current.take() else {
                return Err(IdentityError::Cert(
                    "unexpected END CERTIFICATE line".to_string(),
                ));
            };
            block.push_str(line);
            validate_certificate_pem_block(&block)?;
            saw_certificate = true;
            out.push_str(&block);
        } else if let Some(block) = current.as_mut() {
            block.push_str(line);
        }
    }

    if current.is_some() {
        return Err(IdentityError::Cert(
            "unterminated CERTIFICATE PEM block".to_string(),
        ));
    }
    if !saw_certificate {
        return Err(IdentityError::Cert(
            "certificate PEM contains no CERTIFICATE block".to_string(),
        ));
    }
    Ok(out)
}

fn write_new(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    if let Err(e) = file.write_all(data) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

fn write_new_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(windows)]
    let mut file = create_private_file_windows(path)?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?
    };

    if let Err(e) = file.write_all(data) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

#[cfg(windows)]
fn windows_extended_path_wide(path: &std::path::Path) -> std::io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let absolute = std::path::absolute(path)?;
    let wide: Vec<u16> = absolute.as_os_str().encode_wide().collect();
    let mut extended = Vec::with_capacity(wide.len() + 8);
    if wide.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]) {
        extended.extend_from_slice(&wide);
    } else if wide.starts_with(&[b'\\' as u16, b'\\' as u16]) {
        extended.extend("\\\\?\\UNC\\".encode_utf16());
        extended.extend_from_slice(&wide[2..]);
    } else {
        extended.extend("\\\\?\\".encode_utf16());
        extended.extend_from_slice(&wide);
    }
    extended.push(0);
    Ok(extended)
}

#[cfg(windows)]
fn current_user_sid_string() -> std::io::Result<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        let error = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(error);
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        let error = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "token user information buffer too small",
        );
        unsafe { CloseHandle(token) };
        return Err(error);
    }
    let mut buffer = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        let error = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(error);
    }
    if buffer.len() < std::mem::size_of::<TOKEN_USER>()
        || (needed as usize) < std::mem::size_of::<TOKEN_USER>()
    {
        let error = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "token user information buffer too small",
        );
        unsafe { CloseHandle(token) };
        return Err(error);
    }
    // The buffer is a byte Vec, which is not guaranteed to have TOKEN_USER
    // alignment, so copy the struct out with read_unaligned rather than
    // dereferencing a potentially misaligned pointer.
    let user = unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let sid = user.User.Sid;
    let mut sid_string_ptr = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_string_ptr) } == 0 {
        let error = std::io::Error::last_os_error();
        unsafe { CloseHandle(token) };
        return Err(error);
    }
    let len = unsafe {
        let mut len = 0usize;
        while *sid_string_ptr.add(len) != 0 {
            len += 1;
        }
        len
    };
    let sid_string =
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_string_ptr, len) });
    unsafe {
        LocalFree(sid_string_ptr as _);
        CloseHandle(token);
    }
    Ok(sid_string)
}

#[cfg(windows)]
fn ensure_windows_volume_supports_acls(wide_path: &[u16]) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
    use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;

    let mut volume = vec![0u16; 32768];
    if unsafe { GetVolumePathNameW(wide_path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) }
        == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut flags = 0u32;
    if unsafe {
        GetVolumeInformationW(
            volume.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "identity directory is on a volume that does not support persistent ACLs",
        ));
    }
    Ok(())
}

/// Create the key file exclusively with a protected DACL granting full
/// control to SYSTEM, Owner Rights and the creating user's SID (no inherited
/// ACEs) and no share mode, so no other process can open it between creation
/// and writing.
#[cfg(windows)]
fn create_private_file_windows(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE,
    };

    let wide = windows_extended_path_wide(path)?;
    ensure_windows_volume_supports_acls(&wide)?;
    let user_sid = current_user_sid_string()?;
    // Protected DACL (P): no inherited ACEs; SYSTEM, Owner Rights and the
    // creating user's SID (needed when an elevated token creates the file with
    // Administrators as owner).
    let sddl_text = format!("D:P(A;;FA;;;SY)(A;;FA;;;OW)(A;;FA;;;{user_sid})\0");
    let sddl: Vec<u16> = sddl_text.encode_utf16().collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_NONE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    let error = if handle == INVALID_HANDLE_VALUE {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        LocalFree(descriptor as _);
    }
    if let Some(error) = error {
        return Err(error);
    }
    // SAFETY: handle is a valid owned Win32 handle; File takes ownership.
    Ok(unsafe { std::fs::File::from_raw_handle(handle as RawHandle) })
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
    if let Ok(text) = std::str::from_utf8(cert_bytes) {
        let normalized = normalize_pem_for_parser(text);
        if let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(normalized.as_bytes()) {
            return Ok(pem.contents);
        }
    }
    Ok(cert_bytes.to_vec())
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
    fn debug_redacts_private_key() {
        let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
        let debug = format!("{identity:?}");
        assert!(debug.contains("ServerIdentity"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&identity.key_pem));
        assert!(!debug.contains("PRIVATE KEY"));
    }

    #[test]
    fn from_pem_keeps_certificate_only_and_redacts_stored_key() {
        let generated = ServerIdentity::generate("apollo-rs-test").unwrap();
        let loaded =
            ServerIdentity::from_pem(generated.cert_pem.clone(), generated.key_pem.clone())
                .unwrap();
        assert_eq!(loaded.cert_pem, generated.cert_pem);
        assert_eq!(loaded.key_pem, generated.key_pem);
        assert_eq!(loaded.cert_der, generated.cert_der);
        assert_eq!(loaded.cert_signature, generated.cert_signature);
        let debug = format!("{loaded:?}");
        assert!(!debug.contains(&generated.key_pem));
        assert!(!debug.contains("PRIVATE KEY"));
    }

    #[test]
    fn from_pem_strips_private_key_blocks_from_cert_pem() {
        let generated = ServerIdentity::generate("apollo-rs-test").unwrap();
        let mixed_cert_pem = format!("{}{}", generated.cert_pem, generated.key_pem);

        let loaded =
            ServerIdentity::from_pem(mixed_cert_pem.clone(), generated.key_pem.clone()).unwrap();
        assert_eq!(loaded.cert_pem, generated.cert_pem);
        assert_eq!(loaded.key_pem, generated.key_pem);
        assert!(!loaded.cert_pem.contains("PRIVATE KEY"));
        let debug = format!("{loaded:?}");
        assert!(!debug.contains(&generated.key_pem));
        assert!(!debug.contains("PRIVATE KEY"));

        let dir = temp_identity_dir("mixed-cert-pem");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), &mixed_cert_pem).unwrap();
        std::fs::write(dir.join("key.pem"), &generated.key_pem).unwrap();
        let loaded = ServerIdentity::load_or_generate(&dir, "host").unwrap();
        assert_eq!(loaded.cert_pem, generated.cert_pem);
        assert!(!loaded.cert_pem.contains("PRIVATE KEY"));
        let _ = std::fs::remove_dir_all(&dir);

        assert!(ServerIdentity::from_pem(generated.key_pem.clone(), generated.key_pem).is_err());
    }

    #[test]
    fn from_pem_preserves_valid_certificate_chain() {
        let first = ServerIdentity::generate("apollo-rs-test-first").unwrap();
        let second = ServerIdentity::generate("apollo-rs-test-second").unwrap();
        let chain = format!("{}{}", first.cert_pem, second.cert_pem);
        let loaded = ServerIdentity::from_pem(chain.clone(), first.key_pem.clone()).unwrap();
        assert_eq!(loaded.cert_pem, chain);
        assert_eq!(loaded.cert_der, first.cert_der);
        assert_eq!(loaded.cert_signature, first.cert_signature);

        let message = b"chain-signature";
        let signature = loaded.sign(message).unwrap();
        verify_cert_signature(loaded.cert_pem.as_bytes(), message, &signature).unwrap();
    }

    #[test]
    fn from_pem_rejects_malformed_certificate_blocks_in_chain() {
        let generated = ServerIdentity::generate("apollo-rs-test").unwrap();
        for bad_body in ["not-base64!", "bm90LWEtY2VydA=="] {
            let malformed = format!(
                "{}-----BEGIN CERTIFICATE-----\n{bad_body}\n-----END CERTIFICATE-----\n",
                generated.cert_pem
            );
            let result = ServerIdentity::from_pem(malformed, generated.key_pem.clone());
            assert!(
                matches!(result, Err(IdentityError::Cert(_))),
                "bad certificate body {bad_body:?} should be rejected"
            );
        }
    }

    #[test]
    fn from_pem_preserves_raw_indented_certificate_block() {
        let first = ServerIdentity::generate("apollo-rs-test-first").unwrap();
        let second = ServerIdentity::generate("apollo-rs-test-second").unwrap();
        let indented_second = second
            .cert_pem
            .replacen(CERTIFICATE_PEM_BEGIN, "  -----BEGIN CERTIFICATE-----", 1)
            .replacen(CERTIFICATE_PEM_END, "  -----END CERTIFICATE-----", 1);
        let chain = format!("{}{}", first.cert_pem, indented_second);
        let loaded = ServerIdentity::from_pem(chain.clone(), first.key_pem.clone()).unwrap();
        assert_eq!(loaded.cert_pem, chain);
        assert!(loaded.cert_pem.contains("  -----BEGIN CERTIFICATE-----"));
        assert_eq!(loaded.cert_der, first.cert_der);
        assert_eq!(loaded.cert_signature, first.cert_signature);
    }

    #[test]
    fn from_pem_rejects_malformed_certificate_footer_and_trailing_pem() {
        let generated = ServerIdentity::generate("apollo-rs-test").unwrap();
        let cert_prefix = generated
            .cert_pem
            .split(CERTIFICATE_PEM_END)
            .next()
            .unwrap();
        let malformed = format!(
            "{cert_prefix}{CERTIFICATE_PEM_END}suffix\n{}\n{CERTIFICATE_PEM_END}\n",
            generated.key_pem
        );
        let result = ServerIdentity::from_pem(malformed, generated.key_pem.clone());
        assert!(
            matches!(result, Err(IdentityError::Cert(_))),
            "malformed certificate footer should be rejected"
        );
    }

    #[test]
    fn from_pem_selects_leaf_from_indented_first_block() {
        let generated = ServerIdentity::generate("apollo-rs-test").unwrap();
        let indented = generated
            .cert_pem
            .replacen(CERTIFICATE_PEM_BEGIN, "  -----BEGIN CERTIFICATE-----", 1)
            .replacen(CERTIFICATE_PEM_END, "  -----END CERTIFICATE-----", 1);
        let loaded = ServerIdentity::from_pem(indented.clone(), generated.key_pem.clone()).unwrap();
        assert_eq!(loaded.cert_pem, indented);
        assert_eq!(loaded.cert_der, generated.cert_der);
        assert_eq!(loaded.cert_signature, generated.cert_signature);
        assert_eq!(
            cert_der(loaded.cert_pem.as_bytes()).unwrap(),
            generated.cert_der
        );
        assert_eq!(
            cert_signature(loaded.cert_pem.as_bytes()).unwrap(),
            generated.cert_signature
        );

        let message = b"indented-leaf";
        let signature = loaded.sign(message).unwrap();
        verify_cert_signature(loaded.cert_pem.as_bytes(), message, &signature).unwrap();
    }

    #[test]
    fn from_pem_preserves_mixed_line_ending_chain() {
        let first = ServerIdentity::generate("apollo-rs-test-first").unwrap();
        let second = ServerIdentity::generate("apollo-rs-test-second").unwrap();
        let third = ServerIdentity::generate("apollo-rs-test-third").unwrap();
        let to_lf = |pem: &str| pem.replace("\r\n", "\n").replace('\r', "\n");
        let first_lf = to_lf(&first.cert_pem);
        let second_lf = to_lf(&second.cert_pem);
        let third_lf = to_lf(&third.cert_pem);
        let second_crlf = second_lf.replace('\n', "\r\n");
        let third_cr = third_lf.replace('\n', "\r");
        let chain = format!("{first_lf}{second_crlf}{third_cr}");
        let loaded = ServerIdentity::from_pem(chain.clone(), first.key_pem.clone()).unwrap();
        assert_eq!(loaded.cert_pem, chain);
        assert!(loaded.cert_pem.contains("-----BEGIN CERTIFICATE-----\n"));
        assert!(loaded.cert_pem.contains("\r\n"));
        assert!(loaded.cert_pem.contains('\r'));
        assert!(!loaded.cert_pem.contains("\r\r\n"));
        assert_eq!(loaded.cert_der, first.cert_der);
        assert_eq!(loaded.cert_signature, first.cert_signature);
    }

    #[test]
    fn from_pem_accepts_leading_whitespace_in_certificate_body() {
        let first = ServerIdentity::generate("apollo-rs-test-first").unwrap();
        let second = ServerIdentity::generate("apollo-rs-test-second").unwrap();
        let mut indented_body = String::new();
        for line in split_pem_lines(&second.cert_pem) {
            let trimmed = line.trim_end_matches(['\r', '\n']).trim();
            if trimmed == CERTIFICATE_PEM_BEGIN || trimmed == CERTIFICATE_PEM_END {
                indented_body.push_str(line);
            } else {
                indented_body.push_str("  ");
                indented_body.push_str(line);
            }
        }
        let chain = format!("{}{}", first.cert_pem, indented_body);
        let loaded = ServerIdentity::from_pem(chain.clone(), first.key_pem.clone()).unwrap();
        assert_eq!(loaded.cert_pem, chain);
        assert_eq!(loaded.cert_der, first.cert_der);
        assert_eq!(loaded.cert_signature, first.cert_signature);
    }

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

    #[cfg(windows)]
    #[test]
    fn long_identity_dir_paths_are_supported() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "apollo-rs-long-{}-{nanos}",
            std::process::id()
        ));
        let dir = root
            .join("a".repeat(100))
            .join("b".repeat(100))
            .join("c".repeat(100));
        let _ = std::fs::remove_dir_all(&root);
        let identity = ServerIdentity::load_or_generate(&dir, "long").unwrap();
        assert!(dir.join("key.pem").exists());
        let loaded = ServerIdentity::load_or_generate(&dir, "long").unwrap();
        assert_eq!(identity.cert_der, loaded.cert_der);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn existing_key_is_never_overwritten_by_a_partial_pair() {
        let dir = temp_identity_dir("no-clobber");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key.pem"), b"existing-key").unwrap();
        assert!(ServerIdentity::load_or_generate(&dir, "host").is_err());
        assert_eq!(
            std::fs::read(dir.join("key.pem")).unwrap(),
            b"existing-key"
        );
        assert!(!dir.join("cert.pem").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Static PKCS#1 v1.5 / SHA-256 test vector (certificate + signature over
    // b"apollo-rs-rsa-pairing-challenge"), matching how Moonlight/Artemis
    // clients sign the pairing secret with RSA.
    const RSA_TEST_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIC+jCCAeKgAwIBAgIUCVRBXcY0WnP2Akvy6iwvHOahCycwDQYJKoZIhvcNAQEL\nBQAwHTEbMBkGA1UEAwwSYXBvbGxvLXJzLXJzYS10ZXN0MB4XDTI2MTIxNDIzMzIy\nOVoXDTM2MTIxMTIzMzIyOVowHTEbMBkGA1UEAwwSYXBvbGxvLXJzLXJzYS10ZXN0\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8gCXW2OisoA//HEZNc28\nHYx3qSLf3WpEUk+rawji4jqcq6hDgwaG4AVrPwYZQ0ponDdao2pw1WKsJhtLYXDm\n9fTFM6m9BbGbi7YXn6Sonj65eDGNfTLyvw0+92kVCgImPh61Sbjb2U/aLpoQ0wzr\ntBoEvsgel8+IKyXqjoUqhBJWvgVXRnFLqAQaMApFIwU8248MWWc+aWlDFNC4zXnv\nhxPPhxpZi7hVXkVlygJDytQntcWnLDCVVAue/h//hRkdk5wfSMGzN7RHVxu6QwRO\nKwZq3IYx0QDHiTIeDIiCqTNGGXkqevzeteueBFPntuSTVlh0AUtvpdo2EotcIilp\niQIDAQABozIwMDAdBgNVHQ4EFgQUFAIk4nIfdhsHKvAaElUXOtCMH7AwDwYDVR0T\nAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAKgzwdmf81dE1HI/6LOQ5Plba\n9ZgI6y3Wwkq287dxYrYmNvy6Irm2jWQqMVt2iuxMv5zFcGIEH5tz0vVjkptI8TMx\njpiyaZ4R55y6C9nkebiYwzmyct2JR1YmqYIUBc4samKAhD1pqP4stZSmNaMFq2fW\nQbs6TwqE2OFTnfo9BjRj3xeRKNJVMZ/j+BZTb/rXOTG5s9+hsSKT9iFNNtg8T5Hq\nhJfG/K93sQYnTh3wQyCEVsicF5Il3mirlrVclgHbiFL6teWevKywo50J4MVxcW9C\nhNb+xxMZrFrEPVfonvxNlAipKr+sNwNNCNQWG64EhHBtmsRR0deiaxKs4aoK2A==\n-----END CERTIFICATE-----\n";
    const RSA_TEST_MSG: &[u8] = b"apollo-rs-rsa-pairing-challenge";
    const RSA_TEST_SIG_HEX: &str = "7831ae67d9a99deaacda32e973df73c38a10c5bde69b37a981c5c4a5308356d123d6a6f0a3f8fe984f1b406816174f421925d1a1da3a653c8a9abc38746f28bd07a2a254f4c982fb1d95de05b0f8e50dd80ed27bca716a9df8e0b95e6d78500b6ee92d783f0413275eb418dcdb1dcfe90d13f521bddbc6b7cfa036f137df8ccb3d994cfb9f45c03d732a2c0dd7fb2433b8138dc9b4b26b41122b7796076db635fe779c21f2ca034ca759774304c88fc23263fc8a868e2543313304fbc9d9ea4b8bb152c238078a8e32fa64d3de3d02a47066917b1f145f6669f145c7d2264b5e10709c6e884a8e6d625abfe6666c7311c72b2ad1692744e4de9f4747ab3e0035";

    #[test]
    fn rsa_client_signature_verifies() {
        let sig: Vec<u8> = (0..RSA_TEST_SIG_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&RSA_TEST_SIG_HEX[i..i + 2], 16).unwrap())
            .collect();
        verify_cert_signature(RSA_TEST_CERT.as_bytes(), RSA_TEST_MSG, &sig).unwrap();
        assert!(
            verify_cert_signature(RSA_TEST_CERT.as_bytes(), b"other message", &sig).is_err()
        );
    }

}
