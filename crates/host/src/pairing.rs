// SPDX-License-Identifier: Apache-2.0
//! Server side of the GameStream /pair ladder, ported from the documented
//! protocol and Sunshine's observable behaviour (src/nvhttp.cpp):
//!
//! 1. getservercert       client cert + salt -> host cert
//! 2. clientchallenge     AES(SHA256(salt||pin)[..16], challenge)
//! 3. serverchallengeresp client commits to its secret
//! 4. clientpairingsecret client reveals + signs the secret
//!
//! All crypto primitives come from starfire-protocol, the same crate the Rust
//! client uses, so both ends share one definition of the wire bytes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use starfire_protocol::hex;
use starfire_protocol::pairing::crypto::{
    aes_ecb_decrypt, aes_ecb_encrypt, pin_key, random_bytes, sha256,
};

use crate::http::Query;
use crate::identity::{cert_der, cert_signature, verify_cert_signature, ServerIdentity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    GetServerCert,
    ClientChallenge,
    ServerChallengeResp,
    Paired,
}

enum PairFailure {
    /// fail_pair in the C++ host: 400 + status_message, session dropped.
    BadRequest(String),
    /// clientpairingsecret hash/signature mismatch: 200 with paired=0.
    Mismatch,
}

/// Limits on unauthenticated pairing state so a peer cannot exhaust memory.
pub const MAX_PENDING_SESSIONS: usize = 64;
pub const MAX_UNIQUEID_LEN: usize = 256;
pub const MAX_CLIENT_CERT_LEN: usize = 16 * 1024;
/// In-progress pairing sessions older than this are pruned before reuse.
pub const SESSION_TTL: Duration = Duration::from_secs(300);

/// clientchallenge carries one AES-128 block.
const CLIENT_CHALLENGE_LEN: usize = 16;
/// serverchallengeresp carries the encrypted SHA-256 client commitment.
const SERVER_CHALLENGE_RESP_LEN: usize = 32;
/// The pairing challenge hash is SHA-256.
const PAIRING_HASH_LEN: usize = 32;

struct Session {
    client_cert: Vec<u8>,
    key: [u8; 16],
    server_secret: [u8; 16],
    server_challenge: [u8; 16],
    client_hash: Vec<u8>,
    phase: Phase,
    created: Instant,
}

impl Session {
    fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) >= SESSION_TTL
    }
}

/// Client certs trusted after a completed pairing. Shared with the TLS layer,
/// which accepts exactly these leaves for mTLS.
#[derive(Debug, Default)]
pub struct TrustedCerts {
    certs: RwLock<Vec<Vec<u8>>>,
}

impl TrustedCerts {
    pub fn add(&self, der: Vec<u8>) {
        let mut certs = self.certs.write().unwrap_or_else(|e| e.into_inner());
        if !certs.iter().any(|c| c == &der) {
            certs.push(der);
        }
    }

    pub fn contains(&self, der: &[u8]) -> bool {
        self.certs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|c| c.as_slice() == der)
    }

    pub fn len(&self) -> usize {
        self.certs.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone)]
pub struct PairReply {
    pub status_code: u16,
    pub status_message: Option<String>,
    pub fields: BTreeMap<String, String>,
}

impl PairReply {
    pub fn ok(fields: BTreeMap<String, String>) -> Self {
        Self {
            status_code: 200,
            status_message: None,
            fields,
        }
    }

    pub fn fail(message: impl Into<String>) -> Self {
        let mut fields = BTreeMap::new();
        fields.insert("paired".to_string(), "0".to_string());
        Self {
            status_code: 400,
            status_message: Some(message.into()),
            fields,
        }
    }

    pub fn fail_with(status_code: u16, message: impl Into<String>) -> Self {
        let mut reply = Self::fail(message);
        reply.status_code = status_code;
        reply
    }

    pub fn to_xml(&self) -> String {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<root");
        out.push_str(&format!(" status_code=\"{}\"", self.status_code));
        if let Some(message) = &self.status_message {
            out.push_str(&format!(" status_message=\"{}\"", xml_escape(message)));
        }
        out.push_str(">\n");
        for (key, value) in &self.fields {
            out.push_str(&format!("  <{key}>{}</{key}>\n", xml_escape(value)));
        }
        out.push_str("</root>\n");
        out
    }
}

pub struct PairingState {
    identity: Arc<ServerIdentity>,
    trusted: Arc<TrustedCerts>,
    pin: String,
    sessions: Mutex<HashMap<String, Session>>,
    paired_ids: RwLock<HashSet<String>>,
}

impl PairingState {
    pub fn new(pin: &str, identity: ServerIdentity, trusted: Arc<TrustedCerts>) -> Self {
        Self {
            identity: Arc::new(identity),
            trusted,
            pin: pin.to_string(),
            sessions: Mutex::new(HashMap::new()),
            paired_ids: RwLock::new(HashSet::new()),
        }
    }

    pub fn identity(&self) -> &ServerIdentity {
        &self.identity
    }

    pub fn trusted(&self) -> &TrustedCerts {
        &self.trusted
    }

    pub fn is_paired(&self, unique_id: &str) -> bool {
        self.paired_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(unique_id)
    }

    pub fn paired_count(&self) -> usize {
        self.paired_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn handle(&self, query: &Query) -> PairReply {
        let Some(unique_id) = query.get("uniqueid") else {
            return PairReply::fail("Missing uniqueid parameter");
        };
        if unique_id.len() > MAX_UNIQUEID_LEN {
            return PairReply::fail("uniqueid too long");
        }
        let unique_id = unique_id.to_string();

        if let Some(phrase) = query.get("phrase") {
            match phrase {
                "getservercert" => {
                    // C++ emplace keeps an existing in-progress session, so a
                    // second getservercert hits its phase check and fails.
                    let duplicate = {
                        let now = Instant::now();
                        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                        sessions.retain(|_, session| !session.is_expired(now));
                        sessions.remove(&unique_id).is_some()
                    };
                    if duplicate {
                        return PairReply::fail("Out of order call to getservercert");
                    }
                    return self.get_server_cert(&unique_id, query);
                }
                "pairchallenge" => {
                    // Finalization over mTLS: the cert is already trusted.
                    let mut fields = BTreeMap::new();
                    fields.insert("paired".to_string(), "1".to_string());
                    return PairReply::ok(fields);
                }
                _ => {}
            }
        }

        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, session| !session.is_expired(now));
        let Some(session) = sessions.get_mut(&unique_id) else {
            return PairReply::fail("Invalid uniqueid");
        };

        let result = if let Some(challenge) = query.get("clientchallenge") {
            self.client_challenge(session, challenge)
        } else if let Some(response) = query.get("serverchallengeresp") {
            self.server_challenge_response(session, response)
        } else if let Some(secret) = query.get("clientpairingsecret") {
            self.client_pairing_secret(session, secret)
        } else {
            // The C++ host returns 404 here without dropping the session.
            return PairReply::fail_with(404, "Invalid pairing request");
        };

        let paired_phase = session.phase == Phase::Paired;
        match result {
            Ok(fields) => {
                if paired_phase {
                    self.paired_ids
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(unique_id.clone());
                    // The C++ host drops the pairing session after completion.
                    sessions.remove(&unique_id);
                }
                PairReply::ok(fields)
            }
            Err(PairFailure::BadRequest(message)) => {
                sessions.remove(&unique_id);
                PairReply::fail(message)
            }
            Err(PairFailure::Mismatch) => {
                sessions.remove(&unique_id);
                let mut fields = BTreeMap::new();
                fields.insert("paired".to_string(), "0".to_string());
                PairReply::ok(fields)
            }
        }
    }

    fn get_server_cert(&self, unique_id: &str, query: &Query) -> PairReply {
        let salt_bytes = match query.get("salt").map(hex::decode) {
            Some(Ok(bytes)) if bytes.len() == 16 => bytes,
            _ => return PairReply::fail("Salt too short"),
        };
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_bytes);

        let client_cert_hex = match query.get("clientcert") {
            Some(hex_cert) if hex_cert.len() <= MAX_CLIENT_CERT_LEN * 2 => hex_cert,
            _ => return PairReply::fail("Invalid client certificate"),
        };
        let client_cert = match hex::decode(client_cert_hex) {
            Ok(bytes) if !bytes.is_empty() && bytes.len() <= MAX_CLIENT_CERT_LEN => bytes,
            _ => return PairReply::fail("Invalid client certificate"),
        };

        let key = pin_key(&salt, &self.pin);
        let server_secret = match random_bytes::<16>() {
            Ok(bytes) => bytes,
            Err(e) => return PairReply::fail(format!("RNG: {e}")),
        };
        let server_challenge = match random_bytes::<16>() {
            Ok(bytes) => bytes,
            Err(e) => return PairReply::fail(format!("RNG: {e}")),
        };

        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        // Prune stale entries first so an abandoned session does not occupy a
        // slot. A concurrent duplicate must be rejected before any eviction,
        // and at capacity only unstarted GetServerCert sessions may be
        // displaced; progressed handshakes are preserved and the table stays
        // hard-bounded at MAX_PENDING_SESSIONS.
        sessions.retain(|_, session| !session.is_expired(now));
        if sessions.contains_key(unique_id) {
            return PairReply::fail("Out of order call to getservercert");
        }
        if sessions.len() >= MAX_PENDING_SESSIONS {
            let oldest_unstarted = sessions
                .iter()
                .filter(|(_, session)| session.phase == Phase::GetServerCert)
                .min_by(|(id_a, a), (id_b, b)| {
                    a.created.cmp(&b.created).then_with(|| id_a.cmp(id_b))
                })
                .map(|(id, _)| id.clone());
            if let Some(oldest_id) = oldest_unstarted {
                sessions.remove(&oldest_id);
            }
            if sessions.len() >= MAX_PENDING_SESSIONS {
                return PairReply::fail_with(503, "Too many pending pairing sessions");
            }
        }
        sessions.insert(
            unique_id.to_string(),
            Session {
                client_cert,
                key,
                server_secret,
                server_challenge,
                client_hash: Vec::new(),
                phase: Phase::GetServerCert,
                created: now,
            },
        );

        let mut fields = BTreeMap::new();
        fields.insert("paired".to_string(), "1".to_string());
        fields.insert(
            "plaincert".to_string(),
            hex::encode_upper(self.identity.cert_pem.as_bytes()),
        );
        PairReply::ok(fields)
    }

    fn client_challenge(
        &self,
        session: &mut Session,
        challenge_hex: &str,
    ) -> Result<BTreeMap<String, String>, PairFailure> {
        if session.phase != Phase::GetServerCert {
            return Err(PairFailure::BadRequest(
                "Out of order call to clientchallenge".to_string(),
            ));
        }
        let challenge =
            hex::decode(challenge_hex).map_err(|e| PairFailure::BadRequest(e.to_string()))?;
        if challenge.len() != CLIENT_CHALLENGE_LEN {
            return Err(PairFailure::BadRequest(
                "Invalid clientchallenge length".to_string(),
            ));
        }
        let decrypted = aes_ecb_decrypt(&session.key, &challenge);
        if decrypted.len() != CLIENT_CHALLENGE_LEN {
            return Err(PairFailure::BadRequest(
                "Invalid clientchallenge length".to_string(),
            ));
        }

        let mut data = decrypted;
        data.extend_from_slice(&self.identity.cert_signature);
        data.extend_from_slice(&session.server_secret);
        let hash = sha256(&[&data]);

        let mut plaintext = hash.to_vec();
        plaintext.extend_from_slice(&session.server_challenge);
        let encrypted = aes_ecb_encrypt(&session.key, &plaintext);

        session.phase = Phase::ClientChallenge;

        let mut fields = BTreeMap::new();
        fields.insert("paired".to_string(), "1".to_string());
        fields.insert(
            "challengeresponse".to_string(),
            hex::encode_upper(&encrypted),
        );
        Ok(fields)
    }

    fn server_challenge_response(
        &self,
        session: &mut Session,
        response_hex: &str,
    ) -> Result<BTreeMap<String, String>, PairFailure> {
        if session.phase != Phase::ClientChallenge {
            return Err(PairFailure::BadRequest(
                "Out of order call to serverchallengeresp".to_string(),
            ));
        }
        let response =
            hex::decode(response_hex).map_err(|e| PairFailure::BadRequest(e.to_string()))?;
        if response.len() != SERVER_CHALLENGE_RESP_LEN {
            return Err(PairFailure::BadRequest(
                "Invalid serverchallengeresp length".to_string(),
            ));
        }
        let client_hash = aes_ecb_decrypt(&session.key, &response);
        if client_hash.len() != PAIRING_HASH_LEN {
            return Err(PairFailure::BadRequest(
                "Invalid serverchallengeresp length".to_string(),
            ));
        }

        let signature = self
            .identity
            .sign(&session.server_secret)
            .map_err(|e| PairFailure::BadRequest(e.to_string()))?;
        let mut pairing_secret = session.server_secret.to_vec();
        pairing_secret.extend_from_slice(&signature);

        session.client_hash = client_hash;
        session.phase = Phase::ServerChallengeResp;

        let mut fields = BTreeMap::new();
        fields.insert("paired".to_string(), "1".to_string());
        fields.insert(
            "pairingsecret".to_string(),
            hex::encode_upper(&pairing_secret),
        );
        Ok(fields)
    }

    fn client_pairing_secret(
        &self,
        session: &mut Session,
        secret_hex: &str,
    ) -> Result<BTreeMap<String, String>, PairFailure> {
        if session.phase != Phase::ServerChallengeResp {
            return Err(PairFailure::BadRequest(
                "Out of order call to clientpairingsecret".to_string(),
            ));
        }
        let blob =
            hex::decode(secret_hex).map_err(|e| PairFailure::BadRequest(e.to_string()))?;
        if blob.len() <= 16 {
            return Err(PairFailure::BadRequest(
                "Client pairing secret too short".to_string(),
            ));
        }
        if session.client_hash.len() != PAIRING_HASH_LEN {
            return Err(PairFailure::BadRequest(
                "Invalid client challenge response".to_string(),
            ));
        }
        let (secret, signature) = blob.split_at(16);

        let client_signature = cert_signature(&session.client_cert)
            .map_err(|_| PairFailure::BadRequest("Invalid client certificate".to_string()))?;

        let mut data = session.server_challenge.to_vec();
        data.extend_from_slice(&client_signature);
        data.extend_from_slice(secret);
        let hash = sha256(&[&data]);

        // The C++ host logs the mismatch but still answers 200 with paired=0.
        if hash.as_slice() != session.client_hash.as_slice() {
            return Err(PairFailure::Mismatch);
        }
        if verify_cert_signature(&session.client_cert, secret, signature).is_err() {
            return Err(PairFailure::Mismatch);
        }

        let der = cert_der(&session.client_cert)
            .map_err(|_| PairFailure::BadRequest("Invalid client certificate".to_string()))?;
        self.trusted.add(der);
        session.phase = Phase::Paired;

        let mut fields = BTreeMap::new();
        fields.insert("paired".to_string(), "1".to_string());
        Ok(fields)
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get_server_cert_query(unique_id: &str, salt: &[u8; 16], cert_hex: &str) -> Query {
        let mut query = Query::default();
        query.insert("uniqueid", unique_id);
        query.insert("phrase", "getservercert");
        query.insert("salt", &hex::encode_upper(salt));
        query.insert("clientcert", cert_hex);
        query
    }

    #[test]
    fn duplicate_get_server_cert_at_capacity_does_not_evict() {
        let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
        let trusted = Arc::new(TrustedCerts::default());
        let state = PairingState::new("1234", identity, Arc::clone(&trusted));
        let salt = [7u8; 16];
        let cert_hex = hex::encode_upper(b"client-cert");

        for i in 0..MAX_PENDING_SESSIONS {
            let unique_id = format!("cap-{i:02}");
            let query = get_server_cert_query(&unique_id, &salt, &cert_hex);
            let reply = state.get_server_cert(&unique_id, &query);
            assert_eq!(reply.status_code, 200, "session {i}");
        }

        // Simulate a concurrent duplicate that passed handle()'s earlier
        // sequential check: get_server_cert must reject it before evicting.
        let query = get_server_cert_query("cap-00", &salt, &cert_hex);
        let reply = state.get_server_cert("cap-00", &query);
        assert_eq!(reply.status_code, 400, "{reply:?}");
        assert_eq!(
            reply.status_message.as_deref(),
            Some("Out of order call to getservercert")
        );

        // The duplicate's existing session and other unstarted sessions remain.
        let key = pin_key(&salt, "1234");
        let encrypted_challenge =
            hex::encode_upper(&aes_ecb_encrypt(&key, &random_bytes::<16>().unwrap()));
        let last_id = format!("cap-{:02}", MAX_PENDING_SESSIONS - 1);
        for unique_id in ["cap-00", "cap-01", last_id.as_str()] {
            let mut query = Query::default();
            query.insert("uniqueid", unique_id);
            query.insert("clientchallenge", &encrypted_challenge);
            let reply = state.handle(&query);
            assert_eq!(reply.status_code, 200, "{unique_id}: {reply:?}");
        }
    }
}
