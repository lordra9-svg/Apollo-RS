// SPDX-License-Identifier: Apache-2.0
//! End-to-end test of the four-phase pairing ladder, using the same shared
//! crypto crate the Rust client uses.

use std::sync::Arc;

use apollo_host::http::{Query, Request};
use apollo_host::identity::{cert_der, ServerIdentity};
use apollo_host::pairing::{
    PairReply, PairingState, TrustedCerts, MAX_CLIENT_CERT_LEN, MAX_PENDING_SESSIONS,
    MAX_UNIQUEID_LEN,
};
use apollo_host::{Config, Host};

use starfire_protocol::hex;
use starfire_protocol::pairing::crypto::{
    aes_ecb_decrypt, aes_ecb_encrypt, pin_key, random_bytes, sha256,
};
use starfire_protocol::pairing::ClientIdentity;

fn get_server_cert(
    state: &PairingState,
    unique_id: &str,
    salt: &[u8; 16],
    client_cert_pem: &str,
) -> PairReply {
    let mut q = Query::default();
    q.insert("uniqueid", unique_id);
    q.insert("phrase", "getservercert");
    q.insert("salt", &hex::encode_upper(salt));
    q.insert("clientcert", &hex::encode_upper(client_cert_pem.as_bytes()));
    state.handle(&q)
}

#[test]
fn full_pairing_ladder() {
    let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
    let trusted = Arc::new(TrustedCerts::default());
    let state = PairingState::new("1234", identity, Arc::clone(&trusted));
    let client = ClientIdentity::generate("test-client").unwrap();
    let salt = random_bytes::<16>().unwrap();
    let key = pin_key(&salt, "1234");

    // Phase 1: getservercert
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("phrase", "getservercert");
    q.insert("salt", &hex::encode_upper(&salt));
    q.insert("clientcert", &hex::encode_upper(client.cert_pem.as_bytes()));
    q.insert("devicename", "test-client");
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200, "{:?}", reply);
    assert_eq!(reply.fields.get("paired").map(String::as_str), Some("1"));
    let server_cert = hex::decode(reply.fields.get("plaincert").unwrap()).unwrap();
    assert!(server_cert.starts_with(b"-----BEGIN CERTIFICATE-----"));

    // Phase 2: clientchallenge
    let client_challenge = random_bytes::<16>().unwrap();
    let encrypted = aes_ecb_encrypt(&key, &client_challenge);
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("clientchallenge", &hex::encode_upper(&encrypted));
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200, "{:?}", reply);
    let challenge_response = hex::decode(reply.fields.get("challengeresponse").unwrap()).unwrap();
    let decrypted = aes_ecb_decrypt(&key, &challenge_response);
    assert_eq!(decrypted.len(), 48);
    let mut server_challenge = [0u8; 16];
    server_challenge.copy_from_slice(&decrypted[32..48]);

    // Phase 3: serverchallengeresp
    let client_secret = random_bytes::<16>().unwrap();
    let cert_signature = client.cert_signature().unwrap();
    let mut data = server_challenge.to_vec();
    data.extend_from_slice(&cert_signature);
    data.extend_from_slice(&client_secret);
    let hash = sha256(&[&data]);
    let encrypted = aes_ecb_encrypt(&key, &hash);
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("serverchallengeresp", &hex::encode_upper(&encrypted));
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200, "{:?}", reply);
    let pairing_secret = hex::decode(reply.fields.get("pairingsecret").unwrap()).unwrap();
    let server_secret = &pairing_secret[..16];

    // The phase-2 hash commits to client challenge || server cert signature || server secret.
    let mut data = client_challenge.to_vec();
    data.extend_from_slice(&state.identity().cert_signature);
    data.extend_from_slice(server_secret);
    assert_eq!(sha256(&[&data]).as_slice(), &decrypted[..32]);

    // Phase 4: clientpairingsecret
    let signature = client.sign(&client_secret).unwrap();
    let mut blob = client_secret.to_vec();
    blob.extend_from_slice(&signature);
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("clientpairingsecret", &hex::encode_upper(&blob));
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200, "{:?}", reply);
    assert!(state.is_paired(&client.unique_id));
    assert_eq!(trusted.len(), 1);
    assert!(trusted.contains(&cert_der(client.cert_pem.as_bytes()).unwrap()));

    // The pairing session is dropped once complete (C++ remove_session).
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("clientchallenge", "00");
    assert_eq!(state.handle(&q).status_code, 400);
}

#[test]
fn rejects_wrong_pin() {
    let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
    let trusted = Arc::new(TrustedCerts::default());
    let state = PairingState::new("1234", identity, Arc::clone(&trusted));
    let client = ClientIdentity::generate("wrong-pin").unwrap();
    let salt = random_bytes::<16>().unwrap();
    let wrong_key = pin_key(&salt, "9999");

    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("phrase", "getservercert");
    q.insert("salt", &hex::encode_upper(&salt));
    q.insert("clientcert", &hex::encode_upper(client.cert_pem.as_bytes()));
    assert_eq!(state.handle(&q).status_code, 200);

    let client_challenge = random_bytes::<16>().unwrap();
    let encrypted = aes_ecb_encrypt(&wrong_key, &client_challenge);
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("clientchallenge", &hex::encode_upper(&encrypted));
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200);

    // The client cannot recover the server challenge, so its phase-3 hash is
    // garbage; the host must reject it at phase 4.
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("serverchallengeresp", &hex::encode_upper(&[0u8; 32]));
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200);

    let secret = random_bytes::<16>().unwrap();
    let signature = client.sign(&secret).unwrap();
    let mut blob = secret.to_vec();
    blob.extend_from_slice(&signature);
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("clientpairingsecret", &hex::encode_upper(&blob));
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200);
    assert_eq!(reply.fields.get("paired").map(String::as_str), Some("0"));
    assert!(!state.is_paired(&client.unique_id));
}

#[test]
fn duplicate_getservercert_is_out_of_order() {
    let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
    let trusted = Arc::new(TrustedCerts::default());
    let state = PairingState::new("1234", identity, Arc::clone(&trusted));
    let client = ClientIdentity::generate("duplicate-getservercert").unwrap();
    let salt = random_bytes::<16>().unwrap();

    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("phrase", "getservercert");
    q.insert("salt", &hex::encode_upper(&salt));
    q.insert("clientcert", &hex::encode_upper(client.cert_pem.as_bytes()));
    assert_eq!(state.handle(&q).status_code, 200);

    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 400, "{:?}", reply);
    assert_eq!(
        reply.status_message.as_deref(),
        Some("Out of order call to getservercert")
    );

    // The failed duplicate drops the session, so the ladder cannot continue.
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("clientchallenge", "00");
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 400, "{:?}", reply);
    assert_eq!(reply.status_message.as_deref(), Some("Invalid uniqueid"));
}

#[test]
fn unknown_pair_subrequest_is_404_and_keeps_session() {
    let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
    let trusted = Arc::new(TrustedCerts::default());
    let state = PairingState::new("1234", identity, Arc::clone(&trusted));
    let client = ClientIdentity::generate("unknown-sub").unwrap();
    let salt = random_bytes::<16>().unwrap();

    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("phrase", "getservercert");
    q.insert("salt", &hex::encode_upper(&salt));
    q.insert("clientcert", &hex::encode_upper(client.cert_pem.as_bytes()));
    assert_eq!(state.handle(&q).status_code, 200);

    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 404, "{:?}", reply);
    assert_eq!(
        reply.status_message.as_deref(),
        Some("Invalid pairing request")
    );

    // The session survives the unknown sub-request, so the ladder can continue.
    let key = pin_key(&salt, "1234");
    let encrypted = aes_ecb_encrypt(&key, &random_bytes::<16>().unwrap());
    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("clientchallenge", &hex::encode_upper(&encrypted));
    assert_eq!(state.handle(&q).status_code, 200);
}

#[test]
fn rejects_oversized_uniqueid_and_client_cert() {
    let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
    let trusted = Arc::new(TrustedCerts::default());
    let state = PairingState::new("1234", identity, Arc::clone(&trusted));
    let client = ClientIdentity::generate("oversized-inputs").unwrap();
    let salt = random_bytes::<16>().unwrap();

    let mut q = Query::default();
    q.insert("uniqueid", &"x".repeat(MAX_UNIQUEID_LEN + 1));
    q.insert("phrase", "getservercert");
    q.insert("salt", &hex::encode_upper(&salt));
    q.insert("clientcert", &hex::encode_upper(client.cert_pem.as_bytes()));
    assert_eq!(state.handle(&q).status_code, 400);

    let mut q = Query::default();
    q.insert("uniqueid", &client.unique_id);
    q.insert("phrase", "getservercert");
    q.insert("salt", &hex::encode_upper(&salt));
    q.insert("clientcert", &"AB".repeat(MAX_CLIENT_CERT_LEN + 1));
    assert_eq!(state.handle(&q).status_code, 400);
}

#[test]
fn rejects_invalid_client_challenge_lengths() {
    let cases = [
        ("empty", String::new()),
        ("odd-hex", "0".to_string()),
        ("malformed", "zz".to_string()),
        ("truncated", hex::encode_upper(&[0u8; 15])),
        ("oversized", hex::encode_upper(&[0u8; 17])),
    ];
    for (name, challenge) in cases {
        let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
        let trusted = Arc::new(TrustedCerts::default());
        let state = PairingState::new("1234", identity, Arc::clone(&trusted));
        let client = ClientIdentity::generate(name).unwrap();
        let salt = random_bytes::<16>().unwrap();
        assert_eq!(
            get_server_cert(&state, &client.unique_id, &salt, &client.cert_pem).status_code,
            200,
            "{name}"
        );

        let mut q = Query::default();
        q.insert("uniqueid", &client.unique_id);
        q.insert("clientchallenge", &challenge);
        let reply = state.handle(&q);
        assert_eq!(reply.status_code, 400, "{name}: {reply:?}");
        assert_eq!(reply.fields.get("paired").map(String::as_str), Some("0"));
        assert!(!reply.fields.contains_key("challengeresponse"), "{name}");

        // The failed challenge drops the session instead of leaving partial state.
        let mut q = Query::default();
        q.insert("uniqueid", &client.unique_id);
        q.insert("clientchallenge", &hex::encode_upper(&[0u8; 16]));
        let reply = state.handle(&q);
        assert_eq!(reply.status_code, 400, "{name}: {reply:?}");
        assert_eq!(
            reply.status_message.as_deref(),
            Some("Invalid uniqueid"),
            "{name}"
        );
        assert!(!state.is_paired(&client.unique_id));
    }
}

#[test]
fn rejects_invalid_server_challenge_response_lengths() {
    let cases = [
        ("empty", String::new()),
        ("odd-hex", "0".to_string()),
        ("malformed", "zz".to_string()),
        ("truncated-block", hex::encode_upper(&[0u8; 16])),
        ("truncated", hex::encode_upper(&[0u8; 31])),
        ("oversized", hex::encode_upper(&[0u8; 33])),
        ("oversized-multiblock", hex::encode_upper(&[0u8; 48])),
    ];
    for (name, response) in cases {
        let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
        let trusted = Arc::new(TrustedCerts::default());
        let state = PairingState::new("1234", identity, Arc::clone(&trusted));
        let client = ClientIdentity::generate(name).unwrap();
        let salt = random_bytes::<16>().unwrap();
        let key = pin_key(&salt, "1234");
        assert_eq!(
            get_server_cert(&state, &client.unique_id, &salt, &client.cert_pem).status_code,
            200,
            "{name}"
        );

        let encrypted_challenge =
            hex::encode_upper(&aes_ecb_encrypt(&key, &random_bytes::<16>().unwrap()));
        let mut q = Query::default();
        q.insert("uniqueid", &client.unique_id);
        q.insert("clientchallenge", &encrypted_challenge);
        assert_eq!(state.handle(&q).status_code, 200, "{name}");

        let mut q = Query::default();
        q.insert("uniqueid", &client.unique_id);
        q.insert("serverchallengeresp", &response);
        let reply = state.handle(&q);
        assert_eq!(reply.status_code, 400, "{name}: {reply:?}");
        assert_eq!(reply.fields.get("paired").map(String::as_str), Some("0"));
        assert!(!reply.fields.contains_key("pairingsecret"), "{name}");

        // The failed response drops the session, so a later valid-shaped
        // response cannot advance or reveal the pairing secret.
        let mut q = Query::default();
        q.insert("uniqueid", &client.unique_id);
        q.insert("serverchallengeresp", &hex::encode_upper(&[0u8; 32]));
        let reply = state.handle(&q);
        assert_eq!(reply.status_code, 400, "{name}: {reply:?}");
        assert_eq!(
            reply.status_message.as_deref(),
            Some("Invalid uniqueid"),
            "{name}"
        );
        assert!(!reply.fields.contains_key("pairingsecret"), "{name}");
        assert!(!state.is_paired(&client.unique_id));
    }
}

#[test]
fn bounds_pending_pairing_sessions_evicts_oldest_unstarted() {
    let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
    let trusted = Arc::new(TrustedCerts::default());
    let state = PairingState::new("1234", identity, Arc::clone(&trusted));
    let client = ClientIdentity::generate("session-cap").unwrap();
    let salt = random_bytes::<16>().unwrap();
    let key = pin_key(&salt, "1234");
    let encrypted_challenge =
        hex::encode_upper(&aes_ecb_encrypt(&key, &random_bytes::<16>().unwrap()));

    for i in 0..MAX_PENDING_SESSIONS {
        let unique_id = format!("cap-{i:02}");
        assert_eq!(
            get_server_cert(&state, &unique_id, &salt, &client.cert_pem).status_code,
            200,
            "session {i}"
        );
    }

    // Progress cap-00 so it must not be evicted; oldest unstarted is cap-01.
    let mut q = Query::default();
    q.insert("uniqueid", "cap-00");
    q.insert("clientchallenge", &encrypted_challenge);
    assert_eq!(state.handle(&q).status_code, 200);

    // Table is full: a legitimate new attempt evicts the oldest unstarted
    // GetServerCert session (cap-01), not progressed sessions.
    let reply = get_server_cert(&state, "cap-overflow", &salt, &client.cert_pem);
    assert_eq!(reply.status_code, 200, "{reply:?}");

    let mut q = Query::default();
    q.insert("uniqueid", "cap-01");
    q.insert("clientchallenge", &encrypted_challenge);
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 400, "{reply:?}");
    assert_eq!(reply.status_message.as_deref(), Some("Invalid uniqueid"));

    // A second admission at capacity evicts the next oldest unstarted
    // session (cap-02), still leaving progressed cap-00 alone.
    let reply = get_server_cert(&state, "cap-overflow-2", &salt, &client.cert_pem);
    assert_eq!(reply.status_code, 200, "{reply:?}");
    let mut q = Query::default();
    q.insert("uniqueid", "cap-02");
    q.insert("clientchallenge", &encrypted_challenge);
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 400, "{reply:?}");
    assert_eq!(reply.status_message.as_deref(), Some("Invalid uniqueid"));

    // Progressed cap-00 survived both evictions and can continue the ladder.
    let mut q = Query::default();
    q.insert("uniqueid", "cap-00");
    q.insert("serverchallengeresp", &hex::encode_upper(&[0u8; 32]));
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 200, "{reply:?}");
    assert!(reply.fields.contains_key("pairingsecret"));

    // Newer unstarted sessions and both overflow attempts remain usable.
    for unique_id in ["cap-63", "cap-overflow", "cap-overflow-2"] {
        let mut q = Query::default();
        q.insert("uniqueid", unique_id);
        q.insert("clientchallenge", &encrypted_challenge);
        let reply = state.handle(&q);
        assert_eq!(reply.status_code, 200, "{unique_id}: {reply:?}");
    }
}

#[test]
fn full_progressed_pairing_sessions_refuse_new_admission() {
    let identity = ServerIdentity::generate("apollo-rs-test").unwrap();
    let trusted = Arc::new(TrustedCerts::default());
    let state = PairingState::new("1234", identity, Arc::clone(&trusted));
    let client = ClientIdentity::generate("session-cap-progressed").unwrap();
    let salt = random_bytes::<16>().unwrap();
    let key = pin_key(&salt, "1234");
    let encrypted_challenge =
        hex::encode_upper(&aes_ecb_encrypt(&key, &random_bytes::<16>().unwrap()));

    for i in 0..MAX_PENDING_SESSIONS {
        let unique_id = format!("cap-{i:02}");
        assert_eq!(
            get_server_cert(&state, &unique_id, &salt, &client.cert_pem).status_code,
            200,
            "session {i}"
        );
        let mut q = Query::default();
        q.insert("uniqueid", &unique_id);
        q.insert("clientchallenge", &encrypted_challenge);
        let reply = state.handle(&q);
        assert_eq!(reply.status_code, 200, "challenge {i}: {reply:?}");
    }

    // Every slot holds a progressed handshake, so admission must refuse
    // without evicting any live session.
    let reply = get_server_cert(&state, "cap-overflow", &salt, &client.cert_pem);
    assert_eq!(reply.status_code, 503, "{reply:?}");
    assert_eq!(
        reply.status_message.as_deref(),
        Some("Too many pending pairing sessions")
    );

    let mut q = Query::default();
    q.insert("uniqueid", "cap-overflow");
    q.insert("clientchallenge", &encrypted_challenge);
    let reply = state.handle(&q);
    assert_eq!(reply.status_code, 400, "{reply:?}");
    assert_eq!(reply.status_message.as_deref(), Some("Invalid uniqueid"));

    // All existing progressed sessions remain usable.
    for i in 0..MAX_PENDING_SESSIONS {
        let unique_id = format!("cap-{i:02}");
        let mut q = Query::default();
        q.insert("uniqueid", &unique_id);
        q.insert("serverchallengeresp", &hex::encode_upper(&[0u8; 32]));
        let reply = state.handle(&q);
        assert_eq!(reply.status_code, 200, "{unique_id}: {reply:?}");
        assert!(reply.fields.contains_key("pairingsecret"), "{unique_id}");
    }
}

#[test]
fn serverinfo_and_applist_route() {
    let config = Config {
        pin: "1234".to_string(),
        ..Config::default()
    };
    let host = Host::new(config).unwrap();

    let request = Request {
        method: "GET".to_string(),
        path: "/serverinfo".to_string(),
        query: Query::default(),
        peer: None,
        secure: false,
    };
    let (status, body) = host.handle(&request);
    assert_eq!(status, 200);
    assert!(body.contains("<PairStatus>0</PairStatus>"));
    assert!(body.contains("<VideoCodec>HEVC</VideoCodec>"));

    let request = Request {
        method: "GET".to_string(),
        path: "/applist".to_string(),
        query: Query::default(),
        peer: None,
        secure: true,
    };
    let (status, body) = host.handle(&request);
    assert_eq!(status, 200);
    assert!(body.contains("<AppTitle>Desktop</AppTitle>"));
}
