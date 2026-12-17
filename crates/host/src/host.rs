// SPDX-License-Identifier: Apache-2.0
//! The host: owns config + pairing state + the app catalog and serves the
//! GameStream control endpoints over HTTP (47989) and mTLS HTTPS (47984).

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ServerConfig;

use crate::applist::AppList;
use crate::config::Config;
use crate::http::{self, Request};
use crate::identity::ServerIdentity;
use crate::pairing::{PairingState, TrustedCerts};
use crate::serverinfo;

pub struct Host {
    pub config: Arc<Config>,
    pub pairing: Arc<PairingState>,
    pub trusted: Arc<TrustedCerts>,
    pub apps: AppList,
}

impl Host {
    pub fn new(config: Config) -> Result<Self, String> {
        config.validate()?;
        let identity = match config.identity_dir.as_deref() {
            Some(dir) => ServerIdentity::load_or_generate(std::path::Path::new(dir), &config.host_name)
                .map_err(|e| format!("host identity: {e}"))?,
            None => ServerIdentity::generate(&config.host_name)
                .map_err(|e| format!("host identity: {e}"))?,
        };
        let trusted = Arc::new(TrustedCerts::default());
        let pairing = Arc::new(PairingState::new(
            &config.pin,
            identity,
            Arc::clone(&trusted),
        ));
        Ok(Self {
            config: Arc::new(config),
            pairing,
            trusted,
            apps: AppList::default(),
        })
    }

    /// Route one GameStream request. Returns (HTTP status, XML body).
    pub fn handle(&self, request: &Request) -> (u16, String) {
        if request.method != "GET" {
            return (405, error_xml(405, "Method not allowed"));
        }
        // The C++ host registers /applist, /launch, /resume and /cancel only on
        // its TLS listener; plain HTTP serves just /serverinfo and /pair.
        if !request.secure && !matches!(request.path.as_str(), "/serverinfo" | "/pair") {
            return (404, error_xml(404, "Not found"));
        }
        match request.path.as_str() {
            "/serverinfo" => {
                // Parity with the C++ host: PairStatus is 1 only over HTTPS
                // (where the client certificate is verified) and only when the
                // query names a uniqueid. Plain HTTP always reports 0.
                let paired = request.secure && request.query.get("uniqueid").is_some();
                (
                    200,
                    serverinfo::render(&self.config, paired, request.peer.map(|p| p.ip())),
                )
            }
            "/pair" => {
                if !self.config.enable_pairing {
                    return (403, error_xml(403, "Pairing is disabled for this instance"));
                }
                let reply = self.pairing.handle(&request.query);
                (reply.status_code, reply.to_xml())
            }
            "/applist" => (200, self.apps.to_xml()),
            "/launch" | "/resume" => {
                // Client authentication is the mTLS certificate (these routes
                // are TLS-only); the C++ host does not require a uniqueid query
                // parameter, and Artemis-Qt sends none on launch/resume.
                if request.path == "/launch" {
                    if let Err((status, message)) = resolve_launch_app(&self.apps, &request.query) {
                        return (status, error_xml(status, &message));
                    }
                    if let Err((status, message)) = validate_launch_params(&request.query) {
                        return (status, error_xml(status, message));
                    }
                } else if let Err((status, message)) = validate_resume_params(&request.query) {
                    return (status, error_xml(status, message));
                }
                (200, session_body(&request.path, &self.config.local_ip, self.config.rtsp_port))
            }
            "/cancel" => (
                200,
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<root status_code=\"200\">\n\
  <cancel>1</cancel>\n\
</root>\n"
                    .to_string(),
            ),
            _ => (404, error_xml(404, "Not found")),
        }
    }

    /// Bind the configured ports and serve until the process exits.
    pub fn serve(self) -> Result<(), String> {
        let http = TcpListener::bind((self.config.bind.as_str(), self.config.http_port))
            .map_err(|e| format!("bind HTTP :{}: {e}", self.config.http_port))?;
        let https = TcpListener::bind((self.config.bind.as_str(), self.config.https_port))
            .map_err(|e| format!("bind HTTPS :{}: {e}", self.config.https_port))?;
        self.serve_with_listeners(http, https)
    }

    /// Serve on already-bound listeners (tests bind :0 to avoid port clashes).
    pub fn serve_with_listeners(self, http: TcpListener, https: TcpListener) -> Result<(), String> {
        let state = Arc::new(self);
        let http_state = Arc::clone(&state);
        let http_connections = Arc::new(AtomicUsize::new(0));
        std::thread::Builder::new()
            .name("apollo-http-accept".to_string())
            .spawn(move || {
                for stream in http.incoming() {
                    match stream {
                        Ok(stream) => {
                            let Some(permit) = ConnectionPermit::try_acquire(
                                &http_connections,
                                MAX_HTTP_CONNECTIONS,
                            ) else {
                                tracing::warn!("http connection limit reached; dropping peer");
                                continue;
                            };
                            let deadline = Deadline::from_now(CONNECTION_DEADLINE);
                            let state = Arc::clone(&http_state);
                            if let Err(e) = std::thread::Builder::new()
                                .name("apollo-http".to_string())
                                .spawn(move || {
                                    let _permit = permit;
                                    if let Err(e) = handle_http(stream, deadline, &state) {
                                        tracing::debug!("http connection: {e}");
                                    }
                                })
                            {
                                tracing::warn!("http worker spawn: {e}");
                            }
                        }
                        Err(e) => tracing::warn!("http accept: {e}"),
                    }
                }
            })
            .map_err(|e| format!("spawn HTTP accept thread: {e}"))?;

        let tls: Arc<ServerConfig> =
            crate::tls::server_config(state.pairing.identity(), Arc::clone(&state.trusted))?;
        let https_connections = Arc::new(AtomicUsize::new(0));
        for stream in https.incoming() {
            match stream {
                Ok(stream) => {
                    let Some(permit) =
                        ConnectionPermit::try_acquire(&https_connections, MAX_HTTPS_CONNECTIONS)
                    else {
                        tracing::warn!("https connection limit reached; dropping peer");
                        continue;
                    };
                    let deadline = Deadline::from_now(CONNECTION_DEADLINE);
                    let state = Arc::clone(&state);
                    let tls = Arc::clone(&tls);
                    if let Err(e) = std::thread::Builder::new()
                        .name("apollo-https".to_string())
                        .spawn(move || {
                            let _permit = permit;
                            if let Err(e) = handle_https(stream, deadline, tls, &state) {
                                tracing::debug!("https connection: {e}");
                            }
                        })
                    {
                        tracing::warn!("https worker spawn: {e}");
                    }
                }
                Err(e) => tracing::warn!("https accept: {e}"),
            }
        }
        Ok(())
    }
}

const CONNECTION_DEADLINE: Duration = Duration::from_secs(10);
/// The platform socket timeout APIs reject zero/near-zero durations; clamp to
/// 1 ms so an almost-expired deadline becomes an immediate timed-out read.
const MIN_SOCKET_TIMEOUT: Duration = Duration::from_millis(1);
/// Plain HTTP and HTTPS get independent budgets so unauthenticated HTTP
/// traffic cannot starve established mTLS clients.
const MAX_HTTP_CONNECTIONS: usize = 64;
const MAX_HTTPS_CONNECTIONS: usize = 128;

fn deadline_exceeded() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "connection deadline exceeded")
}

#[derive(Debug, Clone, Copy)]
struct Deadline {
    at: Instant,
}

impl Deadline {
    fn from_now(timeout: Duration) -> Self {
        Self {
            at: Instant::now() + timeout,
        }
    }

    fn remaining_at(&self, now: Instant) -> Option<Duration> {
        self.at
            .checked_duration_since(now)
            .filter(|remaining| !remaining.is_zero())
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.remaining_at(Instant::now())
            .ok_or_else(deadline_exceeded)
    }
}

struct DeadlineStream {
    stream: TcpStream,
    deadline: Deadline,
}

impl DeadlineStream {
    fn new(stream: TcpStream, deadline: Deadline) -> Self {
        Self { stream, deadline }
    }

    fn timeout_for_next_op(&self) -> io::Result<Duration> {
        let remaining = self.deadline.remaining()?;
        Ok(remaining.max(MIN_SOCKET_TIMEOUT))
    }
}

fn map_timeout(err: io::Error) -> io::Error {
    match err.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => deadline_exceeded(),
        _ => err,
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = self.timeout_for_next_op()?;
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.read(buf).map_err(map_timeout)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = self.timeout_for_next_op()?;
        self.stream.set_write_timeout(Some(timeout))?;
        self.stream.write(buf).map_err(map_timeout)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

struct ConnectionPermit(Arc<AtomicUsize>);

impl ConnectionPermit {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_http(stream: TcpStream, deadline: Deadline, state: &Host) -> io::Result<()> {
    let peer = stream.peer_addr().ok();
    let mut stream = DeadlineStream::new(stream, deadline);
    let Some(mut request) = http::read_request(&mut stream)? else {
        return Ok(());
    };
    request.peer = peer;
    let (status, body) = state.handle(&request);
    http::write_response(
        &mut stream,
        status,
        reason(status),
        "text/xml; charset=utf-8",
        &body,
    )
}

fn handle_https(
    stream: TcpStream,
    deadline: Deadline,
    config: Arc<ServerConfig>,
    state: &Host,
) -> io::Result<()> {
    let peer = stream.peer_addr().ok();
    let connection =
        rustls::ServerConnection::new(config).map_err(|e| io::Error::other(e.to_string()))?;
    let mut tls = rustls::StreamOwned::new(connection, DeadlineStream::new(stream, deadline));
    let Some(mut request) = http::read_request(&mut tls)? else {
        return Ok(());
    };
    request.peer = peer;
    request.secure = true;
    let (status, body) = state.handle(&request);
    http::write_response(
        &mut tls,
        status,
        reason(status),
        "text/xml; charset=utf-8",
        &body,
    )
}

/// Stream parameters the C++ host requires on /launch (clients such as
/// Artemis-Qt always send them): rikey, rikeyid and localAudioPlayMode.
fn validate_launch_params(query: &crate::http::Query) -> Result<(), (u16, &'static str)> {
    for key in ["rikey", "rikeyid", "localAudioPlayMode"] {
        if query.get(key).is_none() {
            return Err((400, "Missing a required launch parameter"));
        }
    }
    Ok(())
}

/// The C++ host requires rikey and rikeyid on /resume as well; localAudioPlayMode
/// is optional there (newer clients send it).
fn validate_resume_params(query: &crate::http::Query) -> Result<(), (u16, &'static str)> {
    for key in ["rikey", "rikeyid"] {
        if query.get(key).is_none() {
            return Err((400, "Missing a required resume parameter"));
        }
    }
    Ok(())
}

/// Resolve the application a /launch request names, matching the C++ host:
/// `appid` is looked up by id and `appuuid` by UUID; a missing id/uuid pair is
/// a 400 and an unknown app is a 404.
fn resolve_launch_app<'a>(apps: &'a AppList, query: &crate::http::Query) -> Result<&'a crate::applist::App, (u16, String)> {
    let appid = query.get("appid");
    let appuuid = query.get("appuuid").unwrap_or("");
    if appid.is_none() && appuuid.is_empty() {
        return Err((400, "Missing a required launch parameter".to_string()));
    }
    let by_id = appid.and_then(|value| value.parse::<u32>().ok());
    if let Some(app) = apps.apps.iter().find(|app| {
        by_id == Some(app.id) || (!appuuid.is_empty() && app.uuid == appuuid)
    }) {
        return Ok(app);
    }
    // The C++ host logs the requested id/uuid but returns this fixed message.
    Err((404, "Cannot find requested application".to_string()))
}

/// Success response for /launch and /resume. The C++ host returns
/// `<gamesession>1</gamesession>` for launch and `<resume>1</resume>` for resume.
fn session_body(path: &str, ip: &str, port: u16) -> String {
    let field = if path == "/resume" { "resume" } else { "gamesession" };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<root status_code=\"200\">\n\
  <sessionUrl0>rtsp://{ip}:{port}</sessionUrl0>\n\
  <{field}>1</{field}>\n\
</root>\n"
    )
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn error_xml(status: u16, message: &str) -> String {
    let message = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<root status_code=\"{status}\" status_message=\"{message}\"/>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(pairs: &[(&str, &str)]) -> crate::http::Query {
        let mut query = crate::http::Query::default();
        for (key, value) in pairs {
            query.insert(key, value);
        }
        query
    }

    #[test]
    fn pairing_can_be_disabled() {
        let request = Request {
            method: "GET".to_string(),
            path: "/pair".to_string(),
            query: crate::http::Query::default(),
            peer: None,
            secure: false,
        };
        let disabled = Config {
            enable_pairing: false,
            ..Config::default()
        };
        let host = Host::new(disabled).unwrap();
        let (status, body) = host.handle(&request);
        assert_eq!(status, 403);
        assert!(body.contains("Pairing is disabled"), "{body}");

        let host = Host::new(Config::default()).unwrap();
        let (status, _) = host.handle(&request);
        assert_eq!(status, 400);
    }

    #[test]
    fn launch_requires_stream_parameters() {
        assert_eq!(
            validate_launch_params(&query(&[("appid", "1")])).unwrap_err().0,
            400
        );
        let full = query(&[
            ("appid", "1"),
            ("rikey", "AB"),
            ("rikeyid", "1"),
            ("localAudioPlayMode", "0"),
        ]);
        assert!(validate_launch_params(&full).is_ok());
        assert_eq!(resolve_launch_app(&AppList::default(), &full).unwrap().id, 1);
    }

    #[test]
    fn configured_identity_dir_is_reused() {
        let dir = std::env::temp_dir().join(format!(
            "apollo-rs-host-id-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let config = Config {
            identity_dir: Some(dir.to_string_lossy().into_owned()),
            ..Config::default()
        };
        let first = Host::new(config.clone()).unwrap();
        let second = Host::new(config).unwrap();
        assert_eq!(
            first.pairing.identity().cert_der,
            second.pairing.identity().cert_der
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_response_fields_follow_the_cpp_host() {
        let launch = session_body("/launch", "192.168.1.5", 48010);
        assert!(launch.contains("<sessionUrl0>rtsp://192.168.1.5:48010</sessionUrl0>"), "{launch}");
        assert!(launch.contains("<gamesession>1</gamesession>"), "{launch}");
        assert!(!launch.contains("<resume>"), "{launch}");

        let resume = session_body("/resume", "192.168.1.5", 48010);
        assert!(resume.contains("<resume>1</resume>"), "{resume}");
        assert!(!resume.contains("<gamesession>"), "{resume}");
    }

    #[test]
    fn launch_and_resume_authenticate_by_tls_not_uniqueid() {
        let host = Host::new(Config::default()).unwrap();
        let make = |path: &str, pairs: &[(&str, &str)]| {
            let mut query = crate::http::Query::default();
            for (key, value) in pairs {
                query.insert(key, value);
            }
            Request {
                method: "GET".to_string(),
                path: path.to_string(),
                query,
                peer: None,
                secure: true,
            }
        };

        let (status, body) = host.handle(&make(
            "/launch",
            &[
                ("appid", "1"),
                ("rikey", "AB"),
                ("rikeyid", "1"),
                ("localAudioPlayMode", "0"),
            ],
        ));
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<gamesession>1</gamesession>"), "{body}");

        let (status, body) =
            host.handle(&make("/resume", &[("rikey", "AB"), ("rikeyid", "1")]));
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<resume>1</resume>"), "{body}");
    }

    #[test]
    fn resume_requires_rikey_and_rikeyid() {
        assert_eq!(validate_resume_params(&query(&[])).unwrap_err().0, 400);
        assert_eq!(
            validate_resume_params(&query(&[("rikey", "AB")])).unwrap_err().0,
            400
        );
        assert!(validate_resume_params(&query(&[("rikey", "AB"), ("rikeyid", "1")])).is_ok());
    }

    #[test]
    fn reason_phrases_match_standard_http_names() {
        assert_eq!(reason(200), "OK");
        assert_eq!(reason(400), "Bad Request");
        assert_eq!(reason(403), "Forbidden");
        assert_eq!(reason(404), "Not Found");
        assert_eq!(reason(405), "Method Not Allowed");
    }

    #[test]
    fn connection_permits_are_bounded_and_isolated_per_listener() {
        let http = Arc::new(AtomicUsize::new(0));
        let https = Arc::new(AtomicUsize::new(0));
        let first = ConnectionPermit::try_acquire(&http, 1).unwrap();
        assert!(ConnectionPermit::try_acquire(&http, 1).is_none());
        // Exhausting the plain-HTTP budget must not consume HTTPS capacity.
        let second = ConnectionPermit::try_acquire(&https, 1).unwrap();
        assert!(ConnectionPermit::try_acquire(&https, 1).is_none());
        drop(first);
        let third = ConnectionPermit::try_acquire(&http, 1).unwrap();
        drop(second);
        drop(third);
        assert_eq!(http.load(Ordering::Acquire), 0);
        assert_eq!(https.load(Ordering::Acquire), 0);
    }

    #[test]
    fn trickling_client_is_cut_off_by_absolute_deadline() {
        use std::sync::mpsc;

        let host = Host::new(Config::default()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();

        let (started_tx, started_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let mut client = client;
        let writer = std::thread::spawn(move || {
            let request = b"GET /serverinfo HTTP/1.1\r\nHost: h\r\nX-Trickle: ";
            let mut index = 0usize;
            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                let byte = request[index % request.len()];
                if client.write_all(&[byte]).is_err() {
                    break;
                }
                index += 1;
                let _ = started_tx.send(());
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        // Wait for the first trickled byte before starting the absolute deadline.
        started_rx.recv().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let permit = ConnectionPermit::try_acquire(&connections, 1).unwrap();
        let deadline = Deadline::from_now(Duration::from_millis(150));
        let started = Instant::now();
        let worker = std::thread::spawn(move || {
            let _permit = permit;
            handle_http(server, deadline, &host)
        });

        let result = worker.join().unwrap();
        let elapsed = started.elapsed();
        let _ = stop_tx.send(());
        writer.join().unwrap();

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed >= Duration::from_millis(100),
            "deadline fired too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "deadline took too long: {elapsed:?}"
        );
        assert!(
            ConnectionPermit::try_acquire(&connections, 1).is_some(),
            "connection permit was not released after deadline"
        );
    }

    #[test]
    fn deadline_remaining_is_absolute_and_expires() {
        let start = Instant::now();
        let deadline = Deadline {
            at: start + Duration::from_secs(10),
        };
        assert_eq!(deadline.remaining_at(start), Some(Duration::from_secs(10)));
        assert_eq!(
            deadline.remaining_at(start + Duration::from_secs(9)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(deadline.remaining_at(start + Duration::from_secs(10)), None);
        assert_eq!(deadline.remaining_at(start + Duration::from_secs(11)), None);

        let expired = Deadline { at: start };
        assert_eq!(
            expired.remaining().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(deadline.remaining().is_ok());
    }

    #[test]
    fn error_xml_escapes_the_message() {
        let xml = error_xml(404, "a & <b>\"c\"");
        assert!(xml.contains("a &amp; &lt;b&gt;&quot;c&quot;"), "{xml}");
    }

    #[test]
    fn serverinfo_pair_status_requires_https_and_uniqueid() {
        let host = Host::new(Config::default()).unwrap();
        let make = |secure: bool, uniqueid: Option<&str>| {
            let mut query = crate::http::Query::default();
            if let Some(id) = uniqueid {
                query.insert("uniqueid", id);
            }
            Request {
                method: "GET".to_string(),
                path: "/serverinfo".to_string(),
                query,
                peer: None,
                secure,
            }
        };
        let (_, body) = host.handle(&make(true, Some("abc")));
        assert!(body.contains("<PairStatus>1</PairStatus>"), "{body}");
        let (_, body) = host.handle(&make(true, None));
        assert!(body.contains("<PairStatus>0</PairStatus>"), "{body}");
        let (_, body) = host.handle(&make(false, Some("abc")));
        assert!(body.contains("<PairStatus>0</PairStatus>"), "{body}");
    }

    #[test]
    fn cancel_returns_the_cancel_field() {
        let host = Host::new(Config::default()).unwrap();
        let request = Request {
            method: "GET".to_string(),
            path: "/cancel".to_string(),
            query: crate::http::Query::default(),
            peer: None,
            secure: true,
        };
        let (status, body) = host.handle(&request);
        assert_eq!(status, 200);
        assert!(body.contains("<cancel>1</cancel>"), "{body}");
    }

    #[test]
    fn plain_http_only_serves_serverinfo_and_pair() {
        let host = Host::new(Config::default()).unwrap();
        for path in ["/applist", "/launch", "/resume", "/cancel"] {
            let request = Request {
                method: "GET".to_string(),
                path: path.to_string(),
                query: crate::http::Query::default(),
                peer: None,
                secure: false,
            };
            let (status, _) = host.handle(&request);
            assert_eq!(status, 404, "{path}");
        }
        for path in ["/serverinfo", "/pair"] {
            let request = Request {
                method: "GET".to_string(),
                path: path.to_string(),
                query: crate::http::Query::default(),
                peer: None,
                secure: false,
            };
            let (status, _) = host.handle(&request);
            assert_ne!(status, 404, "{path}");
        }
    }

    #[test]
    fn launch_resolves_known_apps_and_rejects_unknown() {
        let apps = AppList::default();
        assert_eq!(
            resolve_launch_app(&apps, &query(&[("appid", "1")])).unwrap().title,
            "Desktop"
        );
        assert_eq!(
            resolve_launch_app(&apps, &query(&[("appid", "2")])).unwrap().title,
            "Steam Big Picture"
        );
        assert_eq!(
            resolve_launch_app(&apps, &query(&[("appid", "1"), ("appuuid", "x")])).unwrap().id,
            1
        );
        assert_eq!(resolve_launch_app(&apps, &query(&[("appid", "99")])).unwrap_err().0, 404);
        assert_eq!(resolve_launch_app(&apps, &query(&[("appid", "abc")])).unwrap_err().0, 404);
        assert_eq!(resolve_launch_app(&apps, &query(&[("appuuid", "ABC")])).unwrap_err().0, 404);
        let uuid = apps.apps[1].uuid.clone();
        assert_eq!(
            resolve_launch_app(&apps, &query(&[("appuuid", &uuid)])).unwrap().id,
            2
        );
        // appuuid resolves even when appid is present but unknown, like the C++ host.
        assert_eq!(
            resolve_launch_app(&apps, &query(&[("appid", "99"), ("appuuid", &uuid)]))
                .unwrap()
                .id,
            2
        );
        assert_eq!(resolve_launch_app(&apps, &query(&[])).unwrap_err().0, 400);
    }
}
