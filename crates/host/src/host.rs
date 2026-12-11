// SPDX-License-Identifier: Apache-2.0
//! The host: owns config + pairing state + the app catalog and serves the
//! GameStream control endpoints over HTTP (47989) and mTLS HTTPS (47984).

use std::io;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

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
        let identity = ServerIdentity::generate(&config.host_name)
            .map_err(|e| format!("host identity: {e}"))?;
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
        match request.path.as_str() {
            "/serverinfo" => {
                let paired = request
                    .query
                    .get("uniqueid")
                    .map(|id| self.pairing.is_paired(id))
                    .unwrap_or(false);
                (
                    200,
                    serverinfo::render(&self.config, paired, request.peer.map(|p| p.ip())),
                )
            }
            "/pair" => {
                let reply = self.pairing.handle(&request.query);
                (reply.status_code, reply.to_xml())
            }
            "/applist" => (200, self.apps.to_xml()),
            "/launch" | "/resume" => {
                let paired = request
                    .query
                    .get("uniqueid")
                    .map(|id| self.pairing.is_paired(id))
                    .unwrap_or(false);
                if !paired {
                    return (401, error_xml(401, "Client is not paired"));
                }
                let body = format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<root status_code=\"200\">\n\
  <sessionUrl0>rtsp://{ip}:{port}</sessionUrl0>\n\
  <gamesession>1</gamesession>\n\
</root>\n",
                    ip = self.config.local_ip,
                    port = self.config.rtsp_port
                );
                (200, body)
            }
            "/cancel" => (
                200,
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<root status_code=\"200\"/>\n"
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
        std::thread::spawn(move || {
            for stream in http.incoming() {
                match stream {
                    Ok(stream) => {
                        let state = Arc::clone(&http_state);
                        std::thread::spawn(move || {
                            if let Err(e) = handle_http(stream, &state) {
                                tracing::debug!("http connection: {e}");
                            }
                        });
                    }
                    Err(e) => tracing::warn!("http accept: {e}"),
                }
            }
        });

        let tls: Arc<ServerConfig> =
            crate::tls::server_config(state.pairing.identity(), Arc::clone(&state.trusted))?;
        for stream in https.incoming() {
            match stream {
                Ok(stream) => {
                    let state = Arc::clone(&state);
                    let tls = Arc::clone(&tls);
                    std::thread::spawn(move || {
                        if let Err(e) = handle_https(stream, tls, &state) {
                            tracing::debug!("https connection: {e}");
                        }
                    });
                }
                Err(e) => tracing::warn!("https accept: {e}"),
            }
        }
        Ok(())
    }
}

fn handle_http(mut stream: TcpStream, state: &Host) -> io::Result<()> {
    let peer = stream.peer_addr().ok();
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

fn handle_https(stream: TcpStream, config: Arc<ServerConfig>, state: &Host) -> io::Result<()> {
    let peer = stream.peer_addr().ok();
    let connection =
        rustls::ServerConnection::new(config).map_err(|e| io::Error::other(e.to_string()))?;
    let mut tls = rustls::StreamOwned::new(connection, stream);
    let Some(mut request) = http::read_request(&mut tls)? else {
        return Ok(());
    };
    request.peer = peer;
    let (status, body) = state.handle(&request);
    http::write_response(
        &mut tls,
        status,
        reason(status),
        "text/xml; charset=utf-8",
        &body,
    )
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    }
}

fn error_xml(status: u16, message: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<root status_code=\"{status}\" status_message=\"{message}\"/>\n"
    )
}
