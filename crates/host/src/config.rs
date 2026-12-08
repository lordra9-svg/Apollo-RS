// SPDX-License-Identifier: Apache-2.0
//! Host configuration. Deliberately plain (no config file yet): the CLI maps
//! flags onto this struct, which keeps the core testable without I/O.

use starfire_protocol::hex;
use starfire_protocol::pairing::crypto::random_bytes;

#[derive(Debug, Clone)]
pub struct Config {
    /// Name advertised in /serverinfo.
    pub host_name: String,
    /// Address the listeners bind to.
    pub bind: String,
    /// Address advertised to clients in /serverinfo and RTSP URLs.
    pub local_ip: String,
    pub http_port: u16,
    pub https_port: u16,
    pub rtsp_port: u16,
    /// Four-digit pairing PIN. Pairing is refused unless this is set.
    pub pin: String,
    pub app_version: String,
    pub gfe_version: String,
    /// Stable host identity (hex). Random per process unless persisted.
    pub server_unique_id: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host_name: "Apollo-RS".to_string(),
            bind: "0.0.0.0".to_string(),
            local_ip: "127.0.0.1".to_string(),
            http_port: 47989,
            https_port: 47984,
            rtsp_port: 48010,
            pin: "1234".to_string(),
            app_version: "0.1.0".to_string(),
            gfe_version: "3.23.0.74".to_string(),
            server_unique_id: hex::encode_upper(&random_bytes::<16>().unwrap_or([0u8; 16])),
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if self.pin.len() != 4 || !self.pin.chars().all(|c| c.is_ascii_digit()) {
            return Err("pin must be exactly four ASCII digits".to_string());
        }
        if self.http_port == self.https_port {
            return Err("http and https ports must differ".to_string());
        }
        Ok(())
    }
}
