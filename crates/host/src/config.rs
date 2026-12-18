// SPDX-License-Identifier: Apache-2.0
//! Host configuration. Deliberately plain (no config file yet): the CLI maps
//! flags onto this struct, which keeps the core testable without I/O.

use starfire_protocol::hex;
use starfire_protocol::pairing::crypto::random_bytes;

#[derive(Clone)]
pub struct Config {
    /// Name advertised in /serverinfo.
    pub host_name: String,
    /// Address the listeners bind to.
    pub bind: String,
    /// Address advertised to clients in /serverinfo and RTSP URLs.
    pub local_ip: String,
    /// Manually configured public address advertised as ExternalIP; empty when unset.
    pub external_ip: String,
    pub http_port: u16,
    pub https_port: u16,
    pub rtsp_port: u16,
    /// Four-digit pairing PIN. Pairing is refused unless this is set.
    pub pin: String,
    /// Whether /pair accepts new pairings (C++ enable_pairing).
    pub enable_pairing: bool,
    pub app_version: String,
    pub gfe_version: String,
    /// Stable host identity (hex). Random per process unless persisted.
    pub server_unique_id: String,
    /// Largest video packet offered to clients; 0 = stock 1400-byte limit.
    pub max_video_packet: u16,
    /// Video socket SO_SNDBUF, in KiB.
    pub video_send_buffer_kb: u32,
    /// Poll capture at 1 ms for present-paced capture.
    pub vrr_low_latency: bool,
    /// Hold an unchanged primary framebuffer for up to 50 ms (KMS, opt-in).
    pub vrr_frame_dedupe: bool,
    /// auto | static | hdr10plus | nvidia_rtx.
    pub hdr_dynamic_backend: String,
    /// Directory holding the persisted host cert.pem/key.pem. None = generate
    /// an ephemeral identity per process, like before.
    pub identity_dir: Option<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("host_name", &self.host_name)
            .field("bind", &self.bind)
            .field("local_ip", &self.local_ip)
            .field("external_ip", &self.external_ip)
            .field("http_port", &self.http_port)
            .field("https_port", &self.https_port)
            .field("rtsp_port", &self.rtsp_port)
            .field("pin", &"<redacted>")
            .field("enable_pairing", &self.enable_pairing)
            .field("app_version", &self.app_version)
            .field("gfe_version", &self.gfe_version)
            .field("server_unique_id", &self.server_unique_id)
            .field("max_video_packet", &self.max_video_packet)
            .field("video_send_buffer_kb", &self.video_send_buffer_kb)
            .field("vrr_low_latency", &self.vrr_low_latency)
            .field("vrr_frame_dedupe", &self.vrr_frame_dedupe)
            .field("hdr_dynamic_backend", &self.hdr_dynamic_backend)
            .field("identity_dir", &self.identity_dir)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host_name: "Apollo-RS".to_string(),
            bind: "0.0.0.0".to_string(),
            local_ip: "127.0.0.1".to_string(),
            external_ip: String::new(),
            http_port: 47989,
            https_port: 47984,
            rtsp_port: 48010,
            pin: "1234".to_string(),
            enable_pairing: true,
            app_version: "0.1.0".to_string(),
            gfe_version: "3.23.0.74".to_string(),
            server_unique_id: hex::encode_upper(&random_bytes::<16>().unwrap_or([0u8; 16])),
            max_video_packet: 0,
            video_send_buffer_kb: 1024,
            vrr_low_latency: false,
            vrr_frame_dedupe: false,
            hdr_dynamic_backend: "auto".to_string(),
            identity_dir: None,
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
        if self.local_ip.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("local_ip {:?} is not an IP address", self.local_ip));
        }
        if self.max_video_packet > 8192 {
            return Err("max_video_packet must be at most 8192".to_string());
        }
        if !(256..=65536).contains(&self.video_send_buffer_kb) {
            return Err("video_send_buffer_kb must be 256..=65536".to_string());
        }
        if !crate::hdr::valid_requested(&self.hdr_dynamic_backend) {
            return Err(format!(
                "hdr_dynamic_backend {:?} is not auto/static/hdr10plus/nvidia_rtx",
                self.hdr_dynamic_backend
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_pin() {
        let config = Config {
            pin: "9876".to_string(),
            ..Config::default()
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("Config"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("\"9876\""));
    }

    #[test]
    fn defaults_match_documented_values() {
        let config = Config::default();
        assert!(config.enable_pairing);
        assert_eq!(config.max_video_packet, 0);
        assert_eq!(config.video_send_buffer_kb, 1024);
        assert!(!config.vrr_low_latency);
        assert!(!config.vrr_frame_dedupe);
        assert_eq!(config.hdr_dynamic_backend, "auto");
    }

    #[test]
    fn validate_requires_an_ip_local_address() {
        assert!(Config::default().validate().is_ok());
        let ipv6 = Config {
            local_ip: "fd00::1".to_string(),
            ..Config::default()
        };
        assert!(ipv6.validate().is_ok());
        let hostname = Config {
            local_ip: "host.local".to_string(),
            ..Config::default()
        };
        assert!(hostname.validate().is_err());
    }

    #[test]
    fn validate_rejects_unknown_hdr_backend() {
        assert!(Config::default().validate().is_ok());
        let known = Config {
            hdr_dynamic_backend: "nvidia_rtx".to_string(),
            ..Config::default()
        };
        assert!(known.validate().is_ok());
        let bogus = Config {
            hdr_dynamic_backend: "bogus".to_string(),
            ..Config::default()
        };
        assert!(bogus.validate().is_err());
    }

    #[test]
    fn validate_rejects_oversized_packet_and_small_buffer() {
        let oversized = Config {
            max_video_packet: 8193,
            ..Config::default()
        };
        assert!(oversized.validate().is_err());

        let small_buffer = Config {
            video_send_buffer_kb: 128,
            ..Config::default()
        };
        assert!(small_buffer.validate().is_err());
    }
}
