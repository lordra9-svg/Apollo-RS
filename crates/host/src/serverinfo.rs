// SPDX-License-Identifier: Apache-2.0
//! /serverinfo - the capability document Moonlight/Artemis read before pairing
//! and after. Field names are pinned to the capture documented by starfire
//! (docs/protocol/03-serverinfo-and-negotiation.md).

use crate::config::Config;
use std::net::{IpAddr, Ipv4Addr};

pub fn render(config: &Config, paired: bool, peer: Option<IpAddr>) -> String {
    let local_ip = advertised_local_ip(config, peer);
    let max_packet = crate::video_packet::configured(config.max_video_packet);
    let max_video_packet = if max_packet != 0 {
        format!("  <MaxVideoPacket>{max_packet}</MaxVideoPacket>\n")
    } else {
        String::new()
    };

    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<root status_code=\"200\">\n\
  <hostname>{hostname}</hostname>\n\
  <appversion>{app_version}</appversion>\n\
  <GfeVersion>{gfe_version}</GfeVersion>\n\
  <uniqueid>{unique_id}</uniqueid>\n\
  <HttpsPort>{https_port}</HttpsPort>\n\
  <ExternalPort>{http_port}</ExternalPort>\n\
  <MaxLumaPixelsHEVC>1869449984</MaxLumaPixelsHEVC>\n\
  <mac>00:00:00:00:00:00</mac>\n\
  <LocalIP>{local_ip}</LocalIP>\n\
  <ExternalIP>{external_ip}</ExternalIP>\n\
  <ServerCodecModeSupport>1573633</ServerCodecModeSupport>\n\
{max_video_packet}\
  <PairStatus>{pair_status}</PairStatus>\n\
  <currentgame>0</currentgame>\n\
  <currentgameuuid></currentgameuuid>\n\
  <state>SUNSHINE_SERVER_FREE</state>\n\
  <VideoCodec>HEVC</VideoCodec>\n\
</root>\n",
        hostname = escape(&config.host_name),
        app_version = escape(&config.app_version),
        gfe_version = escape(&config.gfe_version),
        unique_id = escape(&config.server_unique_id),
        https_port = config.https_port,
        http_port = config.http_port,
        local_ip = escape(&local_ip),
        external_ip = escape(&config.external_ip),
        max_video_packet = max_video_packet,
        pair_status = if paired { 1 } else { 0 },
    )
}

/// A CGNAT/Tailscale (100.64.0.0/10) or non-loopback IPv6 peer identifies the
/// path to the host, not its home LAN; report 127.0.0.1 so clients keep their
/// stored LAN address.
pub fn advertised_local_ip(config: &Config, peer: Option<IpAddr>) -> String {
    match peer {
        Some(IpAddr::V4(v4)) if is_shared_address_space(v4) => "127.0.0.1".to_string(),
        Some(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                // A mapped address is an IPv4 client on a dual-stack listener: apply the
                // IPv4 rule instead of treating every mapped LAN peer as remote.
                return advertised_local_ip(config, Some(IpAddr::V4(v4)));
            }
            if !v6.is_loopback() {
                "127.0.0.1".to_string()
            } else {
                config.local_ip.clone()
            }
        }
        _ => config.local_ip.clone(),
    }
}

fn is_shared_address_space(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn config() -> Config {
        Config::default()
    }

    #[test]
    fn reports_idle_state_like_the_cpp_host() {
        let xml = render(&Config::default(), false, None);
        assert!(xml.contains("<state>SUNSHINE_SERVER_FREE</state>"), "{xml}");
        assert!(xml.contains("<currentgame>0</currentgame>"), "{xml}");
        assert!(
            xml.contains("<currentgameuuid></currentgameuuid>"),
            "{xml}"
        );
    }

    #[test]
    fn advertises_external_ip_or_empty() {
        let mut config = config();
        assert!(render(&config, false, None).contains("<ExternalIP></ExternalIP>"));
        config.external_ip = "203.0.113.7".to_string();
        let xml = render(&config, false, None);
        assert!(xml.contains("<ExternalIP>203.0.113.7</ExternalIP>"));
    }

    #[test]
    fn advertises_jumbo_max_video_packet() {
        let mut config = config();
        config.max_video_packet = 8192;
        let xml = render(&config, false, None);
        assert!(xml.contains("<MaxVideoPacket>8192</MaxVideoPacket>"));
    }

    #[test]
    fn stock_packet_omits_max_video_packet() {
        let mut config = config();
        config.max_video_packet = 1400;
        assert!(!render(&config, false, None).contains("MaxVideoPacket"));
    }

    #[test]
    fn cgnat_peer_uses_loopback() {
        let config = config();
        let peer = Some(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)));
        assert_eq!(advertised_local_ip(&config, peer), "127.0.0.1");
    }

    #[test]
    fn lan_peer_uses_configured_address() {
        let mut config = config();
        config.local_ip = "192.168.1.10".to_string();
        let peer = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)));
        assert_eq!(advertised_local_ip(&config, peer), "192.168.1.10");
    }

    #[test]
    fn mapped_lan_peer_uses_configured_address() {
        let mut config = config();
        config.local_ip = "192.168.1.10".to_string();
        let peer = Some(IpAddr::V6(Ipv4Addr::new(192, 168, 1, 20).to_ipv6_mapped()));
        assert_eq!(advertised_local_ip(&config, peer), "192.168.1.10");
    }

    #[test]
    fn mapped_cgnat_peer_uses_loopback() {
        let config = config();
        let peer = Some(IpAddr::V6(Ipv4Addr::new(100, 64, 1, 2).to_ipv6_mapped()));
        assert_eq!(advertised_local_ip(&config, peer), "127.0.0.1");
    }

    #[test]
    fn ipv6_peer_uses_loopback() {
        let config = config();
        let peer = Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)));
        assert_eq!(advertised_local_ip(&config, peer), "127.0.0.1");
    }
}
