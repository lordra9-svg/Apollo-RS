// SPDX-License-Identifier: Apache-2.0
//! Jumbo video packet offers above Moonlight's 1400-byte limit.
//!
//! Behavioral port of the C++ host's `video_packet` helpers (independently
//! implemented for this Apache-2.0 host): a host advertises the largest packet
//! it accepts in serverinfo `MaxVideoPacket`, and each stream's offer is
//! further limited by the route's MTU.

/// What stock Moonlight sends and older hosts accept; above this needs an offer.
pub const STOCK_MAX: u16 = 1400;
/// Stock Moonlight's packet size, used when a jumbo request was not offered.
pub const STOCK_PACKET: u16 = 1392;
/// The largest video packet the extension defines (a multiple of 16).
pub const MAX: u16 = 8192;
/// Interactive-encryption prefix: 12-byte IV + 4-byte frame number + 16-byte GCM tag.
pub const ENCRYPTION_OVERHEAD: u32 = 32;
/// Bytes a path's MTU must carry beyond the packet size: RTP 16 + UDP 8 + IPv6 40 + encryption.
pub const DATAGRAM_OVERHEAD: u32 = 64 + ENCRYPTION_OVERHEAD;

/// The configured host maximum rounded down to 16 and capped at MAX; 0 when not above stock.
pub fn configured(max_video_packet: u16) -> u16 {
    let packet = max_video_packet.min(MAX) & !0xF;
    if packet > STOCK_MAX {
        packet
    } else {
        0
    }
}

/// The largest packet a path whose IP MTU is `mtu` carries; 0 for a 1500-byte (or unknown) path.
pub fn for_mtu(mtu: u32) -> u16 {
    if mtu <= 1500 {
        return 0;
    }
    let room = (mtu.saturating_sub(DATAGRAM_OVERHEAD)).min(u32::from(MAX));
    let packet = (room & !0xF) as u16;
    if packet > STOCK_MAX {
        packet
    } else {
        0
    }
}

/// A stream's offer: the configured maximum, limited by the route's MTU; 0 sends none.
pub fn offer(max_video_packet: u16, route_mtu: u32) -> u16 {
    let configured_packet = configured(max_video_packet);
    let path_packet = for_mtu(route_mtu);
    if configured_packet != 0 && path_packet != 0 {
        configured_packet.min(path_packet)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_rounds_down_and_caps() {
        assert_eq!(configured(0), 0);
        assert_eq!(configured(1400), 0);
        assert_eq!(configured(1415), 1408);
        assert_eq!(configured(4096), 4096);
        assert_eq!(configured(8192), 8192);
        assert_eq!(configured(9000), 8192);
    }

    #[test]
    fn mtu_and_offer_limits() {
        assert_eq!(for_mtu(1500), 0);
        assert_eq!(for_mtu(9000), 8192);
        assert_eq!(for_mtu(4000), 3904);
        assert_eq!(offer(0, 9000), 0);
        assert_eq!(offer(4096, 9000), 4096);
        assert_eq!(offer(8192, 4000), 3904);
        assert_eq!(offer(4096, 1500), 0);
    }
}
