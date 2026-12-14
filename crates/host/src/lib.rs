// SPDX-License-Identifier: Apache-2.0
//! Apollo-RS - a Rust host for the Moonlight/Artemis GameStream protocol.
//!
//! Milestone 1 covers the control plane: a self-signed host identity, the
//! four-phase PIN pairing ladder, serverinfo/applist/launch over HTTP and
//! mTLS HTTPS, and the capture/encode traits the media plane will use.

pub mod applist;
pub mod capture;
pub mod config;
pub mod encode;
pub mod hdr;
pub mod host;
pub mod http;
pub mod identity;
pub mod pacing;
pub mod pairing;
pub mod serverinfo;
pub mod tls;
pub mod vendor;
pub mod video_packet;

pub use config::Config;
pub use host::Host;
