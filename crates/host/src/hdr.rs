// SPDX-License-Identifier: Apache-2.0
//! HDR metadata backend selection. #559 (RTX HDR peak) is one backend, not a
//! hard dependency; it reports unavailable until a Windows/NVAPI implementation
//! exists, and falls back to static HDR10.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requested {
    Auto,
    StaticHdr10,
    Hdr10Plus,
    NvidiaRtx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    StaticHdr10,
    Hdr10Plus,
    NvidiaRtx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub backend: Backend,
    pub dynamic: bool,
}

/// Whether `value` names a backend (including the documented CLI aliases).
pub fn valid_requested(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "auto" | "static" | "static_hdr10" | "hdr10plus" | "hdr10+" | "nvidia_rtx" | "rtx"
    )
}

pub fn parse_requested(value: &str) -> Requested {
    match value.to_ascii_lowercase().as_str() {
        "static" | "static_hdr10" => Requested::StaticHdr10,
        "hdr10plus" | "hdr10+" => Requested::Hdr10Plus,
        "nvidia_rtx" | "rtx" => Requested::NvidiaRtx,
        _ => Requested::Auto,
    }
}

pub fn nvidia_rtx_available() -> bool {
    // Windows + NVAPI + an NVIDIA RTX HDR driver and HDR display are required.
    false
}

pub fn select(requested: Requested, dynamic_setting: bool) -> Selection {
    match requested {
        Requested::Auto => {
            if dynamic_setting {
                Selection {
                    backend: Backend::Hdr10Plus,
                    dynamic: true,
                }
            } else {
                Selection {
                    backend: Backend::StaticHdr10,
                    dynamic: false,
                }
            }
        }
        Requested::StaticHdr10 => Selection {
            backend: Backend::StaticHdr10,
            dynamic: false,
        },
        Requested::Hdr10Plus => Selection {
            backend: Backend::Hdr10Plus,
            dynamic: true,
        },
        Requested::NvidiaRtx => {
            if nvidia_rtx_available() {
                Selection {
                    backend: Backend::NvidiaRtx,
                    dynamic: false,
                }
            } else {
                Selection {
                    backend: Backend::StaticHdr10,
                    dynamic: false,
                }
            }
        }
    }
}

/// Launch-time HDR request override policy.
///
/// Behavioral port of the Apollo/Vibepollo hdr_request_policy (independently
/// implemented): an app may override the paired device's SDR/HDR choice and
/// 10-bit SDR preference without changing what the client can decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HdrRequest {
    pub enable_hdr: bool,
    pub prefer_sdr_10bit: bool,
    pub force_sdr: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HdrOverride {
    #[default]
    Automatic,
    ForceOn,
    ForceOff,
}

impl HdrOverride {
    /// Parse an override string; anything other than force_on/force_off is automatic.
    pub fn parse(value: &str) -> Self {
        match value {
            "force_on" => Self::ForceOn,
            "force_off" => Self::ForceOff,
            _ => Self::Automatic,
        }
    }
}

/// An app-level preference replaces the client's 10-bit SDR preference.
pub fn resolve_prefer_10bit_sdr(client_preference: bool, app_preference: Option<bool>) -> bool {
    app_preference.unwrap_or(client_preference)
}

pub fn apply_hdr_override(state: HdrRequest, choice: HdrOverride) -> HdrRequest {
    match choice {
        HdrOverride::ForceOn => HdrRequest {
            enable_hdr: true,
            prefer_sdr_10bit: false,
            force_sdr: false,
        },
        HdrOverride::ForceOff => HdrRequest {
            enable_hdr: false,
            force_sdr: true,
            ..state
        },
        HdrOverride::Automatic => state,
    }
}

/// Client-reported display peak luminance.
///
/// Behavioral port of the Apollo/Vibepollo client-HDR-peak policy, independently
/// implemented for this Apache-2.0 host. An explicit override is never computed
/// here; a host MHC2 profile wins over client reports; otherwise a client report
/// is used only when both sides request HDR, preferring the calibrated value over
/// the EDID-reported one, clamped to the host-supported 400..=2000-nit range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeakSource {
    HostProfile,
    Calibrated,
    DisplayReported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientPeak {
    pub nits: u32,
    pub source: PeakSource,
}

pub const PEAK_NITS_MIN: u32 = 400;
pub const PEAK_NITS_MAX: u32 = 2000;
const ACCEPTED_PEAK_NITS: std::ops::RangeInclusive<u32> = 1..=100_000;

/// Parse a client-reported peak luminance in nits; rejects empty, malformed and
/// out-of-range values (accepted: 1..=100000).
pub fn parse_client_peak_nits(value: &str) -> Option<u32> {
    if value.is_empty() {
        return None;
    }
    let nits: u32 = value.parse().ok()?;
    ACCEPTED_PEAK_NITS.contains(&nits).then_some(nits)
}

/// Resolve the peak luminance to use for a stream.
pub fn resolve_client_peak(
    explicit_override: bool,
    host_profile_nits: Option<u32>,
    client_hdr_requested: bool,
    effective_hdr_requested: bool,
    calibrated: Option<&str>,
    display_reported: Option<&str>,
) -> Option<ClientPeak> {
    if explicit_override {
        return None;
    }
    let clamped = |nits: u32, source| {
        Some(ClientPeak {
            nits: nits.clamp(PEAK_NITS_MIN, PEAK_NITS_MAX),
            source,
        })
    };
    if let Some(nits) = host_profile_nits.filter(|nits| *nits > 0) {
        return clamped(nits, PeakSource::HostProfile);
    }
    if !client_hdr_requested || !effective_hdr_requested {
        return None;
    }
    if let Some(nits) = calibrated.and_then(parse_client_peak_nits) {
        return clamped(nits, PeakSource::Calibrated);
    }
    if let Some(nits) = display_reported.and_then(parse_client_peak_nits) {
        return clamped(nits, PeakSource::DisplayReported);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_uses_static_unless_dynamic_is_enabled() {
        assert_eq!(select(Requested::Auto, false).backend, Backend::StaticHdr10);
        assert_eq!(select(Requested::Auto, true).backend, Backend::Hdr10Plus);
    }

    #[test]
    fn hdr_override_policy_matches_the_host_rules() {
        assert_eq!(HdrOverride::parse("force_on"), HdrOverride::ForceOn);
        assert_eq!(HdrOverride::parse("force_off"), HdrOverride::ForceOff);
        assert_eq!(HdrOverride::parse("automatic"), HdrOverride::Automatic);
        assert_eq!(HdrOverride::parse("bogus"), HdrOverride::Automatic);

        assert!(!resolve_prefer_10bit_sdr(false, None));
        assert!(!resolve_prefer_10bit_sdr(true, Some(false)));
        assert!(resolve_prefer_10bit_sdr(false, Some(true)));

        let base = HdrRequest {
            enable_hdr: false,
            prefer_sdr_10bit: true,
            force_sdr: false,
        };
        let on = apply_hdr_override(base, HdrOverride::ForceOn);
        assert_eq!(
            on,
            HdrRequest {
                enable_hdr: true,
                prefer_sdr_10bit: false,
                force_sdr: false
            }
        );

        let off = apply_hdr_override(
            HdrRequest {
                enable_hdr: true,
                prefer_sdr_10bit: true,
                force_sdr: false,
            },
            HdrOverride::ForceOff,
        );
        assert_eq!(
            off,
            HdrRequest {
                enable_hdr: false,
                prefer_sdr_10bit: true,
                force_sdr: true
            }
        );

        assert_eq!(apply_hdr_override(base, HdrOverride::Automatic), base);
    }

    #[test]
    fn nvidia_falls_back_when_unavailable() {
        let selection = select(Requested::NvidiaRtx, false);
        assert!(!nvidia_rtx_available());
        assert_eq!(selection.backend, Backend::StaticHdr10);
    }

    #[test]
    fn client_peak_parsing_rejects_malformed_and_out_of_range() {
        assert_eq!(parse_client_peak_nits("1000"), Some(1000));
        assert_eq!(parse_client_peak_nits("1"), Some(1));
        assert_eq!(parse_client_peak_nits("100000"), Some(100000));
        assert_eq!(parse_client_peak_nits("0"), None);
        assert_eq!(parse_client_peak_nits("100001"), None);
        assert_eq!(parse_client_peak_nits(""), None);
        assert_eq!(parse_client_peak_nits("abc"), None);
        assert_eq!(parse_client_peak_nits("12.5"), None);
    }

    #[test]
    fn client_peak_precedence_and_clamping() {
        let host = resolve_client_peak(false, Some(1200), true, true, Some("600"), Some("800")).unwrap();
        assert_eq!((host.nits, host.source), (1200, PeakSource::HostProfile));

        assert!(resolve_client_peak(true, Some(1200), true, true, Some("600"), None).is_none());
        assert!(resolve_client_peak(false, None, true, false, Some("600"), None).is_none());

        let calibrated = resolve_client_peak(false, None, true, true, Some("250"), Some("800")).unwrap();
        assert_eq!((calibrated.nits, calibrated.source), (400, PeakSource::Calibrated));

        let reported = resolve_client_peak(false, None, true, true, Some("bad"), Some("5000")).unwrap();
        assert_eq!((reported.nits, reported.source), (2000, PeakSource::DisplayReported));

        assert!(resolve_client_peak(false, None, true, true, None, None).is_none());
    }
}
