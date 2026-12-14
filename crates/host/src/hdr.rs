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
}
