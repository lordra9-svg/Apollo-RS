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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_uses_static_unless_dynamic_is_enabled() {
        assert_eq!(select(Requested::Auto, false).backend, Backend::StaticHdr10);
        assert_eq!(select(Requested::Auto, true).backend, Backend::Hdr10Plus);
    }

    #[test]
    fn nvidia_falls_back_when_unavailable() {
        let selection = select(Requested::NvidiaRtx, false);
        assert!(!nvidia_rtx_available());
        assert_eq!(selection.backend, Backend::StaticHdr10);
    }
}
