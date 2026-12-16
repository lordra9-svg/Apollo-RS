// SPDX-License-Identifier: Apache-2.0
//! Active-GPU detection and the vendor/backend candidate matrix.
//!
//! Order only: every candidate remains available, so hybrid systems and an
//! explicit encoder choice still work.

use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Intel,
    Apple,
    Unknown,
}

impl GpuVendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nvidia => "nvidia",
            Self::Amd => "amd",
            Self::Intel => "intel",
            Self::Apple => "apple",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GpuInfo {
    pub vendor: GpuVendor,
    pub name: String,
    pub driver: String,
}

pub fn gpu_info() -> GpuInfo {
    #[cfg(target_os = "linux")]
    {
        linux_gpu_info()
    }
    #[cfg(target_os = "macos")]
    {
        GpuInfo {
            vendor: GpuVendor::Apple,
            name: "Apple GPU".to_string(),
            driver: String::new(),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        // DXGI VendorId detection belongs here; unknown keeps all candidates.
        GpuInfo {
            vendor: GpuVendor::Unknown,
            name: "unknown GPU".to_string(),
            driver: String::new(),
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_gpu_info() -> GpuInfo {
    use std::fs;
    let mut first: Option<GpuInfo> = None;
    for card in 0..16 {
        let base = format!("/sys/class/drm/card{card}");
        let vendor_hex = match fs::read_to_string(format!("{base}/device/vendor")) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let vendor_id =
            u32::from_str_radix(vendor_hex.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        let vendor = match vendor_id {
            0x10DE => GpuVendor::Nvidia,
            0x1002 => GpuVendor::Amd,
            0x8086 => GpuVendor::Intel,
            0x106B => GpuVendor::Apple,
            _ => GpuVendor::Unknown,
        };
        let mut driver = String::new();
        let mut pci_id = String::new();
        if let Ok(uevent) = fs::read_to_string(format!("{base}/device/uevent")) {
            for line in uevent.lines() {
                if let Some(v) = line.strip_prefix("DRIVER=") {
                    driver = v.to_string();
                } else if let Some(v) = line.strip_prefix("PCI_ID=") {
                    pci_id = v.to_string();
                }
            }
        }
        let mut name = fs::read_to_string(format!("{base}/device/product_name"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if name.is_empty() {
            name = format!("{} GPU", vendor.as_str());
            if !pci_id.is_empty() {
                name.push(' ');
                name.push_str(&pci_id);
            }
        }
        let info = GpuInfo {
            vendor,
            name,
            driver,
        };
        let connected = fs::read_dir("/sys/class/drm")
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                let name = entry.file_name().to_string_lossy().to_string();
                name.starts_with(&format!("card{card}-"))
                    && fs::read_to_string(entry.path().join("status"))
                        .map(|s| s.trim() == "connected")
                        .unwrap_or(false)
            });
        if connected {
            return info;
        }
        if first.is_none() {
            first = Some(info);
        }
    }
    first.unwrap_or_else(|| GpuInfo {
        vendor: GpuVendor::Unknown,
        name: "unknown GPU".to_string(),
        driver: String::new(),
    })
}

pub fn encoder_candidates(vendor: GpuVendor) -> Vec<&'static str> {
    #[cfg(target_os = "windows")]
    {
        // Hybrid systems: preferred first, every hardware encoder still offered.
        match vendor {
            GpuVendor::Nvidia => vec!["nvenc", "amdvce", "quicksync", "software"],
            GpuVendor::Amd => vec!["amdvce", "nvenc", "quicksync", "software"],
            GpuVendor::Intel => vec!["quicksync", "nvenc", "amdvce", "software"],
            _ => vec!["nvenc", "amdvce", "quicksync", "software"],
        }
    }
    #[cfg(target_os = "linux")]
    {
        match vendor {
            GpuVendor::Nvidia => vec!["nvenc", "vaapi", "software"],
            GpuVendor::Amd | GpuVendor::Intel => vec!["vaapi", "nvenc", "software"],
            _ => vec!["nvenc", "vaapi", "software"],
        }
    }
    #[cfg(target_os = "macos")]
    {
        vec!["videotoolbox", "software"]
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        vec!["software"]
    }
}

pub fn capture_candidates(vendor: GpuVendor) -> Vec<&'static str> {
    #[cfg(target_os = "windows")]
    {
        let _ = vendor;
        vec!["ddx", "wgc"]
    }
    #[cfg(target_os = "linux")]
    {
        match vendor {
            GpuVendor::Nvidia => vec!["nvfbc", "kms", "wlr", "x11"],
            GpuVendor::Amd | GpuVendor::Intel => vec!["kms", "nvfbc", "wlr", "x11"],
            _ => vec!["nvfbc", "kms", "wlr", "x11"],
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = vendor;
        vec!["avfoundation"]
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = vendor;
        vec![]
    }
}

pub fn format_matrix(info: &GpuInfo) -> String {
    let mut out = String::new();
    // Match the C++ host: an unnamed GPU is "unknown" and an empty driver is omitted
    // instead of printing "driver )".
    let name = if info.name.is_empty() {
        "unknown"
    } else {
        info.name.as_str()
    };
    out.push_str("GPU: ");
    out.push_str(name);
    out.push_str(" (");
    out.push_str(info.vendor.as_str());
    if !info.driver.is_empty() {
        out.push_str(", driver ");
        out.push_str(&info.driver);
    }
    out.push(')');
    let _ = write!(
        out,
        "\n  encoder candidates: {}",
        encoder_candidates(info.vendor).join(", ")
    );
    let _ = write!(
        out,
        "\n  capture candidates: {}",
        capture_candidates(info.vendor).join(", ")
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_encoder_is_first() {
        #[cfg(target_os = "macos")]
        {
            assert_eq!(encoder_candidates(GpuVendor::Nvidia)[0], "videotoolbox");
        }
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            assert_eq!(encoder_candidates(GpuVendor::Nvidia)[0], "nvenc");
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(encoder_candidates(GpuVendor::Amd)[0], "vaapi");
            assert_eq!(encoder_candidates(GpuVendor::Intel)[0], "vaapi");
        }
        #[cfg(target_os = "windows")]
        {
            assert_eq!(encoder_candidates(GpuVendor::Amd)[0], "amdvce");
            assert_eq!(encoder_candidates(GpuVendor::Intel)[0], "quicksync");
        }
    }

    #[test]
    fn format_matrix_matches_the_host_layout() {
        let info = GpuInfo {
            vendor: GpuVendor::Amd,
            name: "Radeon".to_string(),
            driver: "amdgpu".to_string(),
        };
        let text = format_matrix(&info);
        assert!(
            text.starts_with("GPU: Radeon (amd, driver amdgpu)\n  encoder candidates: "),
            "{text}"
        );
        assert!(text.contains("\n  capture candidates: "));

        let stub = GpuInfo {
            vendor: GpuVendor::Unknown,
            name: String::new(),
            driver: String::new(),
        };
        let text = format_matrix(&stub);
        assert!(
            text.starts_with("GPU: unknown (unknown)\n  encoder candidates: "),
            "{text}"
        );
    }

    #[test]
    fn software_is_always_a_fallback() {
        for vendor in [
            GpuVendor::Nvidia,
            GpuVendor::Amd,
            GpuVendor::Intel,
            GpuVendor::Unknown,
        ] {
            assert!(encoder_candidates(vendor).contains(&"software"));
        }
    }

    #[test]
    fn hybrid_keeps_every_candidate() {
        #[cfg(target_os = "linux")]
        {
            for vendor in [GpuVendor::Nvidia, GpuVendor::Amd, GpuVendor::Intel] {
                let encoders = encoder_candidates(vendor);
                assert!(
                    encoders.contains(&"nvenc") && encoders.contains(&"vaapi"),
                    "{vendor:?}"
                );
                assert_eq!(encoders.last(), Some(&"software"));
                let capture = capture_candidates(vendor);
                assert!(
                    capture.contains(&"nvfbc") && capture.contains(&"kms"),
                    "{vendor:?}"
                );
            }
        }
        #[cfg(target_os = "windows")]
        {
            for vendor in [GpuVendor::Nvidia, GpuVendor::Amd, GpuVendor::Intel] {
                let encoders = encoder_candidates(vendor);
                for name in ["nvenc", "amdvce", "quicksync"] {
                    assert!(encoders.contains(&name), "{vendor:?} is missing {name}");
                }
                assert_eq!(encoders.last(), Some(&"software"));
            }
        }
    }

    #[test]
    fn capture_candidates_are_vendor_specific() {
        #[cfg(target_os = "linux")]
        {
            assert_eq!(capture_candidates(GpuVendor::Nvidia)[0], "nvfbc");
            assert_eq!(capture_candidates(GpuVendor::Amd)[0], "kms");
        }
        #[cfg(target_os = "windows")]
        {
            assert_eq!(capture_candidates(GpuVendor::Unknown)[0], "ddx");
        }
    }
}
