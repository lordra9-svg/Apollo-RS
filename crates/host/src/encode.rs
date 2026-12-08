// SPDX-License-Identifier: Apache-2.0
//! Encoder abstraction. The real backends are NVENC (rusty_nvenc, Windows +
//! Linux), AMF (Windows) and VAAPI (Linux); the null encoder keeps the control
//! plane testable until the media plane lands.

use crate::capture::Frame;

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    #[error("encoder unavailable: {0}")]
    Unavailable(String),
    #[error("encode failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub data: Vec<u8>,
    pub pts_ms: u64,
    pub keyframe: bool,
}

pub trait VideoEncoder: Send {
    fn encode(&mut self, frame: &Frame) -> Result<EncodedFrame, EncodeError>;
    fn codec(&self) -> &'static str;
}

pub struct NullEncoder;

impl VideoEncoder for NullEncoder {
    fn encode(&mut self, _frame: &Frame) -> Result<EncodedFrame, EncodeError> {
        Ok(EncodedFrame {
            data: Vec::new(),
            pts_ms: 0,
            keyframe: false,
        })
    }

    fn codec(&self) -> &'static str {
        "null"
    }
}
