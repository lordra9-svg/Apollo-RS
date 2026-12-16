// SPDX-License-Identifier: Apache-2.0
//! Capture abstraction. Milestone 1 ships a deterministic test pattern so the
//! media pipeline can be exercised without a GPU or compositor; platform
//! backends (DXGI on Windows, KMS/PipeWire on Linux) implement the same trait.

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("capture backend unavailable: {0}")]
    Unavailable(String),
    #[error("capture failed: {0}")]
    Failed(String),
}

/// One captured frame, BGRA8, tightly packed at `stride` bytes per row.
#[derive(Debug, Clone)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub bgra: Vec<u8>,
    pub pts_ms: u64,
}

pub trait CaptureSource: Send {
    fn start(&mut self) -> Result<(), CaptureError>;
    fn next_frame(&mut self) -> Result<Frame, CaptureError>;
    fn stop(&mut self);
}

/// Round a dimension down to even.
///
/// 4:2:0 chroma (NV12) and NVENC/VAAPI surface creation need even dimensions;
/// odd client modes on the C++ host are rounded down the same way.
pub fn even_dimension(value: u32) -> u32 {
    if value > 1 {
        value & !1
    } else {
        value
    }
}

/// A moving gradient: cheap, deterministic, and visibly wrong if the pipeline
/// drops or reorders frames.
pub struct TestPattern {
    width: u32,
    height: u32,
    frame_index: u32,
    started: bool,
}

impl TestPattern {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width: even_dimension(width),
            height: even_dimension(height),
            frame_index: 0,
            started: false,
        }
    }
}

impl CaptureSource for TestPattern {
    fn start(&mut self) -> Result<(), CaptureError> {
        self.started = true;
        Ok(())
    }

    fn next_frame(&mut self) -> Result<Frame, CaptureError> {
        if !self.started {
            return Err(CaptureError::Failed("capture not started".to_string()));
        }
        let (w, h) = (self.width, self.height);
        let stride = (w * 4) as usize;
        let mut bgra = vec![0u8; stride * h as usize];
        let t = self.frame_index;

        for y in 0..h {
            for x in 0..w {
                let offset = y as usize * stride + x as usize * 4;
                bgra[offset] = ((x.wrapping_add(t.wrapping_mul(3))) & 0xFF) as u8;
                bgra[offset + 1] = ((y.wrapping_add(t.wrapping_mul(2))) & 0xFF) as u8;
                bgra[offset + 2] = ((x.wrapping_add(y).wrapping_add(t)) & 0xFF) as u8;
                bgra[offset + 3] = 0xFF;
            }
        }

        let pts_ms = (self.frame_index as u64 * 1000) / 60;
        self.frame_index = self.frame_index.wrapping_add(1);
        Ok(Frame {
            width: w,
            height: h,
            stride,
            bgra,
            pts_ms,
        })
    }

    fn stop(&mut self) {
        self.started = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odd_dimensions_round_down_for_420() {
        assert_eq!(even_dimension(1179), 1178);
        assert_eq!(even_dimension(2190), 2190);
        assert_eq!(even_dimension(1), 1);
        assert_eq!(even_dimension(0), 0);

        let mut pattern = TestPattern::new(2190, 1179);
        pattern.start().unwrap();
        let frame = pattern.next_frame().unwrap();
        assert_eq!((frame.width, frame.height), (2190, 1178));
        assert_eq!(frame.stride, 2190 * 4);
    }
}
