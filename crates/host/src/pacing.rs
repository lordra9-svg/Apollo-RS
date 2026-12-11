// SPDX-License-Identifier: Apache-2.0
//! Present-paced capture and cursor-aware dedupe, shared by the future KMS backend.

use std::time::Duration;

pub const VRR_POLL: Duration = Duration::from_millis(1);

pub fn pacing_step(frame_delay: Duration, low_latency: bool) -> Duration {
    if low_latency {
        frame_delay.min(VRR_POLL)
    } else {
        frame_delay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Capture,
    Hold,
}

#[derive(Debug, Default)]
pub struct Dedupe {
    last_fb: u32,
    last_cursor_fb: u32,
    last_cursor_x: i32,
    last_cursor_y: i32,
    last_change: Option<Duration>,
    captures: u64,
    holds: u64,
}

impl Dedupe {
    pub const MAX_HOLD: Duration = Duration::from_millis(50);

    pub fn observe(
        &mut self,
        fb: u32,
        cursor_fb: u32,
        cursor_x: i32,
        cursor_y: i32,
        now: Duration,
    ) -> Decision {
        let changed = match self.last_change {
            None => true,
            Some(_) => {
                fb != self.last_fb
                    || cursor_fb != self.last_cursor_fb
                    || cursor_x != self.last_cursor_x
                    || cursor_y != self.last_cursor_y
            }
        };
        if !changed {
            if let Some(last) = self.last_change {
                if now.saturating_sub(last) < Self::MAX_HOLD {
                    self.holds += 1;
                    return Decision::Hold;
                }
            }
        }
        self.last_fb = fb;
        self.last_cursor_fb = cursor_fb;
        self.last_cursor_x = cursor_x;
        self.last_cursor_y = cursor_y;
        self.last_change = Some(now);
        self.captures += 1;
        Decision::Capture
    }

    pub fn captures(&self) -> u64 {
        self.captures
    }

    pub fn holds(&self) -> u64 {
        self.holds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_latency_polls_at_one_millisecond() {
        let delay = Duration::from_millis(16);
        assert_eq!(pacing_step(delay, false), delay);
        assert_eq!(pacing_step(delay, true), VRR_POLL);
    }

    #[test]
    fn dedupe_holds_static_frames() {
        let mut dedupe = Dedupe::default();
        let t0 = Duration::ZERO;
        assert_eq!(dedupe.observe(1, 0, 0, 0, t0), Decision::Capture);
        assert_eq!(
            dedupe.observe(1, 0, 0, 0, t0 + Duration::from_millis(10)),
            Decision::Hold
        );
        assert_eq!(
            dedupe.observe(1, 0, 0, 0, t0 + Duration::from_millis(49)),
            Decision::Hold
        );
        assert_eq!(
            dedupe.observe(1, 0, 0, 0, t0 + Duration::from_millis(50)),
            Decision::Capture
        );
        assert_eq!(
            dedupe.observe(2, 0, 0, 0, t0 + Duration::from_millis(51)),
            Decision::Capture
        );
        assert_eq!(
            dedupe.observe(2, 1, 5, 5, t0 + Duration::from_millis(52)),
            Decision::Capture
        );
        assert_eq!(dedupe.captures(), 4);
    }

    #[test]
    fn dedupe_cuts_static_duplicate_captures() {
        let mut dedupe = Dedupe::default();
        for i in 0..1000 {
            dedupe.observe(1, 0, 0, 0, Duration::from_millis(i));
        }
        assert!(dedupe.captures() < 25, "captures={}", dedupe.captures());
        assert!(dedupe.holds() > 950);
    }
}
