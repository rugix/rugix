//! Ready-made progress bar status segment.

use std::sync::Mutex;

use crate::DrawCtx;
use crate::StatusSegment;
use crate::StatusSegmentRef;
use crate::widgets::ProgressBar;
use crate::widgets::Widget;

/// Progress bar status segment.
#[derive(Debug)]
pub struct ProgressBarSegment {
    state: Mutex<ProgressBarState>,
}

impl ProgressBarSegment {
    /// Add a progress bar with the given number of steps to the status area.
    ///
    /// The bar disappears when the returned reference is dropped.
    pub fn add(total_steps: u64) -> StatusSegmentRef<Self> {
        crate::add_status(Self {
            state: Mutex::new(ProgressBarState {
                current_step: 0,
                total_steps,
            }),
        })
    }

    /// Set the number of completed steps.
    pub fn set_step(&self, step: u64) {
        self.state.lock().unwrap().current_step = step;
    }
}

#[derive(Debug)]
struct ProgressBarState {
    current_step: u64,
    total_steps: u64,
}

impl StatusSegment for ProgressBarSegment {
    fn draw(&self, ctx: &mut DrawCtx) {
        let state = self.state.lock().unwrap();
        ProgressBar::new(state.current_step, state.total_steps).draw(ctx);
    }
}
