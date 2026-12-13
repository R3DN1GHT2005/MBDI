use crate::arch::{GuestLocation, GuestThreadId};

/// An observation emitted at a dispatch boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchEvent {
    /// Dispatch started on a known guest thread, before the first block.
    RunStarted {
        thread_id: GuestThreadId,
        entry: GuestLocation,
    },
    BlockCompleted {
        location: GuestLocation,
    },
    GuestModeChanged {
        from: GuestLocation,
        to: GuestLocation,
    },
    BudgetExhausted {
        location: GuestLocation,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchObservation {
    pub sequence: u64,
    pub event: DispatchEvent,
}
