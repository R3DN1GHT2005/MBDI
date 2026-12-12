use crate::arch::GuestLocation;

/// An observation emitted at a dispatch boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchEvent {
    BlockCompleted {
        location: GuestLocation,
    },
    GuestModeChanged {
        from: GuestLocation,
        to: GuestLocation,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchObservation {
    pub sequence: u64,
    pub event: DispatchEvent,
}
