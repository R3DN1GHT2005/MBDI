use std::{ffi::c_void, io, ptr::NonNull};

use crate::{
    analysis::{DispatchEvent, DispatchObservation},
    arch::{GuestLocation, GuestThreadId},
};

pub const PLUGIN_ABI_V1: u32 = 1;
pub const CAP_OBSERVATIONS: u32 = 1;
pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID_ARGUMENT: u32 = 1;
pub const STATUS_RESOURCE_ERROR: u32 = 2;

#[repr(C)]
pub struct PluginHeader {
    pub abi_version: u32,
    pub struct_size: u32,
    pub bitness: u32,
    pub capabilities: u32,
}

pub type PluginEntry = unsafe extern "C" fn() -> *const PluginHeader;
pub type ObserverStart = unsafe extern "C" fn(*mut *mut c_void) -> u32;
pub type ObserverRecord = unsafe extern "C" fn(*mut c_void, *const ObservationV1) -> u32;
pub type ObserverStop = unsafe extern "C" fn(*mut c_void) -> u32;

/// A successful start returns an owned state handle. On failure it returns no
/// handle. Record borrows the event for the call. Stop consumes the handle,
/// including on error. Calls on a handle are serialized and never unwind.
#[repr(C)]
pub struct ObserverApiV1 {
    pub header: PluginHeader,
    pub start: Option<ObserverStart>,
    pub record: Option<ObserverRecord>,
    pub stop: Option<ObserverStop>,
}

/// Owns the loaded module and makes its descriptor available to the loader.
///
/// # Safety
/// On success the descriptor must point to a readable, aligned header for the
/// lifetime of the owner. Its advertised tables and callbacks must obey the
/// ABI for that entire lifetime.
pub unsafe trait PluginLibrary {
    fn descriptor(&self) -> io::Result<NonNull<PluginHeader>>;
}

const RUN_STARTED: u32 = 1;
const BLOCK_COMPLETED: u32 = 2;
const GUEST_MODE_CHANGED: u32 = 3;
const BUDGET_EXHAUSTED: u32 = 4;

/// Numeric tags and fixed-width fields keep the Rust dispatcher enum out of the ABI.
#[repr(C)]
pub struct ObservationV1 {
    pub sequence: u64,
    pub ip: u64,
    pub next_ip: u64,
    pub kind: u32,
    pub thread_id: u32,
    pub bitness: u32,
    pub next_bitness: u32,
}

impl From<DispatchObservation> for ObservationV1 {
    fn from(observation: DispatchObservation) -> Self {
        let (kind, location, next, thread_id) = match observation.event {
            DispatchEvent::RunStarted { thread_id, entry } => {
                (RUN_STARTED, entry, None, thread_id.0)
            }
            DispatchEvent::BlockCompleted { location } => (BLOCK_COMPLETED, location, None, 0),
            DispatchEvent::GuestModeChanged { from, to } => (GUEST_MODE_CHANGED, from, Some(to), 0),
            DispatchEvent::BudgetExhausted { location } => (BUDGET_EXHAUSTED, location, None, 0),
        };
        Self {
            sequence: observation.sequence,
            ip: location.guest_ip,
            next_ip: next.map_or(0, |location| location.guest_ip),
            kind,
            thread_id,
            bitness: location.bitness,
            next_bitness: next.map_or(0, |location| location.bitness),
        }
    }
}

impl ObservationV1 {
    pub fn to_observation(&self) -> Option<DispatchObservation> {
        let location = GuestLocation {
            guest_ip: self.ip,
            bitness: self.bitness,
        };
        let event = match self.kind {
            RUN_STARTED => DispatchEvent::RunStarted {
                thread_id: GuestThreadId(self.thread_id),
                entry: location,
            },
            BLOCK_COMPLETED => DispatchEvent::BlockCompleted { location },
            GUEST_MODE_CHANGED => DispatchEvent::GuestModeChanged {
                from: location,
                to: GuestLocation {
                    guest_ip: self.next_ip,
                    bitness: self.next_bitness,
                },
            },
            BUDGET_EXHAUSTED => DispatchEvent::BudgetExhausted { location },
            _ => return None,
        };
        Some(DispatchObservation {
            sequence: self.sequence,
            event,
        })
    }
}
