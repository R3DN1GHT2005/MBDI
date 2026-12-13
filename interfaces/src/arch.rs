#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestLocation {
    pub guest_ip: u64,
    pub bitness: u32,
}

/// A guest thread identifier supplied by the execution backend for this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestThreadId(pub u32);
