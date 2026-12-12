#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestLocation {
    pub guest_ip: u64,
    pub bitness: u32,
}
