use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    X86,
    X64,
    Wow64,
}

impl TargetArch {
    pub const fn host() -> Option<Self> {
        #[cfg(target_arch = "x86")]
        {
            Some(Self::X86)
        }
        #[cfg(target_arch = "x86_64")]
        {
            Some(Self::X64)
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            None
        }
    }

    pub const fn is_compatible_with_host(self) -> bool {
        matches!(
            (Self::host(), self),
            (Some(Self::X86), Self::X86 | Self::Wow64) | (Some(Self::X64), Self::X64)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedTarget {
    pub process_id: u32,
    pub thread_id: u32,
    pub arch: TargetArch,
    pub runtime_base: usize,
    pub guest_entry: u64,
}

pub trait TargetSession {
    fn info(&self) -> &PreparedTarget;
    fn wait(&self) -> io::Result<u32>;
}

pub trait TargetBootstrapper {
    fn prepare_target(&self, exe_path: &Path) -> io::Result<Box<dyn TargetSession>>;
}
