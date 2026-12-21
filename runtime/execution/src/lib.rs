use std::num::NonZeroUsize;

// Both entry modules reference ExitThread from assembly only.
#[cfg(all(windows, any(target_arch = "x86", target_arch = "x86_64")))]
#[link(name = "kernel32")]
unsafe extern "system" {}

/// Independent limits for a controlled run. Each `None` removes just that cap.
/// A zero execution budget stops before the first block fetch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunLimits {
    pub max_blocks: Option<usize>,
    pub max_cached_blocks: Option<NonZeroUsize>,
}

impl From<Option<usize>> for RunLimits {
    fn from(max_blocks: Option<usize>) -> Self {
        Self {
            max_blocks,
            ..Self::default()
        }
    }
}

impl From<usize> for RunLimits {
    fn from(max_blocks: usize) -> Self {
        Self::from(Some(max_blocks))
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub mod windows_x64;

#[cfg(all(windows, target_arch = "x86"))]
pub mod windows_x86;

#[cfg(all(windows, any(target_arch = "x86", target_arch = "x86_64")))]
mod live_source;

#[cfg(all(windows, any(target_arch = "x86", target_arch = "x86_64")))]
mod runtime_session;

#[cfg(all(windows, target_arch = "x86_64"))]
mod entry_x64;

#[cfg(all(windows, target_arch = "x86"))]
mod entry_x86;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_budget_arguments_only_limit_execution() {
        assert_eq!(RunLimits::from(None), RunLimits::default());
        assert_eq!(RunLimits::from(0), RunLimits::from(Some(0)));
        assert_eq!(RunLimits::from(0).max_blocks, Some(0));
        assert_eq!(RunLimits::from(7).max_cached_blocks, None);
    }
}
