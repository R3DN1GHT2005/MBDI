use std::{
    fmt::{self, Debug},
    io,
    num::NonZeroUsize,
};

use mbdi_interfaces::{
    analysis::DispatchObservation, arch::GuestLocation, code_memory::WritableCode,
    isa::DecodedInstruction,
};

use super::dispatcher::{CachedBlockRuntime, dispatch_cached_region_with_observations};
use crate::translation::{cache::CodeCache, source::CodeSource};

/// Owns the cached blocks and runtime for one controlled thread run.
pub struct ThreadState<C, R> {
    // Drop cached blocks before the runtime and its gate.
    cache: CodeCache<C>,
    runtime: R,
}

impl<C, R> ThreadState<C, R> {
    pub fn new(runtime: R) -> Self {
        Self {
            cache: CodeCache::default(),
            runtime,
        }
    }

    /// Bound resident blocks independently of the number of execution steps.
    /// Pass `None` for no cache eviction.
    pub fn with_cache_limit(mut self, limit: impl Into<Option<NonZeroUsize>>) -> Self {
        self.cache = CodeCache::with_limit(limit);
        self
    }

    pub fn run<W, DecodeError, T>(
        mut self,
        source: &impl CodeSource,
        page_size: usize,
        decode_one: impl FnMut(&[u8], u32, u64) -> Result<DecodedInstruction, DecodeError>,
        allocate: impl FnMut(usize) -> io::Result<W>,
        observe: impl FnMut(DispatchObservation),
    ) -> io::Result<T>
    where
        W: WritableCode<Executable = C>,
        DecodeError: Debug,
        R: CachedBlockRuntime<C, T>,
    {
        dispatch_cached_region_with_observations(
            source,
            &mut self.cache,
            page_size,
            decode_one,
            allocate,
            &mut self.runtime,
            observe,
        )
    }
}

#[derive(Debug)]
pub struct BlockBudgetExhausted {
    pub location: GuestLocation,
}

impl fmt::Display for BlockBudgetExhausted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "block budget exhausted at {:#x} in {}-bit mode",
            self.location.guest_ip, self.location.bitness
        )
    }
}
impl std::error::Error for BlockBudgetExhausted {}
