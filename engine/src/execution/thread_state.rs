use std::{fmt::Debug,io};

use mbdi_interfaces::{
    analysis::DispatchObservation,
    code_memory::WritableCode,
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