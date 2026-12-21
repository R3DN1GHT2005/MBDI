//! Controlled 32-bit integer execution. Branches, calls and returns pass
//! through the dispatcher, even when the destination is already cached.
//! Calls and returns use 32-bit guest stack slots. Far transfers are unsupported.

use std::io;

use isa::{
    decode_one, emit_conditional_exit, encode_indirect_call_target_x86,
    encode_indirect_jump_target_x86, near_return_cleanup, relocate_block, validate_direct_call_x86,
};
use mbdi_arch_runtime::x86_gate::{X86Gate, X86GuestState};
use mbdi_engine::{
    execution::{
        dispatcher::{
            BlockOutcome, CachedBlockRuntime, DispatchEvent, DispatchObservation, GuestLocation,
            GuestThreadId,
        },
        thread_state::ThreadState,
    },
    translation::{
        block::{BasicBlock, BlockExit},
        cache::CachedBlock,
        encode::encode_dispatch_block,
        source::{CodeRegion, CodeSource},
    },
};
use platform_windows::{
    executable::{CodeMemory, ExecutableCode, page_size},
    thread::current_thread_id,
};

struct WindowsX86Runtime {
    gate: X86Gate,
    stop_ip: u32,
    max_blocks: Option<usize>,
}

fn x86_address(ip: u64) -> io::Result<u32> {
    u32::try_from(ip).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("guest address {ip:#x} exceeds the x86 address space"),
        )
    })
}

impl CachedBlockRuntime<ExecutableCode> for WindowsX86Runtime {
    fn guest_thread_id(&self) -> Option<GuestThreadId> {
        Some(GuestThreadId(current_thread_id()))
    }

    fn block_limit(&self) -> Option<usize> {
        self.max_blocks
    }

    fn encode_block(
        &self,
        block: &BasicBlock,
        source: &[u8],
        cache_ip: u64,
    ) -> io::Result<Vec<u8>> {
        let (entry, _) = self.gate.cache_shims();

        encode_dispatch_block(
            block,
            source,
            cache_ip,
            &entry,
            |body, bitness, source_ip, body_ip| {
                relocate_block(body, bitness, source_ip, body_ip)
                    .map_err(|error| io::Error::other(format!("relocation failed: {error:?}")))
            },
            |site, code| {
                match site.exit {
                    BlockExit::DirectJump { target } => {
                        code.extend_from_slice(&self.gate.exit_to(x86_address(*target)?));
                    }
                    BlockExit::Conditional { taken, not_taken } => {
                        emit_conditional_exit(
                            site.bitness,
                            site.original_bytes,
                            site.guest_ip,
                            site.cache_ip,
                            &self.gate.exit_to(x86_address(*not_taken)?),
                            &self.gate.exit_to(x86_address(*taken)?),
                            code,
                        )?;
                    }
                    BlockExit::DirectCall {
                        target,
                        return_address,
                    } => {
                        validate_direct_call_x86(site.original_bytes, site.guest_ip)?;
                        self.gate.emit_direct_call(
                            x86_address(*target)?,
                            x86_address(*return_address)?,
                            code,
                        );
                    }
                    BlockExit::IndirectCall { return_address } => {
                        let load =
                            encode_indirect_call_target_x86(site.original_bytes, site.guest_ip)?;
                        self.gate
                            .emit_indirect_call(&load, x86_address(*return_address)?, code);
                    }
                    BlockExit::IndirectJump => {
                        let load =
                            encode_indirect_jump_target_x86(site.original_bytes, site.guest_ip)?;
                        self.gate.emit_indirect_jump(&load, code);
                    }
                    BlockExit::Return => {
                        let cleanup =
                            near_return_cleanup(site.bitness, site.original_bytes, site.guest_ip)?;
                        self.gate.emit_return(cleanup, code);
                    }
                    BlockExit::DirectFarJump { .. } | BlockExit::FarReturn64 => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            format!("unsupported x86 far transfer at {:#x}", site.guest_ip),
                        ));
                    }
                }
                Ok(())
            },
        )
    }

    fn run_block(
        &mut self,
        location: GuestLocation,
        block: &CachedBlock<ExecutableCode>,
    ) -> io::Result<BlockOutcome> {
        // SAFETY: The thread state owns this gate and its matching cache.
        // The caller supplies guest code and memory valid for the gate.
        unsafe { self.gate.run(block.code.address()) }?;

        let next_ip = self.gate.next_guest_ip();
        if next_ip == self.stop_ip {
            return Ok(BlockOutcome::Finished(self.gate.guest().eax));
        }

        Ok(BlockOutcome::Continue(GuestLocation {
            guest_ip: u64::from(next_ip),
            bitness: location.bitness,
        }))
    }
}

/// Executes a controlled x86 region and returns guest EAX.
///
/// # Safety
/// The caller must keep the guest stack and all memory used by the guest
/// valid throughout the run. Guest code must use the gate's supported
/// integer state and reach the generated exits without faults or unwind.
pub unsafe fn run_x86_region(
    region: &CodeRegion<'_>,
    guest: X86GuestState,
    stop_ip: u64,
    limits: impl Into<crate::RunLimits>,
) -> io::Result<u32> {
    // SAFETY: This function has the same guest requirements as the observed run.
    unsafe { run_x86_region_with_observer(region, guest, stop_ip, limits, |_| {}) }
}

/// Executes a controlled x86 region and reports dispatch events.
///
/// # Safety
/// The caller must meet the requirements of
/// [`run_x86_region_with_observations`].
pub unsafe fn run_x86_region_with_observer(
    region: &CodeRegion<'_>,
    guest: X86GuestState,
    stop_ip: u64,
    limits: impl Into<crate::RunLimits>,
    mut observe: impl FnMut(DispatchEvent),
) -> io::Result<u32> {
    // SAFETY: The caller guarantees the requirements of the observed run.
    unsafe {
        run_x86_region_with_observations(region, guest, stop_ip, limits, |observation| {
            observe(observation.event)
        })
    }
}

/// Executes a controlled x86 region and reports numbered observations.
///
/// Pass a block limit or `None` to run without an execution budget.
/// Callbacks run synchronously on the calling thread.
///
/// # Safety
/// The caller must keep the guest stack and all memory used by the guest
/// valid throughout the run, including during observer calls. Guest code
/// must use the gate's supported integer state and reach the generated
/// exits without faults or unwind.
pub unsafe fn run_x86_region_with_observations(
    region: &CodeRegion<'_>,
    guest: X86GuestState,
    stop_ip: u64,
    limits: impl Into<crate::RunLimits>,
    observe: impl FnMut(DispatchObservation),
) -> io::Result<u32> {
    // SAFETY: The caller guarantees the requirements of the source-based run.
    unsafe { run_x86_source_with_observations(region, guest, stop_ip, limits, observe) }
}

/// Executes controlled x86 code from a source and reports numbered observations.
///
/// `stop_ip` is the explicit endpoint. Pass a block count, `None`, or
/// [`crate::RunLimits`] to configure execution and cache limits separately.
///
/// # Safety
/// The caller must keep the guest stack and all memory accessed by the guest
/// valid and usable in the calling process for the entire run. The code must
/// use the supported x86 integer state and reach the generated exits without
/// faults, unwinding, reentrancy, or unmediated control transfers.
pub unsafe fn run_x86_source_with_observations(
    source: &impl CodeSource,
    guest: X86GuestState,
    stop_ip: u64,
    limits: impl Into<crate::RunLimits>,
    observe: impl FnMut(DispatchObservation),
) -> io::Result<u32> {
    let limits = limits.into();
    let entry = source.entry();
    if entry.bitness != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows x86 execution requires a 32-bit region",
        ));
    }

    let stop_ip = x86_address(stop_ip)?;
    if x86_address(entry.guest_ip)? == stop_ip {
        return Ok(guest.eax);
    }

    let runtime = WindowsX86Runtime {
        gate: X86Gate::new(guest),
        stop_ip,
        max_blocks: limits.max_blocks,
    };

    ThreadState::<ExecutableCode, _>::new(runtime)
        .with_cache_limit(limits.max_cached_blocks)
        .run(
            source,
            page_size(),
            decode_one,
            CodeMemory::allocate,
            observe,
        )
}
