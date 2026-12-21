#![cfg(all(windows, target_arch = "x86_64"))]

use mbdi_arch_runtime::x64_gate::X64GuestState;
use mbdi_engine::translation::source::CodeRegion;
use mbdi_host::windows_x64::run_x64_region;

#[test]
fn runs_a_region_through_the_shared_x64_adapter() -> std::io::Result<()> {
    #[repr(C)]
    struct Program {
        code: [u8; 27],
        target_slot: u64,
    }

    #[repr(align(16))]
    struct GuestStack([u64; 512]);

    const _: () = assert!(std::mem::offset_of!(Program, target_slot) == 32);

    let mut program = Box::new(Program {
        code: [
            0xE8, 0x03, 0, 0, 0, // +0:  call +8
            0xEB, 0x14, // +5:  jmp +27
            0x90, // +7:  padding
            0xFF, 0xE1, // +8:  jmp rcx
            0xFF, 0x25, 0x10, 0, 0, 0, // +10: jmp [rip + 16]
            0x48, 0xB8, 0x2A, 0, 0, 0, 1, 0, 0, 0,    // +16: mov rax, 0x10000002a
            0xC3, // +26: ret
        ],
        target_slot: 0,
    });

    let start = program.code.as_ptr() as u64;
    program.target_slot = start + 16;

    let region = CodeRegion {
        start_address: start,
        bitness: 64,
        bytes: &program.code,
    };

    let mut stack = Box::new(GuestStack([0; 512]));
    let stack_top = stack.0.as_mut_ptr().wrapping_add(stack.0.len()) as u64;
    let guest = X64GuestState {
        rcx: start + 10,
        rsp: stack_top,
        ..X64GuestState::default()
    };

    // SAFETY: The fixture owns the stack and target slot for the whole run.
    let result = unsafe { run_x64_region(&region, guest, start + 27, 5) }?;

    assert_eq!(result, 0x1_0000_002A);
    Ok(())
}

#[test]
fn observes_two_completed_x64_blocks_in_order() -> std::io::Result<()> {
    use mbdi_engine::execution::dispatcher::{
        DispatchEvent, DispatchObservation, GuestLocation, GuestThreadId,
    };
    use mbdi_engine::translation::source::CodeImage;
    use mbdi_host::windows_x64::run_x64_source_with_observations;
    use mbdi_observer::ObservationBuffer;
    use platform_windows::thread::current_thread_id;

    #[repr(align(16))]
    struct GuestStack([u64; 64]);

    const START: u64 = 0x1000;
    const SECOND: u64 = START + 12;
    const STOP: u64 = START + 18;

    let bytes = [
        0xCC, // Padding before the explicit guest entry.
        0x48, 0xB8, 0x29, 0, 0, 0, 1, 0, 0, 0, // +0: mov rax, 0x1_0000_0029
        0xEB, 0x00, // +10: jmp +12
        0x48, 0x83, 0xC0, 1, // +12: add rax, 1
        0xEB, 0x00, // +16: jmp +18
    ];

    let source = CodeImage {
        entry: GuestLocation {
            guest_ip: START,
            bitness: 64,
        },
        regions: &[CodeRegion {
            start_address: START - 1,
            bitness: 64,
            bytes: &bytes,
        }],
    };

    let mut stack = Box::new(GuestStack([0; 64]));
    let stack_top = stack.0.as_mut_ptr().wrapping_add(stack.0.len()) as u64;
    let guest = X64GuestState {
        rsp: stack_top,
        ..X64GuestState::default()
    };

    let run_thread_id = current_thread_id();
    let mut callback_thread_ids = Vec::new();
    let mut buffer = ObservationBuffer::new(3).map_err(std::io::Error::other)?;

    // SAFETY: The fixture owns the guest stack, and both blocks use
    // supported instructions and controlled exits.
    let result = unsafe {
        run_x64_source_with_observations(&source, guest, STOP, None, |observation| {
            callback_thread_ids.push(current_thread_id());
            buffer.record(observation);
        })
    }?;

    assert_eq!(result, 0x1_0000_002A);
    assert_eq!(callback_thread_ids, [run_thread_id; 3]);
    assert_eq!(buffer.dropped(), 0);
    assert_eq!(
        buffer.observations(),
        &[
            DispatchObservation {
                sequence: 1,
                event: DispatchEvent::RunStarted {
                    thread_id: GuestThreadId(run_thread_id),
                    entry: GuestLocation {
                        guest_ip: START,
                        bitness: 64,
                    },
                },
            },
            DispatchObservation {
                sequence: 2,
                event: DispatchEvent::BlockCompleted {
                    location: GuestLocation {
                        guest_ip: START,
                        bitness: 64,
                    },
                },
            },
            DispatchObservation {
                sequence: 3,
                event: DispatchEvent::BlockCompleted {
                    location: GuestLocation {
                        guest_ip: SECOND,
                        bitness: 64,
                    },
                },
            },
        ]
    );

    Ok(())
}

#[test]
fn stops_x64_before_the_first_block_when_budget_is_zero() {
    use mbdi_engine::execution::{
        dispatcher::{DispatchEvent, DispatchObservation, GuestLocation, GuestThreadId},
        thread_state::BlockBudgetExhausted,
    };
    use mbdi_host::windows_x64::run_x64_region_with_observations;
    use platform_windows::thread::current_thread_id;

    #[repr(align(16))]
    struct GuestStack([u64; 64]);

    const START: u64 = 0x1000;
    const STOP: u64 = START + 2;
    const ENTRY: GuestLocation = GuestLocation {
        guest_ip: START,
        bitness: 64,
    };

    let region = CodeRegion {
        start_address: START,
        bitness: 64,
        bytes: &[0xEB, 0x00], // jmp +2
    };

    let mut stack = Box::new(GuestStack([0; 64]));
    let guest = X64GuestState {
        rsp: stack.0.as_mut_ptr().wrapping_add(stack.0.len()) as u64,
        ..X64GuestState::default()
    };

    let thread_id = GuestThreadId(current_thread_id());
    let mut observations = Vec::new();

    // SAFETY: The fixture owns its guest stack and uses a controlled exit.
    let error = unsafe {
        run_x64_region_with_observations(&region, guest, STOP, 0, |observation| {
            observations.push(observation);
        })
    }
    .expect_err("zero budget must stop at the entry block");

    let exhausted = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<BlockBudgetExhausted>())
        .expect("expected a typed block budget error");

    assert_eq!(exhausted.location, ENTRY);
    assert_eq!(
        observations,
        [
            DispatchObservation {
                sequence: 1,
                event: DispatchEvent::RunStarted {
                    thread_id,
                    entry: ENTRY,
                },
            },
            DispatchObservation {
                sequence: 2,
                event: DispatchEvent::BudgetExhausted { location: ENTRY },
            },
        ],
    );
}
