#![cfg(all(windows, target_arch = "x86"))]

use mbdi_arch_runtime::x86_gate::X86GuestState;
use mbdi_engine::{
    execution::dispatcher::{DispatchEvent, DispatchObservation, GuestLocation},
    translation::source::CodeRegion,
};
use mbdi_host::windows_x86::run_x86_region_with_observations;

#[test]
fn carries_the_guest_stack_across_two_x86_blocks() -> std::io::Result<()> {
    use mbdi_engine::{execution::dispatcher::GuestThreadId, translation::source::CodeImage};
    use mbdi_host::windows_x86::run_x86_source_with_observations;
    use platform_windows::thread::current_thread_id;

    const START: u64 = 0x1000;
    const SECOND: u64 = 0x1008;
    const STOP: u64 = 0x100E;

    let bytes = [
        0xCC, // Padding before the explicit guest entry.
        0xB8, 40, 0, 0, 0,    // 0x1000: mov eax, 40
        0x50, // 0x1005: push eax
        0xEB, 0,    // 0x1006: jmp 0x1008
        0x5A, // 0x1008: pop edx
        0x8D, 0x42, 2, // 0x1009: lea eax, [edx + 2]
        0xEB, 0, // 0x100C: jmp 0x100E
    ];

    let source = CodeImage {
        entry: GuestLocation {
            guest_ip: START,
            bitness: 32,
        },
        regions: &[CodeRegion {
            start_address: START - 1,
            bitness: 32,
            bytes: &bytes,
        }],
    };

    let mut stack = Box::new([0_u32; 512]);
    let stack_top = stack.as_mut_ptr().wrapping_add(stack.len()) as u32;
    let guest = X86GuestState {
        esp: stack_top,
        ..X86GuestState::default()
    };

    let run_thread_id = GuestThreadId(current_thread_id());
    let mut observations = Vec::new();

    // SAFETY: The fixture owns its guest stack and uses one balanced push/pop.
    let result = unsafe {
        run_x86_source_with_observations(&source, guest, STOP, None, |observation| {
            observations.push(observation);
        })
    }?;

    assert_eq!(result, 42);
    assert_eq!(stack[511], 40);
    assert_eq!(
        observations,
        [
            DispatchObservation {
                sequence: 1,
                event: DispatchEvent::RunStarted {
                    thread_id: run_thread_id,
                    entry: GuestLocation {
                        guest_ip: START,
                        bitness: 32,
                    },
                },
            },
            DispatchObservation {
                sequence: 2,
                event: DispatchEvent::BlockCompleted {
                    location: GuestLocation {
                        guest_ip: START,
                        bitness: 32,
                    },
                },
            },
            DispatchObservation {
                sequence: 3,
                event: DispatchEvent::BlockCompleted {
                    location: GuestLocation {
                        guest_ip: SECOND,
                        bitness: 32,
                    },
                },
            },
        ],
    );

    Ok(())
}

#[test]
fn keeps_x86_guest_stacks_separate_between_threads() -> std::io::Result<()> {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use mbdi_engine::execution::dispatcher::GuestThreadId;
    use platform_windows::thread::current_thread_id;

    struct ProbeResult {
        thread_id: GuestThreadId,
        stack_top: u32,
        stack_word: u32,
        eax: u32,
    }

    fn run_probe(seed: u32, ready: &Barrier) -> std::io::Result<ProbeResult> {
        const START: u64 = 0x1000;
        const STOP: u64 = START + 9;

        let bytes = [
            0x50, // +0: push eax
            0xEB, 0x00, // +1: jmp +3
            0x5A, // +3: pop edx
            0x8D, 0x42, 2, // +4: lea eax, [edx + 2]
            0xEB, 0x00, // +7: jmp +9
        ];
        let region = CodeRegion {
            start_address: START,
            bitness: 32,
            bytes: &bytes,
        };

        let mut stack = Box::new([0_u32; 512]);
        let stack_top = stack.as_mut_ptr().wrapping_add(stack.len()) as u32;
        let guest = X86GuestState {
            eax: seed,
            esp: stack_top,
            ..X86GuestState::default()
        };
        let thread_id = GuestThreadId(current_thread_id());
        let mut observations = Vec::new();

        ready.wait();

        // SAFETY: Each run owns its stack and uses one balanced push/pop.
        let eax = unsafe {
            run_x86_region_with_observations(&region, guest, STOP, 2, |observation| {
                observations.push(observation);
            })
        }?;

        assert_eq!(observations.len(), 3);
        assert_eq!(
            observations[0],
            DispatchObservation {
                sequence: 1,
                event: DispatchEvent::RunStarted {
                    thread_id,
                    entry: GuestLocation {
                        guest_ip: START,
                        bitness: 32,
                    },
                },
            }
        );
        assert_eq!(observations[1].sequence, 2);
        assert_eq!(observations[2].sequence, 3);

        Ok(ProbeResult {
            thread_id,
            stack_top,
            stack_word: stack[511],
            eax,
        })
    }

    let ready = Arc::new(Barrier::new(2));
    let first_ready = Arc::clone(&ready);
    let first = thread::spawn(move || run_probe(40, &first_ready));
    let second = thread::spawn(move || run_probe(100, &ready));

    let first = first.join().expect("first guest run panicked")?;
    let second = second.join().expect("second guest run panicked")?;

    assert_ne!(first.thread_id, second.thread_id);
    assert_ne!(first.stack_top, second.stack_top);
    assert_eq!((first.stack_word, first.eax), (40, 42));
    assert_eq!((second.stack_word, second.eax), (100, 102));

    Ok(())
}

#[test]
fn stops_x86_before_executing_a_block_over_budget() {
    use mbdi_engine::execution::thread_state::BlockBudgetExhausted;

    const START: u64 = 0x1000;
    const SECOND: GuestLocation = GuestLocation {
        guest_ip: START + 2,
        bitness: 32,
    };
    const STOP: u64 = START + 4;

    let region = CodeRegion {
        start_address: START,
        bitness: 32,
        bytes: &[
            0xEB, 0x00, // +0: jmp +2
            0xEB, 0x00, // +2: jmp +4
        ],
    };

    let mut stack = Box::new([0_u32; 512]);
    let guest = X86GuestState {
        esp: stack.as_mut_ptr().wrapping_add(stack.len()) as u32,
        ..X86GuestState::default()
    };
    let mut observations = Vec::new();

    // SAFETY: The fixture owns its guest stack and uses controlled exits.
    let error = unsafe {
        run_x86_region_with_observations(&region, guest, STOP, 1, |observation| {
            observations.push(observation);
        })
    }
    .expect_err("the second block exceeds the execution budget");

    let exhausted = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<BlockBudgetExhausted>())
        .expect("expected a typed block budget error");

    assert_eq!(exhausted.location, SECOND);
    assert_eq!(observations.len(), 3);
    assert_eq!(
        observations[1],
        DispatchObservation {
            sequence: 2,
            event: DispatchEvent::BlockCompleted {
                location: GuestLocation {
                    guest_ip: START,
                    bitness: 32,
                },
            },
        },
    );
    assert_eq!(
        observations[2],
        DispatchObservation {
            sequence: 3,
            event: DispatchEvent::BudgetExhausted { location: SECOND },
        },
    );
}
