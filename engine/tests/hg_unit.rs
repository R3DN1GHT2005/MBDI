#[test]
fn dispatch_keeps_x86_and_x64_blocks_separate_at_the_same_address() -> std::io::Result<()> {
    use std::{cell::Cell, io};

    use isa::decode_one;
    use mbdi_engine::{
        execution::{
            dispatcher::{BlockOutcome, CachedBlockRuntime, DispatchEvent, GuestLocation},
            mixed_mode::{
                FlatCodeSegment, resolve_flat_far_jump, resolve_flat_far_return64_to_x86,
            },
            thread_state::ThreadState,
        },
        translation::{
            block::{BasicBlock, BlockExit},
            cache::CachedBlock,
            source::{CodeImage, CodeRegion},
        },
    };
    use mbdi_interfaces::code_memory::WritableCode;

    const IP: u64 = 0x1000;
    const X86: GuestLocation = GuestLocation {
        guest_ip: IP,
        bitness: 32,
    };
    const X64: GuestLocation = GuestLocation {
        guest_ip: IP,
        bitness: 64,
    };

    const X64_SELECTOR: u16 = 0x1234;
    const X86_SELECTOR: u16 = 0x2344;
    const SEGMENTS: [FlatCodeSegment; 2] = [
        FlatCodeSegment {
            selector: X64_SELECTOR,
            bitness: 64,
        },
        FlatCodeSegment {
            selector: X86_SELECTOR,
            bitness: 32,
        },
    ];

    struct TestMemory;

    impl WritableCode for TestMemory {
        type Executable = Vec<u8>;

        fn address(&self) -> u64 {
            0x8000
        }

        fn publish(self, bytes: &[u8]) -> io::Result<Self::Executable> {
            Ok(bytes.to_vec())
        }
    }

    struct TestRuntime<'a> {
        translations: &'a Cell<usize>,
        visits: &'a mut Vec<(u32, u8)>,
        active_bitness: u32,
        return_stack: [u8; 16],
        stack_cursor: usize,
    }

    impl CachedBlockRuntime<Vec<u8>> for TestRuntime<'_> {
        fn encode_block(
            &self,
            _block: &BasicBlock,
            bytes: &[u8],
            _cache_ip: u64,
        ) -> io::Result<Vec<u8>> {
            self.translations.set(self.translations.get() + 1);
            Ok(bytes.to_vec())
        }

        fn switch_guest_mode(&mut self, from: GuestLocation, to: GuestLocation) -> io::Result<()> {
            assert_eq!(self.active_bitness, from.bitness);
            self.active_bitness = to.bitness;
            Ok(())
        }

        fn run_block(
            &mut self,
            location: GuestLocation,
            block: &CachedBlock<Vec<u8>>,
        ) -> io::Result<BlockOutcome> {
            assert_eq!(location.bitness, self.active_bitness);
            self.visits.push((location.bitness, block.code[1]));

            match (self.visits.len(), &block.exit) {
                (1, BlockExit::DirectFarJump { selector, offset }) => {
                    let next = resolve_flat_far_jump(*selector, *offset, &SEGMENTS)?;
                    Ok(BlockOutcome::Continue(next))
                }
                (2, BlockExit::FarReturn64) => {
                    let (next, consumed) = resolve_flat_far_return64_to_x86(
                        &self.return_stack[self.stack_cursor..],
                        &SEGMENTS,
                    )?;
                    self.stack_cursor += consumed;
                    Ok(BlockOutcome::Continue(next))
                }
                (3, BlockExit::DirectFarJump { .. }) => {
                    assert_eq!(self.active_bitness, 32);
                    assert_eq!(self.stack_cursor, self.return_stack.len());
                    Ok(BlockOutcome::Finished(0))
                }
                _ => Err(io::Error::other("unexpected mixed-mode test exit")),
            }
        }
    }

    let x86 = [0xB8, 32, 0, 0, 0, 0xEA, 0x00, 0x10, 0, 0, 0x34, 0x12];
    let x64 = [0xB8, 64, 0, 0, 0, 0x48, 0xCB];
    let regions = [
        CodeRegion {
            start_address: IP,
            bitness: 32,
            bytes: &x86,
        },
        CodeRegion {
            start_address: IP,
            bitness: 64,
            bytes: &x64,
        },
    ];
    let image = CodeImage {
        entry: X86,
        regions: &regions,
    };

    let mut return_stack = [0; 16];
    return_stack[..8].copy_from_slice(&IP.to_le_bytes());
    return_stack[8..].copy_from_slice(&u64::from(X86_SELECTOR).to_le_bytes());

    let translations = Cell::new(0);
    let mut visits = Vec::new();
    let mut observations = Vec::new();
    let runtime = TestRuntime {
        translations: &translations,
        visits: &mut visits,
        active_bitness: 32,
        return_stack,
        stack_cursor: 0,
    };

    let result = ThreadState::<Vec<u8>, _>::new(runtime).run(
        &image,
        4096,
        decode_one,
        |_| Ok(TestMemory),
        |observation| observations.push((observation.sequence, observation.event)),
    )?;

    assert_eq!(result, 0);
    assert_eq!(visits, [(32, 32), (64, 64), (32, 32)]);
    assert_eq!(translations.get(), 2);
    assert_eq!(
        observations,
        [
            (1, DispatchEvent::BlockCompleted { location: X86 }),
            (2, DispatchEvent::GuestModeChanged { from: X86, to: X64 }),
            (3, DispatchEvent::BlockCompleted { location: X64 }),
            (4, DispatchEvent::GuestModeChanged { from: X64, to: X86 }),
            (5, DispatchEvent::BlockCompleted { location: X86 }),
        ],
    );

    Ok(())
}

#[test]
fn preserves_the_selector_and_offset_of_a_direct_far_jump() -> std::io::Result<()> {
    use isa::decode_one;
    use mbdi_engine::translation::block::{BlockExit, build_block};

    let bytes = [
        0x90, // nop
        0xEA, 0, 0x20, 0, 0, 0x34, 0x12, // jmp far 0x1234:0x2000
        0x90, // byte beyond the block
    ];

    let block = build_block(&bytes, 32, 0x1000, decode_one)
        .map_err(|error| std::io::Error::other(format!("block construction failed: {error:?}")))?;

    assert_eq!(block.instructions.len(), 2);
    assert!(matches!(
        block.exit,
        BlockExit::DirectFarJump {
            selector: 0x1234,
            offset: 0x2000,
        }
    ));

    Ok(())
}

#[test]
fn rejects_missing_target_before_switching_guest_mode() {
    use std::io;

    use isa::decode_one;
    use mbdi_engine::{
        execution::dispatcher::{
            BlockOutcome, CachedBlockRuntime, DispatchEvent, DispatchObservation, GuestLocation,
            dispatch_cached_region_with_observations,
        },
        translation::{
            block::BasicBlock,
            cache::{CachedBlock, CodeCache},
            source::{CodeImage, CodeRegion},
        },
    };
    use mbdi_interfaces::code_memory::WritableCode;

    const ENTRY_X86: GuestLocation = GuestLocation {
        guest_ip: 0x1000,
        bitness: 32,
    };
    const ENTRY_X64: GuestLocation = GuestLocation {
        guest_ip: 0x2000,
        bitness: 64,
    };
    const MISSING_X86: GuestLocation = GuestLocation {
        guest_ip: 0x3000,
        bitness: 32,
    };

    struct TestMemory;

    impl WritableCode for TestMemory {
        type Executable = Vec<u8>;

        fn address(&self) -> u64 {
            0x8000
        }

        fn publish(self, bytes: &[u8]) -> io::Result<Self::Executable> {
            Ok(bytes.to_vec())
        }
    }

    struct TestRuntime {
        active_bitness: u32,
    }

    impl CachedBlockRuntime<Vec<u8>> for TestRuntime {
        fn encode_block(
            &self,
            _block: &BasicBlock,
            source: &[u8],
            _cache_ip: u64,
        ) -> io::Result<Vec<u8>> {
            Ok(source.to_vec())
        }

        fn run_block(
            &mut self,
            location: GuestLocation,
            _block: &CachedBlock<Vec<u8>>,
        ) -> io::Result<BlockOutcome> {
            assert_eq!(location.bitness, self.active_bitness);

            let next = match location {
                ENTRY_X86 => ENTRY_X64,
                ENTRY_X64 => MISSING_X86,
                _ => panic!("unexpected block: {location:?}"),
            };

            Ok(BlockOutcome::Continue(next))
        }

        fn switch_guest_mode(&mut self, from: GuestLocation, to: GuestLocation) -> io::Result<()> {
            assert_eq!((from, to), (ENTRY_X86, ENTRY_X64));
            self.active_bitness = to.bitness;
            Ok(())
        }
    }

    let regions = [
        CodeRegion {
            start_address: ENTRY_X86.guest_ip,
            bitness: ENTRY_X86.bitness,
            bytes: &[0xEB, 0x00],
        },
        CodeRegion {
            start_address: ENTRY_X64.guest_ip,
            bitness: ENTRY_X64.bitness,
            bytes: &[0xEB, 0x00],
        },
    ];
    let image = CodeImage {
        entry: ENTRY_X86,
        regions: &regions,
    };
    let mut cache = CodeCache::default();
    let mut runtime = TestRuntime { active_bitness: 32 };
    let mut observations = Vec::new();

    let error = dispatch_cached_region_with_observations(
        &image,
        &mut cache,
        4096,
        decode_one,
        |_| Ok(TestMemory),
        &mut runtime,
        |observation| observations.push(observation),
    )
    .expect_err("the missing x86 target must be rejected");

    assert!(
        error
            .to_string()
            .contains("invalid mode switch target 0x3000 in 32-bit mode"),
        "unexpected error: {error}"
    );
    assert_eq!(runtime.active_bitness, 64);
    assert_eq!(
        observations,
        [
            DispatchObservation {
                sequence: 1,
                event: DispatchEvent::BlockCompleted {
                    location: ENTRY_X86,
                },
            },
            DispatchObservation {
                sequence: 2,
                event: DispatchEvent::GuestModeChanged {
                    from: ENTRY_X86,
                    to: ENTRY_X64,
                },
            },
            DispatchObservation {
                sequence: 3,
                event: DispatchEvent::BlockCompleted {
                    location: ENTRY_X64,
                },
            },
        ],
    );
}

#[test]
fn fetches_the_mode_switch_target_once() -> std::io::Result<()> {
    use std::{cell::Cell, io};

    use isa::decode_one;
    use mbdi_engine::{
        execution::{
            dispatcher::{BlockOutcome, CachedBlockRuntime, GuestLocation},
            thread_state::ThreadState,
        },
        translation::{
            block::BasicBlock,
            cache::CachedBlock,
            source::{CodeSource, SourceError},
        },
    };
    use mbdi_interfaces::code_memory::WritableCode;

    const X86: GuestLocation = GuestLocation {
        guest_ip: 0x1000,
        bitness: 32,
    };
    const X64: GuestLocation = GuestLocation {
        guest_ip: 0x2000,
        bitness: 64,
    };

    #[derive(Default)]
    struct CountingSource {
        x64_fetches: Cell<usize>,
    }

    impl CodeSource for CountingSource {
        fn entry(&self) -> GuestLocation {
            X86
        }

        fn bytes_at(&self, location: GuestLocation) -> Result<&[u8], SourceError> {
            match location {
                X86 => Ok(&[0xEB, 0x00]),
                X64 => {
                    self.x64_fetches.set(self.x64_fetches.get() + 1);
                    Ok(&[0xEB, 0x00])
                }
                _ => Err(SourceError::AddressOutsideRegion),
            }
        }
    }

    struct TestMemory;

    impl WritableCode for TestMemory {
        type Executable = Vec<u8>;

        fn address(&self) -> u64 {
            0x8000
        }

        fn publish(self, bytes: &[u8]) -> io::Result<Self::Executable> {
            Ok(bytes.to_vec())
        }
    }

    struct TestRuntime<'a> {
        active: GuestLocation,
        x64_fetches: &'a Cell<usize>,
    }

    impl CachedBlockRuntime<Vec<u8>> for TestRuntime<'_> {
        fn encode_block(
            &self,
            _block: &BasicBlock,
            source: &[u8],
            _cache_ip: u64,
        ) -> io::Result<Vec<u8>> {
            Ok(source.to_vec())
        }

        fn run_block(
            &mut self,
            location: GuestLocation,
            _block: &CachedBlock<Vec<u8>>,
        ) -> io::Result<BlockOutcome> {
            assert_eq!(location, self.active);

            match location {
                X86 => Ok(BlockOutcome::Continue(X64)),
                X64 => Ok(BlockOutcome::Finished(42)),
                _ => panic!("unexpected guest location: {location:?}"),
            }
        }

        fn switch_guest_mode(&mut self, from: GuestLocation, to: GuestLocation) -> io::Result<()> {
            assert_eq!((from, to), (X86, X64));
            assert_eq!(self.x64_fetches.get(), 1);
            self.active = to;
            Ok(())
        }
    }

    let source = CountingSource::default();
    let runtime = TestRuntime {
        active: X86,
        x64_fetches: &source.x64_fetches,
    };

    let result = ThreadState::<Vec<u8>, _>::new(runtime).run(
        &source,
        4096,
        decode_one,
        |_| Ok(TestMemory),
        |_| {},
    )?;

    assert_eq!(result, 42);
    assert_eq!(source.x64_fetches.get(), 1);

    Ok(())
}
