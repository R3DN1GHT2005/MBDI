use std::{io, num::NonZeroUsize};

use mbdi_engine::{
    execution::{
        dispatcher::{BlockOutcome, CachedBlockRuntime, DispatchEvent, GuestLocation},
        thread_state::{BlockBudgetExhausted, ThreadState},
    },
    translation::{block::BasicBlock, cache::CachedBlock, source::CodeRegion},
};
use mbdi_interfaces::WritableCode;

const START: u64 = 0x1000;

struct TestMemory;

impl WritableCode for TestMemory {
    type Executable = ();

    fn address(&self) -> u64 {
        0x8000
    }

    fn publish(self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

struct TestRuntime {
    limit: Option<usize>,
    visits: usize,
    finish_at: usize,
}

impl CachedBlockRuntime<()> for TestRuntime {
    fn block_limit(&self) -> Option<usize> {
        self.limit
    }

    fn encode_block(&self, _: &BasicBlock, bytes: &[u8], _: u64) -> io::Result<Vec<u8>> {
        Ok(bytes.to_vec())
    }

    fn run_block(
        &mut self,
        location: GuestLocation,
        _: &CachedBlock<()>,
    ) -> io::Result<BlockOutcome> {
        self.visits += 1;
        if self.visits == self.finish_at {
            Ok(BlockOutcome::Finished(42))
        } else {
            Ok(BlockOutcome::Continue(location))
        }
    }
}

fn run(
    bytes: &[u8],
    limit: Option<usize>,
    finish_at: usize,
) -> (io::Result<u32>, Vec<DispatchEvent>, usize) {
    let source = CodeRegion {
        start_address: START,
        bitness: 64,
        bytes,
    };
    let runtime = TestRuntime {
        limit,
        visits: 0,
        finish_at,
    };
    let mut events = Vec::new();
    let mut allocations = 0;
    let result = ThreadState::<(), _>::new(runtime)
        .with_cache_limit(NonZeroUsize::MIN)
        .run(
            &source,
            4096,
            isa::decode_one,
            |_| {
                allocations += 1;
                Ok(TestMemory)
            },
            |observation| events.push(observation.event),
        );
    (result, events, allocations)
}

#[test]
fn zero_budget_precedes_even_an_unreadable_entry() {
    let (result, events, allocations) = run(&[], Some(0), 1);
    let error = result.unwrap_err();
    assert!(error.get_ref().unwrap().is::<BlockBudgetExhausted>());
    assert_eq!(allocations, 0);
    assert!(matches!(
        events.as_slice(),
        [DispatchEvent::BudgetExhausted { .. }]
    ));
}

#[test]
fn repeated_visits_consume_budget_even_on_cache_hits() {
    let (result, events, allocations) = run(&[0xC3], Some(2), 3);
    assert!(result.is_err());
    assert_eq!(allocations, 1);
    assert!(matches!(
        events.as_slice(),
        [
            DispatchEvent::BlockCompleted { .. },
            DispatchEvent::BlockCompleted { .. },
            DispatchEvent::BudgetExhausted { .. },
        ]
    ));
}

#[test]
fn completion_on_the_last_allowed_visit_is_a_success() {
    for limit in [Some(2), None] {
        let (result, events, allocations) = run(&[0xC3], limit, 2);
        assert_eq!(result.unwrap(), 42);
        assert_eq!(allocations, 1);
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|e| matches!(e, DispatchEvent::BlockCompleted { .. }))
        );
    }
}
