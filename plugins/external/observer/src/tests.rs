use super::ObservationBuffer;
use mbdi_interfaces::{
    abi::ObservationV1,
    analysis::{DispatchEvent, DispatchObservation},
    arch::GuestLocation,
};

#[test]
fn abi_round_trip_preserves_event_fields_and_rejects_unknown_tags() {
    let location = GuestLocation {
        guest_ip: 0x1_0000_0001,
        bitness: 64,
    };
    for event in [
        DispatchEvent::RunStarted {
            thread_id: mbdi_interfaces::arch::GuestThreadId(17),
            entry: location,
        },
        DispatchEvent::BlockCompleted { location },
        DispatchEvent::GuestModeChanged {
            from: location,
            to: GuestLocation {
                guest_ip: 0x2000,
                bitness: 32,
            },
        },
        DispatchEvent::BudgetExhausted { location },
    ] {
        let observation = DispatchObservation {
            sequence: u64::MAX,
            event,
        };
        let mut encoded = ObservationV1::from(observation);
        assert_eq!(encoded.to_observation(), Some(observation));
        encoded.kind = u32::MAX;
        assert_eq!(encoded.to_observation(), None);
    }
}

#[test]
fn retention_limits_are_independent_of_sequence_numbers() {
    let event = DispatchEvent::BlockCompleted {
        location: GuestLocation {
            guest_ip: 1,
            bitness: 32,
        },
    };
    for (limit, kept) in [
        (Some(0), 0),
        (Some(1025), 1025),
        (None, 4097),
        (Some(usize::MAX), 4097),
    ] {
        let mut buffer = ObservationBuffer::new(limit).unwrap();
        for sequence in 1..=4097 {
            buffer
                .try_record(DispatchObservation { sequence, event })
                .unwrap();
        }
        assert_eq!(buffer.observations().len(), kept);
        assert_eq!(buffer.dropped(), 4097 - kept);
        if kept == 0 {
            let mut report = Vec::new();
            buffer.write_report(&mut report).unwrap();
            assert_eq!(report, b"kept=0 dropped=4097\n");
        } else {
            assert_eq!(buffer.observations()[kept - 1].sequence, kept as u64);
        }
    }
}

#[test]
fn keeps_source_sequence_and_counts_dropped_observations() {
    let mut buffer = ObservationBuffer::new(2).expect("reserve test buffer");
    let event = DispatchEvent::BlockCompleted {
        location: GuestLocation {
            guest_ip: 0x1000,
            bitness: 64,
        },
    };

    let observations = [4, 5, 6].map(|sequence| DispatchObservation { sequence, event });

    for &observation in &observations {
        buffer.record(observation);
    }

    assert_eq!(buffer.observations(), &observations[..2]);
    assert_eq!(buffer.dropped(), 1);
}
#[test]
fn writes_a_trace_with_the_budget_stop_location() {
    use mbdi_interfaces::arch::GuestThreadId;

    let entry = GuestLocation {
        guest_ip: 0x1000,
        bitness: 32,
    };
    let stopped_at = GuestLocation {
        guest_ip: 0x1002,
        bitness: 32,
    };
    let mut buffer = ObservationBuffer::new(3).expect("reserve test buffer");

    buffer.record(DispatchObservation {
        sequence: 1,
        event: DispatchEvent::RunStarted {
            thread_id: GuestThreadId(123),
            entry,
        },
    });
    buffer.record(DispatchObservation {
        sequence: 2,
        event: DispatchEvent::BlockCompleted { location: entry },
    });
    buffer.record(DispatchObservation {
        sequence: 3,
        event: DispatchEvent::BudgetExhausted {
            location: stopped_at,
        },
    });

    let mut output = Vec::new();
    buffer.write_report(&mut output).expect("write test report");

    let report = String::from_utf8(output).expect("report should be valid UTF-8");
    assert_eq!(
        report,
        concat!(
            "[1] run-started tid=123 ip=0x1000 mode=32\n",
            "[2] block-completed ip=0x1000 mode=32\n",
            "[3] budget-exhausted ip=0x1002 mode=32\n",
            "kept=3 dropped=0\n",
        ),
    );
}
