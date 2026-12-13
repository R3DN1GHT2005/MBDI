use std::{
    collections::TryReserveError,
    io::{self, Write},
};

use mbdi_interfaces::analysis::{DispatchEvent, DispatchObservation};

/// Collects the first observations of a run up to a fixed limit.
pub struct ObservationBuffer {
    limit: usize,
    observations: Vec<DispatchObservation>,
    dropped: usize,
}

impl ObservationBuffer {
    pub fn new(limit: usize) -> Result<Self, TryReserveError> {
        let mut observations = Vec::new();
        observations.try_reserve_exact(limit)?;

        Ok(Self {
            limit,
            observations,
            dropped: 0,
        })
    }

    pub fn record(&mut self, observation: DispatchObservation) {
        if self.observations.len() == self.limit {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }

        self.observations.push(observation);
    }

    pub fn observations(&self) -> &[DispatchObservation] {
        &self.observations
    }

    pub fn dropped(&self) -> usize {
        self.dropped
    }

    pub fn write_report(&self, mut output: impl Write) -> io::Result<()> {
        for observation in self.observations() {
            write!(output, "[{}] ", observation.sequence)?;

            match observation.event {
                DispatchEvent::RunStarted { thread_id, entry } => {
                    writeln!(
                        output,
                        "run-started tid={} ip={:#x} mode={}",
                        thread_id.0, entry.guest_ip, entry.bitness,
                    )?;
                }
                DispatchEvent::BlockCompleted { location } => {
                    writeln!(
                        output,
                        "block-completed ip={:#x} mode={}",
                        location.guest_ip, location.bitness,
                    )?;
                }
                DispatchEvent::GuestModeChanged { from, to } => {
                    writeln!(
                        output,
                        "mode-changed from={:#x}/{} to={:#x}/{}",
                        from.guest_ip, from.bitness, to.guest_ip, to.bitness,
                    )?;
                }
                DispatchEvent::BudgetExhausted { location } => {
                    writeln!(
                        output,
                        "budget-exhausted ip={:#x} mode={}",
                        location.guest_ip, location.bitness,
                    )?;
                }
            }
        }

        writeln!(
            output,
            "kept={} dropped={}",
            self.observations().len(),
            self.dropped(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::ObservationBuffer;
    use mbdi_interfaces::{
        analysis::{DispatchEvent, DispatchObservation},
        arch::GuestLocation,
    };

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
}
