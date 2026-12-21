use std::{
    collections::TryReserveError,
    io::{self, Write},
};

use mbdi_interfaces::analysis::{DispatchEvent, DispatchObservation};

/// Retain a prefix of the trace, or all events when the limit is `None`.
pub struct ObservationBuffer {
    limit: Option<usize>,
    observations: Vec<DispatchObservation>,
    dropped: usize,
}

impl ObservationBuffer {
    pub fn new(limit: impl Into<Option<usize>>) -> Result<Self, TryReserveError> {
        let limit = limit.into();
        let mut observations = Vec::new();
        // Avoid allocating an entire large trace before the first event.
        if let Some(max) = limit {
            observations.try_reserve_exact(max.min(1024))?;
        }

        Ok(Self {
            limit,
            observations,
            dropped: 0,
        })
    }

    /// Best effort for callbacks returning (). Use try_record to propagate allocation errors.
    pub fn record(&mut self, observation: DispatchObservation) {
        let _ = self.try_record(observation);
    }

    pub fn try_record(&mut self, observation: DispatchObservation) -> Result<(), TryReserveError> {
        let len = self.observations.len();
        if self.limit == Some(len) {
            self.dropped = self.dropped.saturating_add(1);
            return Ok(());
        }

        if len == self.observations.capacity() {
            let growth = len
                .max(16)
                .min(self.limit.map_or(usize::MAX, |max| max - len));
            self.observations
                .try_reserve_exact(growth)
                .inspect_err(|_| {
                    self.dropped = self.dropped.saturating_add(1);
                })?;
        }
        self.observations.push(observation);
        Ok(())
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
