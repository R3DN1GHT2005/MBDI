use std::collections::TryReserveError;

use mbdi_interfaces::analysis::DispatchObservation;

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

        let observations = [4, 5, 6].map(|sequence| DispatchObservation {
            sequence,
            event,
        });

        for &observation in &observations {
            buffer.record(observation);
        }

        assert_eq!(buffer.observations(), &observations[..2]);
        assert_eq!(buffer.dropped(), 1);
    }
}