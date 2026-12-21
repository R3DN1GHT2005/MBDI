use std::{
    ffi::c_void,
    fmt, io,
    mem::size_of,
    ptr::{self, NonNull},
};

use mbdi_interfaces::{
    abi::{
        CAP_OBSERVATIONS, ObserverApiV1, ObserverRecord, ObserverStop, PLUGIN_ABI_V1,
        PluginLibrary, STATUS_OK,
    },
    analysis::DispatchObservation,
};

/// More than one stage failed. Keep the individual errors available to callers
/// without mistaking a failed report for a normal budget stop.
#[derive(Debug)]
pub struct ObservationErrors {
    pub execution: Option<io::Error>,
    pub record: Option<io::Error>,
    pub stop: Option<io::Error>,
}

impl fmt::Display for ObservationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (stage, error) in [
            ("execution", &self.execution),
            ("record", &self.record),
            ("stop", &self.stop),
        ] {
            if let Some(error) = error {
                write!(f, "{separator}{stage} ({error})")?;
                separator = ", ";
            }
        }
        Ok(())
    }
}

impl std::error::Error for ObservationErrors {}

fn combine_results<T>(
    execution: io::Result<T>,
    record: Option<io::Error>,
    stop: io::Result<()>,
) -> io::Result<T> {
    match (execution, record, stop) {
        (result, None, Ok(())) => result,
        (Ok(_), Some(error), Ok(())) | (Ok(_), None, Err(error)) => Err(error),
        (execution, record, stop) => Err(io::Error::other(ObservationErrors {
            execution: execution.err(),
            record,
            stop: stop.err(),
        })),
    }
}

/// Owns one validated observer instance and keeps its module loaded until it stops.
pub struct LoadedObserver<L: PluginLibrary> {
    state: Option<NonNull<c_void>>,
    record: ObserverRecord,
    stop: ObserverStop,
    // Keep callbacks and the plugin's allocator live until stop consumes the state.
    _library: L,
}

impl<L: PluginLibrary> LoadedObserver<L> {
    pub fn start(library: L) -> io::Result<Self> {
        let descriptor = library.descriptor()?;
        // SAFETY: PluginLibrary keeps its descriptor live and aligned.
        let header = unsafe { descriptor.as_ref() };
        if header.abi_version != PLUGIN_ABI_V1
            || (header.struct_size as usize) < size_of::<ObserverApiV1>()
            || header.bitness != usize::BITS
            || header.capabilities & CAP_OBSERVATIONS == 0
        {
            return Err(io::Error::other(format!(
                "incompatible observer ABI (version {}, size {}, bitness {}, capabilities {:#x})",
                header.abi_version, header.struct_size, header.bitness, header.capabilities,
            )));
        }

        // SAFETY: The validated header advertises a full V1 observer table.
        let api = unsafe { descriptor.cast::<ObserverApiV1>().as_ref() };
        let (Some(start), Some(record), Some(stop)) = (api.start, api.record, api.stop) else {
            return Err(io::Error::other("observer ABI has missing callbacks"));
        };

        let mut state = ptr::null_mut();
        // SAFETY: state is a writable output slot and the library is still loaded.
        check_status("start", unsafe { start(&mut state) })?;
        let state = NonNull::new(state)
            .ok_or_else(|| io::Error::other("observer start returned no handle"))?;
        Ok(Self {
            state: Some(state),
            record,
            stop,
            _library: library,
        })
    }

    pub fn record(&mut self, observation: DispatchObservation) -> io::Result<()> {
        let state = self.state.expect("a live observer owns its state");
        let observation = observation.into();
        // SAFETY: The observer owns the live handle and borrows the event for this call.
        check_status("record", unsafe {
            (self.record)(state.as_ptr(), &observation)
        })
    }

    /// Forwards the observations from one synchronous run, then stops the plugin.
    /// The first recording error stops delivery. Execution and cleanup still
    /// finish. Single errors retain their type, multiple failures are grouped.
    pub fn observe_run<T>(
        mut self,
        run: impl FnOnce(&mut dyn FnMut(DispatchObservation)) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut observer_error = None;
        let execution = run(&mut |observation| {
            if observer_error.is_none() {
                observer_error = self.record(observation).err();
            }
        });
        combine_results(execution, observer_error, self.finish())
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.stop()
    }

    fn stop(&mut self) -> io::Result<()> {
        if let Some(state) = self.state.take() {
            // SAFETY: The handle is passed back exactly once, before the library unloads.
            check_status("stop", unsafe { (self.stop)(state.as_ptr()) })?;
        }
        Ok(())
    }
}

impl<L: PluginLibrary> Drop for LoadedObserver<L> {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn check_status(operation: &str, status: u32) -> io::Result<()> {
    if status == STATUS_OK {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "observer {operation} failed with status {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::{ObservationErrors, combine_results};
    use crate::execution::{dispatcher::GuestLocation, thread_state::BlockBudgetExhausted};
    use std::io;

    fn exhausted() -> io::Result<()> {
        Err(io::Error::other(BlockBudgetExhausted {
            location: GuestLocation {
                guest_ip: 1,
                bitness: 64,
            },
        }))
    }

    #[test]
    fn single_failures_preserve_the_original_error() {
        let error = combine_results(exhausted(), None, Ok(())).unwrap_err();
        assert!(error.get_ref().unwrap().is::<BlockBudgetExhausted>());
        let error =
            combine_results(Ok(()), None, Err(io::ErrorKind::BrokenPipe.into())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(combine_results(Ok(7), None, Ok(())).unwrap(), 7);
    }

    #[test]
    fn budget_exhaustion_cannot_hide_report_failures() {
        let error = combine_results(
            exhausted(),
            Some(io::Error::other("record failed")),
            Err(io::ErrorKind::BrokenPipe.into()),
        )
        .unwrap_err();
        let failures = error
            .get_ref()
            .unwrap()
            .downcast_ref::<ObservationErrors>()
            .unwrap();
        let execution = failures.execution.as_ref().unwrap();
        assert!(execution.get_ref().unwrap().is::<BlockBudgetExhausted>());
        assert_eq!(failures.record.as_ref().unwrap().to_string(), "record failed");
        assert_eq!(
            failures.stop.as_ref().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
