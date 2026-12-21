use std::{
    ffi::c_void,
    io::{self, Write},
    mem::size_of,
    ptr,
};

use mbdi_interfaces::abi::{
    CAP_OBSERVATIONS, ObservationV1, ObserverApiV1, PLUGIN_ABI_V1, PluginHeader,
    STATUS_INVALID_ARGUMENT, STATUS_OK, STATUS_RESOURCE_ERROR,
};

use crate::ObservationBuffer;

const DEFAULT_OBSERVATION_LIMIT: usize = 1024;

fn observation_limit(value: Option<&str>) -> Result<Option<usize>, u32> {
    match value.map(str::trim) {
        None => Ok(Some(DEFAULT_OBSERVATION_LIMIT)),
        Some(text) if text.eq_ignore_ascii_case("none") => Ok(None),
        Some(text) => text.parse().map(Some).map_err(|_| STATUS_INVALID_ARGUMENT),
    }
}

static API: ObserverApiV1 = ObserverApiV1 {
    header: PluginHeader {
        abi_version: PLUGIN_ABI_V1,
        struct_size: size_of::<ObserverApiV1>() as u32,
        bitness: usize::BITS,
        capabilities: CAP_OBSERVATIONS,
    },
    start: Some(start),
    record: Some(record),
    stop: Some(stop),
};

#[unsafe(no_mangle)]
extern "C" fn mbdi_plugin_v1() -> *const PluginHeader {
    ptr::addr_of!(API).cast()
}

unsafe extern "C" fn start(output: *mut *mut c_void) -> u32 {
    if output.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: The ABI supplies a writable pointer slot.
    unsafe { output.write(ptr::null_mut()) };
    let setting = match std::env::var("MBDI_OBSERVATION_LIMIT") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return STATUS_INVALID_ARGUMENT,
    };
    let limit = match observation_limit(setting.as_deref()) {
        Ok(limit) => limit,
        Err(status) => return status,
    };
    let Ok(buffer) = ObservationBuffer::new(limit) else {
        return STATUS_RESOURCE_ERROR;
    };
    // SAFETY: The ABI supplies a writable pointer slot. stop owns the returned allocation.
    unsafe { output.write(Box::into_raw(Box::new(buffer)).cast()) };
    STATUS_OK
}

unsafe extern "C" fn record(state: *mut c_void, observation: *const ObservationV1) -> u32 {
    // SAFETY: The caller owns a live, exclusively borrowed handle and a live event.
    let (Some(buffer), Some(observation)) = (
        unsafe { state.cast::<ObservationBuffer>().as_mut() },
        unsafe { observation.as_ref() }.and_then(ObservationV1::to_observation),
    ) else {
        return STATUS_INVALID_ARGUMENT;
    };
    match buffer.try_record(observation) {
        Ok(()) => STATUS_OK,
        Err(_) => STATUS_RESOURCE_ERROR,
    }
}

unsafe extern "C" fn stop(state: *mut c_void) -> u32 {
    if state.is_null() {
        return STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: The caller relinquishes the Box allocated by start exactly once.
    let buffer = unsafe { Box::from_raw(state.cast::<ObservationBuffer>()) };
    if !buffer.observations().is_empty() || buffer.dropped() != 0 {
        let mut output = io::BufWriter::new(io::stderr().lock());
        if buffer
            .write_report(&mut output)
            .and_then(|_| output.flush())
            .is_err()
        {
            return STATUS_RESOURCE_ERROR;
        }
    }
    STATUS_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_setting_distinguishes_default_none_zero_and_invalid() {
        assert_eq!(observation_limit(None), Ok(Some(1024)));
        assert_eq!(observation_limit(Some(" None ")), Ok(None));
        assert_eq!(observation_limit(Some("0")), Ok(Some(0)));
        assert_eq!(observation_limit(Some("7000")), Ok(Some(7000)));
        for value in ["", "-1", "one", "18446744073709551616"] {
            assert_eq!(observation_limit(Some(value)), Err(STATUS_INVALID_ARGUMENT));
        }
    }
}
