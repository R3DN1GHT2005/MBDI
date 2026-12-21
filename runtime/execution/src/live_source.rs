use std::io;

use mbdi_engine::{
    execution::dispatcher::GuestLocation, translation::versioned_source::VersionedCodeRegion,
};
use windows_sys::Win32::System::{
    Diagnostics::Debug::ReadProcessMemory,
    Memory::{MEM_COMMIT, MEMORY_BASIC_INFORMATION, VirtualQuery},
    Threading::GetCurrentProcess,
};

const DEFAULT_MAX_READ: usize = 0x1000;

pub fn read_process_bytes(address: u64, len: usize) -> io::Result<Box<[u8]>> {
    let mut bytes = vec![0u8; len];
    let mut read = 0;
    let ok = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            address as *const _,
            bytes.as_mut_ptr().cast(),
            len,
            &mut read,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "ReadProcessMemory returned 0 bytes",
        ));
    }
    bytes.truncate(read);
    Ok(bytes.into_boxed_slice())
}

fn committed_len(address: u64, max_read: usize) -> io::Result<usize> {
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        VirtualQuery(
            address as *const _,
            &mut info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.State != MEM_COMMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest address is not committed",
        ));
    }
    let region_base = info.BaseAddress as u64;
    let region_end = region_base
        .checked_add(info.RegionSize as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "region overflow"))?;
    if address < region_base || address >= region_end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "address outside comitted region",
        ));
    }
    let available = usize::try_from(region_end - address)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "range too large"))?;
    Ok(available.min(max_read))
}

pub fn capture_entry_source(entry: GuestLocation) -> io::Result<VersionedCodeRegion> {
    let len = committed_len(entry.guest_ip, DEFAULT_MAX_READ)?;
    VersionedCodeRegion::capture(entry, entry.guest_ip, len, |address, length| {
        read_process_bytes(address, length)
    })
}
