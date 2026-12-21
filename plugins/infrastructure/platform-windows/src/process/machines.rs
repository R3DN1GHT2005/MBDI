use std::io;

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::{
        SystemInformation::{
            IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN,
        },
        Threading::IsWow64Process2,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessMachines {
    pub wow64_machine: u16,
    pub native_machine: u16,
}

impl ProcessMachines {
    pub fn is_x86_on_x64(self) -> bool {
        self.wow64_machine == IMAGE_FILE_MACHINE_I386
            && self.native_machine == IMAGE_FILE_MACHINE_AMD64
    }

    pub fn is_native_x86(self) -> bool {
        self.wow64_machine == IMAGE_FILE_MACHINE_UNKNOWN
            && self.native_machine == IMAGE_FILE_MACHINE_I386
    }

    pub fn is_native_x64(self) -> bool {
        self.wow64_machine == IMAGE_FILE_MACHINE_UNKNOWN
            && self.native_machine == IMAGE_FILE_MACHINE_AMD64
    }
}

/// # Safety
///
/// `process` must be a valid Windows process handle with at least
/// `PROCESS_QUERY_LIMITED_INFORMATION` access rights.
pub unsafe fn process_machines(process: HANDLE) -> io::Result<ProcessMachines> {
    let mut wow64_machine = 0;
    let mut native_machine = 0;

    // SAFETY: The caller passes a valid process handle, and both output
    // pointers refer to writable local u16 values.
    let success = unsafe { IsWow64Process2(process, &mut wow64_machine, &mut native_machine) };

    if success == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(ProcessMachines {
        wow64_machine,
        native_machine,
    })
}
