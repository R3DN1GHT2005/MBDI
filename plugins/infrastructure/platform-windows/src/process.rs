use std::io;

use windows_sys::Win32::System::{
    SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386},
    Threading::{GetCurrentProcess, IsWow64Process2},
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
}

pub fn current_process_machines() -> io::Result<ProcessMachines> {
    let mut wow64_machine = 0;
    let mut native_machine = 0;

    // SAFETY: The current-process handle is valid, and both output
    // pointers refer to writable local u16 values.
    let success =
        unsafe { IsWow64Process2(GetCurrentProcess(), &mut wow64_machine, &mut native_machine) };

    if success == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(ProcessMachines {
        wow64_machine,
        native_machine,
    })
}

#[cfg(all(test, target_arch = "x86"))]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires an x86 test process running on x64 Windows"]
    fn confirms_x86_on_x64_demo_profile() -> io::Result<()> {
        let machines = current_process_machines()?;

        eprintln!(
            "WOW64 machine: {:#06x}, native machine: {:#06x}",
            machines.wow64_machine, machines.native_machine,
        );
        assert!(
            machines.is_x86_on_x64(),
            "expected the x86-on-x64 demonstration profile, got {machines:?}",
        );

        Ok(())
    }
}
