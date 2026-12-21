use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::Path;

use mbdi_interfaces::process::{TargetArch, TargetBootstrapper};

pub struct SessionReport {
    pub target: String,
    pub arch: &'static str,
    pub status: String,
    pub exit_code: u32,
}

impl fmt::Display for SessionReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Target: {} | Arch: {} | Status: {}",
            self.target, self.arch, self.status
        )
    }
}

pub fn run<B: TargetBootstrapper>(
    target_path: &OsStr,
    bootstrapper: &B,
) -> io::Result<SessionReport> {
    let path = Path::new(target_path);
    if !path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("executabilul nu a fost găsit: {}", path.display()),
        ));
    }

    let session = bootstrapper.prepare_target(path)?;
    let info = session.info();
    let exit_code = session.wait()?;

    let arch_label = match info.arch {
        TargetArch::X86 => "x86",
        TargetArch::X64 => "x64",
        TargetArch::Wow64 => "WOW64",
    };

    Ok(SessionReport {
        target: path.display().to_string(),
        arch: arch_label,
        exit_code,
        status: format!(
            "terminat (PID: {}, TID: {}, runtime: {:#x}, guest_entry: {:#x}, exit: {})",
            info.process_id, info.thread_id, info.runtime_base, info.guest_entry, exit_code
        ),
    })
}
