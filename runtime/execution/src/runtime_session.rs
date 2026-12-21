use std::{ffi::OsString, io, os::windows::ffi::OsStringExt, path::PathBuf};

use mbdi_engine::{
    execution::{dispatcher::DispatchObservation, thread_state::BlockBudgetExhausted},
    module_loader::LoadedObserver,
};
use platform_windows::library::LocalLibrary;
use windows_sys::Win32::{
    Foundation::HMODULE,
    System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        GetModuleFileNameW, GetModuleHandleExW,
    },
};

pub const PROOF_BLOCK_BUDGET: Option<usize> = Some(1000);
pub const PROOF_STOP_IP: u64 = usize::MAX as u64;

fn runtime_module_path() -> io::Result<PathBuf> {
    extern "system" fn anchor() {}
    let mut module: HMODULE = std::ptr::null_mut();
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            anchor as *const () as *const u16,
            &mut module,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; 260];
    loop {
        let len =
            unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        if len < buf.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buf[..len])));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

fn observer_dll_path() -> io::Result<PathBuf> {
    let mut path = runtime_module_path()?;
    path.pop();
    path.push("mbdi_observer.dll");
    Ok(path)
}

fn is_budget_proof_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<BlockBudgetExhausted>())
        .is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEnd {
    Completed,
    BudgetExhausted,
}

pub(crate) fn report_error(context: &str, error: &io::Error) {
    use windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW;
    let message = format!("mbdi_runtime: {context}: {error}\0");
    let wide: Vec<u16> = message.encode_utf16().collect();
    unsafe { OutputDebugStringW(wide.as_ptr()) };
}

pub fn run_with_observer(
    run: impl FnOnce(&mut dyn FnMut(DispatchObservation)) -> io::Result<()>,
) -> io::Result<RunEnd> {
    let observer_path = observer_dll_path()?;
    let observer = unsafe { LoadedObserver::start(LocalLibrary::load(&observer_path)?)? };
    let result = observer.observe_run(|observe| run(observe));
    match result {
        Ok(()) => Ok(RunEnd::Completed),
        Err(error) if is_budget_proof_error(&error) => Ok(RunEnd::BudgetExhausted),
        Err(error) => Err(error),
    }
}
