use std::ffi::{OsStr, c_void};
use std::io;
use std::mem::{size_of, transmute, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use mbdi_interfaces::process::{PreparedTarget, TargetArch, TargetBootstrapper, TargetSession};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, GetThreadContext, SetThreadContext, WriteProcessMemory,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
};
use windows_sys::Win32::System::LibraryLoader::{
    DONT_RESOLVE_DLL_REFERENCES, GetModuleHandleW, GetProcAddress, LoadLibraryExW,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, CreateRemoteThread, GetExitCodeProcess, GetExitCodeThread,
    INFINITE, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};

#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_FULL_AMD64 as CONTEXT_FULL;

use super::machines::process_machines;
#[cfg(target_arch = "x86")]
use windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_FULL_X86 as CONTEXT_FULL;

struct SuspendedProcess {
    process: HANDLE,
    thread: HANDLE,
    process_id: u32,
    thread_id: u32,
    active: bool,
}

impl SuspendedProcess {
    fn spawn(exe_path: &Path) -> io::Result<Self> {
        let mut wide_path: Vec<u16> = OsStr::new(exe_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut startup_info: STARTUPINFOW = unsafe { zeroed() };
        startup_info.cb = size_of::<STARTUPINFOW>() as u32;

        let mut proc_info: PROCESS_INFORMATION = unsafe { zeroed() };

        let ok = unsafe {
            CreateProcessW(
                wide_path.as_mut_ptr(),
                null_mut(),
                null(),
                null(),
                0,
                CREATE_SUSPENDED,
                null(),
                null(),
                &startup_info,
                &mut proc_info,
            )
        };

        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            process: proc_info.hProcess,
            thread: proc_info.hThread,
            process_id: proc_info.dwProcessId,
            thread_id: proc_info.dwThreadId,
            active: false,
        })
    }

    fn into_session(mut self, info: PreparedTarget) -> WindowsTargetSession {
        self.active = true;
        let process = self.process;
        let thread = self.thread;
        std::mem::forget(self);
        WindowsTargetSession {
            info,
            process,
            thread,
        }
    }
}

impl Drop for SuspendedProcess {
    fn drop(&mut self) {
        unsafe {
            if !self.active {
                TerminateProcess(self.process, 0);
            }
            CloseHandle(self.thread);
            CloseHandle(self.process);
        }
    }
}

pub struct WindowsTargetSession {
    info: PreparedTarget,
    process: HANDLE,
    thread: HANDLE,
}

impl TargetSession for WindowsTargetSession {
    fn info(&self) -> &PreparedTarget {
        &self.info
    }

    fn wait(&self) -> io::Result<u32> {
        let status = unsafe { WaitForSingleObject(self.process, INFINITE) };
        if status != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }

        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(self.process, &mut exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(exit_code)
    }
}

impl Drop for WindowsTargetSession {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.thread);
            CloseHandle(self.process);
        }
    }
}

struct RemoteBuffer {
    process: HANDLE,
    address: *mut c_void,
}

impl RemoteBuffer {
    fn alloc_and_write(process: HANDLE, wide_str: &[u16]) -> io::Result<Self> {
        let size_bytes = size_of_val(wide_str);
        let address = unsafe {
            VirtualAllocEx(
                process,
                null(),
                size_bytes,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if address.is_null() {
            return Err(io::Error::last_os_error());
        }

        let guard = Self { process, address };

        let mut written = 0;
        let ok = unsafe {
            WriteProcessMemory(
                process,
                address,
                wide_str.as_ptr().cast(),
                size_bytes,
                &mut written,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if written != size_bytes {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("wrote {written} of {size_bytes} DLL path bytes"),
            ));
        }

        Ok(guard)
    }
}

impl Drop for RemoteBuffer {
    fn drop(&mut self) {
        unsafe {
            VirtualFreeEx(self.process, self.address, 0, MEM_RELEASE);
        }
    }
}

fn default_runtime_dll_path() -> io::Result<PathBuf> {
    let current_exe = std::env::current_exe()?;
    let dir = current_exe.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "missing host executable directory")
    })?;
    Ok(dir.join("mbdi_runtime_execution.dll"))
}

fn inject_runtime_dll(process: HANDLE, process_id: u32, dll_path: &Path) -> io::Result<usize> {
    if !dll_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("runtime DLL not found: {}", dll_path.display()),
        ));
    }

    let wide_dll_path: Vec<u16> = OsStr::new(dll_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let remote_buf = RemoteBuffer::alloc_and_write(process, &wide_dll_path)?;

    let kernel32_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    let kernel32 = unsafe { GetModuleHandleW(kernel32_name.as_ptr()) };
    if kernel32.is_null() {
        return Err(io::Error::last_os_error());
    }

    let proc_addr = unsafe { GetProcAddress(kernel32, c"LoadLibraryW".as_ptr().cast()) }
        .ok_or_else(io::Error::last_os_error)?;

    let thread_start: unsafe extern "system" fn(*mut c_void) -> u32 =
        unsafe { transmute(proc_addr) };

    let remote_thread = unsafe {
        CreateRemoteThread(
            process,
            null(),
            0,
            Some(thread_start),
            remote_buf.address,
            0,
            null_mut(),
        )
    };
    if remote_thread.is_null() {
        return Err(io::Error::last_os_error());
    }

    let wait_status = unsafe { WaitForSingleObject(remote_thread, INFINITE) };
    let mut exit_code: u32 = 0;
    let got_exit = unsafe { GetExitCodeThread(remote_thread, &mut exit_code) };
    unsafe { CloseHandle(remote_thread) };

    if wait_status != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error());
    }
    if got_exit == 0 {
        return Err(io::Error::last_os_error());
    }
    if exit_code == 0 {
        return Err(io::Error::other(format!(
            "LoadLibraryW failed in target process for {}",
            dll_path.display()
        )));
    }

    find_remote_module_base(process_id, dll_path)
}

fn find_remote_module_base(process_id: u32, dll_path: &Path) -> io::Result<usize> {
    let target_name = dll_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid runtime DLL name"))?;

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, process_id) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }

    let mut entry: MODULEENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<MODULEENTRY32W>() as u32;

    let mut has_next = unsafe { Module32FirstW(snapshot, &mut entry) };
    while has_next != 0 {
        let len = entry
            .szModule
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szModule.len());
        let module_name = String::from_utf16_lossy(&entry.szModule[..len]);

        if module_name.eq_ignore_ascii_case(target_name) {
            let base = entry.modBaseAddr as usize;
            unsafe { CloseHandle(snapshot) };
            return Ok(base);
        }

        has_next = unsafe { Module32NextW(snapshot, &mut entry) };
    }

    unsafe { CloseHandle(snapshot) };
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("injected module {target_name} not found in target snapshot"),
    ))
}

fn resolve_remote_export(
    dll_path: &Path,
    remote_base: usize,
    export_name: &std::ffi::CStr,
) -> io::Result<usize> {
    let wide_path: Vec<u16> = OsStr::new(dll_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let local_mod =
        unsafe { LoadLibraryExW(wide_path.as_ptr(), null_mut(), DONT_RESOLVE_DLL_REFERENCES) };
    if local_mod.is_null() {
        return Err(io::Error::last_os_error());
    }

    let proc_addr = unsafe { GetProcAddress(local_mod, export_name.as_ptr().cast()) };
    let local_base = local_mod as usize;

    let result = match proc_addr {
        Some(addr) => {
            let offset = (addr as usize) - local_base;
            Ok(remote_base + offset)
        }
        None => Err(io::Error::last_os_error()),
    };

    unsafe { FreeLibrary(local_mod) };
    result
}

#[repr(align(16))]
struct AlignedContext(CONTEXT);

fn hijack_primary_thread(thread: HANDLE, runtime_entry: usize) -> io::Result<u64> {
    let mut aligned = AlignedContext(unsafe { zeroed() });
    aligned.0.ContextFlags = CONTEXT_FULL;

    let ok = unsafe { GetThreadContext(thread, &mut aligned.0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    #[cfg(target_arch = "x86_64")]
    let guest_entry = {
        let entry = aligned.0.Rcx;
        aligned.0.Rip = runtime_entry as u64;
        entry
    };

    #[cfg(target_arch = "x86")]
    let guest_entry = {
        let entry = u64::from(aligned.0.Eax);
        aligned.0.Eip = runtime_entry as u32;
        entry
    };

    let ok = unsafe { SetThreadContext(thread, &aligned.0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let prev_suspend = unsafe { ResumeThread(thread) };
    if prev_suspend == u32::MAX {
        return Err(io::Error::last_os_error());
    }

    Ok(guest_entry)
}

pub struct WindowsBootstrapper;

impl TargetBootstrapper for WindowsBootstrapper {
    fn prepare_target(&self, exe_path: &Path) -> io::Result<Box<dyn TargetSession>> {
        let child = SuspendedProcess::spawn(exe_path)?;
        let machines = unsafe { process_machines(child.process) }?;
        let arch = if machines.is_x86_on_x64() {
            TargetArch::Wow64
        } else if machines.is_native_x64() {
            TargetArch::X64
        } else if machines.is_native_x86() {
            TargetArch::X86
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "unsupported process architecture (wow64={:#06x}, native={:#06x})",
                    machines.wow64_machine, machines.native_machine
                ),
            ));
        };

        if !arch.is_compatible_with_host() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "architecture mismatch: host {:?} cannot instrument target {:?}",
                    TargetArch::host(),
                    arch
                ),
            ));
        }
        let dll_path = default_runtime_dll_path()?;
        let remote_dll_base = inject_runtime_dll(child.process, child.process_id, &dll_path)?;
        let runtime_entry =
            resolve_remote_export(&dll_path, remote_dll_base, c"mbdi_runtime_entry")?;

        let guest_entry = hijack_primary_thread(child.thread, runtime_entry)?;

        let info = PreparedTarget {
            process_id: child.process_id,
            thread_id: child.thread_id,
            arch,
            runtime_base: remote_dll_base,
            guest_entry,
        };

        Ok(Box::new(child.into_session(info)))
    }
}
