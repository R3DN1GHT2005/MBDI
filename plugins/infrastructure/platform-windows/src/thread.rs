use windows_sys::Win32::System::Threading::GetCurrentThreadId;

pub fn current_thread_id() -> u32 {
    unsafe { GetCurrentThreadId() }
}
