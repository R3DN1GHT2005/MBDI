use windows_sys::Win32::System::Threading::GetCurrentThreadId;

pub fn current_thread_id() -> u32 {
    unsafe { GetCurrentThreadId() }
}

#[cfg(test)]
mod tests {
    use super::current_thread_id;

    #[test]
    fn distinguishes_two_live_windows_threads() {
        let caller = current_thread_id();

        let worker = std::thread::spawn(current_thread_id)
            .join()
            .expect("worker thread should finish");

        assert_eq!(current_thread_id(), caller);
        assert_ne!(worker, caller);
    }
}
