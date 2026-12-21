#[cfg(all(windows, any(target_arch = "x86", target_arch = "x86_64")))]
pub use mbdi_runtime_execution::RunLimits;

#[cfg(all(windows, target_arch = "x86_64"))]
pub use mbdi_runtime_execution::windows_x64;

#[cfg(all(windows, target_arch = "x86"))]
pub use mbdi_runtime_execution::windows_x86;
