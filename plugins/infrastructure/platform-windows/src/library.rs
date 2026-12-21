use std::{
    io, mem,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{self, NonNull},
};

use mbdi_interfaces::abi::{PluginEntry, PluginHeader, PluginLibrary};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE},
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};

pub struct LocalLibrary(HMODULE);

impl LocalLibrary {
    /// Loads a module in the calling process.
    ///
    /// # Safety
    /// The absolute path must identify a trusted module whose initialization,
    /// MBDI export, callbacks and shutdown obey the native plugin contract.
    pub unsafe fn load(path: &Path) -> io::Result<Self> {
        let mut path_utf16: Vec<_> = path.as_os_str().encode_wide().collect();
        if !path.is_absolute() || path_utf16.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an absolute DLL path",
            ));
        }
        path_utf16.push(0);
        // SAFETY: The caller selected a trusted DLL and the path is terminated.
        let handle = unsafe {
            LoadLibraryExW(
                path_utf16.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

// SAFETY: The handle keeps the trusted module and its tables loaded until Drop.
unsafe impl PluginLibrary for LocalLibrary {
    fn descriptor(&self) -> io::Result<NonNull<PluginHeader>> {
        // SAFETY: The handle is live and the export name is terminated.
        let address = unsafe { GetProcAddress(self.0, c"mbdi_plugin_v1".as_ptr().cast()) }
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "DLL has no mbdi_plugin_v1 export")
            })?;
        // SAFETY: LocalLibrary::load requires the trusted export to use PluginEntry.
        let entry =
            unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, PluginEntry>(address) };
        NonNull::new(unsafe { entry() }.cast_mut())
            .ok_or_else(|| io::Error::other("plugin returned no ABI descriptor"))
    }
}

impl Drop for LocalLibrary {
    fn drop(&mut self) {
        // SAFETY: The handle was acquired once by LoadLibraryExW.
        unsafe { FreeLibrary(self.0) };
    }
}
