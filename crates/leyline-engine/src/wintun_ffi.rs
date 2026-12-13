use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::EngineError;

pub const WINTUN_DEFAULT_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB (power of two in [128 KiB, 64 MiB])
pub const WINTUN_MAX_IP_PACKET_SIZE: usize = 0xFFFF;
pub const LEYLINE_ADAPTER_NAME: &str = "LeylineTun";
pub const LEYLINE_TUNNEL_TYPE: &str = "Leyline";

#[cfg(windows)]
use windows_sys::core::GUID;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_NO_MORE_ITEMS, FreeLibrary, GetLastError, HANDLE, HMODULE,
    WAIT_OBJECT_0,
};
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::WaitForSingleObject;

/// Deterministic GUID for `LeylineTun` so Windows Network Location Awareness reuses one profile.
#[cfg(windows)]
pub const LEYLINE_ADAPTER_GUID: GUID = GUID
{
    data1: 0x7E4A_91C2,
    data2: 0x53B4,
    data3: 0x4D2F,
    data4: [0x9A, 0x61, 0xC8, 0x30, 0x41, 0xE2, 0x55, 0x19],
};

#[cfg(windows)]
type WintunAdapterHandle = *mut c_void;
#[cfg(windows)]
type WintunSessionHandle = *mut c_void;

#[cfg(windows)]
type CreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> WintunAdapterHandle;
#[cfg(windows)]
type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> WintunAdapterHandle;
#[cfg(windows)]
type CloseAdapterFn = unsafe extern "system" fn(WintunAdapterHandle);
#[cfg(windows)]
type GetAdapterLuidFn = unsafe extern "system" fn(WintunAdapterHandle, *mut u64);
#[cfg(windows)]
type GetDriverVersionFn = unsafe extern "system" fn() -> u32;
#[cfg(windows)]
type StartSessionFn = unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
#[cfg(windows)]
type EndSessionFn = unsafe extern "system" fn(WintunSessionHandle);
#[cfg(windows)]
type GetReadWaitEventFn = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
#[cfg(windows)]
type ReceivePacketFn = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8;
#[cfg(windows)]
type ReleaseReceivePacketFn = unsafe extern "system" fn(WintunSessionHandle, *const u8);
#[cfg(windows)]
type AllocateSendPacketFn = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
#[cfg(windows)]
type SendPacketFn = unsafe extern "system" fn(WintunSessionHandle, *const u8);

/// Locates the signed prebuilt `wintun.dll` using explicit trusted paths only (never `PATH` or CWD).
pub fn locate_wintun_dll_path() -> Option<PathBuf>
{
    let canonical = |p: PathBuf| -> PathBuf
    {
        p.canonicalize().unwrap_or(p)
    };

    if let Ok(explicit) = std::env::var("LEYLINE_WINTUN_DLL")
    {
        let p = PathBuf::from(explicit.trim());
        if p.is_file()
        {
            return Some(canonical(p));
        }
    }

    if let Ok(exe_path) = std::env::current_exe()
    {
        if let Some(exe_dir) = exe_path.parent()
        {
            let side_by_side = exe_dir.join("wintun.dll");
            if side_by_side.is_file()
            {
                return Some(canonical(side_by_side));
            }
            let bundled_res = exe_dir.join("resources").join("wintun.dll");
            if bundled_res.is_file()
            {
                return Some(canonical(bundled_res));
            }
        }
    }

    let workspace_res = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("src-tauri")
        .join("resources")
        .join("wintun.dll");
    if workspace_res.is_file()
    {
        return Some(canonical(workspace_res));
    }

    None
}

#[cfg(windows)]
fn to_wide_null(text: &str) -> Vec<u16>
{
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Dynamically loaded handle to the official prebuilt `wintun.dll` via its `wintun.h` Permitted API.
#[cfg(windows)]
pub struct WintunLibrary
{
    module: HMODULE,
    dll_path: PathBuf,
    create_adapter: CreateAdapterFn,
    open_adapter: OpenAdapterFn,
    close_adapter: CloseAdapterFn,
    get_adapter_luid: GetAdapterLuidFn,
    get_driver_version: GetDriverVersionFn,
    start_session: StartSessionFn,
    end_session: EndSessionFn,
    get_read_wait_event: GetReadWaitEventFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
}

#[cfg(windows)]
// SAFETY: All resolved `wintun.dll` entry points are stateless `extern "system"` C functions
// documented as thread-safe or synchronized by their adapter/session handles.
unsafe impl Send for WintunLibrary {}
#[cfg(windows)]
unsafe impl Sync for WintunLibrary {}

#[cfg(windows)]
impl WintunLibrary
{
    pub fn load() -> Result<Arc<Self>, EngineError>
    {
        let path = locate_wintun_dll_path().ok_or_else(||
        {
            EngineError::Platform(
                "Signed wintun.dll not found in application or src-tauri/resources directory"
                    .to_string(),
            )
        })?;
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &Path) -> Result<Arc<Self>, EngineError>
    {
        if !path.is_absolute()
        {
            return Err(EngineError::Platform(format!(
                "Refusing to load non-absolute wintun.dll path `{}`",
                path.display()
            )));
        }

        let wide = to_wide_null(&path.to_string_lossy());
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0) };
        if module.is_null()
        {
            let code = unsafe { GetLastError() };
            return Err(EngineError::Win32Api
            {
                api: "LoadLibraryExW(wintun.dll)",
                code,
            });
        }

        unsafe fn load_sym<T>(module: HMODULE, symbol: &[u8]) -> Result<T, EngineError>
        {
            let proc = unsafe { GetProcAddress(module, symbol.as_ptr()) }.ok_or_else(||
            {
                let name = String::from_utf8_lossy(&symbol[..symbol.len().saturating_sub(1)]);
                EngineError::Platform(format!("Missing symbol `{name}` in wintun.dll"))
            })?;
            Ok(unsafe { std::mem::transmute_copy(&proc) })
        }

        let loaded = (|| unsafe
        {
            Ok(Self
            {
                module,
                dll_path: path.to_path_buf(),
                create_adapter: load_sym(module, b"WintunCreateAdapter\0")?,
                open_adapter: load_sym(module, b"WintunOpenAdapter\0")?,
                close_adapter: load_sym(module, b"WintunCloseAdapter\0")?,
                get_adapter_luid: load_sym(module, b"WintunGetAdapterLUID\0")?,
                get_driver_version: load_sym(module, b"WintunGetRunningDriverVersion\0")?,
                start_session: load_sym(module, b"WintunStartSession\0")?,
                end_session: load_sym(module, b"WintunEndSession\0")?,
                get_read_wait_event: load_sym(module, b"WintunGetReadWaitEvent\0")?,
                receive_packet: load_sym(module, b"WintunReceivePacket\0")?,
                release_receive_packet: load_sym(module, b"WintunReleaseReceivePacket\0")?,
                allocate_send_packet: load_sym(module, b"WintunAllocateSendPacket\0")?,
                send_packet: load_sym(module, b"WintunSendPacket\0")?,
            })
        })();

        match loaded
        {
            Ok(lib) => Ok(Arc::new(lib)),
            Err(err) =>
            {
                unsafe { FreeLibrary(module) };
                Err(err)
            }
        }
    }

    pub fn dll_path(&self) -> &Path
    {
        &self.dll_path
    }

    pub fn running_driver_version(&self) -> u32
    {
        unsafe { (self.get_driver_version)() }
    }

    /// Closes any leftover `LeylineTun` adapter left behind by an abnormal termination.
    pub fn sweep_stale_adapter(&self, name: &str)
    {
        let wide_name = to_wide_null(name);
        let existing = unsafe { (self.open_adapter)(wide_name.as_ptr()) };
        if !existing.is_null()
        {
            unsafe { (self.close_adapter)(existing) };
        }
    }
}

#[cfg(windows)]
impl Drop for WintunLibrary
{
    fn drop(&mut self)
    {
        if !self.module.is_null()
        {
            unsafe { FreeLibrary(self.module) };
        }
    }
}

/// RAII wrapper around `WINTUN_ADAPTER_HANDLE`. Drops strictly before `WintunLibrary`.
#[cfg(windows)]
pub struct WintunAdapter
{
    lib: Arc<WintunLibrary>,
    handle: WintunAdapterHandle,
    luid: u64,
}

#[cfg(windows)]
unsafe impl Send for WintunAdapter {}
#[cfg(windows)]
unsafe impl Sync for WintunAdapter {}

#[cfg(windows)]
impl WintunAdapter
{
    pub fn create(
        lib: Arc<WintunLibrary>,
        name: &str,
        tunnel_type: &str,
    ) -> Result<Arc<Self>, EngineError>
    {
        lib.sweep_stale_adapter(name);

        let wide_name = to_wide_null(name);
        let wide_type = to_wide_null(tunnel_type);
        let handle = unsafe
        {
            (lib.create_adapter)(
                wide_name.as_ptr(),
                wide_type.as_ptr(),
                &LEYLINE_ADAPTER_GUID,
            )
        };
        if handle.is_null()
        {
            let code = unsafe { GetLastError() };
            return Err(EngineError::Win32Api
            {
                api: "WintunCreateAdapter",
                code,
            });
        }

        let mut luid: u64 = 0;
        unsafe { (lib.get_adapter_luid)(handle, &mut luid) };

        Ok(Arc::new(Self
        {
            lib,
            handle,
            luid,
        }))
    }

    pub fn luid(&self) -> u64
    {
        self.luid
    }
}

#[cfg(windows)]
impl Drop for WintunAdapter
{
    fn drop(&mut self)
    {
        if !self.handle.is_null()
        {
            unsafe { (self.lib.close_adapter)(self.handle) };
        }
    }
}

/// RAII wrapper around `WINTUN_SESSION_HANDLE`. Drops strictly before `WintunAdapter`.
#[cfg(windows)]
pub struct WintunSession
{
    adapter: Arc<WintunAdapter>,
    session: WintunSessionHandle,
    read_event: HANDLE,
    send_lock: std::sync::Mutex<()>,
}

#[cfg(windows)]
unsafe impl Send for WintunSession {}
#[cfg(windows)]
unsafe impl Sync for WintunSession {}

#[cfg(windows)]
impl WintunSession
{
    pub fn start(adapter: Arc<WintunAdapter>, capacity: u32) -> Result<Arc<Self>, EngineError>
    {
        if !capacity.is_power_of_two() || !(0x2_0000..=0x0400_0000).contains(&capacity)
        {
            return Err(EngineError::Platform(format!(
                "Invalid Wintun ring capacity {capacity:#x}"
            )));
        }

        let session = unsafe { (adapter.lib.start_session)(adapter.handle, capacity) };
        if session.is_null()
        {
            let code = unsafe { GetLastError() };
            return Err(EngineError::Win32Api
            {
                api: "WintunStartSession",
                code,
            });
        }

        let read_event = unsafe { (adapter.lib.get_read_wait_event)(session) };
        Ok(Arc::new(Self
        {
            adapter,
            session,
            read_event,
            send_lock: std::sync::Mutex::new(()),
        }))
    }

    /// Reads the next outbound Layer-3 IP packet from the Wintun ring buffer, if available.
    pub fn try_receive_packet(&self) -> Result<Option<Vec<u8>>, EngineError>
    {
        let mut size: u32 = 0;
        let ptr = unsafe { (self.adapter.lib.receive_packet)(self.session, &mut size) };
        if ptr.is_null()
        {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS
            {
                return Ok(None);
            }
            if err == ERROR_HANDLE_EOF
            {
                return Err(EngineError::Platform(
                    "Wintun session reached EOF".to_string(),
                ));
            }
            return Err(EngineError::Win32Api
            {
                api: "WintunReceivePacket",
                code: err,
            });
        }

        let slice = unsafe { std::slice::from_raw_parts(ptr, size as usize) };
        let copied = slice.to_vec();
        unsafe { (self.adapter.lib.release_receive_packet)(self.session, ptr) };
        Ok(Some(copied))
    }

    /// Injects an inbound Layer-3 IP packet into the Wintun ring buffer toward Windows.
    pub fn send_packet(&self, payload: &[u8]) -> Result<(), EngineError>
    {
        if payload.is_empty() || payload.len() > WINTUN_MAX_IP_PACKET_SIZE
        {
            return Err(EngineError::Platform(format!(
                "Invalid IP packet length {} for WintunSendPacket",
                payload.len()
            )));
        }

        let _guard = self
            .send_lock
            .lock()
            .map_err(|_| EngineError::LockPoisoned("WintunSession::send_lock"))?;

        let buf =
            unsafe { (self.adapter.lib.allocate_send_packet)(self.session, payload.len() as u32) };
        if buf.is_null()
        {
            let code = unsafe { GetLastError() };
            return Err(EngineError::Win32Api
            {
                api: "WintunAllocateSendPacket",
                code,
            });
        }

        unsafe
        {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), buf, payload.len());
            (self.adapter.lib.send_packet)(self.session, buf);
        }
        Ok(())
    }

    /// Blocks up to `timeout_ms` waiting for Wintun's read-ready event to become signaled.
    pub fn wait_read_ready(&self, timeout_ms: u32) -> bool
    {
        if self.read_event.is_null()
        {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms.min(50) as u64));
            return false;
        }
        unsafe { WaitForSingleObject(self.read_event, timeout_ms) == WAIT_OBJECT_0 }
    }
}

#[cfg(windows)]
impl Drop for WintunSession
{
    fn drop(&mut self)
    {
        if !self.session.is_null()
        {
            unsafe { (self.adapter.lib.end_session)(self.session) };
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn locates_and_loads_signed_wintun_dll_symbols()
    {
        let path = locate_wintun_dll_path().expect("wintun.dll should exist in src-tauri/resources");
        assert!(path.is_absolute());
        assert!(path.is_file());

        #[cfg(windows)]
        {
            let lib = WintunLibrary::load_from_path(&path)
                .expect("signed wintun.dll should load cleanly via Permitted API");
            assert_eq!(lib.dll_path(), path.as_path());
            // Querying running driver version is safe non-elevated (returns 0 if driver not yet loaded).
            let _ = lib.running_driver_version();
        }
    }
}
