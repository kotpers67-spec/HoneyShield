use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};

// Microsoft-Windows-Kernel-File {EDD08927-9CC4-4E65-B970-C2560FB5C289}
const KERNEL_FILE_PROVIDER_GUID: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const SESSION_NAME: &str = "HoneyShieldKernelFileSession";

pub type ThreatCallback = Arc<dyn Fn(u32, String) + Send + Sync>;

struct EtwContext {
    decoy_paths_lower: Arc<RwLock<Vec<String>>>,
    device_map: HashMap<String, String>,
    on_hit: ThreatCallback,
    running: Arc<AtomicBool>,
}

fn build_device_drive_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let drive_w: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
        let mut target = vec![0u16; 512];
        let len = unsafe { QueryDosDeviceW(PCWSTR(drive_w.as_ptr()), Some(&mut target)) };
        if len > 0 {
            let s = String::from_utf16_lossy(&target[..len as usize]);
            if let Some(first) = s.split('\0').next() {
                if !first.is_empty() {
                    map.insert(first.to_lowercase(), drive);
                }
            }
        }
    }
    map
}

pub fn canonicalize_path_for_match(path: &str) -> String {
    let replaced = path.replace('/', "\\").to_lowercase();
    replaced
        .strip_prefix("\\\\?\\")
        .unwrap_or(&replaced)
        .to_string()
}

fn normalize_nt_path(nt_path: &str, device_map: &HashMap<String, String>) -> String {
    let canon = canonicalize_path_for_match(nt_path);
    for (dev, drive) in device_map {
        if canon.starts_with(dev) {
            return canonicalize_path_for_match(&format!("{}{}", drive, &canon[dev.len()..]));
        }
    }
    canon
}

pub fn path_matches_decoy(norm_path: &str, decoy: &str) -> bool {
    let p = canonicalize_path_for_match(norm_path);
    let d = canonicalize_path_for_match(decoy);
    !d.is_empty() && (p == d || p.starts_with(&format!("{d}\\")))
}

fn extract_utf16_device_path(user_data: &[u8]) -> Option<String> {
    if user_data.len() < 18 {
        return None;
    }
    // UTF-16LE "\Device\" = [0x5c, 0x00, 0x44, 0x00, 0x65, 0x00, 0x76, 0x00, 0x69, 0x00, 0x63, 0x00, 0x65, 0x00, 0x5c, 0x00]
    const DEVICE_PREFIX: &[u8] = &[
        0x5c, 0x00, 0x44, 0x00, 0x65, 0x00, 0x76, 0x00, 0x69, 0x00, 0x63, 0x00, 0x65, 0x00, 0x5c,
        0x00,
    ];
    let pos = user_data
        .windows(DEVICE_PREFIX.len())
        .position(|w| w == DEVICE_PREFIX)?;

    let slice = &user_data[pos..];
    let mut u16_chars = Vec::with_capacity(128);
    for chunk in slice.chunks_exact(2) {
        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
        if ch == 0 {
            break;
        }
        u16_chars.push(ch);
    }
    if u16_chars.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&u16_chars))
}

unsafe extern "system" fn event_record_callback(event: *mut EVENT_RECORD) {
    if event.is_null() {
        return;
    }
    let rec = &*event;
    if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength == 0 {
        return;
    }
    let ctx = &*(rec.UserContext as *const EtwContext);
    if !ctx.running.load(Ordering::Relaxed) {
        return;
    }

    let pid = rec.EventHeader.ProcessId;
    if pid <= 4 || pid == std::process::id() {
        return;
    }

    let user_data = std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
    if let Some(nt_path) = extract_utf16_device_path(user_data) {
        let norm_path = normalize_nt_path(&nt_path, &ctx.device_map);
        if let Ok(decoys) = ctx.decoy_paths_lower.read() {
            for decoy in decoys.iter() {
                if path_matches_decoy(&norm_path, decoy) {
                    (ctx.on_hit)(pid, decoy.clone());
                    break;
                }
            }
        }
    }
}

pub fn start_etw_monitor(
    decoy_paths_lower: Arc<RwLock<Vec<String>>>,
    running: Arc<AtomicBool>,
    on_hit: ThreatCallback,
) -> Result<(), String> {
    let device_map = build_device_drive_map();
    let session_w: Vec<u16> = SESSION_NAME.encode_utf16().chain(Some(0)).collect();

    // Allocate EVENT_TRACE_PROPERTIES + space for session name
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + (session_w.len() * 2) + 64;
    let mut props_buf = vec![0u8; props_size];
    let props_ptr = props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;

    unsafe {
        (*props_ptr).Wnode.BufferSize = props_size as u32;
        (*props_ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props_ptr).Wnode.ClientContext = 1; // QPC
        (*props_ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props_ptr).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;

        // Stop any stale session with the same name
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_w.as_ptr()),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        );

        // Reset buffer before StartTraceW
        props_buf.fill(0);
        (*props_ptr).Wnode.BufferSize = props_size as u32;
        (*props_ptr).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props_ptr).Wnode.ClientContext = 1;
        (*props_ptr).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props_ptr).BufferSize = 64;
        (*props_ptr).MinimumBuffers = 4;
        (*props_ptr).MaximumBuffers = 32;
        (*props_ptr).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;

        let mut session_handle = CONTROLTRACE_HANDLE::default();
        let status = StartTraceW(&mut session_handle, PCWSTR(session_w.as_ptr()), props_ptr);
        if status != ERROR_SUCCESS {
            return Err(format!("StartTraceW error: {} (нужны права администратора)", status.0));
        }

        // Enable Microsoft-Windows-Kernel-File provider
        // Keywords: FILENAME(0x10) | FILEIO(0x20) | CREATE(0x80) | READ(0x100) | DELETE_PATH(0x400) | RENAME(0x800) | CREATE_NEW(0x1000)
        let enable_params = ENABLE_TRACE_PARAMETERS {
            Version: 2,
            ..Default::default()
        };
        let enable_status = EnableTraceEx2(
            session_handle,
            &KERNEL_FILE_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            0x1DB0,
            0,
            0,
            Some(&enable_params),
        );
        if enable_status != ERROR_SUCCESS {
            let _ = ControlTraceW(
                session_handle,
                PCWSTR(session_w.as_ptr()),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
            return Err(format!("EnableTraceEx2 error: {}", enable_status.0));
        }

        let ctx = Box::new(EtwContext {
            decoy_paths_lower,
            device_map,
            on_hit,
            running: running.clone(),
        });
        let ctx_ptr = Box::into_raw(ctx);

        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        let mut session_mut = session_w.clone();
        logfile.LoggerName = PWSTR(session_mut.as_mut_ptr());
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);
        logfile.Context = ctx_ptr as *mut c_void;

        let trace_handle = OpenTraceW(&mut logfile);
        if trace_handle.Value == INVALID_HANDLE_VALUE.0 as u64 {
            let _ = Box::from_raw(ctx_ptr);
            let _ = ControlTraceW(
                session_handle,
                PCWSTR(session_w.as_ptr()),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
            return Err("OpenTraceW failed".to_string());
        }

        let ctx_addr = ctx_ptr as usize;
        // Spawn blocking ProcessTrace loop on dedicated thread
        if let Err(e) = std::thread::Builder::new()
            .name("honeyshield-etw".to_string())
            .spawn(move || {
                let handles = [trace_handle];
                let _ = ProcessTrace(&handles, None, None);
                let _ = CloseTrace(trace_handle);
                let _ = Box::from_raw(ctx_addr as *mut EtwContext);
            })
        {
            let _ = CloseTrace(trace_handle);
            let _ = Box::from_raw(ctx_addr as *mut EtwContext);
            let _ = ControlTraceW(
                session_handle,
                PCWSTR(session_w.as_ptr()),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
            return Err(format!("Failed to spawn ETW thread: {e}"));
        }
    }

    Ok(())
}

pub fn stop_etw_monitor() {
    let session_w: Vec<u16> = SESSION_NAME.encode_utf16().chain(Some(0)).collect();
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + (session_w.len() * 2) + 64;
    let mut props_buf = vec![0u8; props_size];
    let props_ptr = props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props_ptr).Wnode.BufferSize = props_size as u32;
        (*props_ptr).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_w.as_ptr()),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{canonicalize_path_for_match, normalize_nt_path, path_matches_decoy};
    use std::collections::HashMap;

    #[test]
    fn canonicalizes_slashes_and_extended_prefix() {
        assert_eq!(
            canonicalize_path_for_match(r"\\?\C:/Users/Test/Decoy_Seed.txt"),
            r"c:\users\test\decoy_seed.txt"
        );
        assert_eq!(
            canonicalize_path_for_match("C:/Temp/honey/file.txt"),
            r"c:\temp\honey\file.txt"
        );
    }

    #[test]
    fn matches_decoy_across_prefixes_and_slashes() {
        let mut map = HashMap::new();
        map.insert(r"\device\harddiskvolume3".to_string(), "C:".to_string());
        let norm = normalize_nt_path(r"\Device\HarddiskVolume3/Users/Test/seed.txt", &map);
        assert_eq!(norm, r"c:\users\test\seed.txt");
        assert!(path_matches_decoy(&norm, r"\\?\C:/Users/Test/seed.txt"));
        assert!(!path_matches_decoy(&norm, r"c:\users\other\seed.txt"));
    }

    #[test]
    fn enforces_path_separator_boundary() {
        assert!(!path_matches_decoy(
            r"c:\decoys\.env.production",
            r"c:\decoys\.env"
        ));
        assert!(!path_matches_decoy(
            r"c:\decoys\login data_backup",
            r"c:\decoys\login data"
        ));
        assert!(path_matches_decoy(
            r"c:\decoys\login data",
            r"c:\decoys\login data"
        ));
        assert!(path_matches_decoy(
            r"c:\decoys\chrome\login data",
            r"c:\decoys\chrome"
        ));
    }
}
