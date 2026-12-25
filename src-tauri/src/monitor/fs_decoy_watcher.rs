use crate::models::DecoyKind;
use crate::monitor::etw_watcher::{canonicalize_path_for_match, path_matches_decoy};
use crate::state::AppState;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

#[repr(C)]
#[derive(Default)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: HANDLE,
}

#[repr(C, align(4))]
struct NotifyBuf([u8; 16384]);

#[link(name = "kernel32")]
extern "system" {
    fn ReadDirectoryChangesW(
        h_directory: HANDLE,
        lp_buffer: *mut c_void,
        n_buffer_length: u32,
        b_watch_subtree: i32,
        dw_notify_filter: u32,
        lp_bytes_returned: *mut u32,
        lp_overlapped: *mut Overlapped,
        lp_completion_routine: *const c_void,
    ) -> i32;
    fn GetOverlappedResult(
        h_file: HANDLE,
        lp_overlapped: *const Overlapped,
        lp_number_of_bytes_transferred: *mut u32,
        b_wait: i32,
    ) -> i32;
    fn CancelIoEx(h_file: HANDLE, lp_overlapped: *const Overlapped) -> i32;
}

pub fn start_fs_decoy_watcher(
    state: Arc<AppState>,
    on_hit: Arc<dyn Fn(String) + Send + Sync>,
) {
    let decoys_root = state.data_dir.join("Decoys");
    let _ = fs::create_dir_all(&decoys_root);

    let root_norm = canonicalize_path_for_match(&decoys_root.to_string_lossy());
    spawn_dir_watcher(decoys_root.clone(), true, Arc::clone(&state), Arc::clone(&on_hit));

    // Supervisor loop to pick up any custom decoy parent directories outside Decoys\
    std::thread::Builder::new()
        .name("honeyshield-fs-supervisor".to_string())
        .spawn(move || {
            let mut watched_dirs: HashSet<String> = HashSet::new();
            watched_dirs.insert(root_norm.clone());

            while !state.system_trap_shutdown.load(Ordering::Relaxed) {
                let custom_parents: Vec<PathBuf> = state
                    .decoys
                    .lock()
                    .map(|decoys| {
                        decoys
                            .iter()
                            .filter(|d| d.enabled && d.kind == DecoyKind::File)
                            .filter_map(|d| {
                                let norm = canonicalize_path_for_match(&d.path);
                                if norm.starts_with(&format!("{root_norm}\\")) {
                                    return None;
                                }
                                PathBuf::from(&d.path).parent().map(|p| p.to_path_buf())
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                for parent in custom_parents {
                    if !parent.exists() {
                        continue;
                    }
                    let p_norm = canonicalize_path_for_match(&parent.to_string_lossy());
                    if watched_dirs.insert(p_norm) {
                        spawn_dir_watcher(
                            parent,
                            false,
                            Arc::clone(&state),
                            Arc::clone(&on_hit),
                        );
                    }
                }

                for _ in 0..10 {
                    if state.system_trap_shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        })
        .ok();
}

fn spawn_dir_watcher(
    dir: PathBuf,
    watch_subtree: bool,
    state: Arc<AppState>,
    on_hit: Arc<dyn Fn(String) + Send + Sync>,
) {
    let dir_name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "decoys".to_string());

    std::thread::Builder::new()
        .name(format!("honeyshield-fs-watch-{dir_name}"))
        .spawn(move || {
            let dir_w: Vec<u16> = dir
                .to_string_lossy()
                .encode_utf16()
                .chain(Some(0))
                .collect();

            unsafe {
                let Ok(h_dir) = CreateFileW(
                    PCWSTR(dir_w.as_ptr()),
                    FILE_LIST_DIRECTORY.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    None,
                ) else {
                    return;
                };
                if h_dir == INVALID_HANDLE_VALUE || h_dir.is_invalid() {
                    return;
                }

                let Ok(h_event) = CreateEventW(None, true, false, PCWSTR::null()) else {
                    let _ = CloseHandle(h_dir);
                    return;
                };

                let notify_filter = (FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_SIZE)
                    .0;

                let mut buf = NotifyBuf([0u8; 16384]);
                let mut recent_hits: HashMap<String, Instant> = HashMap::new();

                while !state.system_trap_shutdown.load(Ordering::Relaxed) {
                    let _ = ResetEvent(h_event);
                    let mut overlapped = Overlapped {
                        h_event,
                        ..Default::default()
                    };
                    let mut bytes_returned: u32 = 0;

                    let ok = ReadDirectoryChangesW(
                        h_dir,
                        buf.0.as_mut_ptr() as *mut c_void,
                        buf.0.len() as u32,
                        if watch_subtree { 1 } else { 0 },
                        notify_filter,
                        &mut bytes_returned,
                        &mut overlapped,
                        std::ptr::null(),
                    );

                    if ok == 0 {
                        let err = GetLastError();
                        if err != ERROR_IO_PENDING {
                            std::thread::sleep(Duration::from_millis(200));
                            continue;
                        }
                    }

                    let mut ready = false;
                    while !state.system_trap_shutdown.load(Ordering::Relaxed) {
                        let wait = WaitForSingleObject(h_event, 200);
                        if wait == WAIT_OBJECT_0 {
                            let mut transferred = 0u32;
                            if GetOverlappedResult(h_dir, &overlapped, &mut transferred, 0) != 0
                                && transferred > 0
                            {
                                bytes_returned = transferred;
                                ready = true;
                            }
                            break;
                        }
                    }

                    if state.system_trap_shutdown.load(Ordering::Relaxed) {
                        let _ = CancelIoEx(h_dir, &overlapped);
                        let mut cancelled_bytes = 0u32;
                        let _ = GetOverlappedResult(h_dir, &overlapped, &mut cancelled_bytes, 1);
                        break;
                    }

                    if !ready || bytes_returned == 0 {
                        continue;
                    }

                    let now = Instant::now();
                    recent_hits.retain(|_, t| now.duration_since(*t) < Duration::from_millis(800));

                    let mut offset = 0usize;
                    let limit = (bytes_returned as usize).min(buf.0.len());
                    while offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() <= limit {
                        let info_ptr =
                            buf.0.as_ptr().add(offset) as *const FILE_NOTIFY_INFORMATION;
                        let info = &*info_ptr;

                        let name_bytes = info.FileNameLength as usize;
                        let name_chars = name_bytes / 2;
                        let name_ptr = info.FileName.as_ptr();
                        let name_offset = (name_ptr as usize) - (buf.0.as_ptr() as usize);

                        if name_chars > 0 && name_offset + name_bytes <= limit {
                            let slice = std::slice::from_raw_parts(name_ptr, name_chars);
                            let rel_name = String::from_utf16_lossy(slice);
                            let full_path = dir.join(&rel_name);
                            let full_str = full_path.to_string_lossy().to_string();

                            if !state.is_decoy_path_suppressed(&full_str) {
                                let norm_full = canonicalize_path_for_match(&full_str);
                                let matched = state
                                    .decoy_paths_lower
                                    .read()
                                    .ok()
                                    .and_then(|paths| {
                                        paths
                                            .iter()
                                            .find(|d| path_matches_decoy(&norm_full, d))
                                            .cloned()
                                    });

                                if let Some(matched_decoy) = matched {
                                    let is_debounced = recent_hits
                                        .get(&matched_decoy)
                                        .map(|t| now.duration_since(*t) < Duration::from_millis(800))
                                        .unwrap_or(false);
                                    if !is_debounced {
                                        recent_hits.insert(matched_decoy.clone(), now);
                                        on_hit(matched_decoy);
                                    }
                                }
                            }
                        }

                        if info.NextEntryOffset == 0 {
                            break;
                        }
                        offset += info.NextEntryOffset as usize;
                    }
                }

                let _ = CloseHandle(h_event);
                let _ = CloseHandle(h_dir);
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use uuid::Uuid;

    #[test]
    fn fs_watcher_suppresses_self_ops_and_detects_external_write() {
        let dir = std::env::temp_dir().join(format!("hs_fs_watcher_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let state = Arc::new(AppState::new_with_data_dir(dir.clone()));
        let decoys = state.reconcile_default_decoys().expect("reconcile");
        let target_file = decoys
            .iter()
            .find(|d| d.kind == DecoyKind::File && d.path.ends_with(".env.production"))
            .expect("env decoy")
            .path
            .clone();

        // Wait briefly for initial reconcile suppression (4000ms) to expire
        // Instead of sleeping 4s, clear suppressed_decoy_ops after starting watcher!
        let hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let hits_clone = Arc::clone(&hits);
        start_fs_decoy_watcher(
            Arc::clone(&state),
            Arc::new(move |path| {
                if let Ok(mut guard) = hits_clone.lock() {
                    guard.push(path);
                }
            }),
        );

        std::thread::sleep(Duration::from_millis(150));

        // 1. Self-suppressed write must NOT fire
        state.suppress_decoy_path(&target_file, 1000);
        fs::write(&target_file, "SELF_WRITE=1\n").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        assert!(
            hits.lock().unwrap().is_empty(),
            "suppressed write must not trigger fs watcher"
        );

        // 2. Unsuppressed write MUST fire
        if let Ok(mut map) = state.suppressed_decoy_ops.lock() {
            map.clear();
        }
        fs::write(&target_file, "TAMPERED_BY_STEALER=1\n").unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while hits.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(40));
        }

        let recorded = hits.lock().unwrap().clone();
        assert!(
            !recorded.is_empty(),
            "expected fs watcher to detect unsuppressed decoy write"
        );

        state.system_trap_shutdown.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(250));
        let _ = fs::remove_dir_all(&dir);
    }
}
