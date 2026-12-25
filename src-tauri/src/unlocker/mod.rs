use crate::models::{
    is_critical_os_process_name, EventCategory, EventLogEntry, EventSeverity, FileLockProcess,
    FileLockReport, ProcessUnlockOutcome, ProcessUnlockResult, UnlockFileResult,
};
use crate::state::AppState;
use chrono::Utc;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::core::{s, w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, FreeLibrary, GetLastError, DUPLICATE_CLOSE_SOURCE,
    DUPLICATE_SAME_ACCESS, ERROR_ACCESS_DENIED, HANDLE, HMODULE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, GetFileType, GetFinalPathNameByHandleW,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject, PROCESS_DUP_HANDLE, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
const GENERIC_WRITE_ACCESS: u32 = 0x4000_0000;

const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const MAX_SYSTEM_HANDLE_BUF_BYTES: usize = 64 * 1024 * 1024; // 64 MB hard cap
const HANDLE_WORKER_POOL_SIZE: usize = 4;
const HANDLE_QUERY_TIMEOUT_MS: u64 = 50;
const MAX_STUCK_HANDLE_WORKERS: usize = 8;
const TOTAL_HANDLE_SCAN_BUDGET_MS: u64 = 3000;

const ERROR_MORE_DATA_CODE: u32 = 234;
const CCH_RM_MAX_APP_NAME: usize = 255;
const CCH_RM_MAX_SVC_NAME: usize = 63;

const OFN_HIDEREADONLY: u32 = 0x0000_0004;
const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
const OFN_EXPLORER: u32 = 0x0008_0000;

static FILE_OBJECT_TYPE_INDEX: OnceLock<Option<u16>> = OnceLock::new();

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: usize,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemHandleInformationExHeader {
    number_of_handles: usize,
    reserved: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RmFileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RmUniqueProcess {
    dw_process_id: u32,
    process_start_time: RmFileTime,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RmProcessInfo {
    process: RmUniqueProcess,
    str_app_name: [u16; CCH_RM_MAX_APP_NAME + 1],
    str_service_short_name: [u16; CCH_RM_MAX_SVC_NAME + 1],
    application_type: i32,
    app_status: u32,
    ts_session_id: u32,
    b_restartable: i32,
}

impl Default for RmProcessInfo {
    fn default() -> Self {
        Self {
            process: RmUniqueProcess::default(),
            str_app_name: [0; CCH_RM_MAX_APP_NAME + 1],
            str_service_short_name: [0; CCH_RM_MAX_SVC_NAME + 1],
            application_type: 0,
            app_status: 0,
            ts_session_id: 0,
            b_restartable: 0,
        }
    }
}

#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: *mut c_void,
    h_instance: *mut c_void,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: *const c_void,
    lp_template_name: *const u16,
    pv_reserved: *mut c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

type RmStartSessionFn = unsafe extern "system" fn(*mut u32, u32, *mut u16) -> u32;
type RmRegisterResourcesFn = unsafe extern "system" fn(
    u32,
    u32,
    *const *const u16,
    u32,
    *const c_void,
    u32,
    *const *const u16,
) -> u32;
type RmGetListFn =
    unsafe extern "system" fn(u32, *mut u32, *mut u32, *mut RmProcessInfo, *mut u32) -> u32;
type RmEndSessionFn = unsafe extern "system" fn(u32) -> u32;

type GetOpenFileNameWFn = unsafe extern "system" fn(*mut OpenFileNameW) -> i32;
type CommDlgExtendedErrorFn = unsafe extern "system" fn() -> u32;

struct LibraryGuard(HMODULE);

impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

struct RmSessionGuard {
    handle: u32,
    active: bool,
    end_fn: RmEndSessionFn,
}

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                let _ = (self.end_fn)(self.handle);
            }
            self.active = false;
        }
    }
}

struct RawHandleGuard(HANDLE);

impl Drop for RawHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct KernelHandleItem {
    pid: u32,
    handle_value: u64,
    object_type_index: u16,
}

#[derive(Debug, Clone)]
struct RmLockMatch {
    pid: u32,
    app_name: String,
    service_name: Option<String>,
    app_type: String,
    restartable: bool,
}

#[derive(Debug, Default)]
struct MergedLockInfo {
    rm_app_name: Option<String>,
    app_type: Option<String>,
    service_name: Option<String>,
    restartable: bool,
    sources: Vec<&'static str>,
    handle_values: Vec<u64>,
    has_module_lock: bool,
}

struct HandleWorkerSlot {
    req_tx: Sender<usize>,
    resp_rx: mpsc::Receiver<Option<String>>,
    join: Option<std::thread::JoinHandle<()>>,
}

struct HandleQueryPool {
    slots: Vec<HandleWorkerSlot>,
    next_slot: usize,
    stuck_workers: usize,
    aborted: bool,
}

impl HandleQueryPool {
    fn new(size: usize) -> Self {
        let mut slots = Vec::with_capacity(size);
        for _ in 0..size {
            slots.push(Self::spawn_slot());
        }
        Self {
            slots,
            next_slot: 0,
            stuck_workers: 0,
            aborted: false,
        }
    }

    fn spawn_slot() -> HandleWorkerSlot {
        let (req_tx, req_rx) = mpsc::channel::<usize>();
        let (resp_tx, resp_rx) = mpsc::channel::<Option<String>>();
        let join = std::thread::Builder::new()
            .name("hs-unlocker-handle-probe".to_string())
            .spawn(move || {
                while let Ok(raw_handle) = req_rx.recv() {
                    let h = HANDLE(raw_handle as *mut c_void);
                    let resolved = unsafe { query_disk_file_final_path(h) };
                    unsafe {
                        let _ = CloseHandle(h);
                    }
                    if resp_tx.send(resolved).is_err() {
                        break;
                    }
                }
            })
            .ok();
        HandleWorkerSlot {
            req_tx,
            resp_rx,
            join,
        }
    }

    fn query_path(&mut self, dup_handle: HANDLE) -> Option<String> {
        if self.aborted || self.slots.is_empty() {
            unsafe {
                let _ = CloseHandle(dup_handle);
            }
            return None;
        }

        let idx = self.next_slot % self.slots.len();
        self.next_slot = self.next_slot.wrapping_add(1);

        let raw = dup_handle.0 as usize;
        if self.slots[idx].req_tx.send(raw).is_err() {
            unsafe {
                let _ = CloseHandle(dup_handle);
            }
            return None;
        }

        match self.slots[idx]
            .resp_rx
            .recv_timeout(Duration::from_millis(HANDLE_QUERY_TIMEOUT_MS))
        {
            Ok(path) => path,
            Err(RecvTimeoutError::Timeout) => {
                // Worker is blocked on a synchronous handle (e.g. NamedPipe).
                // Abandon that handle/worker without joining so HoneyShield never hangs.
                self.stuck_workers += 1;
                self.slots[idx].join.take();
                if self.stuck_workers >= MAX_STUCK_HANDLE_WORKERS {
                    self.aborted = true;
                } else {
                    self.slots[idx] = Self::spawn_slot();
                }
                None
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.slots[idx].join.take();
                if self.stuck_workers < MAX_STUCK_HANDLE_WORKERS {
                    self.slots[idx] = Self::spawn_slot();
                }
                None
            }
        }
    }
}

impl Drop for HandleQueryPool {
    fn drop(&mut self) {
        let slots = std::mem::take(&mut self.slots);
        for mut slot in slots {
            drop(slot.req_tx);
            if let Some(j) = slot.join.take() {
                let _ = j.join();
            }
        }
    }
}

unsafe fn query_disk_file_final_path(handle: HANDLE) -> Option<String> {
    if GetFileType(handle) != FILE_TYPE_DISK {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let len = GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED);
    if len == 0 {
        return None;
    }
    let len_usize = len as usize;
    if len_usize < buf.len() {
        Some(String::from_utf16_lossy(&buf[..len_usize]))
    } else if len_usize <= 32768 {
        let mut big = vec![0u16; len_usize + 2];
        let len2 = GetFinalPathNameByHandleW(handle, &mut big, FILE_NAME_NORMALIZED);
        if len2 > 0 && (len2 as usize) <= big.len() {
            Some(String::from_utf16_lossy(&big[..len2 as usize]))
        } else {
            None
        }
    } else {
        None
    }
}

pub(crate) fn strip_extended_prefix(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"').trim();
    if let Some(unc) = trimmed.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{unc}")
    } else if let Some(unc_lower) = trimmed.strip_prefix("\\\\?\\unc\\") {
        format!("\\\\{unc_lower}")
    } else if let Some(stripped) = trimmed.strip_prefix("\\\\?\\") {
        stripped.to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn normalize_path_for_match(path: &str) -> String {
    let stripped = strip_extended_prefix(path).replace('/', "\\");
    let lower = stripped.to_lowercase();
    if lower.len() > 3 && lower.ends_with('\\') {
        lower.trim_end_matches('\\').to_string()
    } else {
        lower
    }
}

pub(crate) fn paths_equal(a: &str, b: &str) -> bool {
    let na = normalize_path_for_match(a);
    let nb = normalize_path_for_match(b);
    !na.is_empty() && na == nb
}

fn normalize_target_path(raw: &str) -> Result<(String, bool, String), String> {
    let cleaned = strip_extended_prefix(raw);
    if cleaned.is_empty() {
        return Err("Укажите путь к файлу для проверки блокировок".to_string());
    }

    let candidate = Path::new(&cleaned);
    if candidate.is_dir() {
        return Err("Указанный путь является папкой. Выберите файл.".to_string());
    }
    let exists = candidate.exists();
    let display = if exists {
        fs::canonicalize(candidate)
            .map(|p| strip_extended_prefix(&p.to_string_lossy()))
            .unwrap_or_else(|_| cleaned.clone())
    } else {
        cleaned
    };
    let match_key = normalize_path_for_match(&display);
    Ok((display, exists, match_key))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn utf16_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub(crate) fn check_file_accessible(path: &str) -> bool {
    if path.trim().is_empty() || !Path::new(path).exists() {
        return false;
    }
    let wide = to_wide_null(path);
    unsafe {
        if let Ok(handle) = CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) {
            let _ = CloseHandle(handle);
            return true;
        }

        let attrs = GetFileAttributesW(PCWSTR(wide.as_ptr()));
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
            if let Ok(handle) = CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ_ACCESS,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            ) {
                let _ = CloseHandle(handle);
                return true;
            }
        }
    }
    false
}

fn rm_app_type_label(app_type: i32) -> &'static str {
    match app_type {
        0 => "Unknown",
        1 => "MainWindow",
        2 => "OtherWindow",
        3 => "Service",
        4 => "Explorer",
        5 => "Console",
        1000 => "Critical",
        _ => "Other",
    }
}

fn query_restart_manager_locks(target_path: &str) -> Vec<RmLockMatch> {
    let mut out = Vec::new();
    unsafe {
        let Ok(hmod) = LoadLibraryW(w!("rstrtmgr.dll")) else {
            return out;
        };
        let _lib_guard = LibraryGuard(hmod);

        let Some(p_start) = GetProcAddress(hmod, s!("RmStartSession")) else {
            return out;
        };
        let Some(p_reg) = GetProcAddress(hmod, s!("RmRegisterResources")) else {
            return out;
        };
        let Some(p_get) = GetProcAddress(hmod, s!("RmGetList")) else {
            return out;
        };
        let Some(p_end) = GetProcAddress(hmod, s!("RmEndSession")) else {
            return out;
        };

        let rm_start: RmStartSessionFn = std::mem::transmute(p_start);
        let rm_register: RmRegisterResourcesFn = std::mem::transmute(p_reg);
        let rm_get_list: RmGetListFn = std::mem::transmute(p_get);
        let rm_end: RmEndSessionFn = std::mem::transmute(p_end);

        let mut session_handle: u32 = 0;
        let mut session_key = [0u16; 64];
        if rm_start(&mut session_handle, 0, session_key.as_mut_ptr()) != 0 {
            return out;
        }
        let _session_guard = RmSessionGuard {
            handle: session_handle,
            active: true,
            end_fn: rm_end,
        };

        let path_w = to_wide_null(target_path);
        let path_ptrs = [path_w.as_ptr()];
        if rm_register(
            session_handle,
            1,
            path_ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        ) != 0
        {
            return out;
        }

        let mut needed: u32 = 0;
        let mut reboot_reasons: u32 = 0;
        let mut infos = vec![RmProcessInfo::default(); 16];

        for _ in 0..8 {
            let mut count = infos.len() as u32;
            let rc = rm_get_list(
                session_handle,
                &mut needed,
                &mut count,
                infos.as_mut_ptr(),
                &mut reboot_reasons,
            );
            if rc == 0 {
                infos.truncate(count as usize);
                for info in &infos {
                    let app_name = utf16_slice_to_string(&info.str_app_name);
                    let svc_raw = utf16_slice_to_string(&info.str_service_short_name);
                    let service_name = if svc_raw.trim().is_empty() {
                        None
                    } else {
                        Some(svc_raw)
                    };
                    out.push(RmLockMatch {
                        pid: info.process.dw_process_id,
                        app_name,
                        service_name,
                        app_type: rm_app_type_label(info.application_type).to_string(),
                        restartable: info.b_restartable != 0,
                    });
                }
                break;
            } else if rc == ERROR_MORE_DATA_CODE {
                let target_len = (needed as usize).max(infos.len().saturating_mul(2)).min(4096);
                if target_len <= infos.len() {
                    break;
                }
                infos.resize(target_len, RmProcessInfo::default());
            } else {
                break;
            }
        }
    }
    out
}

fn query_system_extended_handles() -> Result<Vec<KernelHandleItem>, String> {
    let mut buf_size: usize = 1024 * 1024;
    for _ in 0..10 {
        let mut buf = vec![0u8; buf_size];
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut ret_len,
            )
        };

        if status >= 0 {
            let header_size = std::mem::size_of::<SystemHandleInformationExHeader>();
            let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
            if buf.len() < header_size {
                return Ok(Vec::new());
            }
            let header = unsafe { &*(buf.as_ptr() as *const SystemHandleInformationExHeader) };
            let max_possible = (buf.len() - header_size) / entry_size;
            let count = header.number_of_handles.min(max_possible);
            let entries_ptr = unsafe { buf.as_ptr().add(header_size) as *const SystemHandleTableEntryInfoEx };

            let mut result = Vec::with_capacity(count);
            for i in 0..count {
                let entry = unsafe { *entries_ptr.add(i) };
                if let Ok(pid) = u32::try_from(entry.unique_process_id) {
                    result.push(KernelHandleItem {
                        pid,
                        handle_value: entry.handle_value as u64,
                        object_type_index: entry.object_type_index,
                    });
                }
            }
            return Ok(result);
        }

        if status == STATUS_INFO_LENGTH_MISMATCH {
            if buf_size >= MAX_SYSTEM_HANDLE_BUF_BYTES {
                return Err("Превышен лимит буфера SystemExtendedHandleInformation".to_string());
            }
            let suggested = (ret_len as usize).saturating_add(256 * 1024);
            let doubled = buf_size.saturating_mul(2);
            buf_size = suggested.max(doubled).min(MAX_SYSTEM_HANDLE_BUF_BYTES);
        } else {
            return Err(format!(
                "NtQuerySystemInformation(SystemExtendedHandleInformation) error: 0x{:08X}",
                status as u32
            ));
        }
    }
    Err("Не удалось выделить буфер для таблицы дескрипторов".to_string())
}

fn resolve_file_object_type_index() -> Option<u16> {
    *FILE_OBJECT_TYPE_INDEX.get_or_init(|| {
        let probe_path = std::env::current_exe()
            .ok()
            .filter(|p| p.exists())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "C:\\Windows\\System32\\ntdll.dll".to_string());

        let wide = to_wide_null(&probe_path);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .ok()?
        };
        let _guard = RawHandleGuard(handle);

        let my_pid = std::process::id();
        let my_hval = handle.0 as usize as u64;
        let handles = query_system_extended_handles().ok()?;
        handles
            .into_iter()
            .find(|h| h.pid == my_pid && h.handle_value == my_hval)
            .map(|h| h.object_type_index)
    })
}

fn scan_kernel_file_handles(
    target_match_key: &str,
    only_pid: Option<u32>,
) -> HashMap<u32, Vec<u64>> {
    let mut matches: HashMap<u32, Vec<u64>> = HashMap::new();
    let Some(file_type_idx) = resolve_file_object_type_index() else {
        return matches;
    };
    let Ok(all_handles) = query_system_extended_handles() else {
        return matches;
    };

    let self_pid = std::process::id();
    let mut by_pid: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    for entry in all_handles {
        if entry.object_type_index != file_type_idx {
            continue;
        }
        if let Some(target_pid) = only_pid {
            if entry.pid != target_pid {
                continue;
            }
        } else if entry.pid <= 4 || entry.pid == self_pid {
            continue;
        }
        by_pid
            .entry(entry.pid)
            .or_default()
            .push(entry.handle_value);
    }

    if by_pid.is_empty() {
        return matches;
    }

    let current_proc = unsafe { GetCurrentProcess() };
    let mut pool = HandleQueryPool::new(HANDLE_WORKER_POOL_SIZE);
    let started = Instant::now();

    for (pid, handle_vals) in by_pid {
        if pool.aborted || started.elapsed() > Duration::from_millis(TOTAL_HANDLE_SCAN_BUDGET_MS) {
            break;
        }
        let Ok(proc_handle) = (unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }) else {
            continue;
        };
        let _proc_guard = RawHandleGuard(proc_handle);

        for hval in handle_vals {
            if pool.aborted
                || started.elapsed() > Duration::from_millis(TOTAL_HANDLE_SCAN_BUDGET_MS)
            {
                break;
            }
            let mut dup = HANDLE::default();
            let dup_ok = unsafe {
                DuplicateHandle(
                    proc_handle,
                    HANDLE(hval as usize as *mut c_void),
                    current_proc,
                    &mut dup,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
                .is_ok()
            };
            if !dup_ok || dup.is_invalid() || dup.0.is_null() {
                continue;
            }

            if let Some(final_path) = pool.query_path(dup) {
                if paths_equal(&final_path, target_match_key) {
                    let list = matches.entry(pid).or_default();
                    if !list.contains(&hval) {
                        list.push(hval);
                    }
                }
            }
        }
    }

    matches
}

fn snapshot_process_names() -> HashMap<u32, String> {
    let mut names = HashMap::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return names;
        };
        let _guard = RawHandleGuard(snap);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let exe_name = utf16_slice_to_string(&entry.szExeFile);
                if !exe_name.is_empty() {
                    names.insert(entry.th32ProcessID, exe_name);
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
    }
    names
}

fn pid_has_loaded_module(pid: u32, target_match_key: &str) -> bool {
    if pid <= 4 {
        return false;
    }
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        else {
            return false;
        };
        let _guard = RawHandleGuard(snap);
        let mut mod_entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if Module32FirstW(snap, &mut mod_entry).is_ok() {
            loop {
                let mod_path = utf16_slice_to_string(&mod_entry.szExePath);
                if paths_equal(&mod_path, target_match_key) {
                    return true;
                }
                if Module32NextW(snap, &mut mod_entry).is_err() {
                    break;
                }
            }
        }
    }
    false
}

fn scan_module_locks(target_match_key: &str, all_pids: &[u32]) -> HashSet<u32> {
    let mut matched = HashSet::new();
    let self_pid = std::process::id();
    for &pid in all_pids {
        if pid <= 4 || pid == self_pid {
            continue;
        }
        if pid_has_loaded_module(pid, target_match_key) {
            matched.insert(pid);
        }
    }
    matched
}

fn query_process_image_path(pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let _guard = RawHandleGuard(handle);
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
        {
            let raw = String::from_utf16_lossy(&buf[..size as usize]);
            Some(strip_extended_prefix(&raw))
        } else {
            None
        }
    }
}

fn resolve_process_identity(
    pid: u32,
    snap_names: &HashMap<u32, String>,
    rm_app_name: Option<&str>,
) -> (String, String) {
    if pid == 0 {
        return ("System Idle Process".to_string(), String::new());
    }
    if pid == 4 {
        return ("System".to_string(), String::new());
    }

    let exe_path = query_process_image_path(pid).unwrap_or_default();
    let from_exe = Path::new(&exe_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|n| !n.is_empty());

    let process_name = from_exe
        .or_else(|| snap_names.get(&pid).cloned())
        .or_else(|| rm_app_name.map(|s| s.to_string()).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| format!("pid_{pid}.exe"));

    (process_name, exe_path)
}

pub(crate) fn is_critical_pid_or_process(
    pid: u32,
    process_name: &str,
    exe_path: &str,
    app_type: &str,
) -> bool {
    let proc_lower = process_name.to_lowercase();
    let exe_lower = exe_path.to_lowercase();
    pid <= 4
        || pid == std::process::id()
        || app_type.eq_ignore_ascii_case("Critical")
        || is_critical_os_process_name(&proc_lower, &exe_lower)
}

fn is_process_alive(pid: u32) -> bool {
    if pid <= 4 {
        return true;
    }
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, false, pid) {
            Ok(handle) => {
                let _guard = RawHandleGuard(handle);
                WaitForSingleObject(handle, 0) != WAIT_OBJECT_0
            }
            Err(_) => {
                let err = GetLastError();
                err == ERROR_ACCESS_DENIED
            }
        }
    }
}

fn does_pid_still_lock_file(pid: u32, target_match_key: &str) -> bool {
    if !is_process_alive(pid) {
        return false;
    }
    if pid_has_loaded_module(pid, target_match_key) {
        return true;
    }
    let remaining_handles = scan_kernel_file_handles(target_match_key, Some(pid));
    remaining_handles
        .get(&pid)
        .map(|v| !v.is_empty())
        .unwrap_or(false)
}

fn push_unique_source(sources: &mut Vec<&'static str>, src: &'static str) {
    if !sources.contains(&src) {
        sources.push(src);
    }
}

pub fn inspect_file_locks(path: String) -> Result<FileLockReport, String> {
    let (display_path, file_exists, match_key) = normalize_target_path(&path)?;
    let file_accessible = if file_exists {
        check_file_accessible(&display_path)
    } else {
        false
    };

    if !file_exists {
        return Ok(FileLockReport {
            path: display_path,
            file_exists: false,
            file_accessible: false,
            processes: Vec::new(),
            scanned_at: Utc::now().to_rfc3339(),
        });
    }

    let mut merged: BTreeMap<u32, MergedLockInfo> = BTreeMap::new();

    // 1. Primary: Windows Restart Manager
    for rm in query_restart_manager_locks(&display_path) {
        let entry = merged.entry(rm.pid).or_default();
        if entry.rm_app_name.is_none() && !rm.app_name.is_empty() {
            entry.rm_app_name = Some(rm.app_name);
        }
        if entry.app_type.is_none() {
            entry.app_type = Some(rm.app_type);
        }
        if entry.service_name.is_none() {
            entry.service_name = rm.service_name;
        }
        entry.restartable = entry.restartable || rm.restartable;
        push_unique_source(&mut entry.sources, "RestartManager");
    }

    // 2. Secondary / Fallback: Deadlock-safe kernel handle table + Toolhelp modules
    let kernel_handles = scan_kernel_file_handles(&match_key, None);
    for (pid, handles) in kernel_handles {
        let entry = merged.entry(pid).or_default();
        push_unique_source(&mut entry.sources, "KernelHandle");
        for h in handles {
            if !entry.handle_values.contains(&h) {
                entry.handle_values.push(h);
            }
        }
    }

    let snap_names = snapshot_process_names();
    let all_pids: Vec<u32> = snap_names.keys().copied().collect();
    let module_pids = scan_module_locks(&match_key, &all_pids);
    for pid in module_pids {
        let entry = merged.entry(pid).or_default();
        entry.has_module_lock = true;
        push_unique_source(&mut entry.sources, "Module");
    }

    let mut processes = Vec::with_capacity(merged.len());
    for (pid, info) in merged {
        let (process_name, exe_path) =
            resolve_process_identity(pid, &snap_names, info.rm_app_name.as_deref());
        let app_type = info.app_type.unwrap_or_else(|| {
            if info.has_module_lock {
                "LoadedModule".to_string()
            } else {
                "Unknown".to_string()
            }
        });
        let is_critical = is_critical_pid_or_process(pid, &process_name, &exe_path, &app_type);
        let handle_count = if !info.handle_values.is_empty() {
            info.handle_values.len()
        } else {
            1
        };
        let lock_source = info.sources.join(" + ");

        processes.push(FileLockProcess {
            pid,
            process_name,
            exe_path,
            app_type,
            service_name: info.service_name,
            restartable: info.restartable,
            is_critical,
            lock_source,
            handle_count,
            handle_values: info.handle_values,
        });
    }

    Ok(FileLockReport {
        path: display_path,
        file_exists,
        file_accessible,
        processes,
        scanned_at: Utc::now().to_rfc3339(),
    })
}

fn close_remote_handles(pid: u32, handle_values: &[u64]) -> usize {
    if handle_values.is_empty() || pid <= 4 || pid == std::process::id() {
        return 0;
    }
    let Ok(proc_handle) = (unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }) else {
        return 0;
    };
    let _proc_guard = RawHandleGuard(proc_handle);
    let current_proc = unsafe { GetCurrentProcess() };
    let mut closed = 0usize;

    for &hval in handle_values {
        let mut target_dup = HANDLE::default();
        let ok = unsafe {
            DuplicateHandle(
                proc_handle,
                HANDLE(hval as usize as *mut c_void),
                current_proc,
                &mut target_dup,
                0,
                false,
                DUPLICATE_CLOSE_SOURCE,
            )
            .is_ok()
        };
        if ok {
            closed += 1;
            if !target_dup.is_invalid() && !target_dup.0.is_null() {
                unsafe {
                    let _ = CloseHandle(target_dup);
                }
            }
        }
    }
    closed
}

fn terminate_process_wait(pid: u32) -> Result<(), String> {
    if pid <= 4 || pid == std::process::id() {
        return Err("Отказ: защищённый системный PID".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid)
            .map_err(|e| format!("OpenProcess(TERMINATE) PID={pid} не удался: {e}"))?;
        let _guard = RawHandleGuard(handle);

        TerminateProcess(handle, 1)
            .map_err(|e| format!("TerminateProcess(PID={pid}) не удался: {e}"))?;
        let _ = WaitForSingleObject(handle, 500);
        Ok(())
    }
}

pub fn unlock_file_processes_core(path: String, pids: Vec<u32>) -> Result<UnlockFileResult, String> {
    unlock_file_processes(None, path, pids)
}

pub fn unlock_file_processes(
    state: Option<&AppState>,
    path: String,
    pids: Vec<u32>,
) -> Result<UnlockFileResult, String> {
    if pids.is_empty() {
        return Err("Не выбрано ни одного процесса для разблокировки".to_string());
    }

    let initial_report = inspect_file_locks(path)?;
    let match_key = normalize_path_for_match(&initial_report.path);
    let snap_names = snapshot_process_names();

    let mut unique_pids = Vec::with_capacity(pids.len());
    let mut seen = HashSet::new();
    for pid in pids {
        if seen.insert(pid) {
            unique_pids.push(pid);
        }
    }

    let by_pid: HashMap<u32, &FileLockProcess> = initial_report
        .processes
        .iter()
        .map(|p| (p.pid, p))
        .collect();

    let mut results = Vec::with_capacity(unique_pids.len());
    let mut released_count = 0usize;
    let mut failed_count = 0usize;

    for pid in unique_pids {
        let locked_entry = by_pid.get(&pid).copied();
        let (process_name, exe_path, app_type) = if let Some(entry) = locked_entry {
            (
                entry.process_name.clone(),
                entry.exe_path.clone(),
                entry.app_type.clone(),
            )
        } else {
            let (name, exe) = resolve_process_identity(pid, &snap_names, None);
            (name, exe, "Unknown".to_string())
        };

        // Never terminate critical OS processes, explorer.exe, pid <= 4, or HoneyShield itself
        if locked_entry.map(|e| e.is_critical).unwrap_or(false)
            || is_critical_pid_or_process(pid, &process_name, &exe_path, &app_type)
        {
            results.push(ProcessUnlockResult {
                pid,
                process_name,
                status: ProcessUnlockOutcome::SkippedCritical,
                detail: "Критичный системный процесс защищён от принудительного завершения"
                    .to_string(),
            });
            continue;
        }

        if locked_entry.is_none() {
            results.push(ProcessUnlockResult {
                pid,
                process_name,
                status: ProcessUnlockOutcome::AlreadyExited,
                detail: "Процесс больше не удерживает этот файл".to_string(),
            });
            continue;
        }

        if !is_process_alive(pid) {
            results.push(ProcessUnlockResult {
                pid,
                process_name,
                status: ProcessUnlockOutcome::AlreadyExited,
                detail: "Процесс уже завершился".to_string(),
            });
            continue;
        }

        let mut handle_values = locked_entry
            .map(|e| e.handle_values.clone())
            .unwrap_or_default();
        if handle_values.is_empty() && !pid_has_loaded_module(pid, &match_key) {
            if let Some(found) = scan_kernel_file_handles(&match_key, Some(pid)).remove(&pid) {
                handle_values = found;
            }
        }

        let closed_count = if !handle_values.is_empty() {
            close_remote_handles(pid, &handle_values)
        } else {
            0
        };

        // Re-inspect ONLY this specific PID (never global file_accessible, which stays false
        // if another unselected PID still holds a lock on the same file).
        if closed_count > 0 && !does_pid_still_lock_file(pid, &match_key) {
            released_count += 1;
            results.push(ProcessUnlockResult {
                pid,
                process_name,
                status: ProcessUnlockOutcome::ReleasedByHandleClose,
                detail: format!(
                    "Дескрипторы ({closed_count}) безопасно закрыты без завершения процесса"
                ),
            });
            continue;
        }

        if !is_process_alive(pid) {
            results.push(ProcessUnlockResult {
                pid,
                process_name,
                status: ProcessUnlockOutcome::AlreadyExited,
                detail: "Процесс завершился во время снятия блокировки".to_string(),
            });
            continue;
        }

        match terminate_process_wait(pid) {
            Ok(()) => {
                if !is_process_alive(pid) || !does_pid_still_lock_file(pid, &match_key) {
                    released_count += 1;
                    results.push(ProcessUnlockResult {
                        pid,
                        process_name,
                        status: ProcessUnlockOutcome::ReleasedByTermination,
                        detail: "Процесс принудительно завершён для снятия блокировки".to_string(),
                    });
                } else {
                    failed_count += 1;
                    results.push(ProcessUnlockResult {
                        pid,
                        process_name,
                        status: ProcessUnlockOutcome::Failed,
                        detail: "Процесс не освободил файл после завершения".to_string(),
                    });
                }
            }
            Err(err) => {
                if !is_process_alive(pid) {
                    results.push(ProcessUnlockResult {
                        pid,
                        process_name,
                        status: ProcessUnlockOutcome::AlreadyExited,
                        detail: "Процесс уже завершился".to_string(),
                    });
                } else {
                    failed_count += 1;
                    results.push(ProcessUnlockResult {
                        pid,
                        process_name,
                        status: ProcessUnlockOutcome::Failed,
                        detail: err,
                    });
                }
            }
        }
    }

    let final_report = inspect_file_locks(initial_report.path.clone())?;
    let unlocked_any =
        released_count > 0 || (!initial_report.file_accessible && final_report.file_accessible);

    if let Some(st) = state {
        let severity = if failed_count > 0 && released_count == 0 {
            EventSeverity::Warning
        } else {
            EventSeverity::Info
        };
        let mut entry = EventLogEntry::new(
            severity,
            EventCategory::FileUnlocker,
            "Разблокировка файла",
            format!(
                "Файл {}: снято блокировок: {}, ошибок: {}, доступность: {}",
                final_report.path,
                released_count,
                failed_count,
                if final_report.file_accessible {
                    "доступен"
                } else {
                    "заблокирован"
                }
            ),
        );
        entry.target_path = Some(final_report.path.clone());
        entry.action_taken = Some(format!(
            "released={released_count}, failed={failed_count}, remaining={}",
            final_report.processes.len()
        ));
        st.record_event(entry);

        if unlocked_any {
            let _ = st.storage.increment_stat("files_unlocked_total", 1);
        }
    }

    Ok(UnlockFileResult {
        path: final_report.path,
        file_accessible: final_report.file_accessible,
        results,
        remaining_locks: final_report.processes,
    })
}

pub fn unlock_file_all_core(path: String) -> Result<UnlockFileResult, String> {
    unlock_file_all(None, path)
}

pub fn unlock_file_all(state: Option<&AppState>, path: String) -> Result<UnlockFileResult, String> {
    let report = inspect_file_locks(path)?;
    if report.processes.is_empty() {
        return Ok(UnlockFileResult {
            path: report.path,
            file_accessible: report.file_accessible,
            results: Vec::new(),
            remaining_locks: Vec::new(),
        });
    }

    let pids: Vec<u32> = report.processes.iter().map(|p| p.pid).collect();
    unlock_file_processes(state, report.path, pids)
}

pub fn pick_file_dialog() -> Result<Option<String>, String> {
    unsafe {
        let hmod = LoadLibraryW(w!("comdlg32.dll"))
            .map_err(|e| format!("Не удалось загрузить comdlg32.dll: {e}"))?;
        let _lib_guard = LibraryGuard(hmod);

        let p_open = GetProcAddress(hmod, s!("GetOpenFileNameW"))
            .ok_or_else(|| "Функция GetOpenFileNameW не найдена в comdlg32.dll".to_string())?;
        let get_open_file_name: GetOpenFileNameWFn = std::mem::transmute(p_open);
        let comm_dlg_err: Option<CommDlgExtendedErrorFn> =
            GetProcAddress(hmod, s!("CommDlgExtendedError")).map(|p| std::mem::transmute(p));

        let mut file_buf = vec![0u16; 32768];
        let filter_w: Vec<u16> = "Все файлы (*.*)\0*.*\0\0".encode_utf16().collect();
        let title_w = to_wide_null("Выберите файл для проверки блокировок");

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: std::ptr::null_mut(),
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter_w.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title_w.as_ptr(),
            flags: OFN_NOCHANGEDIR
                | OFN_FILEMUSTEXIST
                | OFN_PATHMUSTEXIST
                | OFN_EXPLORER
                | OFN_HIDEREADONLY,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        if get_open_file_name(&mut ofn) != 0 {
            let selected = utf16_slice_to_string(&file_buf);
            if selected.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(selected))
            }
        } else {
            let err_code = comm_dlg_err.map(|f| f()).unwrap_or(0);
            if err_code == 0 {
                Ok(None)
            } else {
                Err(format!(
                    "Ошибка нативного диалога выбора файла (код {err_code})"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use uuid::Uuid;

    #[test]
    fn test_path_normalization_and_matching() {
        assert_eq!(
            strip_extended_prefix(r#" "\\?\C:\Temp\Lock Test.txt" "#),
            r"C:\Temp\Lock Test.txt"
        );
        assert_eq!(
            strip_extended_prefix(r"\\?\UNC\server\share\file.dll"),
            r"\\server\share\file.dll"
        );
        assert!(paths_equal(
            r"\\?\C:/Users/Test/Sample.TXT",
            r"c:\users\test\sample.txt"
        ));
        assert!(paths_equal(
            r"C:\Users\Пользователь\Документы\Тест.txt",
            r"c:\users\пользователь\документы\тест.txt"
        ));
        assert!(!paths_equal(
            r"C:\Users\Test\a.txt",
            r"C:\Users\Test\b.txt"
        ));
    }

    #[test]
    fn test_readonly_unlocked_file_is_accessible() {
        let dir = std::env::temp_dir().join(format!("hs_unlocker_ro_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("readonly_sample.txt");
        fs::write(&file_path, b"readonly test payload").unwrap();

        let mut perms = fs::metadata(&file_path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&file_path, perms).unwrap();

        let report =
            inspect_file_locks(file_path.to_string_lossy().to_string()).expect("inspect ok");
        assert!(report.file_exists);
        assert!(
            report.file_accessible,
            "Unlocked read-only file must be reported as accessible"
        );
        assert!(report.processes.is_empty());

        // Cleanup read-only attribute before deleting
        let mut perms_rw = fs::metadata(&file_path).unwrap().permissions();
        perms_rw.set_readonly(false);
        let _ = fs::set_permissions(&file_path, perms_rw);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_exclusive_handle_makes_file_inaccessible_until_released() {
        let dir = std::env::temp_dir().join(format!("hs_unlocker_excl_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("exclusive.dat");
        fs::write(&file_path, b"locked content").unwrap();

        {
            let _held = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&file_path)
                .unwrap();

            let report =
                inspect_file_locks(file_path.to_string_lossy().to_string()).expect("inspect ok");
            assert!(report.file_exists);
            assert!(
                !report.file_accessible,
                "Exclusively held file must report file_accessible == false"
            );
        }

        let report_after =
            inspect_file_locks(file_path.to_string_lossy().to_string()).expect("inspect ok");
        assert!(report_after.file_accessible);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_critical_process_protection_returns_skipped_critical() {
        let dir = std::env::temp_dir().join(format!("hs_unlocker_crit_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("crit_target.txt");
        fs::write(&file_path, b"test").unwrap();

        assert!(is_critical_pid_or_process(
            4,
            "System",
            "",
            "Unknown"
        ));
        assert!(is_critical_pid_or_process(
            std::process::id(),
            "honeyshield.exe",
            "",
            "Unknown"
        ));
        assert!(is_critical_pid_or_process(
            1234,
            "explorer.exe",
            "C:\\Windows\\explorer.exe",
            "Explorer"
        ));
        assert!(is_critical_pid_or_process(
            5678,
            "svchost.exe",
            "C:\\Windows\\System32\\svchost.exe",
            "Service"
        ));
        assert!(!is_critical_pid_or_process(
            9999,
            "notepad.exe",
            "C:\\Temp\\notepad.exe",
            "MainWindow"
        ));

        let res = unlock_file_processes_core(
            file_path.to_string_lossy().to_string(),
            vec![4, std::process::id()],
        )
        .expect("unlock_file_processes_core ok");

        assert_eq!(res.results.len(), 2);
        assert_eq!(res.results[0].status, ProcessUnlockOutcome::SkippedCritical);
        assert_eq!(res.results[1].status, ProcessUnlockOutcome::SkippedCritical);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_validation_rejects_empty_and_directory_inputs() {
        assert!(inspect_file_locks("   ".to_string()).is_err());
        let dir = std::env::temp_dir();
        let err = inspect_file_locks(dir.to_string_lossy().to_string())
            .expect_err("directory path must be rejected");
        assert!(err.contains("папкой"));
        assert!(unlock_file_processes_core("C:\\nonexistent.txt".to_string(), vec![]).is_err());
    }

    #[test]
    fn test_real_child_processes_inspect_unlock_selected_and_all() {
        use std::process::{Command, Stdio};

        let dir = std::env::temp_dir().join(format!("hs_unlocker_child_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("shared_locked.log");
        fs::write(&file_path, b"initial").unwrap();
        let path_str = file_path.to_string_lossy().to_string();

        let ps_script = format!(
            "$fs = [System.IO.File]::Open('{}', [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read); Start-Sleep -Seconds 25; $fs.Close()",
            path_str.replace('\'', "''")
        );

        let mut child1 = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps_script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child1");

        let mut child2 = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps_script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child2");

        let pid1 = child1.id();
        let pid2 = child2.id();

        // Wait up to 5s for both PowerShell children to open the file handle
        let mut both_detected = false;
        let mut last_report = None;
        for _ in 0..20 {
            let rep = inspect_file_locks(path_str.clone()).expect("inspect ok");
            let has1 = rep.processes.iter().any(|p| p.pid == pid1);
            let has2 = rep.processes.iter().any(|p| p.pid == pid2);
            last_report = Some(rep);
            if has1 && has2 {
                both_detected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        if !both_detected {
            let _ = child1.kill();
            let _ = child2.kill();
            let _ = child1.wait();
            let _ = child2.wait();
            let _ = fs::remove_dir_all(&dir);
            panic!("Expected both child PIDs ({pid1}, {pid2}) in report: {last_report:?}");
        }

        let rep = last_report.unwrap();
        assert!(!rep.file_accessible, "File held by children must not be exclusively accessible");

        // Unlock ONLY pid1; pid2 must remain locking the file!
        let res1 = unlock_file_processes_core(path_str.clone(), vec![pid1]).expect("unlock pid1");
        assert_eq!(res1.results.len(), 1);
        assert!(
            matches!(
                res1.results[0].status,
                ProcessUnlockOutcome::ReleasedByHandleClose | ProcessUnlockOutcome::ReleasedByTermination
            ),
            "Unexpected status for pid1: {:?}",
            res1.results[0]
        );
        assert!(!res1.file_accessible, "File must still be inaccessible while pid2 holds it");
        assert!(
            res1.remaining_locks.iter().any(|p| p.pid == pid2),
            "pid2 must remain in remaining_locks"
        );
        assert!(
            !res1.remaining_locks.iter().any(|p| p.pid == pid1),
            "pid1 must no longer be in remaining_locks"
        );

        // Unlock all remaining locks (pid2)
        let res_all = unlock_file_all_core(path_str.clone()).expect("unlock_file_all");
        assert!(
            res_all.file_accessible,
            "File must become accessible after unlock_file_all, remaining: {:?}",
            res_all.remaining_locks
        );
        assert!(res_all.remaining_locks.is_empty());

        let _ = child1.kill();
        let _ = child2.kill();
        let _ = child1.wait();
        let _ = child2.wait();
        let _ = fs::remove_dir_all(&dir);
    }
}
