use crate::models::{DecoyCategory, DecoyEntry, DecoyKind};
use crate::state::AppState;
use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED,
    ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_FLAGS,
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegNotifyChangeKeyValue, RegOpenKeyExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_NOTIFY, KEY_READ, KEY_SET_VALUE,
    REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

pub const REGISTRY_TRAPS_ROOT: &str = "Software\\HoneyShield\\Traps";

pub const DEFAULT_CREDENTIAL_TRAPS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "HoneyShield_Corp_VPN_Prod",
        "Windows Credential: Corp VPN",
        "corp_admin_backup",
        "Tr4p_P@ss_9941!",
        "Пассивный honeytoken корпоративного VPN в Диспетчере учётных данных Windows",
    ),
    (
        "HoneyShield_AWS_Root_Console",
        "Windows Credential: AWS Root",
        "aws_root_ops",
        "AKIA_HONEYSHIELD_TRAP_AWS_9012",
        "Пассивный honeytoken root-доступа AWS в Диспетчере учётных данных Windows",
    ),
    (
        "HoneyShield_Crypto_Exchange_API",
        "Windows Credential: Crypto API",
        "exchange_treasury",
        "hs_trap_api_secret_7731_nonprod",
        "Пассивный honeytoken API криптобиржи в Диспетчере учётных данных Windows",
    ),
    (
        "HoneyShield_RDP_DomainAdmin",
        "Windows Credential: RDP Admin",
        "dc_admin_backup",
        "Rdp_Tr4p_DomAdmin_2026!",
        "Пассивный honeytoken RDP администратора домена в Диспетчере учётных данных Windows",
    ),
];

pub const DEFAULT_NAMED_PIPES: &[(&str, &str, &str)] = &[
    (
        "\\\\.\\pipe\\HoneyShield_VaultSync",
        "Named Pipe: VaultSync",
        "Ловушка именованного канала синхронизации хранилищ паролей",
    ),
    (
        "\\\\.\\pipe\\HoneyShield_BrowserCreds",
        "Named Pipe: BrowserCreds",
        "Ловушка именованного канала извлечения браузерных учётных данных",
    ),
    (
        "\\\\.\\pipe\\HoneyShield_TokenBroker",
        "Named Pipe: TokenBroker",
        "Ловушка именованного канала брокера токенов авторизации",
    ),
];

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;

#[repr(C)]
#[derive(Default)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: HANDLE,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *const c_void,
    ) -> HANDLE;
    fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut Overlapped) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: HANDLE) -> i32;
    fn GetNamedPipeClientProcessId(pipe: HANDLE, client_process_id: *mut u32) -> i32;
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    fn GetOverlappedResult(
        h_file: HANDLE,
        lp_overlapped: *const Overlapped,
        lp_number_of_bytes_transferred: *mut u32,
        b_wait: i32,
    ) -> i32;
    fn CancelIoEx(h_file: HANDLE, lp_overlapped: *const Overlapped) -> i32;
}

pub type NamedPipeHitCallback = Arc<dyn Fn(u32, String) + Send + Sync>;
pub type RegistryHitCallback = Arc<dyn Fn(String, String) + Send + Sync>;

static ACTIVE_PIPE_TRAP_REGISTRY: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static ACTIVE_REG_WATCHERS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn active_pipe_set() -> &'static Mutex<HashSet<String>> {
    ACTIVE_PIPE_TRAP_REGISTRY.get_or_init(|| Mutex::new(HashSet::new()))
}

fn active_reg_watchers() -> &'static Mutex<HashSet<String>> {
    ACTIVE_REG_WATCHERS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn is_path_or_cat_disabled(
    category_name: &str,
    path: &str,
    disabled_categories: &[String],
    disabled_paths_lower: &[String],
) -> bool {
    if disabled_categories
        .iter()
        .any(|c| c.eq_ignore_ascii_case(category_name))
    {
        return true;
    }
    let norm = path.trim().replace('/', "\\").to_lowercase();
    disabled_paths_lower
        .iter()
        .any(|p| p.trim().replace('/', "\\").to_lowercase() == norm)
}

// ============================================================================
// Windows Credential Manager Passive Honeytokens
// ============================================================================

pub fn create_windows_credential_trap(
    target: &str,
    username: &str,
    secret: &str,
) -> Result<(), String> {
    let mut target_w: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
    let mut user_w: Vec<u16> = username.encode_utf16().chain(Some(0)).collect();
    let mut blob = secret.as_bytes().to_vec();

    let cred = CREDENTIALW {
        Flags: CRED_FLAGS(0),
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(target_w.as_mut_ptr()),
        Comment: PWSTR::null(),
        LastWritten: Default::default(),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: PWSTR::null(),
        UserName: PWSTR(user_w.as_mut_ptr()),
    };

    unsafe {
        CredWriteW(&cred, 0).map_err(|e| format!("CredWriteW error: {e}"))?;
    }
    Ok(())
}

pub fn verify_credential_trap_exists(target: &str) -> bool {
    let target_w: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = CredReadW(PCWSTR(target_w.as_ptr()), CRED_TYPE_GENERIC, 0, &mut cred_ptr).is_ok();
        if ok && !cred_ptr.is_null() {
            CredFree(cred_ptr as *const c_void);
        }
        ok
    }
}

pub fn delete_windows_credential_trap(target: &str) {
    let target_w: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let _ = CredDeleteW(PCWSTR(target_w.as_ptr()), CRED_TYPE_GENERIC, 0);
    }
}

pub fn create_default_credential_decoys() -> Vec<DecoyEntry> {
    create_default_credential_decoys_filtered(&[], &[])
}

pub fn create_default_credential_decoys_filtered(
    disabled_categories: &[String],
    disabled_paths_lower: &[String],
) -> Vec<DecoyEntry> {
    let mut out = Vec::with_capacity(DEFAULT_CREDENTIAL_TRAPS.len());
    for &(target, name, user, secret, desc) in DEFAULT_CREDENTIAL_TRAPS {
        let disabled = is_path_or_cat_disabled(
            "CredentialManager",
            target,
            disabled_categories,
            disabled_paths_lower,
        );
        if !disabled {
            let _ = create_windows_credential_trap(target, user, secret);
        }
        let mut entry = DecoyEntry::new_system(
            name,
            DecoyCategory::CredentialManager,
            DecoyKind::CredentialManager,
            target,
            desc,
        );
        entry.enabled = !disabled;
        out.push(entry);
    }
    out
}

// ============================================================================
// Windows Registry Traps (HKCU\Software\HoneyShield\Traps\...)
// ============================================================================

pub fn normalize_hkcu_subkey(key_path: &str) -> String {
    let trimmed = key_path.trim().replace('/', "\\");
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("hkcu\\") {
        trimmed[5..].to_string()
    } else if lower.starts_with("hkey_current_user\\") {
        trimmed["hkey_current_user\\".len()..].to_string()
    } else {
        trimmed
    }
}

fn is_safe_trap_subkey(subkey: &str) -> bool {
    let norm = normalize_hkcu_subkey(subkey).to_ascii_lowercase();
    let root = REGISTRY_TRAPS_ROOT.to_ascii_lowercase();
    norm == root || norm.starts_with(&format!("{root}\\"))
}

pub fn ensure_registry_trap(hkcu_subkey: &str, values: &[(&str, &str)]) -> Result<(), String> {
    let subkey = normalize_hkcu_subkey(hkcu_subkey);
    if !is_safe_trap_subkey(&subkey) {
        return Err(format!(
            "Небезопасный путь реестра (разрешено только HKCU\\{REGISTRY_TRAPS_ROOT}): {subkey}"
        ));
    }
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        let status = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_READ,
            None,
            &mut hkey,
            None,
        );
        if status != ERROR_SUCCESS {
            return Err(format!("RegCreateKeyExW({subkey}) error: {}", status.0));
        }

        for &(val_name, val_data) in values {
            let name_w: Vec<u16> = val_name.encode_utf16().chain(Some(0)).collect();
            let data_w: Vec<u16> = val_data.encode_utf16().chain(Some(0)).collect();
            let bytes = std::slice::from_raw_parts(data_w.as_ptr() as *const u8, data_w.len() * 2);
            let set_status = RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                0,
                REG_SZ,
                Some(bytes),
            );
            if set_status != ERROR_SUCCESS {
                let _ = RegCloseKey(hkey);
                return Err(format!("RegSetValueExW({val_name}) error: {}", set_status.0));
            }
        }

        let _ = RegCloseKey(hkey);
    }
    Ok(())
}

pub fn verify_registry_trap_exists(hkcu_subkey: &str) -> bool {
    let subkey = normalize_hkcu_subkey(hkcu_subkey);
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        );
        if status == ERROR_SUCCESS {
            let _ = RegCloseKey(hkey);
            true
        } else {
            false
        }
    }
}

pub fn delete_registry_trap(hkcu_subkey: &str) {
    let subkey = normalize_hkcu_subkey(hkcu_subkey);
    if !is_safe_trap_subkey(&subkey) {
        return;
    }
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(subkey_w.as_ptr()));
    }
}

pub fn restore_registry_trap_by_path(key_path: &str) -> Result<(), String> {
    let subkey = normalize_hkcu_subkey(key_path);
    let lower = subkey.to_ascii_lowercase();
    if lower.ends_with("\\walletkeys") {
        ensure_registry_trap(
            "Software\\HoneyShield\\Traps\\WalletKeys",
            &[
                ("ExodusBackup", "abandon ability able about above absent absorb abstract absurd abuse access accident"),
                ("MetaMaskSeed", "0x00000000000000000000000000000000DEADBEEF"),
            ],
        )
    } else if lower.ends_with("\\cloudtokens") {
        ensure_registry_trap(
            "Software\\HoneyShield\\Traps\\CloudTokens",
            &[
                ("AwsSecretKey", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONEYKEY"),
                ("CorpVpnToken", "hs_corp_vpn_trap_token_nonprod_2026"),
            ],
        )
    } else if is_safe_trap_subkey(&subkey) {
        ensure_registry_trap(&subkey, &[("HoneyTrap", "HONEYSHIELD_DECOY_NON_PRODUCTION")])
    } else {
        Ok(())
    }
}

pub fn create_default_registry_decoys() -> Vec<DecoyEntry> {
    create_default_registry_decoys_filtered(&[], &[])
}

pub fn create_default_registry_decoys_filtered(
    disabled_categories: &[String],
    disabled_paths_lower: &[String],
) -> Vec<DecoyEntry> {
    let wallet_subkey = "Software\\HoneyShield\\Traps\\WalletKeys";
    let wallet_path = format!("HKCU\\{wallet_subkey}");
    let wallet_disabled = is_path_or_cat_disabled(
        "SystemTrap",
        &wallet_path,
        disabled_categories,
        disabled_paths_lower,
    );
    if !wallet_disabled {
        let _ = ensure_registry_trap(
            wallet_subkey,
            &[
                ("ExodusBackup", "abandon ability able about above absent absorb abstract absurd abuse access accident"),
                ("MetaMaskSeed", "0x00000000000000000000000000000000DEADBEEF"),
            ],
        );
    }

    let cloud_subkey = "Software\\HoneyShield\\Traps\\CloudTokens";
    let cloud_path = format!("HKCU\\{cloud_subkey}");
    let cloud_disabled = is_path_or_cat_disabled(
        "SystemTrap",
        &cloud_path,
        disabled_categories,
        disabled_paths_lower,
    );
    if !cloud_disabled {
        let _ = ensure_registry_trap(
            cloud_subkey,
            &[
                ("AwsSecretKey", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONEYKEY"),
                ("CorpVpnToken", "hs_corp_vpn_trap_token_nonprod_2026"),
            ],
        );
    }

    let mut wallet_entry = DecoyEntry::new_system(
        "Registry Trap: WalletKeys",
        DecoyCategory::SystemTrap,
        DecoyKind::RegistryTrap,
        wallet_path,
        "Ловушка реестра HKCU для перехвата изменения/удаления крипто-ключей",
    );
    wallet_entry.enabled = !wallet_disabled;

    let mut cloud_entry = DecoyEntry::new_system(
        "Registry Trap: CloudTokens",
        DecoyCategory::SystemTrap,
        DecoyKind::RegistryTrap,
        cloud_path,
        "Ловушка реестра HKCU для перехвата кражи или порчи облачных токенов",
    );
    cloud_entry.enabled = !cloud_disabled;

    vec![wallet_entry, cloud_entry]
}

fn is_registry_trap_enabled(state: &AppState, trap_path: &str) -> bool {
    let target_norm = normalize_hkcu_subkey(trap_path).to_lowercase();
    if let Ok(list) = state.decoys.lock() {
        for d in list.iter() {
            if d.kind == DecoyKind::RegistryTrap
                && normalize_hkcu_subkey(&d.path).to_lowercase() == target_norm
            {
                return d.enabled;
            }
        }
    }
    false
}

pub fn ensure_registry_trap_watcher_started(
    key_path: String,
    state: Arc<AppState>,
    on_hit: RegistryHitCallback,
) {
    let normalized = normalize_hkcu_subkey(&key_path);
    if !is_safe_trap_subkey(&normalized) {
        return;
    }
    let norm_lower = normalized.to_lowercase();
    {
        let Ok(mut set) = active_reg_watchers().lock() else {
            return;
        };
        if !set.insert(norm_lower.clone()) {
            return;
        }
    }

    let trap_path = format!("HKCU\\{normalized}");
    if is_registry_trap_enabled(&state, &trap_path) {
        state.suppress_decoy_path(&trap_path, 1000);
        let _ = restore_registry_trap_by_path(&trap_path);
    }

    let norm_lower_for_err = norm_lower.clone();
    let shutdown = Arc::clone(&state.system_trap_shutdown);
    if std::thread::Builder::new()
        .name(format!(
            "honeyshield-reg-{}",
            normalized.rsplit('\\').next().unwrap_or("trap")
        ))
        .spawn(move || {
            let key_w: Vec<u16> = normalized.encode_utf16().chain(Some(0)).collect();
            unsafe {
                let Ok(event) = CreateEventW(None, true, false, PCWSTR::null()) else {
                    if let Ok(mut set) = active_reg_watchers().lock() {
                        set.remove(&norm_lower);
                    }
                    return;
                };

                while !shutdown.load(Ordering::Relaxed) {
                    if !is_registry_trap_enabled(&state, &trap_path) {
                        std::thread::sleep(std::time::Duration::from_millis(350));
                        continue;
                    }

                    let mut hkey = HKEY::default();
                    let open_status = RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(key_w.as_ptr()),
                        0,
                        KEY_NOTIFY | KEY_READ,
                        &mut hkey,
                    );
                    if open_status != ERROR_SUCCESS {
                        if !state.is_decoy_path_suppressed(&trap_path)
                            && !state.is_decoy_path_suppressed(&format!("HKCU\\{REGISTRY_TRAPS_ROOT}"))
                            && is_registry_trap_enabled(&state, &trap_path)
                        {
                            on_hit(
                                trap_path.clone(),
                                format!("Удалён или повреждён ключ-ловушка {trap_path}"),
                            );
                        }
                        std::thread::sleep(std::time::Duration::from_millis(350));
                        continue;
                    }

                    let _ = ResetEvent(event);
                    let notify_status = RegNotifyChangeKeyValue(
                        hkey,
                        true,
                        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                        event,
                        true,
                    );
                    if notify_status != ERROR_SUCCESS {
                        let _ = RegCloseKey(hkey);
                        std::thread::sleep(std::time::Duration::from_millis(300));
                        continue;
                    }

                    loop {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        let wait = WaitForSingleObject(event, 300);
                        if wait == WAIT_OBJECT_0 {
                            if shutdown.load(Ordering::Relaxed) {
                                break;
                            }
                            if !is_registry_trap_enabled(&state, &trap_path) {
                                break;
                            }
                            if state.is_decoy_path_suppressed(&trap_path)
                                || state
                                    .is_decoy_path_suppressed(&format!("HKCU\\{REGISTRY_TRAPS_ROOT}"))
                            {
                                break;
                            }
                            if !verify_registry_trap_exists(&trap_path) {
                                on_hit(
                                    trap_path.clone(),
                                    format!("Удалён или повреждён ключ-ловушка {trap_path}"),
                                );
                            } else {
                                on_hit(
                                    trap_path.clone(),
                                    format!("Обнаружено изменение ключа-ловушки {trap_path}"),
                                );
                            }
                            break;
                        }
                    }

                    let _ = RegCloseKey(hkey);
                }

                let _ = CloseHandle(event);
            }

            if let Ok(mut set) = active_reg_watchers().lock() {
                set.remove(&norm_lower);
            }
        })
        .is_err()
    {
        if let Ok(mut set) = active_reg_watchers().lock() {
            set.remove(&norm_lower_for_err);
        }
    }
}

pub fn start_registry_trap_watcher(state: Arc<AppState>, on_hit: RegistryHitCallback) {
    let initial_keys: Vec<String> = state
        .decoys
        .lock()
        .map(|list| {
            list.iter()
                .filter(|d| d.enabled && d.kind == DecoyKind::RegistryTrap)
                .map(|d| d.path.clone())
                .collect()
        })
        .unwrap_or_default();

    for key_path in initial_keys {
        ensure_registry_trap_watcher_started(key_path, Arc::clone(&state), Arc::clone(&on_hit));
    }

    // Lightweight supervisor to attach watchers if disabled RegistryTrap decoys are enabled later
    std::thread::Builder::new()
        .name("honeyshield-reg-supervisor".to_string())
        .spawn(move || {
            while !state.system_trap_shutdown.load(Ordering::Relaxed) {
                let enabled_keys: Vec<String> = state
                    .decoys
                    .lock()
                    .map(|list| {
                        list.iter()
                            .filter(|d| d.enabled && d.kind == DecoyKind::RegistryTrap)
                            .map(|d| d.path.clone())
                            .collect()
                    })
                    .unwrap_or_default();

                for key_path in enabled_keys {
                    ensure_registry_trap_watcher_started(
                        key_path,
                        Arc::clone(&state),
                        Arc::clone(&on_hit),
                    );
                }

                for _ in 0..8 {
                    if state.system_trap_shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            }
        })
        .ok();
}

pub fn start_registry_trap_watcher_subkey(
    subkey: String,
    shutdown: Arc<AtomicBool>,
    on_hit: Arc<dyn Fn(String, String) + Send + Sync>,
) {
    let normalized = normalize_hkcu_subkey(&subkey);
    let _ = ensure_registry_trap(&normalized, &[]);

    std::thread::Builder::new()
        .name("honeyshield-reg-test-watcher".to_string())
        .spawn(move || {
            let key_w: Vec<u16> = normalized.encode_utf16().chain(Some(0)).collect();
            unsafe {
                let Ok(event) = CreateEventW(None, true, false, PCWSTR::null()) else {
                    return;
                };

                while !shutdown.load(Ordering::Relaxed) {
                    let mut hkey = HKEY::default();
                    if RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(key_w.as_ptr()),
                        0,
                        KEY_NOTIFY | KEY_READ,
                        &mut hkey,
                    ) != ERROR_SUCCESS
                    {
                        std::thread::sleep(std::time::Duration::from_millis(150));
                        continue;
                    }

                    let _ = ResetEvent(event);
                    if RegNotifyChangeKeyValue(
                        hkey,
                        true,
                        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                        event,
                        true,
                    ) != ERROR_SUCCESS
                    {
                        let _ = RegCloseKey(hkey);
                        std::thread::sleep(std::time::Duration::from_millis(150));
                        continue;
                    }

                    loop {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        if WaitForSingleObject(event, 200) == WAIT_OBJECT_0 {
                            if !shutdown.load(Ordering::Relaxed) {
                                on_hit(
                                    format!("HKCU\\{normalized}"),
                                    "Изменение тестовой ветки реестра".to_string(),
                                );
                            }
                            break;
                        }
                    }
                    let _ = RegCloseKey(hkey);
                }

                let _ = CloseHandle(event);
            }
        })
        .ok();
}

// ============================================================================
// Named Pipe Traps (CreateNamedPipeW + ConnectNamedPipe + GetNamedPipeClientProcessId)
// ============================================================================

pub fn create_default_named_pipe_decoys() -> Vec<DecoyEntry> {
    create_default_named_pipe_decoys_filtered(&[], &[])
}

pub fn create_default_named_pipe_decoys_filtered(
    disabled_categories: &[String],
    disabled_paths_lower: &[String],
) -> Vec<DecoyEntry> {
    DEFAULT_NAMED_PIPES
        .iter()
        .map(|&(pipe_name, title, desc)| {
            let disabled = is_path_or_cat_disabled(
                "SystemTrap",
                pipe_name,
                disabled_categories,
                disabled_paths_lower,
            );
            let mut entry = DecoyEntry::new_system(
                title,
                DecoyCategory::SystemTrap,
                DecoyKind::NamedPipe,
                pipe_name,
                desc,
            );
            entry.enabled = !disabled;
            entry
        })
        .collect()
}

pub fn verify_named_pipe_trap_exists(pipe_name: &str) -> bool {
    if let Ok(set) = active_pipe_set().lock() {
        if set.contains(&pipe_name.to_lowercase()) {
            return true;
        }
    }
    let pipe_w: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let ok = WaitNamedPipeW(PCWSTR(pipe_w.as_ptr()).0, 1);
        if ok != 0 {
            return true;
        }
        let err = GetLastError();
        err != ERROR_FILE_NOT_FOUND
    }
}

pub fn start_named_pipe_listener(
    pipe_name: String,
    shutdown: Arc<AtomicBool>,
    on_hit: NamedPipeHitCallback,
) -> Result<(), String> {
    let pipe_lower = pipe_name.to_lowercase();
    {
        let mut set = active_pipe_set()
            .lock()
            .map_err(|_| "Failed to lock ACTIVE_PIPE_TRAP_REGISTRY".to_string())?;
        if !set.insert(pipe_lower.clone()) {
            return Ok(());
        }
    }

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let pipe_lower_for_err = pipe_lower.clone();

    let spawn_res = std::thread::Builder::new()
        .name(format!(
            "honeyshield-pipe-{}",
            pipe_name.rsplit('\\').next().unwrap_or("trap")
        ))
        .spawn(move || {
            let pipe_w: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();

            unsafe {
                let h_pipe = CreateNamedPipeW(
                    pipe_w.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    512,
                    512,
                    0,
                    std::ptr::null(),
                );
                if h_pipe == INVALID_HANDLE_VALUE || h_pipe.is_invalid() {
                    let err = GetLastError();
                    if let Ok(mut set) = active_pipe_set().lock() {
                        set.remove(&pipe_lower);
                    }
                    let _ = ready_tx.send(Err(format!(
                        "CreateNamedPipeW({pipe_name}) error: {}",
                        err.0
                    )));
                    return;
                }

                let Ok(h_event) = CreateEventW(None, true, false, PCWSTR::null()) else {
                    let _ = CloseHandle(h_pipe);
                    if let Ok(mut set) = active_pipe_set().lock() {
                        set.remove(&pipe_lower);
                    }
                    let _ = ready_tx.send(Err("CreateEventW failed for named pipe".to_string()));
                    return;
                };

                let _ = ready_tx.send(Ok(()));

                while !shutdown.load(Ordering::Relaxed) {
                    let _ = ResetEvent(h_event);
                    let mut overlapped = Overlapped {
                        h_event,
                        ..Default::default()
                    };

                    let conn_res = ConnectNamedPipe(h_pipe, &mut overlapped);
                    let mut connected = conn_res != 0;
                    if !connected {
                        let err = GetLastError();
                        if err == ERROR_PIPE_CONNECTED {
                            connected = true;
                        } else if err == ERROR_IO_PENDING {
                            while !shutdown.load(Ordering::Relaxed) {
                                let wait = WaitForSingleObject(h_event, 200);
                                if wait == WAIT_OBJECT_0 {
                                    let mut transferred = 0u32;
                                    connected = GetOverlappedResult(
                                        h_pipe,
                                        &overlapped,
                                        &mut transferred,
                                        0,
                                    ) != 0;
                                    break;
                                }
                            }
                            if shutdown.load(Ordering::Relaxed) && !connected {
                                let _ = CancelIoEx(h_pipe, &overlapped);
                                let mut cancelled_bytes = 0u32;
                                let _ = GetOverlappedResult(
                                    h_pipe,
                                    &overlapped,
                                    &mut cancelled_bytes,
                                    1,
                                );
                                break;
                            }
                        } else {
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            continue;
                        }
                    }

                    if connected {
                        let mut client_pid: u32 = 0;
                        let pid_ok = GetNamedPipeClientProcessId(h_pipe, &mut client_pid) != 0;
                        let _ = DisconnectNamedPipe(h_pipe);

                        if pid_ok && client_pid != 0 && !shutdown.load(Ordering::Relaxed) {
                            on_hit(client_pid, pipe_name.clone());
                        }
                    }
                }

                if let Ok(mut set) = active_pipe_set().lock() {
                    set.remove(&pipe_lower);
                }
                let _ = CloseHandle(h_event);
                let _ = CloseHandle(h_pipe);
            }
        });

    if let Err(e) = spawn_res {
        if let Ok(mut set) = active_pipe_set().lock() {
            set.remove(&pipe_lower_for_err);
        }
        return Err(format!("Failed to spawn named pipe listener thread: {e}"));
    }

    ready_rx
        .recv()
        .map_err(|_| "Named pipe listener channel closed before ready".to_string())?
}

pub fn ensure_named_pipe_trap_started(
    pipe_name: String,
    state: Arc<AppState>,
    on_hit: NamedPipeHitCallback,
) -> Result<(), String> {
    if state.system_trap_shutdown.load(Ordering::Relaxed) {
        return Ok(());
    }
    start_named_pipe_listener(pipe_name, Arc::clone(&state.system_trap_shutdown), on_hit)
}

pub fn start_default_named_pipe_traps(
    state: Arc<AppState>,
    on_hit: NamedPipeHitCallback,
) {
    let pipe_names: Vec<String> = state
        .decoys
        .lock()
        .map(|list| {
            list.iter()
                .filter(|d| d.enabled && d.kind == DecoyKind::NamedPipe)
                .map(|d| d.path.clone())
                .collect()
        })
        .unwrap_or_else(|_| {
            DEFAULT_NAMED_PIPES
                .iter()
                .map(|(p, _, _)| (*p).to_string())
                .collect()
        });

    for pipe_name in pipe_names {
        let _ = ensure_named_pipe_trap_started(pipe_name, Arc::clone(&state), Arc::clone(&on_hit));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use uuid::Uuid;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    #[test]
    fn credential_manager_and_registry_traps_create_verify_cleanup() {
        let id = Uuid::new_v4().to_string();
        let cred_target = format!("HoneyShield_Test_Cred_{id}");
        create_windows_credential_trap(&cred_target, "test_user", "test_secret_123")
            .expect("create cred trap");
        assert!(verify_credential_trap_exists(&cred_target));
        delete_windows_credential_trap(&cred_target);
        assert!(!verify_credential_trap_exists(&cred_target));

        let reg_subkey = format!("Software\\HoneyShield\\Traps\\Test_{id}");
        ensure_registry_trap(&reg_subkey, &[("ApiKey", "HS_TEST_KEY")]).expect("create reg trap");
        assert!(verify_registry_trap_exists(&reg_subkey));
        delete_registry_trap(&reg_subkey);
        assert!(!verify_registry_trap_exists(&reg_subkey));
    }

    #[test]
    fn named_pipe_listener_captures_client_pid_and_shuts_down_cleanly() {
        let pipe_name = format!("\\\\.\\pipe\\HoneyShield_Test_{}", Uuid::new_v4());
        let shutdown = Arc::new(AtomicBool::new(false));
        let captured_pid = Arc::new(AtomicU32::new(0));
        let captured_clone = Arc::clone(&captured_pid);

        start_named_pipe_listener(
            pipe_name.clone(),
            Arc::clone(&shutdown),
            Arc::new(move |pid, _name| {
                captured_clone.store(pid, Ordering::SeqCst);
            }),
        )
        .expect("start_named_pipe_listener");

        assert!(verify_named_pipe_trap_exists(&pipe_name));

        let pipe_w: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let h = CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
            .expect("connect to test named pipe");
            let _ = CloseHandle(h);
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while captured_pid.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        assert_eq!(captured_pid.load(Ordering::SeqCst), std::process::id());
        shutdown.store(true, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(260));
    }
}
