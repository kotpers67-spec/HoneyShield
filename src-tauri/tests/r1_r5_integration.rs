use honeyshield_lib::decoy::{
    cleanup_test_decoys, create_windows_credential_trap, delete_registry_trap,
    delete_windows_credential_trap, ensure_registry_trap, restore_file_decoy,
    start_named_pipe_listener, verify_credential_trap_exists, verify_decoys_integrity,
    verify_named_pipe_trap_exists, verify_registry_trap_exists,
};
use honeyshield_lib::models::{
    is_protected_os_binary_path, DecoyCategory, DecoyEntry, DecoyKind, DecoyStatus,
    EventCategory, EventFilter, EventLogEntry, EventSeverity, ProcessUnlockOutcome,
    ProtectionSettingsPatch, StartupSource, ThreatAlertEvent,
};
use honeyshield_lib::monitor::fs_decoy_watcher::start_fs_decoy_watcher;
use honeyshield_lib::monitor::process_monitor::{
    evaluate_process_risk, scan_running_processes, terminate_and_quarantine_process,
};
use honeyshield_lib::monitor::startup_checker::{
    analyze_startup_command, extract_exe_path_from_command, parse_scheduled_task_xml,
    scan_startup_entries,
};
use honeyshield_lib::response::auto_response::{
    execute_decoy_auto_response, simulate_decoy_trigger, TrapSource,
};
use honeyshield_lib::scanner::yara_engine::{
    analyze_heuristics, compile_rules, scan_paths, scan_paths_with_exclusions,
};
use honeyshield_lib::state::AppState;
use honeyshield_lib::unlocker::{inspect_file_locks, unlock_file_all, unlock_file_processes};
use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

const FILE_SHARE_READ_FLAG: u32 = 0x0000_0001;
const FILE_SHARE_WRITE_FLAG: u32 = 0x0000_0002;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_synthetic_pe(section_name: &[u8; 8], characteristics: u32, payload: &[u8]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x200 + payload.len()];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[0x3C..0x40].copy_from_slice(&(0x80u32).to_le_bytes());

    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes());
    pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());

    let sec_off = 0x188;
    pe[sec_off..sec_off + 8].copy_from_slice(section_name);
    let raw_size = payload.len() as u32;
    let raw_ptr = 0x200u32;
    pe[sec_off + 16..sec_off + 20].copy_from_slice(&raw_size.to_le_bytes());
    pe[sec_off + 20..sec_off + 24].copy_from_slice(&raw_ptr.to_le_bytes());
    pe[sec_off + 36..sec_off + 40].copy_from_slice(&characteristics.to_le_bytes());

    pe[0x200..0x200 + payload.len()].copy_from_slice(payload);
    pe
}

#[test]
fn helper_pipe_probe_entrypoint() {
    let Ok(target_pipe) = std::env::var("HS_PIPE_PROBE_TARGET") else {
        return;
    };
    if target_pipe.trim().is_empty() {
        return;
    }

    let pipe_w: Vec<u16> = target_pipe.encode_utf16().chain(Some(0)).collect();
    let deadline = Instant::now() + Duration::from_secs(15);

    loop {
        let res = unsafe {
            CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        };
        match res {
            Ok(h) => {
                // Keep probe process alive until parent inspects PID and terminates/quarantines it.
                std::thread::sleep(Duration::from_secs(60));
                unsafe {
                    let _ = CloseHandle(h);
                }
                return;
            }
            Err(e) => {
                if Instant::now() >= deadline {
                    panic!("helper_pipe_probe_entrypoint failed to connect to {target_pipe}: {e}");
                }
                if e.code() == ERROR_PIPE_BUSY.to_hresult() {
                    std::thread::sleep(Duration::from_millis(25));
                } else {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

#[test]
fn helper_file_locker_entrypoint() {
    let Ok(target_file) = std::env::var("HS_LOCK_TARGET_FILE") else {
        return;
    };
    if target_file.trim().is_empty() {
        return;
    }

    let _held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ_FLAG | FILE_SHARE_WRITE_FLAG)
        .open(&target_file)
        .expect("helper_file_locker_entrypoint failed to open target file");

    // Hold the handle open up to 30s until parent unlocker closes/terminates us.
    for _ in 0..150 {
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn test_r1_expanded_decoys_create_verify_cleanup() {
    let guard = TempDirGuard::new("hs_r1_int");
    let data_dir = guard.path().to_path_buf();

    // Seed a legacy v2.4.0 decoys.json with 1 disabled decoy and 1 legacy entry without new fields.
    let disabled_path = data_dir
        .join("Decoys")
        .join("Dev_Credentials")
        .join(".env.production");
    let legacy_enabled_path = data_dir
        .join("Decoys")
        .join("Crypto_Wallets")
        .join("Exodus_Seed_Phrases_2026.txt");

    let legacy_json = serde_json::json!([
        {
            "id": "legacy-disabled-1",
            "name": "Legacy .env",
            "category": "DevSecrets",
            "path": disabled_path.to_string_lossy().to_string(),
            "is_credential": false,
            "status": "Active",
            "created_at": "2026-01-01T00:00:00Z",
            "trigger_count": 0,
            "enabled": false
        },
        {
            "id": "legacy-default-enabled-2",
            "name": "Legacy Exodus",
            "category": "CryptoWallet",
            "path": legacy_enabled_path.to_string_lossy().to_string(),
            "is_credential": false,
            "status": "Active",
            "created_at": "2026-01-01T00:00:00Z",
            "trigger_count": 1
        }
    ]);
    fs::write(
        data_dir.join("decoys.json"),
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    let state = Arc::new(AppState::new_with_data_dir(data_dir.clone()));
    let reconciled = state
        .reconcile_default_decoys_with_options(false)
        .expect("reconcile_default_decoys_with_options(false) failed");

    let file_decoys: Vec<&DecoyEntry> = reconciled
        .iter()
        .filter(|d| d.kind == DecoyKind::File)
        .collect();
    assert!(
        file_decoys.len() >= 22,
        "expected >= 22 file decoys, got {}",
        file_decoys.len()
    );

    let required_categories = [
        DecoyCategory::Browser,
        DecoyCategory::CryptoWallet,
        DecoyCategory::DevSecrets,
        DecoyCategory::RemoteAccess,
        DecoyCategory::PasswordManager,
        DecoyCategory::CanaryDocs,
    ];
    let present_cats: HashSet<DecoyCategory> = file_decoys.iter().map(|d| d.category).collect();
    for cat in required_categories {
        assert!(
            present_cats.contains(&cat),
            "missing decoy category {cat:?}"
        );
    }

    for d in &file_decoys {
        if d.enabled {
            assert!(
                Path::new(&d.path).exists(),
                "enabled file decoy missing on disk: {}",
                d.path
            );
        } else {
            assert!(
                !Path::new(&d.path).exists(),
                "disabled file decoy should not be created on disk: {}",
                d.path
            );
        }
    }

    // Existing disabled flag must be preserved across reconciliation.
    let disabled_entry = reconciled
        .iter()
        .find(|d| d.path.eq_ignore_ascii_case(&disabled_path.to_string_lossy()))
        .expect("disabled legacy decoy must remain");
    assert!(!disabled_entry.enabled);
    assert_eq!(disabled_entry.id, "legacy-disabled-1");

    // Legacy entry without `enabled` defaults to enabled=true.
    let enabled_legacy = reconciled
        .iter()
        .find(|d| {
            d.path
                .eq_ignore_ascii_case(&legacy_enabled_path.to_string_lossy())
        })
        .expect("legacy enabled decoy must remain");
    assert!(enabled_legacy.enabled);

    // Synced active paths must exclude disabled decoys.
    {
        let active_paths = state.decoy_paths_lower.read().unwrap();
        let disabled_lower = disabled_path.to_string_lossy().to_ascii_lowercase();
        let enabled_lower = legacy_enabled_path.to_string_lossy().to_ascii_lowercase();
        assert!(!active_paths.contains(&disabled_lower));
        assert!(active_paths.contains(&enabled_lower));
    }

    // Test-prefixed Credential Manager, Registry, and Named Pipe traps: create, verify, cleanup.
    let id = Uuid::new_v4().to_string();
    let test_cred = format!("HoneyShield_Test_Cred_{id}");
    let test_reg = format!("HKCU\\Software\\HoneyShield\\Traps\\Test_{id}");
    let test_pipe = format!("\\\\.\\pipe\\HoneyShield_Test_{id}");

    create_windows_credential_trap(&test_cred, "hs_test_user", "hs_test_secret")
        .expect("create test credential trap");
    assert!(verify_credential_trap_exists(&test_cred));

    ensure_registry_trap(&test_reg, &[("TestToken", "NON_PROD_TEST_VALUE")])
        .expect("create test registry trap");
    assert!(verify_registry_trap_exists(&test_reg));

    let pipe_shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    start_named_pipe_listener(
        test_pipe.clone(),
        Arc::clone(&pipe_shutdown),
        Arc::new(|_, _| {}),
    )
    .expect("start test named pipe");
    assert!(verify_named_pipe_trap_exists(&test_pipe));

    // Register test traps in AppState and test verify_decoys_integrity + cleanup_test_decoys.
    {
        let mut decoys = state.decoys.lock().unwrap();
        decoys.push(DecoyEntry::new_system(
            "HoneyShield_Test_Cred",
            DecoyCategory::CredentialManager,
            DecoyKind::CredentialManager,
            test_cred.clone(),
            "Test cred",
        ));
        decoys.push(DecoyEntry::new_system(
            "HoneyShield_Test_Reg",
            DecoyCategory::SystemTrap,
            DecoyKind::RegistryTrap,
            test_reg.clone(),
            "Test reg",
        ));
        decoys.push(DecoyEntry::new_system(
            "HoneyShield_Test_Pipe",
            DecoyCategory::SystemTrap,
            DecoyKind::NamedPipe,
            test_pipe.clone(),
            "Test pipe",
        ));
    }

    // Verify missing -> restore -> active cycle on a file decoy.
    let canary_zip = data_dir
        .join("Decoys")
        .join("Canary_Documents")
        .join("Tax_Audit_Archive_2026.zip");
    fs::remove_file(&canary_zip).unwrap();
    let after_missing = verify_decoys_integrity(&state).unwrap();
    let missing_entry = after_missing
        .iter()
        .find(|d| d.path.eq_ignore_ascii_case(&canary_zip.to_string_lossy()))
        .unwrap();
    assert_eq!(missing_entry.status, DecoyStatus::Missing);

    restore_file_decoy(&data_dir, &canary_zip).unwrap();
    let after_restore = verify_decoys_integrity(&state).unwrap();
    let restored_entry = after_restore
        .iter()
        .find(|d| d.path.eq_ignore_ascii_case(&canary_zip.to_string_lossy()))
        .unwrap();
    assert_eq!(restored_entry.status, DecoyStatus::Active);

    // Clean up test traps cleanly.
    pipe_shutdown.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(260));
    let removed = cleanup_test_decoys(&state, "HoneyShield_Test_").expect("cleanup test decoys");
    assert_eq!(removed, 3);
    assert!(!verify_credential_trap_exists(&test_cred));
    assert!(!verify_registry_trap_exists(&test_reg));

    // Verify fs_decoy_watcher self-write suppression.
    let suppress_target = legacy_enabled_path.clone();
    state.suppress_decoy_path(&suppress_target.to_string_lossy(), 1500);
    assert!(state.is_decoy_path_suppressed(&suppress_target.to_string_lossy()));

    let hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_cb = Arc::clone(&hits);
    start_fs_decoy_watcher(
        Arc::clone(&state),
        Arc::new(move |p| {
            if let Ok(mut g) = hits_cb.lock() {
                g.push(p);
            }
        }),
    );
    std::thread::sleep(Duration::from_millis(150));

    // Suppressed write must NOT fire fs_decoy_watcher callback.
    state.suppress_decoy_path(&suppress_target.to_string_lossy(), 1500);
    fs::write(&suppress_target, "SELF_WRITE_SUPPRESSED\n").unwrap();
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        hits.lock().unwrap().is_empty(),
        "suppressed self-write must not trigger fs_decoy_watcher"
    );

    // Unsuppressed write MUST trigger fs_decoy_watcher callback.
    if let Ok(mut map) = state.suppressed_decoy_ops.lock() {
        map.clear();
    }
    fs::write(&suppress_target, "EXTERNAL_WRITE_TEST\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while hits.lock().unwrap().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        !hits.lock().unwrap().is_empty(),
        "unsuppressed write should be detected by fs_decoy_watcher"
    );

    state.shutdown();
    std::thread::sleep(Duration::from_millis(260));
    delete_windows_credential_trap(&test_cred);
    delete_registry_trap(&test_reg);

    // Custom decoy validation: empty path, directory path, and duplicate path must be rejected
    assert!(state.add_custom_decoy("   ".to_string(), None).is_err());
    assert!(state
        .add_custom_decoy(data_dir.to_string_lossy().to_string(), None)
        .is_err());
    let custom_file = data_dir.join("custom_unique_trap.txt");
    let added = state
        .add_custom_decoy(custom_file.to_string_lossy().to_string(), None)
        .expect("unique custom decoy should succeed");
    assert!(Path::new(&added.path).exists());
    assert!(state
        .add_custom_decoy(custom_file.to_string_lossy().to_string(), None)
        .is_err());

    // Cyrillic/Unicode mixed-case suppression matching
    state.suppress_decoy_path("C:\\ТестПапка\\Ловушка.txt", 2000);
    assert!(state.is_decoy_path_suppressed("c:\\тестпапка\\ловушка.txt"));

    // disabled_decoy_categories prevents creating disabled category decoy files on disk
    let cat_guard = TempDirGuard::new("hs_r1_disabled_cat");
    let cat_state = AppState::new_with_data_dir(cat_guard.path().to_path_buf());
    cat_state
        .update_settings(ProtectionSettingsPatch {
            disabled_decoy_categories: Some(vec!["CanaryDocs".to_string()]),
            ..Default::default()
        })
        .unwrap();
    let cat_decoys = cat_state
        .reconcile_default_decoys_with_options(false)
        .expect("reconcile with disabled category");
    let canary_entries: Vec<&DecoyEntry> = cat_decoys
        .iter()
        .filter(|d| d.category == DecoyCategory::CanaryDocs)
        .collect();
    assert!(!canary_entries.is_empty());
    for entry in canary_entries {
        assert!(!entry.enabled);
        assert!(
            !Path::new(&entry.path).exists(),
            "disabled category decoy should not be created on disk: {}",
            entry.path
        );
    }
}

#[test]
fn test_r2_real_named_pipe_decoy_auto_response() {
    let guard = TempDirGuard::new("hs_r2_int");
    let data_dir = guard.path().to_path_buf();
    let state = Arc::new(AppState::new_with_data_dir(data_dir.clone()));

    let uuid = Uuid::new_v4();
    let pipe_name = format!("\\\\.\\pipe\\HoneyShield_Test_R2_{uuid}");
    let reg_trap_key = format!("HKCU\\Software\\HoneyShield\\Traps\\Test_R2_{uuid}");

    // Seed a file decoy + test NamedPipe decoy + test RegistryTrap decoy in isolated state.
    let file_decoy_path = data_dir.join("Decoys").join("R2_Canary.txt");
    fs::create_dir_all(file_decoy_path.parent().unwrap()).unwrap();
    fs::write(&file_decoy_path, "R2_CANARY_CONTENT").unwrap();
    {
        let mut decoys = state.decoys.lock().unwrap();
        decoys.push(DecoyEntry::new_file(
            "HoneyShield_Test_R2_File",
            DecoyCategory::CanaryDocs,
            file_decoy_path.to_string_lossy().to_string(),
            "R2 file canary",
        ));
        decoys.push(DecoyEntry::new_system(
            "HoneyShield_Test_R2_Pipe",
            DecoyCategory::SystemTrap,
            DecoyKind::NamedPipe,
            pipe_name.clone(),
            "R2 integration pipe trap",
        ));
        decoys.push(DecoyEntry::new_system(
            "HoneyShield_Test_R2_Reg",
            DecoyCategory::SystemTrap,
            DecoyKind::RegistryTrap,
            reg_trap_key.clone(),
            "R2 integration registry trap",
        ));
    }
    state.sync_decoy_paths();

    // Copy current test executable to %TEMP%\hs_probe_<uuid>.exe (unsigned binary in %TEMP%).
    let probe_exe = std::env::temp_dir().join(format!("hs_probe_{uuid}.exe"));
    let current_exe = std::env::current_exe().expect("current_exe");
    fs::copy(&current_exe, &probe_exe).expect("copy current_exe to %TEMP%");

    let alert_slot: Arc<Mutex<Option<ThreatAlertEvent>>> = Arc::new(Mutex::new(None));
    let alert_cb = Arc::clone(&alert_slot);
    let state_cb = Arc::clone(&state);

    start_named_pipe_listener(
        pipe_name.clone(),
        Arc::clone(&state.system_trap_shutdown),
        Arc::new(move |pid, target| {
            let alert = execute_decoy_auto_response(
                None,
                &state_cb,
                Some(pid),
                target,
                TrapSource::NamedPipe,
            );
            if let Some(a) = alert {
                if let Ok(mut g) = alert_cb.lock() {
                    *g = Some(a);
                }
            }
        }),
    )
    .expect("start_named_pipe_listener");

    let mut child = Command::new(&probe_exe)
        .args(["--exact", "helper_pipe_probe_entrypoint", "--nocapture"])
        .env("HS_PIPE_PROBE_TARGET", &pipe_name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn probe binary");
    let probe_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut captured_alert: Option<ThreatAlertEvent> = None;
    while Instant::now() < deadline {
        if let Some(a) = alert_slot.lock().unwrap().take() {
            captured_alert = Some(a);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();

    let alert = captured_alert.expect("auto_response must fire for probe NamedPipe connection");
    assert_eq!(alert.quarantine_item.pid, probe_pid);
    assert!(
        !alert.quarantine_item.quarantine_path.is_empty(),
        "unsigned %TEMP% probe must be quarantined into .hsquar"
    );
    assert!(
        alert.quarantine_item.quarantine_path.ends_with(".hsquar"),
        "expected .hsquar extension, got {}",
        alert.quarantine_item.quarantine_path
    );
    assert!(
        Path::new(&alert.quarantine_item.quarantine_path).exists(),
        ".hsquar artifact must exist on disk"
    );
    assert!(
        !probe_exe.exists(),
        "original %TEMP% probe binary must be removed after quarantine"
    );

    let stats_after_pipe = state.get_statistics();
    assert!(stats_after_pipe.decoy_triggers_total >= 1);
    assert!(stats_after_pipe.processes_blocked_total >= 1);
    assert!(stats_after_pipe.quarantined_total >= 1);

    let pipe_events = state
        .list_events(Some(EventFilter {
            severity: Some(EventSeverity::Critical),
            category: Some(EventCategory::DecoyTrigger),
            ..Default::default()
        }))
        .unwrap();
    assert!(
        pipe_events
            .iter()
            .any(|e| e.pid == Some(probe_pid) && e.target_path.as_deref() == Some(&pipe_name)),
        "SQLite must record Critical/DecoyTrigger event for probe PID"
    );

    // Verify pid = None tamper path (RegistryTrap + FileWatcher) alerts, logs, updates stats, and auto-redeploys.
    ensure_registry_trap(&reg_trap_key, &[("TrapKey", "TEST")]).unwrap();
    delete_registry_trap(&reg_trap_key);
    assert!(!verify_registry_trap_exists(&reg_trap_key));

    let reg_alert = execute_decoy_auto_response(
        None,
        &state,
        None,
        reg_trap_key.clone(),
        TrapSource::RegistryTrap,
    )
    .expect("pid=None RegistryTrap must produce alert");
    assert_eq!(reg_alert.quarantine_item.pid, 0);
    assert!(
        verify_registry_trap_exists(&reg_trap_key),
        "tampered registry trap must be auto-redeployed"
    );
    delete_registry_trap(&reg_trap_key);

    fs::remove_file(&file_decoy_path).unwrap();
    let file_alert = execute_decoy_auto_response(
        None,
        &state,
        None,
        file_decoy_path.to_string_lossy().to_string(),
        TrapSource::FileWatcher,
    )
    .expect("pid=None FileWatcher must produce alert");
    assert_eq!(file_alert.quarantine_item.pid, 0);
    assert!(
        file_decoy_path.exists(),
        "tampered file decoy must be auto-redeployed"
    );

    let stats_after_none = state.get_statistics();
    assert_eq!(
        stats_after_none.decoy_triggers_total,
        stats_after_pipe.decoy_triggers_total + 2
    );

    // Verify LOLBin safety: C:\Windows\System32\cmd.exe is terminated on decoy trigger,
    // NEVER deleted/quarantined (is_protected_os_binary_path == true).
    let cmd_path = r"C:\Windows\System32\cmd.exe";
    assert!(is_protected_os_binary_path(&cmd_path.to_ascii_lowercase()));
    assert!(Path::new(cmd_path).exists());

    let mut cmd_child = Command::new(cmd_path)
        .args(["/c", "set /p hs_wait="])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn System32 cmd.exe");
    let cmd_pid = cmd_child.id();

    let quar_before_lolbin = state.get_statistics().quarantined_total;
    let lolbin_alert = execute_decoy_auto_response(
        None,
        &state,
        Some(cmd_pid),
        file_decoy_path.to_string_lossy().to_string(),
        TrapSource::NamedPipe,
    )
    .expect("LOLBin must NOT be skipped by trust_signed on decoy trigger");
    let _ = cmd_child.wait();

    assert_eq!(lolbin_alert.quarantine_item.pid, cmd_pid);
    assert!(
        lolbin_alert.quarantine_item.quarantine_path.is_empty(),
        "protected System32 binary must not be quarantined"
    );
    assert!(
        Path::new(cmd_path).exists(),
        "C:\\Windows\\System32\\cmd.exe must remain intact"
    );
    assert_eq!(state.get_statistics().quarantined_total, quar_before_lolbin);

    state.shutdown();
    std::thread::sleep(Duration::from_millis(260));
    let _ = fs::remove_file(&probe_exe);
}

#[test]
fn test_r3_process_monitor_rules() {
    let guard = TempDirGuard::new("hs_r3_proc");
    let state = AppState::new_with_data_dir(guard.path().to_path_buf());

    // 1. Signed Windows binary in System32 -> 0
    let (score_sys, flags_sys) = evaluate_process_risk(
        "svchost.exe",
        "services.exe",
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\System32\svchost.exe -k netsvcs",
        true,
        false,
    );
    assert_eq!(score_sys, 0);
    assert!(flags_sys.is_empty());

    // 2. Masquerading (+45) outside Windows system dirs
    let (score_masq, flags_masq) = evaluate_process_risk(
        "svchost.exe",
        "explorer.exe",
        r"C:\Tools\svchost.exe",
        "svchost.exe",
        false,
        false,
    );
    assert_eq!(score_masq, 45);
    assert!(flags_masq.iter().any(|f| f.contains("Маскировка")));

    // 3. Unsigned binary in Temp (+25 + AppData\Local +15 = 40)
    let (score_temp, _) = evaluate_process_risk(
        "updater.exe",
        "explorer.exe",
        r"C:\Users\Alice\AppData\Local\Temp\updater.exe",
        "updater.exe",
        false,
        false,
    );
    assert_eq!(score_temp, 40);

    // 4. Office -> LOLBin (+30) + suspicious cmdline (+35) = 65
    let (score_office, _) = evaluate_process_risk(
        "powershell.exe",
        "WINWORD.EXE",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "powershell.exe -NoP -WindowStyle Hidden -EncodedCommand SQBFAFgA",
        true,
        false,
    );
    assert_eq!(score_office, 65);

    // 5. Live process scan runs cleanly without crashing and protects self/system PIDs
    let procs = scan_running_processes(&state).expect("scan_running_processes");
    assert!(!procs.is_empty());
    let self_pid = std::process::id();
    let self_proc = procs
        .iter()
        .find(|p| p.pid == self_pid)
        .expect("self PID must appear in process scan");
    assert!(self_proc.is_allowlisted);
    assert_eq!(self_proc.risk_score, 0);

    assert!(terminate_and_quarantine_process(&state, 4).is_err());
    assert!(terminate_and_quarantine_process(&state, self_pid).is_err());
}

#[test]
fn test_r3_startup_checker_and_parser() {
    let guard = TempDirGuard::new("hs_r3_startup");
    let state = AppState::new_with_data_dir(guard.path().to_path_buf());

    // Longest-existing-.exe-prefix unquoted path with spaces
    let nested = guard.path().join("My Vendor").join("Agent App");
    fs::create_dir_all(&nested).unwrap();
    let real_exe = nested.join("worker service.exe");
    fs::write(&real_exe, b"MZ").unwrap();
    let decoy_shorter_exe = guard.path().join("My.exe");
    fs::write(&decoy_shorter_exe, b"MZ").unwrap();

    let cmd = format!("{} --service --mode=prod", real_exe.to_string_lossy());
    let extracted = extract_exe_path_from_command(&cmd);
    assert_eq!(extracted, real_exe.to_string_lossy());

    // UTF-16LE Scheduled Task XML parsing
    let xml_str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task><Settings><Enabled>true</Enabled></Settings>
<Actions><Exec><Command>C:\Users\Public\loader.exe</Command><Arguments>-enc AAAA</Arguments></Exec></Actions></Task>"#;
    let mut utf16le = vec![0xFFu8, 0xFEu8];
    for u in xml_str.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    let (parsed_cmd, parsed_args, parsed_enabled) =
        parse_scheduled_task_xml(&utf16le).expect("UTF-16LE scheduled task XML must parse");
    assert_eq!(parsed_cmd, r"C:\Users\Public\loader.exe");
    assert_eq!(parsed_args, "-enc AAAA");
    assert!(parsed_enabled);

    // Risk scoring: suspicious startup entry vs safe system entry
    let suspicious = analyze_startup_command(
        "TestSuspiciousRun",
        StartupSource::RegistryRun,
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"C:\Users\Public\powershell.exe -WindowStyle Hidden -EncodedCommand AAAA",
        true,
    );
    assert!(suspicious.risk_score >= 70);
    assert!(!suspicious.reasons.is_empty());
    assert!(suspicious.can_disable);

    let safe = analyze_startup_command(
        "TestSafeSystem",
        StartupSource::WindowsService,
        r"SCM\EventLog",
        r#""C:\Windows\System32\svchost.exe" -k LocalServiceNetworkRestricted"#,
        true,
    );
    assert_eq!(safe.risk_score, 0);
    assert!(!safe.can_disable);

    // Live startup scan runs gracefully without UAC/access errors
    let live_entries = scan_startup_entries(&state).expect("scan_startup_entries must succeed");
    assert!(
        live_entries
            .iter()
            .any(|e| e.source == StartupSource::WindowsService),
        "expected Windows services in live startup scan"
    );
}

#[test]
fn test_r3_yara_and_pe_heuristics() {
    let guard = TempDirGuard::new("hs_r3_yara");
    let root = guard.path();

    let malware_dir = root.join("samples");
    let clean_dir = root.join("clean");
    let excl_dir = root.join("excluded");
    fs::create_dir_all(&malware_dir).unwrap();
    fs::create_dir_all(&clean_dir).unwrap();
    fs::create_dir_all(&excl_dir).unwrap();

    // 1. EICAR (verified via compiled YARA-X rules in-memory so host AV real-time protection on %TEMP% never races)
    let eicar_part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-";
    let eicar_part2 = "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let eicar_full = format!("{eicar_part1}{eicar_part2}");
    let rules = compile_rules(&[]).expect("compile builtin YARA-X rules");
    let mut eicar_scanner = yara_x::Scanner::new(&rules);
    let eicar_scan = eicar_scanner
        .scan(eicar_full.as_bytes())
        .expect("scan EICAR buffer");
    assert!(
        eicar_scan
            .matching_rules()
            .any(|r| r.identifier() == "EICAR_Test_File"),
        "YARA-X must detect EICAR_Test_File"
    );

    // 2. Stealer
    fs::write(
        malware_dir.join("stealer.ps1"),
        "Get-Content 'Login Data'; Get-Content 'Local State'; https://api.telegram.org/bot999/send",
    )
    .unwrap();

    // 3. Credential dumper
    fs::write(
        malware_dir.join("dumper.txt"),
        "OpenProcess lsass.exe and call MiniDumpWriteDump with SeDebugPrivilege",
    )
    .unwrap();

    // 4. Obfuscated .ps1
    let b64 = "Q".repeat(140);
    fs::write(
        malware_dir.join("obf.ps1"),
        format!("$d = [Convert]::FromBase64String('{b64}'); Invoke-Expression $d"),
    )
    .unwrap();

    // 5. RWX + high-entropy + suspicious API unsigned PE + double extension .pdf.exe
    let mut pe_payload = Vec::new();
    pe_payload.extend_from_slice(b"VirtualAllocEx WriteProcessMemory ");
    let mut x: u32 = 0xCAFEBABE;
    for _ in 0..4096 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        pe_payload.push((x & 0xff) as u8);
    }
    let rwx_pe = build_synthetic_pe(b"UPX0\0\0\0\0", 0xE000_0020, &pe_payload);
    let dbl_ext_path = malware_dir.join("invoice.pdf.exe");
    fs::write(&dbl_ext_path, &rwx_pe).unwrap();

    // 6. Clean high-entropy Inno Setup binary (0 false positives)
    let mut inno = vec![b'M', b'Z', 0x90, 0x00];
    inno.extend_from_slice(b"Inno Setup Setup Data");
    let mut y: u32 = 0x13572468;
    for _ in 0..4096 {
        y ^= y << 13;
        y ^= y >> 17;
        y ^= y << 5;
        inno.push((y & 0xff) as u8);
    }
    fs::write(clean_dir.join("LegitInstaller.exe"), &inno).unwrap();

    // 7. Excluded folder with stealer sample must be skipped when scan_exclusions includes it
    fs::write(
        excl_dir.join("ignored_stealer.ps1"),
        "Get-Content 'Login Data'; Get-Content 'Local State'; https://api.telegram.org/bot999/send",
    )
    .unwrap();

    let scan_mal = scan_paths_with_exclusions(
        vec![malware_dir.clone(), excl_dir.clone()],
        &[],
        &[excl_dir.to_string_lossy().to_string()],
    )
    .expect("scan_paths_with_exclusions");

    assert_eq!(
        scan_mal.threats_found, 4,
        "expected all 4 on-disk malware samples detected and excluded sample skipped, got {:?}",
        scan_mal.findings
    );

    let all_rules: HashSet<String> = scan_mal
        .findings
        .iter()
        .flat_map(|f| f.rules.iter().cloned())
        .collect();
    assert!(all_rules.contains("Stealer_Generic_Browser_And_Wallet_Harvester"));
    assert!(all_rules.contains("Credential_Dumper_LSASS_Access"));
    assert!(all_rules.contains("Heuristic_PE_RWX_Section"));
    assert!(all_rules.contains("Heuristic_Double_Extension_Masquerade"));
    assert!(all_rules.contains("Heuristic_Obfuscated_Script_Dropper"));

    let scan_clean = scan_paths(vec![clean_dir.clone()], &[]).expect("scan clean dir");
    assert_eq!(
        scan_clean.threats_found, 0,
        "high-entropy Inno Setup binary must produce 0 false positives"
    );

    // Signed binary exempt from heuristic-only flags
    assert!(analyze_heuristics(&dbl_ext_path, &rwx_pe, true).is_empty());
}

#[test]
fn test_r4_sqlite_events_stats_and_settings_persistence() {
    let guard = TempDirGuard::new("hs_r4_int");
    let data_dir = guard.path().to_path_buf();

    let disabled_decoy_id;
    {
        let state = AppState::new_with_data_dir(data_dir.clone());
        let decoys = state.reconcile_default_decoys_with_options(false).unwrap();
        disabled_decoy_id = decoys
            .iter()
            .find(|d| d.kind == DecoyKind::File)
            .unwrap()
            .id
            .clone();

        // Insert events across categories and severities
        let mut e1 = EventLogEntry::new(
            EventSeverity::Critical,
            EventCategory::DecoyTrigger,
            "Decoy Hit Alpha",
            "Process evil_stealer.exe touched Login Data",
        );
        e1.process_name = Some("evil_stealer.exe".to_string());
        e1.pid = Some(1337);
        state.record_event(e1);

        let e2 = EventLogEntry::new(
            EventSeverity::High,
            EventCategory::ProcessMonitor,
            "Suspicious Parent",
            "winword.exe spawned powershell.exe",
        );
        state.record_event(e2);

        let e3 = EventLogEntry::new(
            EventSeverity::Info,
            EventCategory::FileUnlocker,
            "Unlocked",
            "Released report.xlsx",
        );
        state.record_event(e3);

        // Filter by severity / category / search
        let crit_decoy = state
            .list_events(Some(EventFilter {
                severity: Some(EventSeverity::Critical),
                category: Some(EventCategory::DecoyTrigger),
                search: Some("evil_stealer".to_string()),
                limit: Some(50),
            }))
            .unwrap();
        assert_eq!(crit_decoy.len(), 1);
        assert_eq!(crit_decoy[0].pid, Some(1337));

        let proc_only = state
            .list_events(Some(EventFilter {
                category: Some(EventCategory::ProcessMonitor),
                ..Default::default()
            }))
            .unwrap();
        assert_eq!(proc_only.len(), 1);

        // Export to JSON and CSV
        let json_path = state.export_events(Some("json".to_string())).unwrap();
        let csv_path = state.export_events(Some("csv".to_string())).unwrap();
        assert!(Path::new(&json_path).exists());
        assert!(Path::new(&csv_path).exists());
        let json_body = fs::read_to_string(&json_path).unwrap();
        let csv_body = fs::read_to_string(&csv_path).unwrap();
        assert!(json_body.contains("evil_stealer.exe"));
        assert!(csv_body.contains("Decoy Hit Alpha"));
        assert!(csv_body.contains("Suspicious Parent"));

        // Clear events
        state.clear_events().unwrap();
        assert!(state.list_events(None).unwrap().is_empty());

        // Persist stats, settings, category disable, and individual decoy disable
        state.storage.increment_stat("decoy_triggers_total", 4).unwrap();
        state.storage.increment_stat("files_unlocked_total", 2).unwrap();
        state
            .storage
            .set_stat_meta("last_scan_at", "2026-12-21T12:00:00Z")
            .unwrap();

        state
            .update_settings(ProtectionSettingsPatch {
                process_risk_threshold: Some(72),
                scan_exclusions: Some(vec![r"C:\TrustedDev\".to_string()]),
                auto_update: Some(false),
                ..Default::default()
            })
            .unwrap();
        state
            .set_decoy_category_enabled(DecoyCategory::CanaryDocs, false)
            .unwrap();
        state.set_decoy_enabled(&disabled_decoy_id, false).unwrap();
    }

    // Reload AppState from the same isolated data_dir
    let reloaded = AppState::new_with_data_dir(data_dir);
    let stats = reloaded.get_statistics();
    assert_eq!(stats.decoy_triggers_total, 4);
    assert_eq!(stats.files_unlocked_total, 2);
    assert_eq!(
        stats.last_scan_at.as_deref(),
        Some("2026-12-21T12:00:00Z")
    );

    let settings = reloaded.get_settings();
    assert_eq!(settings.process_risk_threshold, 72);
    assert_eq!(settings.scan_exclusions, vec![r"C:\TrustedDev\".to_string()]);
    assert!(!settings.auto_update);
    assert!(settings
        .disabled_decoy_categories
        .iter()
        .any(|c| c.eq_ignore_ascii_case("CanaryDocs")));

    let reloaded_decoys = reloaded.decoys.lock().unwrap();
    let disabled_decoy = reloaded_decoys
        .iter()
        .find(|d| d.id == disabled_decoy_id)
        .unwrap();
    assert!(!disabled_decoy.enabled);
    assert!(reloaded_decoys
        .iter()
        .filter(|d| d.category == DecoyCategory::CanaryDocs)
        .all(|d| !d.enabled));
}

#[test]
fn test_r5_locked_file_inspect_unlock_selected_and_all() {
    let guard = TempDirGuard::new("hs_r5_int");
    let state = AppState::new_with_data_dir(guard.path().to_path_buf());

    let locked_file = guard.path().join("shared_locked_target.dat");
    fs::write(&locked_file, b"locked file payload").unwrap();
    let locked_path_str = locked_file.to_string_lossy().to_string();

    let current_exe = std::env::current_exe().expect("current_exe");
    let mut child1 = Command::new(&current_exe)
        .args(["--exact", "helper_file_locker_entrypoint", "--nocapture"])
        .env("HS_LOCK_TARGET_FILE", &locked_path_str)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn locker child1");
    let mut child2 = Command::new(&current_exe)
        .args(["--exact", "helper_file_locker_entrypoint", "--nocapture"])
        .env("HS_LOCK_TARGET_FILE", &locked_path_str)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn locker child2");

    let pid1 = child1.id();
    let pid2 = child2.id();

    let mut both_found = false;
    let mut initial_report = None;
    for _ in 0..40 {
        let rep = inspect_file_locks(locked_path_str.clone()).expect("inspect_file_locks");
        let has1 = rep.processes.iter().any(|p| p.pid == pid1);
        let has2 = rep.processes.iter().any(|p| p.pid == pid2);
        let locked = !rep.file_accessible;
        initial_report = Some(rep);
        if has1 && has2 && locked {
            both_found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    if !both_found {
        let _ = child1.kill();
        let _ = child2.kill();
        let _ = child1.wait();
        let _ = child2.wait();
        panic!(
            "Expected both locker PIDs ({pid1}, {pid2}) in inspect_file_locks report: {initial_report:?}"
        );
    }

    let rep = initial_report.unwrap();
    assert!(!rep.file_accessible);

    // Unlock ONLY pid1; pid2 must remain in remaining_locks (per-PID check, not global file_accessible)
    let res1 = unlock_file_processes(Some(&state), locked_path_str.clone(), vec![pid1])
        .expect("unlock pid1");
    assert_eq!(res1.results.len(), 1);
    assert!(matches!(
        res1.results[0].status,
        ProcessUnlockOutcome::ReleasedByHandleClose | ProcessUnlockOutcome::ReleasedByTermination
    ));
    assert!(!res1.file_accessible);
    assert!(!res1.remaining_locks.iter().any(|p| p.pid == pid1));
    assert!(res1.remaining_locks.iter().any(|p| p.pid == pid2));

    // Unlock all remaining locks -> file becomes exclusively accessible & deletable
    let res_all =
        unlock_file_all(Some(&state), locked_path_str.clone()).expect("unlock_file_all");
    assert!(res_all.file_accessible);
    assert!(res_all.remaining_locks.is_empty());

    let _ = child1.kill();
    let _ = child2.kill();
    let _ = child1.wait();
    let _ = child2.wait();

    // Verify exclusive write/delete succeeds
    {
        let _excl = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_file)
            .expect("exclusive open must succeed after unlock_file_all");
    }
    fs::remove_file(&locked_file).expect("delete unlocked file");

    let stats = state.get_statistics();
    assert!(stats.files_unlocked_total >= 2);
    let unlock_events = state
        .list_events(Some(EventFilter {
            category: Some(EventCategory::FileUnlocker),
            ..Default::default()
        }))
        .unwrap();
    assert!(unlock_events.len() >= 2);

    // Read-only unlocked file reports file_accessible == true
    let ro_file = guard.path().join("readonly_unlocked.txt");
    fs::write(&ro_file, b"readonly").unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    let ro_report = inspect_file_locks(ro_file.to_string_lossy().to_string()).unwrap();
    assert!(ro_report.file_accessible);
    assert!(ro_report.processes.is_empty());

    let mut perms_rw = fs::metadata(&ro_file).unwrap().permissions();
    perms_rw.set_readonly(false);
    let _ = fs::set_permissions(&ro_file, perms_rw);

    // Critical OS / self / explorer.exe PIDs return SkippedCritical and are never killed
    let mut protected_pids = vec![4, std::process::id()];
    if let Ok(procs) = scan_running_processes(&state) {
        if let Some(exp) = procs
            .iter()
            .find(|p| p.process_name.eq_ignore_ascii_case("explorer.exe"))
        {
            protected_pids.push(exp.pid);
        }
    }
    let crit_res = unlock_file_processes(
        Some(&state),
        ro_file.to_string_lossy().to_string(),
        protected_pids.clone(),
    )
    .expect("critical pids should return SkippedCritical results");
    assert_eq!(crit_res.results.len(), protected_pids.len());
    assert!(crit_res
        .results
        .iter()
        .all(|r| r.status == ProcessUnlockOutcome::SkippedCritical));
}

#[test]
fn test_r2_exited_pid_and_disabled_simulation() {
    let guard = TempDirGuard::new("hs_r2_reg");
    let data_dir = guard.path().to_path_buf();
    let state = Arc::new(AppState::new_with_data_dir(data_dir.clone()));
    let decoys = state
        .reconcile_default_decoys_with_options(false)
        .expect("reconcile file decoys");

    let active_decoy = decoys
        .iter()
        .find(|d| d.kind == DecoyKind::File && d.enabled)
        .expect("active file decoy");

    // 1. Exited / nonexistent PID still records Critical/DecoyTrigger event and increments decoy_triggers_total
    let exited_pid: u32 = 999_999;
    let alert = execute_decoy_auto_response(
        None,
        &state,
        Some(exited_pid),
        active_decoy.path.clone(),
        TrapSource::NamedPipe,
    );
    assert!(alert.is_none());

    let stats = state.get_statistics();
    assert_eq!(stats.decoy_triggers_total, 1);

    let events = state
        .list_events(Some(EventFilter {
            severity: Some(EventSeverity::Critical),
            category: Some(EventCategory::DecoyTrigger),
            ..Default::default()
        }))
        .unwrap();
    assert!(
        events.iter().any(|e| e.pid == Some(exited_pid)),
        "expected Critical/DecoyTrigger event for exited PID"
    );

    // 2. simulate_decoy_trigger rejects disabled decoy
    state
        .set_decoy_enabled(&active_decoy.id, false)
        .expect("disable decoy");
    let sim_res = simulate_decoy_trigger(None, &state, Some(active_decoy.id.clone()));
    assert!(
        sim_res.is_err(),
        "simulate_decoy_trigger must reject disabled decoy"
    );
}

#[test]
fn test_r4_like_wildcard_escape_and_csv_formula_guard() {
    let guard = TempDirGuard::new("hs_r4_reg");
    let state = AppState::new_with_data_dir(guard.path().to_path_buf());

    state.record_event(EventLogEntry::new(
        EventSeverity::Info,
        EventCategory::System,
        "Plain Event",
        "Completely normal message without wildcards",
    ));
    state.record_event(EventLogEntry::new(
        EventSeverity::Warning,
        EventCategory::Scanner,
        "Literal 100% Match",
        "Scan hit 100% confidence",
    ));
    state.record_event(EventLogEntry::new(
        EventSeverity::High,
        EventCategory::ProcessMonitor,
        "Literal under_score Match",
        "Process named test_proc.exe",
    ));
    state.record_event(EventLogEntry::new(
        EventSeverity::Critical,
        EventCategory::DecoyTrigger,
        "=1+1",
        "+cmd",
    ));

    let mut formula_ev = EventLogEntry::new(
        EventSeverity::Warning,
        EventCategory::StartupCheck,
        "-1",
        "@sum",
    );
    formula_ev.action_taken = Some("=HYPERLINK(\"http://bad\")".to_string());
    state.record_event(formula_ev);

    // LIKE wildcard search for "%" and "_" must match ONLY literal occurrences
    let pct_hits = state
        .list_events(Some(EventFilter {
            search: Some("%".to_string()),
            ..Default::default()
        }))
        .unwrap();
    assert_eq!(pct_hits.len(), 1);
    assert_eq!(pct_hits[0].title, "Literal 100% Match");

    let underscore_hits = state
        .list_events(Some(EventFilter {
            search: Some("_".to_string()),
            ..Default::default()
        }))
        .unwrap();
    assert_eq!(underscore_hits.len(), 1);
    assert_eq!(underscore_hits[0].title, "Literal under_score Match");

    // CSV formula injection guard: =, +, -, @ prefixed with '
    let csv_path = state.export_events(Some("csv".to_string())).unwrap();
    let csv = fs::read_to_string(&csv_path).unwrap();
    assert!(csv.contains("\"'=1+1\""));
    assert!(csv.contains("\"'+cmd\""));
    assert!(csv.contains("\"'-1\""));
    assert!(csv.contains("\"'@sum\""));
    assert!(csv.contains("\"'=HYPERLINK("));
}

#[test]
fn test_r5_rejects_directory_and_cyrillic_locked_file() {
    let guard = TempDirGuard::new("hs_r5_reg");
    let state = AppState::new_with_data_dir(guard.path().to_path_buf());

    // 1. Directory path must be rejected by inspect_file_locks
    let dir_err = inspect_file_locks(guard.path().to_string_lossy().to_string());
    assert!(
        dir_err.is_err(),
        "inspect_file_locks must return Err for an existing directory"
    );

    // 2. Cyrillic filename locking + inspect_file_locks + unlock_file_all
    let cyr_file = guard.path().join("тест_файл_блокировки.txt");
    fs::write(&cyr_file, b"cyrillic locked content").unwrap();
    let cyr_str = cyr_file.to_string_lossy().to_string();

    let current_exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(&current_exe)
        .args(["--exact", "helper_file_locker_entrypoint", "--nocapture"])
        .env("HS_LOCK_TARGET_FILE", &cyr_str)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn locker for cyrillic file");
    let pid = child.id();

    let mut detected = false;
    for _ in 0..40 {
        let rep = inspect_file_locks(cyr_str.clone()).expect("inspect cyrillic file");
        if !rep.file_accessible && rep.processes.iter().any(|p| p.pid == pid) {
            detected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    if !detected {
        let _ = child.kill();
        let _ = child.wait();
        panic!("Cyrillic locked file was not detected as locked by child PID {pid}");
    }

    let unlock_res = unlock_file_all(Some(&state), cyr_str.clone()).expect("unlock cyrillic file");
    let _ = child.kill();
    let _ = child.wait();

    assert!(unlock_res.file_accessible);
    assert!(unlock_res.remaining_locks.is_empty());
    fs::remove_file(&cyr_file).expect("delete unlocked cyrillic file");
}
