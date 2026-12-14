use crate::models::{DecoyCategory, DecoyEntry, DecoyStatus};
use chrono::Utc;
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Security::Credentials::{
    CredDeleteW, CredWriteW, CREDENTIALW, CRED_FLAGS, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};

pub fn decoy_root_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("Decoys")
}

pub fn create_default_decoys(data_dir: &Path) -> Result<Vec<DecoyEntry>, String> {
    let root = decoy_root_dir(data_dir);
    fs::create_dir_all(&root).map_err(|e| format!("Ошибка создания папки приманок: {e}"))?;

    let mut entries = Vec::new();
    let now = Utc::now().to_rfc3339();

    // 1. Browser Profile (SQLite Login Data)
    let browser_dir = root.join("Chrome_Default_Backup");
    fs::create_dir_all(&browser_dir).map_err(|e| e.to_string())?;
    let login_data_path = browser_dir.join("Login Data");
    create_fake_browser_sqlite(&login_data_path)?;
    entries.push(DecoyEntry {
        id: Uuid::new_v4().to_string(),
        name: "Chrome Login Data (Приманка)".to_string(),
        category: DecoyCategory::Browser,
        path: login_data_path.to_string_lossy().to_string(),
        is_credential: false,
        status: DecoyStatus::Active,
        created_at: now.clone(),
        trigger_count: 0,
    });

    // 2. Crypto Wallets
    let wallet_dir = root.join("Crypto_Wallets");
    fs::create_dir_all(&wallet_dir).map_err(|e| e.to_string())?;
    let seed_path = wallet_dir.join("Exodus_Seed_Phrases_2026.txt");
    fs::write(
        &seed_path,
        "# HoneyShield Decoy Trap\nexodus_wallet_1: abandon ability able about above absent absorb abstract absurd abuse access accident\nmetamask_vault_key: 0x00000000000000000000000000000000DEADBEEF\n",
    )
    .map_err(|e| e.to_string())?;
    entries.push(DecoyEntry {
        id: Uuid::new_v4().to_string(),
        name: "Exodus Seed Phrases (Приманка)".to_string(),
        category: DecoyCategory::CryptoWallet,
        path: seed_path.to_string_lossy().to_string(),
        is_credential: false,
        status: DecoyStatus::Active,
        created_at: now.clone(),
        trigger_count: 0,
    });

    let metamask_path = wallet_dir.join("MetaMask_Vault_Backup.json");
    fs::write(
        &metamask_path,
        r#"{"vault":"{\"data\":\"HONEYSHIELD_DECOY_VAULT\",\"iv\":\"0000000000000000\",\"salt\":\"honeyshield\"}"}"#,
    )
    .map_err(|e| e.to_string())?;
    entries.push(DecoyEntry {
        id: Uuid::new_v4().to_string(),
        name: "MetaMask Vault JSON (Приманка)".to_string(),
        category: DecoyCategory::CryptoWallet,
        path: metamask_path.to_string_lossy().to_string(),
        is_credential: false,
        status: DecoyStatus::Active,
        created_at: now.clone(),
        trigger_count: 0,
    });

    // 3. Developer Secrets (.env / AWS)
    let dev_dir = root.join("Dev_Credentials");
    fs::create_dir_all(&dev_dir).map_err(|e| e.to_string())?;
    let env_path = dev_dir.join(".env.production");
    fs::write(
        &env_path,
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7HONEYTRAP\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONEYKEY\nSTRIPE_SECRET_KEY=sk_live_honeyshield_trap_000000\n",
    )
    .map_err(|e| e.to_string())?;
    entries.push(DecoyEntry {
        id: Uuid::new_v4().to_string(),
        name: "Production .env Secrets (Приманка)".to_string(),
        category: DecoyCategory::DevSecrets,
        path: env_path.to_string_lossy().to_string(),
        is_credential: false,
        status: DecoyStatus::Active,
        created_at: now.clone(),
        trigger_count: 0,
    });

    // 4. Windows Credential Manager Trap (safe replacement for honeybits-win)
    let cred_target = "HoneyShield_Corp_VPN_Prod";
    let _ = create_windows_credential_trap(cred_target, "corp_admin_backup", "Tr4p_P@ss_9941!");
    entries.push(DecoyEntry {
        id: Uuid::new_v4().to_string(),
        name: "Windows Credential: Corp VPN".to_string(),
        category: DecoyCategory::CredentialManager,
        path: cred_target.to_string(),
        is_credential: true,
        status: DecoyStatus::Active,
        created_at: now,
        trigger_count: 0,
    });

    Ok(entries)
}

fn create_fake_browser_sqlite(path: &Path) -> Result<(), String> {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let conn = Connection::open(path).map_err(|e| format!("SQLite decoy error: {e}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS logins (
            origin_url TEXT NOT NULL,
            action_url TEXT,
            username_element TEXT,
            username_value TEXT,
            password_element TEXT,
            password_value BLOB,
            date_created INTEGER NOT NULL
        );
        INSERT INTO logins (origin_url, action_url, username_element, username_value, password_element, password_value, date_created)
        VALUES ('https://accounts.binance.com/login', 'https://accounts.binance.com', 'email', 'trap_trader@honeyshield.local', 'pass', X'763130484F4E455954524150', 13350000000000000);",
    )
    .map_err(|e| format!("SQLite insert error: {e}"))?;
    Ok(())
}

pub fn create_windows_credential_trap(target: &str, username: &str, secret: &str) -> Result<(), String> {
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

pub fn delete_windows_credential_trap(target: &str) {
    let target_w: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let _ = CredDeleteW(PCWSTR(target_w.as_ptr()), CRED_TYPE_GENERIC, 0);
    }
}

pub fn create_custom_decoy(path_str: &str, name: Option<String>) -> Result<DecoyEntry, String> {
    let path = PathBuf::from(path_str);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if !path.exists() {
        fs::write(
            &path,
            "# HoneyShield Custom Decoy File\nAPI_KEY=HONEYSHIELD_TRAP_KEY\n",
        )
        .map_err(|e| format!("Не удалось создать файл приманки: {e}"))?;
    }
    let file_name = name.unwrap_or_else(|| {
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "Custom Decoy".to_string())
    });
    Ok(DecoyEntry {
        id: Uuid::new_v4().to_string(),
        name: file_name,
        category: DecoyCategory::Custom,
        path: path.to_string_lossy().to_string(),
        is_credential: false,
        status: DecoyStatus::Active,
        created_at: Utc::now().to_rfc3339(),
        trigger_count: 0,
    })
}
