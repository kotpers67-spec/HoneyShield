use crate::models::{QuarantineItem, QuarantineStatus};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use windows::core::{s, w};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

const QUAR_MAGIC_V1: &[u8; 8] = b"HSQUAR01"; // legacy read-only format
const QUAR_MAGIC_V2: &[u8; 8] = b"HSQUAR02"; // current write format (nonce + SHA256-CTR + HMAC-SHA256)
const NONCE_LEN_V2: usize = 32;
const TAG_LEN_V2: usize = 32;

type NtSuspendProcessFn = unsafe extern "system" fn(HANDLE) -> i32;

pub fn quarantine_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("Quarantine")
}

pub fn inspect_process_path(pid: u32) -> Result<(String, String), String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;

        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let exe_path = if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
        {
            String::from_utf16_lossy(&buf[..size as usize])
        } else {
            let _ = CloseHandle(handle);
            return Err(format!("Не удалось получить путь к процессу PID={pid}"));
        };
        let _ = CloseHandle(handle);

        let proc_name = Path::new(&exe_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("pid_{pid}.exe"));

        Ok((exe_path, proc_name))
    }
}

pub fn suspend_and_kill_process(pid: u32) -> Result<(), String> {
    unsafe {
        let handle = OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE,
            false,
            pid,
        )
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;

        if let Ok(ntdll) = GetModuleHandleW(w!("ntdll.dll")) {
            if let Some(proc_addr) = GetProcAddress(ntdll, s!("NtSuspendProcess")) {
                let nt_suspend: NtSuspendProcessFn = std::mem::transmute(proc_addr);
                let _ = nt_suspend(handle);
            }
        }

        let kill_res = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        kill_res.map_err(|e| format!("TerminateProcess({pid}) failed: {e}"))?;
        Ok(())
    }
}

pub fn compute_sha256(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("Ошибка открытия файла: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn xor_keystream_transform_v1(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        let k = key[i % 32] ^ ((i as u8).wrapping_mul(31));
        out.push(b ^ k);
    }
    out
}

fn sha256_ctr_transform_v2(data: &[u8], id: &str, nonce: &[u8; NONCE_LEN_V2]) -> Vec<u8> {
    let mut key_hasher = Sha256::new();
    key_hasher.update(QUAR_MAGIC_V2);
    key_hasher.update(id.as_bytes());
    key_hasher.update(nonce);
    let master_key: [u8; 32] = key_hasher.finalize().into();

    let mut out = Vec::with_capacity(data.len());
    for (block_idx, chunk) in data.chunks(32).enumerate() {
        let mut block_hasher = Sha256::new();
        block_hasher.update(master_key);
        block_hasher.update((block_idx as u64).to_le_bytes());
        let keystream: [u8; 32] = block_hasher.finalize().into();
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
    }
    out
}

fn hmac_sha256_v2(id: &str, nonce: &[u8; NONCE_LEN_V2], ciphertext: &[u8]) -> [u8; TAG_LEN_V2] {
    let mut k_hasher = Sha256::new();
    k_hasher.update(b"HSQUAR02-MAC");
    k_hasher.update(id.as_bytes());
    let mac_key: [u8; 32] = k_hasher.finalize().into();

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= mac_key[i];
        opad[i] ^= mac_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(QUAR_MAGIC_V2);
    inner.update(nonce);
    inner.update(ciphertext);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_nonce_v2() -> [u8; NONCE_LEN_V2] {
    let mut h = Sha256::new();
    h.update(Uuid::new_v4().as_bytes());
    h.update(Uuid::new_v4().as_bytes());
    h.update(Utc::now().timestamp_nanos_opt().unwrap_or_default().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.finalize().into()
}

pub fn move_to_quarantine(
    data_dir: &Path,
    exe_path: &str,
    process_name: &str,
    pid: u32,
    decoy_hit: &str,
    wfp_blocked: bool,
    wfp_filter_ids: Vec<u64>,
) -> Result<QuarantineItem, String> {
    let src = PathBuf::from(exe_path);
    if !src.exists() {
        return Err(format!("Файл не найден для карантина: {exe_path}"));
    }

    let qdir = quarantine_dir(data_dir);
    fs::create_dir_all(&qdir).map_err(|e| e.to_string())?;

    let sha256 = compute_sha256(&src)?;
    let raw_bytes = fs::read(&src).map_err(|e| format!("Не удалось прочитать файл в карантин: {e}"))?;

    let id = Uuid::new_v4().to_string();
    let nonce = generate_nonce_v2();
    let encrypted = sha256_ctr_transform_v2(&raw_bytes, &id, &nonce);
    let tag = hmac_sha256_v2(&id, &nonce, &encrypted);

    let quar_path = qdir.join(format!("{id}.hsquar"));
    let mut out_file = fs::File::create(&quar_path).map_err(|e| e.to_string())?;
    out_file.write_all(QUAR_MAGIC_V2).map_err(|e| e.to_string())?;
    out_file.write_all(&nonce).map_err(|e| e.to_string())?;
    out_file.write_all(&encrypted).map_err(|e| e.to_string())?;
    out_file.write_all(&tag).map_err(|e| e.to_string())?;
    out_file.flush().map_err(|e| e.to_string())?;

    // Remove original executable after safe quarantine copy
    if let Err(e) = fs::remove_file(&src) {
        // If locked briefly after TerminateProcess, retry once
        std::thread::sleep(std::time::Duration::from_millis(120));
        if fs::remove_file(&src).is_err() {
            let _ = fs::remove_file(&quar_path);
            return Err(format!("Файл скопирован в карантин, но не удалось удалить оригинал ({e})"));
        }
    }

    Ok(QuarantineItem {
        id,
        original_path: exe_path.to_string(),
        quarantine_path: quar_path.to_string_lossy().to_string(),
        process_name: process_name.to_string(),
        pid,
        sha256,
        decoy_hit: decoy_hit.to_string(),
        wfp_blocked,
        wfp_filter_ids,
        timestamp: Utc::now().to_rfc3339(),
        status: QuarantineStatus::Quarantined,
    })
}

pub fn delete_permanently(item: &QuarantineItem) -> Result<(), String> {
    let qpath = Path::new(&item.quarantine_path);
    if qpath.exists() {
        fs::remove_file(qpath).map_err(|e| format!("Ошибка удаления из карантина: {e}"))?;
    }
    Ok(())
}

pub fn restore_from_quarantine(item: &QuarantineItem) -> Result<(), String> {
    let qpath = Path::new(&item.quarantine_path);
    if !qpath.exists() {
        return Err("Файл в карантине не найден".to_string());
    }
    let data = fs::read(qpath).map_err(|e| e.to_string())?;
    if data.len() < 8 {
        return Err("Повреждённый формат файла карантина".to_string());
    }

    let plain = if &data[..8] == QUAR_MAGIC_V2 {
        if data.len() < 8 + NONCE_LEN_V2 + TAG_LEN_V2 {
            return Err("Повреждённый файл карантина HSQUAR02".to_string());
        }
        let nonce: [u8; NONCE_LEN_V2] = data[8..8 + NONCE_LEN_V2]
            .try_into()
            .map_err(|_| "Некорректный nonce HSQUAR02".to_string())?;
        let tag_start = data.len() - TAG_LEN_V2;
        let ciphertext = &data[8 + NONCE_LEN_V2..tag_start];
        let stored_tag = &data[tag_start..];
        let expected_tag = hmac_sha256_v2(&item.id, &nonce, ciphertext);
        if !constant_time_eq(stored_tag, &expected_tag) {
            return Err("Нарушена целостность файла карантина HSQUAR02 (MAC mismatch)".to_string());
        }
        sha256_ctr_transform_v2(ciphertext, &item.id, &nonce)
    } else if &data[..8] == QUAR_MAGIC_V1 {
        // Legacy HSQUAR01: strictly read-only backward compatibility
        let key_hash: [u8; 32] = Sha256::digest(item.id.as_bytes()).into();
        xor_keystream_transform_v1(&data[8..], &key_hash)
    } else {
        return Err("Неизвестный или повреждённый формат файла карантина".to_string());
    };

    if !item.sha256.trim().is_empty() {
        let restored_sha = hex::encode(Sha256::digest(&plain));
        if !restored_sha.eq_ignore_ascii_case(item.sha256.trim()) {
            return Err(
                "Контрольная сумма SHA-256 восстановленного файла не совпадает с оригиналом"
                    .to_string(),
            );
        }
    }

    let orig = Path::new(&item.original_path);
    if let Some(parent) = orig.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(orig, &plain).map_err(|e| format!("Не удалось восстановить файл: {e}"))?;
    let _ = fs::remove_file(qpath);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quarantine_roundtrip_and_delete() {
        let tmp_dir = std::env::temp_dir().join(format!("hs_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let fake_exe = tmp_dir.join("stealer_sample.exe");
        let payload = b"MZ_TEST_STEALER_BINARY_PAYLOAD_12345";
        fs::write(&fake_exe, payload).unwrap();

        let item = move_to_quarantine(
            &tmp_dir,
            &fake_exe.to_string_lossy(),
            "stealer_sample.exe",
            9999,
            "C:\\Decoys\\seed.txt",
            true,
            vec![101, 102],
        )
        .expect("quarantine failed");

        assert!(!fake_exe.exists(), "Original file must be removed");
        assert!(Path::new(&item.quarantine_path).exists(), "Quarantine file must exist");

        let encrypted = fs::read(&item.quarantine_path).unwrap();
        assert_eq!(&encrypted[..8], QUAR_MAGIC_V2);
        assert_ne!(&encrypted[8 + NONCE_LEN_V2..encrypted.len() - TAG_LEN_V2], payload, "Payload must be encrypted");

        restore_from_quarantine(&item).expect("restore v2 failed");
        assert!(fake_exe.exists(), "Restored file must exist");
        assert_eq!(fs::read(&fake_exe).unwrap(), payload);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_quarantine_legacy_v1_read_only_restore() {
        let tmp_dir = std::env::temp_dir().join(format!("hs_test_v1_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let id = Uuid::new_v4().to_string();
        let payload = b"LEGACY_HSQUAR01_SAMPLE_PAYLOAD";
        let sha256 = hex::encode(Sha256::digest(payload));
        let key_hash: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        let enc_v1 = xor_keystream_transform_v1(payload, &key_hash);

        let qpath = tmp_dir.join(format!("{id}.hsquar"));
        let mut f = fs::File::create(&qpath).unwrap();
        f.write_all(QUAR_MAGIC_V1).unwrap();
        f.write_all(&enc_v1).unwrap();
        drop(f);

        let orig = tmp_dir.join("legacy.exe");
        let item = QuarantineItem {
            id,
            original_path: orig.to_string_lossy().to_string(),
            quarantine_path: qpath.to_string_lossy().to_string(),
            process_name: "legacy.exe".to_string(),
            pid: 1234,
            sha256,
            decoy_hit: "test".to_string(),
            wfp_blocked: false,
            wfp_filter_ids: Vec::new(),
            timestamp: Utc::now().to_rfc3339(),
            status: QuarantineStatus::Quarantined,
        };

        restore_from_quarantine(&item).expect("legacy v1 restore must work");
        assert_eq!(fs::read(&orig).unwrap(), payload);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_quarantine_v2_rejects_tampered_mac() {
        let tmp_dir = std::env::temp_dir().join(format!("hs_test_v2_tamper_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let fake_exe = tmp_dir.join("sample.exe");
        fs::write(&fake_exe, b"MZ_INTEGRITY_TEST").unwrap();

        let item = move_to_quarantine(
            &tmp_dir,
            &fake_exe.to_string_lossy(),
            "sample.exe",
            1000,
            "decoy",
            false,
            Vec::new(),
        )
        .unwrap();

        let mut bytes = fs::read(&item.quarantine_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(&item.quarantine_path, &bytes).unwrap();

        assert!(restore_from_quarantine(&item).is_err());
        assert!(!fake_exe.exists());

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
