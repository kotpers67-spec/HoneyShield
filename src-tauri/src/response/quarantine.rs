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

const QUAR_MAGIC: &[u8; 8] = b"HSQUAR01";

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

        let _ = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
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

fn xor_keystream_transform(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        let k = key[i % 32] ^ ((i as u8).wrapping_mul(31));
        out.push(b ^ k);
    }
    out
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
    let key_hash: [u8; 32] = Sha256::digest(id.as_bytes()).into();
    let encrypted = xor_keystream_transform(&raw_bytes, &key_hash);

    let quar_path = qdir.join(format!("{id}.hsquar"));
    let mut out_file = fs::File::create(&quar_path).map_err(|e| e.to_string())?;
    out_file.write_all(QUAR_MAGIC).map_err(|e| e.to_string())?;
    out_file.write_all(&encrypted).map_err(|e| e.to_string())?;
    out_file.flush().map_err(|e| e.to_string())?;

    // Remove original executable after safe quarantine copy
    if let Err(e) = fs::remove_file(&src) {
        // If locked briefly after TerminateProcess, retry once
        std::thread::sleep(std::time::Duration::from_millis(120));
        if fs::remove_file(&src).is_err() {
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
    if data.len() < 8 || &data[..8] != QUAR_MAGIC {
        return Err("Повреждённый формат файла карантина".to_string());
    }
    let key_hash: [u8; 32] = Sha256::digest(item.id.as_bytes()).into();
    let plain = xor_keystream_transform(&data[8..], &key_hash);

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
        assert_eq!(&encrypted[..8], QUAR_MAGIC);
        assert_ne!(&encrypted[8..], payload, "Payload must be obfuscated");

        restore_from_quarantine(&item).expect("restore failed");
        assert!(fake_exe.exists(), "Restored file must exist");
        assert_eq!(fs::read(&fake_exe).unwrap(), payload);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
