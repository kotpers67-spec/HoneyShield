use crate::models::{EventCategory, EventLogEntry, EventSeverity};
use crate::state::AppState;
use regex::Regex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard,
    SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

const CF_UNICODETEXT: u32 = 13;

pub type ClipperBlockedCallback = Arc<dyn Fn(String, String) + Send + Sync>;

fn crypto_regexes() -> &'static Vec<(&'static str, Regex)> {
    static REGS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    REGS.get_or_init(|| {
        vec![
            ("BTC", Regex::new(r"^(bc1[a-zA-HJ-NP-Z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$").unwrap()),
            ("ETH", Regex::new(r"^0x[a-fA-F0-9]{40}$").unwrap()),
            ("TRC20", Regex::new(r"^T[A-Za-z1-9]{33}$").unwrap()),
            ("TON", Regex::new(r"^(UQ|EQ)[A-Za-z0-9_-]{46}$").unwrap()),
        ]
    })
}

pub fn detect_crypto_address(text: &str) -> Option<&'static str> {
    let trimmed = text.trim();
    if trimmed.len() < 26 || trimmed.len() > 64 || trimmed.contains(char::is_whitespace) {
        return None;
    }
    for (chain, re) in crypto_regexes() {
        if re.is_match(trimmed) {
            return Some(*chain);
        }
    }
    None
}

fn read_clipboard_text() -> Option<String> {
    unsafe {
        if OpenClipboard(HWND::default()).is_err() {
            return None;
        }
        let result = (|| {
            let handle = GetClipboardData(CF_UNICODETEXT).ok()?;
            let hglobal = HGLOBAL(handle.0);
            let ptr = GlobalLock(hglobal) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 4096 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(hglobal);
            Some(text)
        })();
        let _ = CloseClipboard();
        result
    }
}

fn write_clipboard_text(text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let byte_len = wide.len() * 2;
    unsafe {
        if OpenClipboard(HWND::default()).is_err() {
            return false;
        }
        let ok = (|| {
            if EmptyClipboard().is_err() {
                return false;
            }
            let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
                return false;
            };
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                let _ = GlobalFree(hmem);
                return false;
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            let _ = GlobalUnlock(hmem);
            let set_ok = SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0)).is_ok();
            if !set_ok {
                let _ = GlobalFree(hmem);
            }
            set_ok
        })();
        let _ = CloseClipboard();
        ok
    }
}

pub fn record_clipper_block(state: &AppState, original_addr: &str, hijacked_addr: &str) {
    state.clipper_blocked_count.fetch_add(1, Ordering::Relaxed);
    let _ = state.storage.increment_stat("clipper_blocked_total", 1);
    let mut entry = EventLogEntry::new(
        EventSeverity::High,
        EventCategory::ClipperGuard,
        "Перехват подмены крипто-адреса (Clipper)",
        format!("CLIPPER GUARD: предотвращена подмена адреса {original_addr} -> {hijacked_addr}"),
    );
    entry.target_path = Some(original_addr.to_string());
    entry.action_taken = Some(format!("Буфер обмена восстановлен (подмена {hijacked_addr})"));
    state.record_event(entry);
}

pub fn start_clipper_guard(running: Arc<AtomicBool>, on_blocked: ClipperBlockedCallback) {
    run_clipper_guard_loop(running, None, on_blocked);
}

pub fn start_clipper_guard_with_state(state: Arc<AppState>, on_blocked: ClipperBlockedCallback) {
    let running = Arc::clone(&state.clipper_guard_active);
    run_clipper_guard_loop(running, Some(state), on_blocked);
}

fn run_clipper_guard_loop(
    running: Arc<AtomicBool>,
    state: Option<Arc<AppState>>,
    on_blocked: ClipperBlockedCallback,
) {
    std::thread::Builder::new()
        .name("honeyshield-clipper-guard".to_string())
        .spawn(move || {
            let mut last_seq = unsafe { GetClipboardSequenceNumber() };
            let mut last_crypto: Option<(String, &'static str, Instant)> = None;
            let mut ignore_next_seq = false;

            while running.load(Ordering::Relaxed) {
                if let Some(ref st) = state {
                    if !st.get_settings().clipper_guard_enabled {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(160));
                let seq = unsafe { GetClipboardSequenceNumber() };
                if seq == last_seq {
                    continue;
                }
                last_seq = seq;

                if ignore_next_seq {
                    ignore_next_seq = false;
                    continue;
                }

                let Some(text) = read_clipboard_text() else {
                    continue;
                };
                let trimmed = text.trim().to_string();

                if let Some(chain) = detect_crypto_address(&trimmed) {
                    let now = Instant::now();
                    if let Some((prev_addr, prev_chain, prev_time)) = &last_crypto {
                        // A clipper hijacks a copied address within ~1.5 seconds of copy
                        if prev_addr != &trimmed
                            && prev_chain == &chain
                            && now.duration_since(*prev_time) < Duration::from_millis(1500)
                        {
                            if write_clipboard_text(prev_addr) {
                                ignore_next_seq = true;
                            }
                            if let Some(ref st) = state {
                                record_clipper_block(st, prev_addr, &trimmed);
                            }
                            on_blocked(prev_addr.clone(), trimmed.clone());
                            continue;
                        }
                    }
                    last_crypto = Some((trimmed, chain, now));
                }
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crypto_address_detection() {
        assert_eq!(detect_crypto_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e"), Some("ETH"));
        assert_eq!(detect_crypto_address("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"), Some("BTC"));
        assert_eq!(detect_crypto_address("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"), Some("TRC20"));
        assert_eq!(detect_crypto_address("hello world"), None);
    }
}
