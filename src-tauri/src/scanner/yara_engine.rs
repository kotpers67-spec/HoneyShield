use crate::models::{ScanFinding, ScanResult};
use crate::monitor::allowlist::verify_authenticode_signature;
use crate::response::quarantine::compute_sha256;
use jwalk::WalkDir;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use yara_x::{Compiler, Rules, Scanner};

const BUILTIN_YARA_RULES: &str = r#"
rule EICAR_Test_File {
    meta:
        description = "Standard EICAR antivirus test string"
        severity = "High"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Stealer_Generic_Browser_And_Wallet_Harvester {
    meta:
        description = "Detects suspicious combination of browser credential paths and wallet/exfiltration strings"
        severity = "Critical"
    strings:
        $b1 = "Login Data" ascii wide nocase
        $b2 = "Local State" ascii wide nocase
        $b3 = "Cookies" ascii wide
        $w1 = "exodus.wallet" ascii wide nocase
        $w2 = "MetaMask" ascii wide nocase
        $w3 = "tdata" ascii wide
        $net1 = "api.telegram.org/bot" ascii wide nocase
        $net2 = "discord.com/api/webhooks" ascii wide nocase
        $net3 = "WinHttpSendRequest" ascii
    condition:
        (2 of ($b*) or 2 of ($w*)) and (1 of ($net*))
}

rule Ransomware_ShadowCopy_Sabotage {
    meta:
        description = "Detects commands attempting to delete Windows Shadow Copies or disable recovery"
        severity = "Critical"
    strings:
        $s1 = "vssadmin" ascii wide nocase
        $s2 = "delete shadows" ascii wide nocase
        $s3 = "wbadmin delete catalog" ascii wide nocase
        $s4 = "recoveryenabled no" ascii wide nocase
        $s5 = "Win32_ShadowCopy" ascii wide nocase
    condition:
        ($s1 and $s2) or $s3 or $s4 or ($s5 and $s2)
}

rule Suspicious_PowerShell_Encoded_Downloader {
    meta:
        description = "Detects obfuscated PowerShell download & execute cradles"
        severity = "High"
    strings:
        $ps1 = "-EncodedCommand" ascii wide nocase
        $ps2 = "DownloadString(" ascii wide nocase
        $ps3 = "Invoke-Expression" ascii wide nocase
        $ps4 = "IEX(" ascii wide nocase
        $ps5 = "FromBase64String" ascii wide nocase
    condition:
        ($ps1 and $ps5) or ($ps2 and ($ps3 or $ps4))
}

rule Credential_Dumper_LSASS_Access {
    meta:
        description = "Detects LSASS memory dumping and Mimikatz-style credential harvesting indicators"
        severity = "Critical"
    strings:
        $l1 = "lsass.exe" ascii wide nocase
        $d1 = "MiniDumpWriteDump" ascii wide
        $d2 = "comsvcs.dll" ascii wide nocase
        $d3 = "sekurlsa::" ascii wide nocase
        $d4 = "kerberos::list" ascii wide nocase
        $d5 = "SeDebugPrivilege" ascii wide
    condition:
        ($l1 and ($d1 or $d2 or $d3)) or ($d3 and $d5) or ($d4 and $d5)
}

rule Script_Dropper_Obfuscated_VBS_HTA {
    meta:
        description = "Detects VBS/JS/HTA droppers combining COM shell/HTTP objects with stream writes or execution"
        severity = "High"
    strings:
        $obj1 = "WScript.Shell" ascii wide nocase
        $obj2 = "ADODB.Stream" ascii wide nocase
        $obj3 = "MSXML2.XMLHTTP" ascii wide nocase
        $obj4 = "Shell.Application" ascii wide nocase
        $act1 = "SaveToFile" ascii wide nocase
        $act2 = "ShellExecute" ascii wide nocase
        $act3 = ".Run(" ascii wide nocase
        $act4 = "Execute(" ascii wide nocase
    condition:
        2 of ($obj*) and 1 of ($act*)
}

rule Keylogger_Hook_And_Exfil {
    meta:
        description = "Detects Windows keyboard hook / keystate polling paired with exfiltration"
        severity = "Critical"
    strings:
        $k1 = "SetWindowsHookEx" ascii wide
        $k2 = "GetAsyncKeyState" ascii wide
        $k3 = "ToUnicode" ascii wide
        $k4 = "GetForegroundWindow" ascii wide
        $e1 = "api.telegram.org/bot" ascii wide nocase
        $e2 = "discord.com/api/webhooks" ascii wide nocase
        $e3 = "WinHttpSendRequest" ascii wide
        $e4 = "HttpSendRequest" ascii wide
    condition:
        ($k1 or ($k2 and $k3) or ($k2 and $k4)) and 1 of ($e*)
}

rule Miner_Or_Persistence_Scheduled_Task {
    meta:
        description = "Detects Stratum crypto-mining configs or stealth scheduled-task persistence cradles"
        severity = "High"
    strings:
        $m1 = "stratum+tcp://" ascii wide nocase
        $m2 = "stratum+ssl://" ascii wide nocase
        $m3 = "xmrig" ascii wide nocase
        $p1 = "schtasks" ascii wide nocase
        $p2 = "/create" ascii wide nocase
        $p3 = "/rl highest" ascii wide nocase
        $p4 = "powershell" ascii wide nocase
        $p5 = "mshta" ascii wide nocase
    condition:
        ($m1 or $m2) or ($m3 and ($m1 or $m2 or $p1)) or ($p1 and $p2 and $p3 and ($p4 or $p5))
}
"#;

pub fn compile_rules(extra_yar_paths: &[String]) -> Result<Rules, String> {
    let mut compiler = Compiler::new();
    compiler
        .add_source(BUILTIN_YARA_RULES)
        .map_err(|e| format!("Ошибка компиляции встроенных YARA-правил: {e}"))?;

    for path in extra_yar_paths {
        if let Ok(content) = fs::read_to_string(path) {
            compiler
                .add_source(content.as_str())
                .map_err(|e| format!("Ошибка в пользовательском правиле {path}: {e}"))?;
        }
    }

    Ok(compiler.build())
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_scannable_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_lowercase().as_str(),
        "exe" | "dll" | "sys" | "scr" | "bat" | "cmd" | "ps1" | "vbs" | "js" | "hta" | "txt" | "com"
    )
}

fn contains_ascii(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn normalize_path_lower(path: &str) -> String {
    let replaced = path.trim().replace('/', "\\").to_lowercase();
    if let Some(stripped) = replaced.strip_prefix("\\\\?\\") {
        stripped.to_string()
    } else {
        replaced
    }
}

fn normalize_exclusions(exclusions: &[String]) -> Vec<String> {
    exclusions
        .iter()
        .map(|e| normalize_path_lower(e))
        .filter(|e| !e.is_empty())
        .collect()
}

fn is_path_excluded(path: &Path, norm_exclusions: &[String]) -> bool {
    if norm_exclusions.is_empty() {
        return false;
    }
    let p_norm = normalize_path_lower(&path.to_string_lossy());
    for excl in norm_exclusions {
        let excl_trimmed = excl.trim_end_matches('\\');
        if p_norm == excl_trimmed
            || p_norm.starts_with(&format!("{excl_trimmed}\\"))
            || (excl.ends_with('\\') && p_norm.starts_with(excl))
        {
            return true;
        }
    }
    false
}

/// Detect legitimate compressed installers / self-extractors / runtimes
/// (NSIS, Inno Setup, 7-Zip SFX, PyInstaller, WiX, Tauri/WebView2 bundles).
fn is_known_installer_or_runtime(path_lower: &str, data: &[u8]) -> bool {
    // Temp extraction directories created by Inno Setup, PyInstaller, and updaters
    if path_lower.contains("\\temp\\is-")
        || path_lower.contains("\\temp\\_mei")
        || path_lower.contains("-updater-")
    {
        return true;
    }

    // Known installer / archive signatures inside the PE payload
    const MARKERS: &[&[u8]] = &[
        b"NullsoftInst",
        b"Inno Setup",
        b"7z\xbc\xaf\x27\x1c",
        b"7-Zip",
        b"pyi-runtime-tmpdir",
        b"PyInstaller",
        b"MSCF",
        b"WiX",
        b"WebView2",
        b"tauri",
    ];
    MARKERS.iter().any(|m| contains_ascii(data, m))
}

#[derive(Debug)]
struct PeSectionInfo {
    name: String,
    characteristics: u32,
    entropy: f64,
}

fn parse_pe_sections(data: &[u8]) -> Option<Vec<PeSectionInfo>> {
    if data.len() < 0x40 || data[0] != b'M' || data[1] != b'Z' {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    if e_lfanew.checked_add(24)? > data.len() {
        return None;
    }
    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let coff_offset = e_lfanew + 4;
    let num_sections =
        u16::from_le_bytes(data[coff_offset + 2..coff_offset + 4].try_into().ok()?) as usize;
    let opt_header_size =
        u16::from_le_bytes(data[coff_offset + 16..coff_offset + 18].try_into().ok()?) as usize;

    let section_table_offset = coff_offset.checked_add(20)?.checked_add(opt_header_size)?;
    if num_sections == 0 || num_sections > 96 {
        return Some(Vec::new());
    }

    let mut sections = Vec::with_capacity(num_sections);
    for idx in 0..num_sections {
        let off = section_table_offset.checked_add(idx * 40)?;
        if off + 40 > data.len() {
            break;
        }
        let sec = &data[off..off + 40];
        let raw_name = &sec[0..8];
        let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_len]).to_string();

        let raw_size = u32::from_le_bytes(sec[16..20].try_into().ok()?) as usize;
        let raw_ptr = u32::from_le_bytes(sec[20..24].try_into().ok()?) as usize;
        let characteristics = u32::from_le_bytes(sec[36..40].try_into().ok()?);

        let entropy = if raw_size > 0 && raw_ptr < data.len() {
            let end = raw_ptr.saturating_add(raw_size).min(data.len());
            shannon_entropy(&data[raw_ptr..end])
        } else {
            0.0
        };

        sections.push(PeSectionInfo {
            name,
            characteristics,
            entropy,
        });
    }

    Some(sections)
}

fn has_suspicious_api_imports(data: &[u8]) -> usize {
    const APIS: &[&[u8]] = &[
        b"VirtualAllocEx",
        b"WriteProcessMemory",
        b"CreateRemoteThread",
        b"NtUnmapViewOfSection",
        b"SetWindowsHookExW",
        b"MiniDumpWriteDump",
    ];
    APIS.iter().filter(|api| contains_ascii(data, api)).count()
}

fn is_double_extension_masquerade(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = file_name.to_lowercase();
    let exec_exts = [".exe", ".scr", ".com", ".bat", ".cmd", ".vbs", ".js", ".hta", ".pif"];
    let doc_exts = [
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg",
        ".png", ".gif", ".zip", ".rar", ".mp3", ".mp4", ".csv", ".rtf",
    ];

    for exec_ext in exec_exts {
        if let Some(stem) = lower.strip_suffix(exec_ext) {
            if doc_exts.iter().any(|doc_ext| stem.ends_with(doc_ext)) {
                return true;
            }
        }
    }
    false
}

fn has_long_base64_blob(text: &str, min_len: usize) -> bool {
    let mut run = 0usize;
    for b in text.bytes() {
        let is_b64 = b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';
        if is_b64 {
            run += 1;
            if run >= min_len {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn is_obfuscated_script(path: &Path, data: &[u8]) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if !matches!(
        ext.to_ascii_lowercase().as_str(),
        "ps1" | "vbs" | "js" | "hta" | "bat" | "cmd"
    ) {
        return false;
    }

    let text = String::from_utf8_lossy(data);
    let lower = text.to_lowercase();

    let chr_count = lower.matches("chr(").count()
        + lower.matches("chrb(").count()
        + lower.matches("chrw(").count()
        + lower.matches("fromcharcode(").count();

    let has_obfuscation = lower.contains("frombase64string")
        || has_long_base64_blob(&text, 120)
        || chr_count >= 4;

    if !has_obfuscation {
        return false;
    }

    const CRADLES: &[&str] = &[
        "iex",
        "invoke-expression",
        "eval(",
        "execute(",
        "executeglobal",
        "wscript.shell",
        "shell.application",
        "activexobject",
        "powershell",
        "mshta",
        "downloadstring",
        "adodb.stream",
        "xmlhttp",
        "shellexecute",
    ];
    CRADLES.iter().any(|c| lower.contains(c))
}

pub fn analyze_heuristics(path: &Path, data: &[u8], is_signed: bool) -> Vec<String> {
    if is_signed {
        return Vec::new();
    }

    let path_lower = normalize_path_lower(&path.to_string_lossy());
    let is_installer_hint = is_known_installer_or_runtime(&path_lower, data);

    let mut rules = Vec::new();

    if is_double_extension_masquerade(path) {
        rules.push("Heuristic_Double_Extension_Masquerade".to_string());
    }

    if let Some(sections) = parse_pe_sections(data) {
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
        const PACKER_NAMES: &[&str] = &["upx0", "upx1", "upx2", ".vmp0", ".vmp1", ".themida"];

        let mut has_rwx = false;
        let mut has_packer_sec = false;
        let mut max_sec_entropy = 0.0f64;

        for sec in &sections {
            if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0
                && (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0
            {
                has_rwx = true;
            }
            let sec_lower = sec.name.trim().to_ascii_lowercase();
            if PACKER_NAMES.iter().any(|p| sec_lower == *p) {
                has_packer_sec = true;
            }
            if sec.entropy > max_sec_entropy {
                max_sec_entropy = sec.entropy;
            }
        }

        if has_rwx {
            rules.push("Heuristic_PE_RWX_Section".to_string());
        }
        if has_packer_sec && !is_installer_hint {
            rules.push("Heuristic_PE_Packer_Section".to_string());
        }

        let file_entropy = shannon_entropy(data);
        let api_hits = has_suspicious_api_imports(data);
        if !is_installer_hint && (max_sec_entropy > 7.4 || file_entropy > 7.4) && api_hits >= 1 {
            rules.push("Heuristic_Packed_Suspicious_PE".to_string());
        }
    }

    if is_obfuscated_script(path, data) {
        rules.push("Heuristic_Obfuscated_Script_Dropper".to_string());
    }

    rules
}

pub fn scan_paths(targets: Vec<PathBuf>, extra_yar_paths: &[String]) -> Result<ScanResult, String> {
    scan_paths_with_exclusions(targets, extra_yar_paths, &[])
}

pub fn scan_paths_with_exclusions(
    targets: Vec<PathBuf>,
    extra_yar_paths: &[String],
    exclusions: &[String],
) -> Result<ScanResult, String> {
    let start = Instant::now();
    let rules = compile_rules(extra_yar_paths)?;
    let norm_exclusions = normalize_exclusions(exclusions);

    let mut files = Vec::new();
    for target in targets {
        if is_path_excluded(&target, &norm_exclusions) {
            continue;
        }
        if target.is_file() {
            files.push(target);
        } else if target.is_dir() {
            for entry in WalkDir::new(&target).max_depth(5).into_iter().flatten() {
                let p = entry.path();
                if is_path_excluded(&p, &norm_exclusions) {
                    continue;
                }
                if p.is_file() && is_scannable_file(&p) {
                    if let Ok(meta) = fs::metadata(&p) {
                        if meta.len() > 0 && meta.len() <= 32 * 1024 * 1024 {
                            files.push(p);
                        }
                    }
                }
            }
        }
    }

    let scanned = AtomicUsize::new(0);

    // Limit rayon thread pool impact so PC stays responsive
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .map_err(|e| e.to_string())?;

    let findings: Vec<ScanFinding> = pool.install(|| {
        files
            .par_iter()
            .filter_map(|path| {
                scanned.fetch_add(1, Ordering::Relaxed);
                let data = fs::read(path).ok()?;
                let mut scanner = Scanner::new(&rules);
                let scan_res = scanner.scan(&data).ok()?;

                let mut matched_rules: Vec<String> = scan_res
                    .matching_rules()
                    .map(|r| r.identifier().to_string())
                    .collect();

                let entropy = shannon_entropy(&data);
                let is_pe = data.len() > 2 && data[0] == b'M' && data[1] == b'Z';
                let path_str = path.to_string_lossy().to_string();
                let is_signed = if is_pe {
                    verify_authenticode_signature(&path_str)
                } else {
                    false
                };

                for h_rule in analyze_heuristics(path, &data, is_signed) {
                    if !matched_rules.contains(&h_rule) {
                        matched_rules.push(h_rule);
                    }
                }

                if matched_rules.is_empty() {
                    return None;
                }

                let severity = if matched_rules.iter().any(|r| {
                    r.contains("Stealer")
                        || r.contains("Ransomware")
                        || r.contains("EICAR")
                        || r.contains("Credential_Dumper")
                        || r.contains("Keylogger")
                }) {
                    "Critical".to_string()
                } else if matched_rules.iter().any(|r| {
                    r.contains("PowerShell")
                        || r.contains("Script_Dropper")
                        || r.contains("Miner")
                        || r.contains("Double_Extension")
                        || r.contains("Obfuscated_Script")
                }) {
                    "High".to_string()
                } else {
                    "Medium".to_string()
                };

                let sha256 = compute_sha256(path).unwrap_or_default();
                Some(ScanFinding {
                    path: path_str,
                    rules: matched_rules,
                    severity,
                    entropy: (entropy * 100.0).round() / 100.0,
                    is_signed,
                    sha256,
                })
            })
            .collect()
    });

    Ok(ScanResult {
        scanned_files: scanned.load(Ordering::Relaxed),
        threats_found: findings.len(),
        duration_ms: start.elapsed().as_millis() as u64,
        findings,
    })
}

pub fn default_quick_scan_targets() -> Vec<PathBuf> {
    let mut targets = Vec::new();
    if let Some(home) = dirs::home_dir() {
        targets.push(home.join("Downloads"));
        targets.push(home.join("Desktop"));
    }
    if let Some(local) = dirs::data_local_dir() {
        targets.push(local.join("Temp"));
    }
    if let Some(roaming) = dirs::data_dir() {
        targets.push(roaming.join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn build_synthetic_pe(section_name: &[u8; 8], characteristics: u32, payload: &[u8]) -> Vec<u8> {
        // Minimal valid PE32+ header at e_lfanew = 0x80 with 1 section
        let mut pe = vec![0u8; 0x200 + payload.len()];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&(0x80u32).to_le_bytes());

        // PE\0\0
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF Header (20 bytes starting at 0x84): NumberOfSections = 1, SizeOfOptionalHeader = 0xF0
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes());

        // Optional header PE32+ magic
        pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());

        // Section table at 0x84 + 20 + 0xF0 = 0x188 (40 bytes)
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
    fn test_yara_x_detects_stealer_and_ransomware_strings() {
        let tmp_dir = std::env::temp_dir().join(format!("hs_yara_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let stealer_sim = tmp_dir.join("sim_stealer.ps1");
        fs::write(
            &stealer_sim,
            "Login Data; Local State; https://api.telegram.org/bot12345/sendDocument",
        )
        .unwrap();

        let res = scan_paths(vec![tmp_dir.clone()], &[]).expect("scan failed");
        assert_eq!(res.threats_found, 1);
        assert!(res.findings[0]
            .rules
            .contains(&"Stealer_Generic_Browser_And_Wallet_Harvester".to_string()));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_no_false_positive_on_high_entropy_unsigned_installer() {
        let tmp_dir = std::env::temp_dir().join(format!("hs_yara_fp_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let fake_setup = tmp_dir.join("Legit-Setup.exe");

        // Deterministic pseudo-random high-entropy payload starting with MZ + Inno Setup marker
        let mut buf = vec![b'M', b'Z', 0x90, 0x00];
        buf.extend_from_slice(b"Inno Setup Setup Data");
        let mut x: u32 = 0x12345678;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            buf.push((x & 0xff) as u8);
        }
        fs::write(&fake_setup, &buf).unwrap();

        let res = scan_paths(vec![tmp_dir.clone()], &[]).expect("scan failed");
        assert_eq!(res.threats_found, 0);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_expanded_yara_rules_compile_and_detect() {
        let rules = compile_rules(&[]).expect("all 8+ builtin YARA-X rules must compile");
        let mut scanner = Scanner::new(&rules);

        let lsass_sample = b"Opening lsass.exe with MiniDumpWriteDump for memory capture";
        let res = scanner.scan(lsass_sample).unwrap();
        assert!(res
            .matching_rules()
            .any(|r| r.identifier() == "Credential_Dumper_LSASS_Access"));

        let vbs_sample = b"CreateObject(\"WScript.Shell\").Run \"mshta\" : CreateObject(\"ADODB.Stream\").SaveToFile";
        let res2 = scanner.scan(vbs_sample).unwrap();
        assert!(res2
            .matching_rules()
            .any(|r| r.identifier() == "Script_Dropper_Obfuscated_VBS_HTA"));

        let keylog_sample = b"SetWindowsHookEx GetForegroundWindow https://discord.com/api/webhooks/123";
        let res3 = scanner.scan(keylog_sample).unwrap();
        assert!(res3
            .matching_rules()
            .any(|r| r.identifier() == "Keylogger_Hook_And_Exfil"));

        let miner_sample = b"xmrig.exe -o stratum+tcp://pool.example.com:3333";
        let res4 = scanner.scan(miner_sample).unwrap();
        assert!(res4
            .matching_rules()
            .any(|r| r.identifier() == "Miner_Or_Persistence_Scheduled_Task"));
    }

    #[test]
    fn test_pe_and_script_heuristics_and_exclusions() {
        // High-entropy + RWX + UPX0 + suspicious API -> detected when unsigned
        let mut payload = Vec::new();
        payload.extend_from_slice(b"VirtualAllocEx WriteProcessMemory ");
        let mut x: u32 = 0xDEADBEEF;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            payload.push((x & 0xff) as u8);
        }
        let pe = build_synthetic_pe(b"UPX0\0\0\0\0", 0xE000_0020, &payload);
        let h_unsigned = analyze_heuristics(Path::new("C:\\Temp\\invoice.pdf.exe"), &pe, false);
        assert!(h_unsigned.contains(&"Heuristic_PE_RWX_Section".to_string()));
        assert!(h_unsigned.contains(&"Heuristic_PE_Packer_Section".to_string()));
        assert!(h_unsigned.contains(&"Heuristic_Packed_Suspicious_PE".to_string()));
        assert!(h_unsigned.contains(&"Heuristic_Double_Extension_Masquerade".to_string()));

        // Signed binary is exempt from heuristic-only detections
        let h_signed = analyze_heuristics(Path::new("C:\\Temp\\signed.exe"), &pe, true);
        assert!(h_signed.is_empty());

        // Obfuscated script heuristic
        let b64_blob = "A".repeat(140);
        let script = format!(
            "$x = [System.Convert]::FromBase64String('{b64_blob}'); Invoke-Expression $x"
        );
        let h_script = analyze_heuristics(Path::new("C:\\Temp\\drop.ps1"), script.as_bytes(), false);
        assert!(h_script.contains(&"Heuristic_Obfuscated_Script_Dropper".to_string()));

        // Exclusion filtering
        let tmp_dir = std::env::temp_dir().join(format!("hs_yara_excl_{}", Uuid::new_v4()));
        let safe_dir = tmp_dir.join("SafeZone");
        fs::create_dir_all(&safe_dir).unwrap();
        let eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        fs::write(safe_dir.join("eicar.txt"), eicar).unwrap();

        let res_excluded = scan_paths_with_exclusions(
            vec![tmp_dir.clone()],
            &[],
            &[safe_dir.to_string_lossy().to_string()],
        )
        .expect("scan with exclusions failed");
        assert_eq!(res_excluded.threats_found, 0);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
