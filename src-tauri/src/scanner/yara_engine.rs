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

/// Only raise a packed-PE heuristic when high entropy is paired with real
/// suspicious API / exfiltration indicators (prevents false positives on
/// normal compressed installers, launchers, and Rust/Go/PyInstaller binaries).
fn has_suspicious_pe_indicators(data: &[u8]) -> bool {
    const INDICATORS: &[&[u8]] = &[
        b"WriteProcessMemory",
        b"CreateRemoteThread",
        b"VirtualAllocEx",
        b"NtUnmapViewOfSection",
        b"api.telegram.org/bot",
        b"discord.com/api/webhooks",
        b"vssadmin",
        b"delete shadows",
        b"FromBase64String",
    ];
    let hits = INDICATORS.iter().filter(|m| contains_ascii(data, m)).count();
    hits >= 2
}

pub fn scan_paths(targets: Vec<PathBuf>, extra_yar_paths: &[String]) -> Result<ScanResult, String> {
    let start = Instant::now();
    let rules = compile_rules(extra_yar_paths)?;

    let mut files = Vec::new();
    for target in targets {
        if target.is_file() {
            files.push(target);
        } else if target.is_dir() {
            for entry in WalkDir::new(&target).max_depth(5).into_iter().flatten() {
                let p = entry.path();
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

                let path_lower = path_str.to_lowercase();
                if is_pe
                    && !is_signed
                    && entropy > 7.85
                    && matched_rules.is_empty()
                    && !is_known_installer_or_runtime(&path_lower, &data)
                    && has_suspicious_pe_indicators(&data)
                {
                    matched_rules.push("Heuristic_Packed_Suspicious_PE".to_string());
                }

                if matched_rules.is_empty() {
                    return None;
                }

                let severity = if matched_rules.iter().any(|r| r.contains("Stealer") || r.contains("Ransomware") || r.contains("EICAR")) {
                    "Critical".to_string()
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
}
