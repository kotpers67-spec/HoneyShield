use crate::models::UpdateInfo;
use std::fs;
use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const REPO_API_URL: &str = "https://api.github.com/repos/kotpers67-spec/HoneyShield/releases/latest";

fn parse_semver(v: &str) -> (u64, u64, u64) {
    let clean = v.trim().trim_start_matches(['v', 'V']);
    let mut parts = clean.split('.').map(|p| {
        p.chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u64>()
            .unwrap_or(0)
    });
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

pub fn check_latest_release(current_version: &str) -> Result<UpdateInfo, String> {
    let script = format!(
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
         $hdr = @{{ 'User-Agent' = \"HoneyShield/$($env:HS_VER)\" }}; \
         $r = Invoke-RestMethod -Uri '{REPO_API_URL}' -Headers $hdr -TimeoutSec 12; \
         $asset = $r.assets | Where-Object {{ $_.name -like '*Setup*.exe' }} | Select-Object -First 1; \
         $obj = @{{ \
           tag_name = [string]$r.tag_name; \
           html_url = [string]$r.html_url; \
           body = [string]$r.body; \
           installer_url = if ($asset) {{ [string]$asset.browser_download_url }} else {{ '' }} \
         }}; \
         $obj | ConvertTo-Json -Compress"
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .env("HS_VER", current_version)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Не удалось проверить обновления: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "Ошибка запроса к GitHub Releases".to_string()
        } else {
            format!("Ошибка проверки обновлений: {err}")
        });
    }

    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let v: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Некорректный ответ GitHub API: {e}"))?;

    let latest_tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .unwrap_or(current_version)
        .trim_start_matches(['v', 'V'])
        .to_string();
    let release_url = v
        .get("html_url")
        .and_then(|x| x.as_str())
        .unwrap_or("https://github.com/kotpers67-spec/HoneyShield/releases")
        .to_string();
    let installer_url = v
        .get("installer_url")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let notes = v
        .get("body")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();

    let update_available = parse_semver(&latest_tag) > parse_semver(current_version);

    Ok(UpdateInfo {
        current_version: current_version.to_string(),
        latest_version: latest_tag,
        update_available,
        release_url,
        installer_url,
        notes,
    })
}

pub fn download_and_launch_installer(installer_url: &str) -> Result<(), String> {
    if !installer_url.starts_with("https://github.com/")
        && !installer_url.starts_with("https://objects.githubusercontent.com/")
    {
        return Err("Небезопасный адрес установщика".to_string());
    }

    let update_dir = std::env::temp_dir().join("HoneyShield_update");
    fs::create_dir_all(&update_dir).map_err(|e| format!("Ошибка временной папки: {e}"))?;
    let dst_path = update_dir.join("HoneyShield-Setup-Update.exe");
    let dst_str = dst_path.to_string_lossy().to_string();

    let script = "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                  Invoke-WebRequest -Uri $env:HS_URL -OutFile $env:HS_DST -UseBasicParsing -TimeoutSec 120; \
                  Start-Process -FilePath $env:HS_DST";

    let out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .env("HS_URL", installer_url)
        .env("HS_DST", &dst_str)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Ошибка загрузки обновления: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("Не удалось загрузить обновление: {err}"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_semver;

    #[test]
    fn compares_semver_correctly() {
        assert!(parse_semver("v2.4.0") > parse_semver("2.3.1"));
        assert!(parse_semver("2.10.0") > parse_semver("2.9.9"));
        assert_eq!(parse_semver("v2.4.0"), parse_semver("2.4.0"));
    }
}
