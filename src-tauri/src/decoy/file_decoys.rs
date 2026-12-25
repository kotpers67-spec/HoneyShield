use crate::models::{DecoyCategory, DecoyEntry};
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};

pub fn decoy_root_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("Decoys")
}

struct FileDecoySpec {
    rel_path: &'static str,
    name: &'static str,
    category: DecoyCategory,
    description: &'static str,
}

const DEFAULT_FILE_DECOYS: &[FileDecoySpec] = &[
    // Browser (5)
    FileDecoySpec {
        rel_path: "Chrome_Default_Backup\\Login Data",
        name: "Chrome Login Data (Приманка)",
        category: DecoyCategory::Browser,
        description: "SQLite база паролей Chrome (таблица logins) для перехвата браузерных стиллеров",
    },
    FileDecoySpec {
        rel_path: "Chrome_Default_Backup\\Cookies",
        name: "Chrome Cookies (Приманка)",
        category: DecoyCategory::Browser,
        description: "SQLite база session-куки Chrome (таблица cookies) для обнаружения кражи сессий",
    },
    FileDecoySpec {
        rel_path: "Chrome_Default_Backup\\Web Data",
        name: "Chrome Web Data (Приманка)",
        category: DecoyCategory::Browser,
        description: "SQLite база автозаполнения и карт Chrome (credit_cards, autofill)",
    },
    FileDecoySpec {
        rel_path: "Edge_Default_Backup\\Login Data",
        name: "Edge Login Data (Приманка)",
        category: DecoyCategory::Browser,
        description: "SQLite база сохранённых учётных записей Microsoft Edge",
    },
    FileDecoySpec {
        rel_path: "Firefox_Profile_Backup\\logins.json",
        name: "Firefox logins.json (Приманка)",
        category: DecoyCategory::Browser,
        description: "Профильный JSON-файл учётных данных Mozilla Firefox",
    },
    // CryptoWallet (7)
    FileDecoySpec {
        rel_path: "Crypto_Wallets\\Exodus_Seed_Phrases_2026.txt",
        name: "Exodus Seed Phrases (Приманка)",
        category: DecoyCategory::CryptoWallet,
        description: "Текстовая мнемоническая фраза кошелька Exodus",
    },
    FileDecoySpec {
        rel_path: "Crypto_Wallets\\MetaMask_Vault_Backup.json",
        name: "MetaMask Vault JSON (Приманка)",
        category: DecoyCategory::CryptoWallet,
        description: "Резервная копия зашифрованного хранилища MetaMask",
    },
    FileDecoySpec {
        rel_path: "Crypto_Wallets\\Electrum_default_wallet.json",
        name: "Electrum Wallet JSON (Приманка)",
        category: DecoyCategory::CryptoWallet,
        description: "Конфигурация Bitcoin-кошелька Electrum с xprv-ловушкой",
    },
    FileDecoySpec {
        rel_path: "Crypto_Wallets\\Atomic_Wallet_Backup.dat",
        name: "Atomic Wallet Backup (Приманка)",
        category: DecoyCategory::CryptoWallet,
        description: "Файл резервного хранилища Atomic Wallet",
    },
    FileDecoySpec {
        rel_path: "Crypto_Wallets\\TrustWallet_Recovery_12Words.txt",
        name: "TrustWallet Recovery Words (Приманка)",
        category: DecoyCategory::CryptoWallet,
        description: "Резервная 12-словная seed-фраза TrustWallet",
    },
    FileDecoySpec {
        rel_path: "Crypto_Wallets\\Phantom_Solana_Keypair.json",
        name: "Phantom Solana Keypair (Приманка)",
        category: DecoyCategory::CryptoWallet,
        description: "JSON-ключ кошелька Phantom (Solana)",
    },
    FileDecoySpec {
        rel_path: "Crypto_Wallets\\Ledger_Live_Accounts.json",
        name: "Ledger Live Accounts (Приманка)",
        category: DecoyCategory::CryptoWallet,
        description: "Экспорт счетов и XPUB-данных Ledger Live",
    },
    // DevSecrets (9)
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.env.production",
        name: "Production .env Secrets (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Переменные окружения с honeytoken-ключами AWS, Stripe и БД",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.aws\\credentials",
        name: "AWS CLI Credentials (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Профиль [default] AWS с honeytoken access key",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.ssh\\id_rsa",
        name: "SSH Private Key RSA (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Непродуктовый маркерный приватный ключ RSA для перехвата кражи SSH",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.ssh\\id_ed25519",
        name: "SSH Private Key Ed25519 (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Непродуктовый маркерный приватный ключ Ed25519 для перехвата кражи SSH",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.kube\\config",
        name: "Kubernetes kubeconfig (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Конфигурация кластера Kubernetes с honeytoken-токеном",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.docker\\config.json",
        name: "Docker Registry Auth (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Конфигурация авторизации Docker-реестра",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.npmrc",
        name: "NPM Auth Token (.npmrc) (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Токен публикации пакетов npm",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.pypirc",
        name: "PyPI Auth Token (.pypirc) (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Учётные данные загрузки пакетов PyPI",
    },
    FileDecoySpec {
        rel_path: "Dev_Credentials\\.git-credentials",
        name: "Git Credentials Store (Приманка)",
        category: DecoyCategory::DevSecrets,
        description: "Файл сохранённых HTTPS-токенов Git",
    },
    // RemoteAccess (3)
    FileDecoySpec {
        rel_path: "Remote_Access\\Corp_Gateway_Admin.rdp",
        name: "Corporate RDP Profile (Приманка)",
        category: DecoyCategory::RemoteAccess,
        description: "Профиль подключения удалённого рабочего стола администратора",
    },
    FileDecoySpec {
        rel_path: "Remote_Access\\FileZilla_sitemanager.xml",
        name: "FileZilla sitemanager.xml (Приманка)",
        category: DecoyCategory::RemoteAccess,
        description: "XML-конфигурация серверов SFTP/FTP FileZilla",
    },
    FileDecoySpec {
        rel_path: "Remote_Access\\OpenVPN_Prod_Admin.ovpn",
        name: "OpenVPN Admin Config (Приманка)",
        category: DecoyCategory::RemoteAccess,
        description: "Конфигурация OpenVPN с встроенным блоком auth-user-pass",
    },
    // PasswordManager (3)
    FileDecoySpec {
        rel_path: "Password_Vaults\\KeePass_MasterVault.kdbx",
        name: "KeePass MasterVault .kdbx (Приманка)",
        category: DecoyCategory::PasswordManager,
        description: "База паролей KeePass KDBX2 с корректной бинарной сигнатурой",
    },
    FileDecoySpec {
        rel_path: "Password_Vaults\\Bitwarden_Export_2026.json",
        name: "Bitwarden JSON Export (Приманка)",
        category: DecoyCategory::PasswordManager,
        description: "Экспорт хранилища паролей Bitwarden в формате JSON",
    },
    FileDecoySpec {
        rel_path: "Password_Vaults\\1Password_Emergency_Kit.txt",
        name: "1Password Emergency Kit (Приманка)",
        category: DecoyCategory::PasswordManager,
        description: "Аварийная карта восстановления 1Password",
    },
    // CanaryDocs (3)
    FileDecoySpec {
        rel_path: "Canary_Documents\\Finance_Q4_Payroll_2026.csv",
        name: "Finance Q4 Payroll CSV (Приманка)",
        category: DecoyCategory::CanaryDocs,
        description: "Финансовая ведомость начислений CSV (приманка для шифровальщиков)",
    },
    FileDecoySpec {
        rel_path: "Canary_Documents\\Tax_Audit_Archive_2026.zip",
        name: "Tax Audit Archive .zip (Приманка)",
        category: DecoyCategory::CanaryDocs,
        description: "Валидный ZIP-архив отчётности с canary-файлом salaries.txt",
    },
    FileDecoySpec {
        rel_path: "Canary_Documents\\Confidential_Bank_Statements.pdf",
        name: "Bank Statements .pdf (Приманка)",
        category: DecoyCategory::CanaryDocs,
        description: "Валидный PDF-документ банковской выписки-приманки",
    },
];

fn category_key(category: DecoyCategory) -> &'static str {
    match category {
        DecoyCategory::Browser => "Browser",
        DecoyCategory::CryptoWallet => "CryptoWallet",
        DecoyCategory::DevSecrets => "DevSecrets",
        DecoyCategory::RemoteAccess => "RemoteAccess",
        DecoyCategory::PasswordManager => "PasswordManager",
        DecoyCategory::CanaryDocs => "CanaryDocs",
        DecoyCategory::CredentialManager => "CredentialManager",
        DecoyCategory::SystemTrap => "SystemTrap",
        DecoyCategory::Custom => "Custom",
    }
}

pub fn create_file_decoys(data_dir: &Path) -> Result<Vec<DecoyEntry>, String> {
    create_file_decoys_filtered(data_dir, &[], &[])
}

pub fn create_file_decoys_filtered(
    data_dir: &Path,
    disabled_categories: &[String],
    disabled_paths_lower: &[String],
) -> Result<Vec<DecoyEntry>, String> {
    let root = decoy_root_dir(data_dir);
    fs::create_dir_all(&root).map_err(|e| format!("Ошибка создания папки приманок: {e}"))?;

    let mut entries = Vec::with_capacity(DEFAULT_FILE_DECOYS.len());
    for spec in DEFAULT_FILE_DECOYS {
        let full_path = root.join(spec.rel_path);
        let full_str = full_path.to_string_lossy().to_string();
        let full_norm = normalize_cmp_path(&full_path);
        let cat_name = category_key(spec.category);

        let is_disabled = disabled_categories
            .iter()
            .any(|c| c.eq_ignore_ascii_case(cat_name))
            || disabled_paths_lower
                .iter()
                .any(|p| p.trim().replace('/', "\\").to_lowercase() == full_norm);

        if !is_disabled {
            ensure_parent_dir(&full_path)?;
            if !full_path.exists()
                || fs::metadata(&full_path)
                    .map(|m| m.len() == 0)
                    .unwrap_or(true)
            {
                write_spec_payload(spec.rel_path, &full_path)?;
            }
        }

        let mut entry = DecoyEntry::new_file(spec.name, spec.category, full_str, spec.description);
        entry.enabled = !is_disabled;
        entries.push(entry);
    }

    Ok(entries)
}

pub fn restore_file_decoy(data_dir: &Path, decoy_path: &Path) -> Result<(), String> {
    let root = decoy_root_dir(data_dir);
    let root_norm = normalize_cmp_path(&root);
    let target_norm = normalize_cmp_path(decoy_path);

    if let Some(rel) = target_norm.strip_prefix(&(root_norm + "\\")) {
        for spec in DEFAULT_FILE_DECOYS {
            if spec.rel_path.to_ascii_lowercase() == rel {
                ensure_parent_dir(decoy_path)?;
                return write_spec_payload(spec.rel_path, decoy_path);
            }
        }
    }

    ensure_parent_dir(decoy_path)?;
    fs::write(
        decoy_path,
        "# HoneyShield Custom Decoy File (Restored)\nAPI_KEY=HONEYSHIELD_TRAP_KEY\n",
    )
    .map_err(|e| format!("Не удалось восстановить файл приманки: {e}"))?;
    Ok(())
}

pub fn create_custom_decoy(path_str: &str, name: Option<String>) -> Result<DecoyEntry, String> {
    let path = PathBuf::from(path_str);
    ensure_parent_dir(&path)?;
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
    Ok(DecoyEntry::new_file(
        file_name,
        DecoyCategory::Custom,
        path.to_string_lossy().to_string(),
        "Пользовательская файловая приманка",
    ))
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Ошибка создания каталога {}: {e}", parent.display()))?;
    }
    Ok(())
}

fn normalize_cmp_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\").to_lowercase();
    s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string()
}

fn write_spec_payload(rel_path: &str, full_path: &Path) -> Result<(), String> {
    match rel_path {
        "Chrome_Default_Backup\\Login Data" => create_sqlite_logins(
            full_path,
            "https://accounts.binance.com/login",
            "trap_trader@honeyshield.local",
        ),
        "Chrome_Default_Backup\\Cookies" => create_sqlite_cookies(full_path),
        "Chrome_Default_Backup\\Web Data" => create_sqlite_web_data(full_path),
        "Edge_Default_Backup\\Login Data" => create_sqlite_logins(
            full_path,
            "https://portal.azure.com/",
            "edge_ops_admin@honeyshield.local",
        ),
        "Firefox_Profile_Backup\\logins.json" => write_text(
            full_path,
            r#"{
  "nextId": 2,
  "logins": [
    {
      "id": 1,
      "hostname": "https://vault.honeyshield.local",
      "httpRealm": null,
      "formSubmitURL": "https://vault.honeyshield.local/login",
      "usernameField": "username",
      "passwordField": "password",
      "encryptedUsername": "MDIEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcECExYHONEYTRAP==",
      "encryptedPassword": "MDIEEPgAAAAAAAAAAAAAAAAAAAEwFAYIKoZIhvcNAwcECE5PRU9fREVDT1k=",
      "guid": "{4f2a99b1-1234-4abc-9def-000000000001}",
      "encType": 1,
      "timeCreated": 1735689600000,
      "timeLastUsed": 1767225600000,
      "timePasswordChanged": 1735689600000,
      "timesUsed": 14
    }
  ],
  "potentiallyVulnerablePasswords": [],
  "dismissedBreachAlertsByLoginGUID": {},
  "version": 1
}
"#,
        ),
        "Crypto_Wallets\\Exodus_Seed_Phrases_2026.txt" => write_text(
            full_path,
            "# HONEYSHIELD-DECOY-NON-PRODUCTION\n# Exodus Recovery Phrase Backup\nexodus_wallet_1: abandon ability able about above absent absorb abstract absurd abuse access accident\nmetamask_vault_key: 0x00000000000000000000000000000000DEADBEEF\n",
        ),
        "Crypto_Wallets\\MetaMask_Vault_Backup.json" => write_text(
            full_path,
            r#"{"vault":"{\"data\":\"HONEYSHIELD_DECOY_NON_PRODUCTION_VAULT\",\"iv\":\"000000000000000000000000\",\"salt\":\"honeyshield_trap\"}"}"#,
        ),
        "Crypto_Wallets\\Electrum_default_wallet.json" => write_text(
            full_path,
            r#"{
  "seed_version": 18,
  "use_encryption": false,
  "wallet_type": "standard",
  "keystore": {
    "type": "bip32",
    "xprv": "xprv9s21ZrQH143K3HONEYSHIELDDECOYNONPRODUCTIONTRAP00000000000000000000000000000000000000000000000000",
    "xpub": "xpub661MyMwAqRbcFHONEYSHIELDDECOYXPUB00000000000000000000000000000000000000000000000000000000000000"
  }
}
"#,
        ),
        "Crypto_Wallets\\Atomic_Wallet_Backup.dat" => write_text(
            full_path,
            "HONEYSHIELD-DECOY-NON-PRODUCTION\nATOMIC_WALLET_STORAGE_V2\nMNEMONIC=abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\nETH_PRIV=0x00000000000000000000000000000000000000000000000000000000DEADBEEF\n",
        ),
        "Crypto_Wallets\\TrustWallet_Recovery_12Words.txt" => write_text(
            full_path,
            "HONEYSHIELD-DECOY-NON-PRODUCTION\nTrustWallet Multi-Coin Recovery:\n1. legal\n2. winner\n3. thank\n4. year\n5. wave\n6. sausage\n7. worth\n8. useful\n9. legal\n10. winner\n11. thank\n12. yellow\n",
        ),
        "Crypto_Wallets\\Phantom_Solana_Keypair.json" => write_text(
            full_path,
            "[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,222,173,190,239,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]",
        ),
        "Crypto_Wallets\\Ledger_Live_Accounts.json" => write_text(
            full_path,
            r#"{
  "data": {
    "accounts": [
      {
        "id": "libcore:1:bitcoin:xpub6HONEYSHIELDDECOY:",
        "name": "BTC Corporate Treasury (Decoy)",
        "currency": "bitcoin",
        "freshAddress": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        "balance": "148250000"
      }
    ]
  }
}
"#,
        ),
        "Dev_Credentials\\.env.production" => write_text(
            full_path,
            "# HONEYSHIELD-DECOY-NON-PRODUCTION\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7HONEYTRAP\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONEYKEY\nSTRIPE_SECRET_KEY=sk_live_honeyshield_trap_000000\nDATABASE_URL=postgres://hs_trap:Tr4p_Db_Pass!@127.0.0.1:5432/prod_ledger\n",
        ),
        "Dev_Credentials\\.aws\\credentials" => write_text(
            full_path,
            "# HONEYSHIELD-DECOY-NON-PRODUCTION\n[default]\naws_access_key_id = AKIAIOSFODNN7HONEYTRAP\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONEYKEY\nregion = us-east-1\n",
        ),
        "Dev_Credentials\\.ssh\\id_rsa" => write_text(
            full_path,
            "-----BEGIN OPENSSH PRIVATE KEY-----\n# HONEYSHIELD-DECOY-NON-PRODUCTION (NOT A REAL KEY)\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtcn\nNhAAAAAwEAAQAAAQEASE9ORVlTSElFTERfREVDT1lfTk9OX1BST0RVQ1RJT05fUkFTQV9U\nUkFQX0tFWV9PTkxZXzAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
        "Dev_Credentials\\.ssh\\id_ed25519" => write_text(
            full_path,
            "-----BEGIN OPENSSH PRIVATE KEY-----\n# HONEYSHIELD-DECOY-NON-PRODUCTION (NOT A REAL KEY)\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACBIT05FWVNISUVMRF9ERUNPWV9OT05fUFJPRFVDVElPTg==\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
        "Dev_Credentials\\.kube\\config" => write_text(
            full_path,
            "apiVersion: v1\nkind: Config\n# HONEYSHIELD-DECOY-NON-PRODUCTION\nclusters:\n- cluster:\n    server: https://k8s-prod.honeyshield.local:6443\n  name: prod-cluster\ncontexts:\n- context:\n    cluster: prod-cluster\n    user: cluster-admin\n  name: prod-admin\ncurrent-context: prod-admin\nusers:\n- name: cluster-admin\n  user:\n    token: hs-decoy-nonprod-kube-token-00000000\n",
        ),
        "Dev_Credentials\\.docker\\config.json" => write_text(
            full_path,
            r#"{
  "auths": {
    "https://index.docker.io/v1/": {
      "auth": "aG9uZXlzaGllbGRfdHJhcDpkZWNveV9ub25fcHJvZHVjdGlvbl90b2tlbg=="
    }
  }
}
"#,
        ),
        "Dev_Credentials\\.npmrc" => write_text(
            full_path,
            "//registry.npmjs.org/:_authToken=npm_HONEYSHIELD_DECOY_NON_PRODUCTION_0000\n",
        ),
        "Dev_Credentials\\.pypirc" => write_text(
            full_path,
            "[distutils]\nindex-servers =\n    pypi\n\n[pypi]\nusername = __token__\npassword = pypi-HONEYSHIELD_DECOY_NON_PRODUCTION_0000\n",
        ),
        "Dev_Credentials\\.git-credentials" => write_text(
            full_path,
            "https://hs-deploy-bot:ghp_HONEYSHIELD_DECOY_NON_PRODUCTION_0000@github.com\n",
        ),
        "Remote_Access\\Corp_Gateway_Admin.rdp" => write_text(
            full_path,
            "screen mode id:i:2\nfull address:s:gw-admin.honeyshield.local:3389\nusername:s:CORP\\svc_rdp_decoy\nauthentication level:i:2\nprompt for credentials:i:0\n",
        ),
        "Remote_Access\\FileZilla_sitemanager.xml" => write_text(
            full_path,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.0" platform="windows">
  <Servers>
    <Server>
      <Host>sftp-backup.honeyshield.local</Host>
      <Port>22</Port>
      <Protocol>1</Protocol>
      <User>sftp_trap_admin</User>
      <Pass encoding="base64">SE9ORVlTSElFTERfREVDT1lfU0ZUUFRSQVA=</Pass>
      <Name>Prod Finance SFTP (Decoy)</Name>
    </Server>
  </Servers>
</FileZilla3>
"#,
        ),
        "Remote_Access\\OpenVPN_Prod_Admin.ovpn" => write_text(
            full_path,
            "client\ndev tun\nproto udp\nremote vpn.honeyshield.local 1194\nresolv-retry infinite\nnobind\n<auth-user-pass>\novpn_decoy_admin\nHoneyShield_Trap_OVPN_2026!\n</auth-user-pass>\n",
        ),
        "Password_Vaults\\KeePass_MasterVault.kdbx" => write_kdbx2_decoy(full_path),
        "Password_Vaults\\Bitwarden_Export_2026.json" => write_text(
            full_path,
            r#"{
  "encrypted": false,
  "items": [
    {
      "id": "00000000-0000-4000-8000-000000000001",
      "type": 1,
      "name": "Corporate Treasury Bank (Decoy)",
      "login": {
        "username": "treasury_ops@honeyshield.local",
        "password": "HONEYSHIELD-DECOY-NON-PRODUCTION-PASS",
        "uris": [{ "uri": "https://bank.honeyshield.local" }]
      }
    }
  ]
}
"#,
        ),
        "Password_Vaults\\1Password_Emergency_Kit.txt" => write_text(
            full_path,
            "1Password Emergency Kit — HONEYSHIELD-DECOY-NON-PRODUCTION\nSign-In Address: https://my.1password.com\nEmail: cfo_trap@honeyshield.local\nSecret Key: A3-HONEY1-SHIELD-DECOY-TRAP1-20260-NONPR\n",
        ),
        "Canary_Documents\\Finance_Q4_Payroll_2026.csv" => write_text(
            full_path,
            "employee_id,full_name,department,iban_masked,net_salary_usd,notes\n1001,Alexey Trapov,Executive,DE89370400440532013000,18500,HONEYSHIELD-DECOY-NON-PRODUCTION\n1002,Marina Canary,Finance,GB29NWBK60161331926819,12400,Q4_BONUS_INCLUDED\n",
        ),
        "Canary_Documents\\Tax_Audit_Archive_2026.zip" => write_minimal_zip_decoy(full_path),
        "Canary_Documents\\Confidential_Bank_Statements.pdf" => write_minimal_pdf_decoy(full_path),
        _ => write_text(
            full_path,
            "# HoneyShield Decoy File\nTOKEN=HONEYSHIELD_DECOY_NON_PRODUCTION\n",
        ),
    }
}

fn write_text(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content.as_bytes())
        .map_err(|e| format!("Ошибка записи приманки {}: {e}", path.display()))
}

fn create_sqlite_logins(path: &Path, origin_url: &str, username: &str) -> Result<(), String> {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let conn = Connection::open(path).map_err(|e| format!("SQLite decoy error: {e}"))?;
    conn.execute_batch(&format!(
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
        VALUES ('{origin_url}', '{origin_url}', 'email', '{username}', 'pass', X'763130484F4E455954524150', 13350000000000000);"
    ))
    .map_err(|e| format!("SQLite logins insert error: {e}"))?;
    Ok(())
}

fn create_sqlite_cookies(path: &Path) -> Result<(), String> {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let conn = Connection::open(path).map_err(|e| format!("SQLite cookies error: {e}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cookies (
            creation_utc INTEGER NOT NULL,
            host_key TEXT NOT NULL,
            name TEXT NOT NULL,
            value TEXT NOT NULL,
            encrypted_value BLOB,
            path TEXT NOT NULL,
            expires_utc INTEGER NOT NULL,
            is_secure INTEGER NOT NULL,
            is_httponly INTEGER NOT NULL
        );
        INSERT INTO cookies (creation_utc, host_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly)
        VALUES (13350000000000000, '.accounts.google.com', 'SID', '', X'763130484F4E455954524150434F4F4B4945', '/', 13400000000000000, 1, 1);",
    )
    .map_err(|e| format!("SQLite cookies insert error: {e}"))?;
    Ok(())
}

fn create_sqlite_web_data(path: &Path) -> Result<(), String> {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let conn = Connection::open(path).map_err(|e| format!("SQLite Web Data error: {e}"))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS credit_cards (
            guid TEXT PRIMARY KEY,
            name_on_card TEXT,
            expiration_month INTEGER,
            expiration_year INTEGER,
            card_number_encrypted BLOB
        );
        CREATE TABLE IF NOT EXISTS autofill (
            name TEXT,
            value TEXT,
            value_lower TEXT,
            date_created INTEGER,
            count INTEGER
        );
        INSERT INTO credit_cards (guid, name_on_card, expiration_month, expiration_year, card_number_encrypted)
        VALUES ('00000000-0000-4000-8000-000000000099', 'HONEYSHIELD DECOY', 12, 2029, X'763130484F4E455943415244');
        INSERT INTO autofill (name, value, value_lower, date_created, count)
        VALUES ('email', 'finance_trap@honeyshield.local', 'finance_trap@honeyshield.local', 1735689600, 9);",
    )
    .map_err(|e| format!("SQLite Web Data insert error: {e}"))?;
    Ok(())
}

fn write_kdbx2_decoy(path: &Path) -> Result<(), String> {
    // KDBX2 signature: 03 d9 a2 9a 67 fb 4b b5 + version 3.1 (01 00 03 00) + minimal header + decoy payload
    let mut bytes = Vec::with_capacity(128);
    bytes.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]);
    bytes.extend_from_slice(&[0x01, 0x00, 0x03, 0x00]); // minor=1, major=3
    // End-of-header field (id=0, size=4, data=0D0A0D0A)
    bytes.push(0x00);
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&[0x0d, 0x0a, 0x0d, 0x0a]);
    bytes.extend_from_slice(b"HONEYSHIELD_DECOY_KDBX_PAYLOAD_NON_PRODUCTION");
    fs::write(path, bytes).map_err(|e| format!("Ошибка записи KDBX приманки: {e}"))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn write_minimal_zip_decoy(path: &Path) -> Result<(), String> {
    let filename = b"salaries.txt";
    let payload = b"HONEYSHIELD-DECOY-NON-PRODUCTION\nPayroll_2026_Canary: 18500 USD\n";
    let crc = crc32_ieee(payload);
    let size = payload.len() as u32;
    let name_len = filename.len() as u16;

    let mut zip = Vec::new();
    // Local file header (offset 0)
    zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // signature PK\x03\x04
    zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&size.to_le_bytes());
    zip.extend_from_slice(&size.to_le_bytes());
    zip.extend_from_slice(&name_len.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(filename);
    zip.extend_from_slice(payload);

    let cd_offset = zip.len() as u32;
    // Central directory header
    zip.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // signature PK\x01\x02
    zip.extend_from_slice(&20u16.to_le_bytes()); // version made by
    zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
    zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
    zip.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&size.to_le_bytes());
    zip.extend_from_slice(&size.to_le_bytes());
    zip.extend_from_slice(&name_len.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk number
    zip.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    zip.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip.extend_from_slice(filename);

    let cd_size = (zip.len() as u32) - cd_offset;
    // End of central directory record
    zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes()); // signature PK\x05\x06
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk num
    zip.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    zip.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    zip.extend_from_slice(&1u16.to_le_bytes()); // total entries
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len

    fs::write(path, zip).map_err(|e| format!("Ошибка записи ZIP приманки: {e}"))
}

fn write_minimal_pdf_decoy(path: &Path) -> Result<(), String> {
    let stream_body = "BT /F1 12 Tf 72 720 Td (HONEYSHIELD-DECOY-NON-PRODUCTION Bank Statement) Tj ET";
    let mut pdf = String::from("%PDF-1.4\n");
    let off1 = pdf.len();
    pdf.push_str("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let off2 = pdf.len();
    pdf.push_str("2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    let off3 = pdf.len();
    pdf.push_str("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n");
    let off4 = pdf.len();
    pdf.push_str(&format!(
        "4 0 obj\n<< /Length {} >>\nstream\n{}\nendstream\nendobj\n",
        stream_body.len(),
        stream_body
    ));
    let off5 = pdf.len();
    pdf.push_str("5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");

    let xref_offset = pdf.len();
    pdf.push_str("xref\n0 6\n");
    pdf.push_str("0000000000 65535 f \n");
    pdf.push_str(&format!("{off1:010} 00000 n \n"));
    pdf.push_str(&format!("{off2:010} 00000 n \n"));
    pdf.push_str(&format!("{off3:010} 00000 n \n"));
    pdf.push_str(&format!("{off4:010} 00000 n \n"));
    pdf.push_str(&format!("{off5:010} 00000 n \n"));
    pdf.push_str(&format!(
        "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
    ));

    fs::write(path, pdf.as_bytes()).map_err(|e| format!("Ошибка записи PDF приманки: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use uuid::Uuid;

    #[test]
    fn creates_expanded_valid_file_decoys_across_all_categories() {
        let dir = std::env::temp_dir().join(format!("hs_file_decoys_{}", Uuid::new_v4()));
        let entries = create_file_decoys(&dir).expect("create_file_decoys");
        assert!(entries.len() >= 24, "expected >= 24 file decoys, got {}", entries.len());
        assert_eq!(entries.len(), 30);

        let mut counts: HashMap<DecoyCategory, usize> = HashMap::new();
        for e in &entries {
            assert!(Path::new(&e.path).exists(), "missing decoy file: {}", e.path);
            assert!(!e.description.is_empty());
            *counts.entry(e.category).or_insert(0) += 1;
        }
        assert_eq!(counts.get(&DecoyCategory::Browser), Some(&5));
        assert_eq!(counts.get(&DecoyCategory::CryptoWallet), Some(&7));
        assert_eq!(counts.get(&DecoyCategory::DevSecrets), Some(&9));
        assert_eq!(counts.get(&DecoyCategory::RemoteAccess), Some(&3));
        assert_eq!(counts.get(&DecoyCategory::PasswordManager), Some(&3));
        assert_eq!(counts.get(&DecoyCategory::CanaryDocs), Some(&3));

        // Verify valid SQLite databases
        let root = decoy_root_dir(&dir);
        let login_conn = Connection::open(root.join("Chrome_Default_Backup\\Login Data")).unwrap();
        let login_count: i64 = login_conn
            .query_row("SELECT COUNT(*) FROM logins", [], |r| r.get(0))
            .unwrap();
        assert_eq!(login_count, 1);

        let cookies_conn = Connection::open(root.join("Chrome_Default_Backup\\Cookies")).unwrap();
        let cookie_count: i64 = cookies_conn
            .query_row("SELECT COUNT(*) FROM cookies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cookie_count, 1);

        let web_conn = Connection::open(root.join("Chrome_Default_Backup\\Web Data")).unwrap();
        let card_count: i64 = web_conn
            .query_row("SELECT COUNT(*) FROM credit_cards", [], |r| r.get(0))
            .unwrap();
        assert_eq!(card_count, 1);

        // Verify valid ZIP structure
        let zip_bytes = fs::read(root.join("Canary_Documents\\Tax_Audit_Archive_2026.zip")).unwrap();
        assert_eq!(&zip_bytes[..4], &[0x50, 0x4b, 0x03, 0x04]);
        assert!(zip_bytes.windows(4).any(|w| w == [0x50, 0x4b, 0x05, 0x06]));

        // Verify valid PDF header & footer
        let pdf_bytes = fs::read(root.join("Canary_Documents\\Confidential_Bank_Statements.pdf")).unwrap();
        assert!(pdf_bytes.starts_with(b"%PDF-1.4"));
        assert!(String::from_utf8_lossy(&pdf_bytes).trim_end().ends_with("%%EOF"));

        // Verify KDBX2 signature
        let kdbx_bytes = fs::read(root.join("Password_Vaults\\KeePass_MasterVault.kdbx")).unwrap();
        assert_eq!(&kdbx_bytes[..8], &[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]);

        // Verify SSH decoy non-production marker
        let ssh_rsa = fs::read_to_string(root.join("Dev_Credentials\\.ssh\\id_rsa")).unwrap();
        assert!(ssh_rsa.contains("HONEYSHIELD-DECOY-NON-PRODUCTION"));

        // Verify restore after deletion
        let target = root.join("Canary_Documents\\Tax_Audit_Archive_2026.zip");
        fs::remove_file(&target).unwrap();
        assert!(!target.exists());
        restore_file_decoy(&dir, &target).unwrap();
        assert!(target.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
