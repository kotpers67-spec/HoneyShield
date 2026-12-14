# HoneyShield

Лёгкий антивирус-ловушка для Windows на **Rust + Tauri v2 (WebView2)**, который ловит стиллеры на приманках в реальном времени, блокирует им доступ в сеть на уровне ядра и изолирует в шифрованный карантин.

## Ключевые возможности
- **Приманки для стиллеров (DecoyEngine):** фейковые профили браузеров (`Login Data` SQLite), криптокошельки (`Exodus`, `MetaMask`), `.env`/AWS-секреты и записи в Windows Credential Manager.
- **Мгновенный перехват (ETW `Microsoft-Windows-Kernel-File`):** определение `PID` и пути к процессу за миллисекунды с защитой системных процессов (Allowlist + `WinVerifyTrust`).
- **Блокировка сети на уровне ядра (WFP):** добавление правил `FWP_ACTION_BLOCK` для IPv4/IPv6 через Windows Filtering Platform.
- **Заморозка и Карантин:** `NtSuspendProcess` -> `TerminateProcess` -> шифрованная изоляция (`.hsquar`) с возможностью удалить навсегда или восстановить.
- **Быстрый сканер `VirusTotal/yara-x`:** многопоточное сканирование (`jwalk` + `rayon`), встроенные правила на стиллеры/шифровальщики, расчёт энтропии Шеннона и проверка цифровых подписей.
- **Установщик на WebView2:** многошаговый мастер с вшитым `MicrosoftEdgeWebview2Setup.exe`, поддержкой тем Dark/Light, автозапуском и деинсталлятором (`--uninstall`).

## Сборка из исходников
```powershell
# 1. Сборка фронтенда и релизного HoneyShield.exe
pnpm install
pnpm build
cd src-tauri
cargo build --release

# 2. Сборка WebView2-установщика
cd ..\installer-tauri
pnpm build
cd src-tauri
$env:HS_BIN_PATH = "..\..\src-tauri\target\release\honeyshield.exe"
cargo build --release
```

## Требования
- Windows 10 / 11 (x64)
- Запуск от имени администратора (UAC) для работы ETW-монитора и WFP-фаервола.
