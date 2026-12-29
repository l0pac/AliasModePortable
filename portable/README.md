# Windows portable development build

Текущий Slim тестовый ZIP с лаунчером в корне описан в [Управляемом Portable](MANAGED.md). Ниже описана отдельная простая beta.82 сборка для локальной разработки; форматы каталогов различаются.

Для проверки beta.82 сделайте отдельную копию всей папки. Сохраните исходную сборку чистой и не распаковывайте её поверх существующей установки.
В копии запустите `app\aliasmode.exe`. Для запуска нужен системный WebView2.
Проверяйте копию на вымышленном профиле. Может потребоваться повторный вход. Автоматические обновления отключены.
Для перемещения полностью закройте все процессы копии. Храните `data`, `app` и маркер вместе.
Импортируйте данные до первого запуска копии. Используйте только закрытую совместимую базу Local. Рабочие данные пока не используйте.

This fork adds a separate Windows x64 build. It has no installer. Close all of its processes before copying the entire folder. Start `app\aliasmode.exe` in the copy. A new copy without data starts empty. Never unpack the application over an existing installation or mix databases.

| Location | Role |
| --- | --- |
| `aliasmode-portable.json` | Required format marker. Keep it unchanged. |
| `app\` | GUI, CLI, MCP, Firefox and Playwright resources |
| `data\` | Local database, profiles, logs, WebView2 state and runtime descriptor |

The compiled CLI and MCP helper resolve paths from the package regardless of their working directory. Portable desktop automation uses loopback port 50401. Configure external MCP clients with the new absolute helper path after moving the folder. Run only one portable desktop at a time.

In the beta.82 portable build, the desktop and helpers always use `data\` and `data\runtimes\` inside the package. They ignore `ALIASMODE_DEFAULT_DATA_DIR`, `ALIASMODE_DATA_DIR`, `ALIASMODE_RUNTIMES_DIR` and `data\storage-location.json`. Storage settings are read-only. The folder picker and storage validation, migration and reset commands are disabled. Move the entire closed package to change its location.

## Local checks

Use Windows x64, PowerShell 7, Rust with the MSVC toolchain and Windows SDK, WebView2 Runtime, and Bun **1.2.21** on PATH. The MCP integration failed with Bun 1.4.3. Download [the pinned Firefox zip](https://github.com/aliasmode/aliasmode-firefox/releases/download/aliasmode-runtime-159.0-beta.43-r3/aliasmode-159.0-beta.43-win.x86_64.zip) and keep its filename. The build verifies both the archive and executable hashes.

```powershell
$env:ALIASMODE_FIREFOX_ARCHIVE = Join-Path $HOME 'Downloads\aliasmode-159.0-beta.43-win.x86_64.zip'
bun install --frozen-lockfile
bun run typecheck
bun test ./portable/import.test.ts ./portable/layout.test.ts ./paths.test.ts ./storage-location.test.ts
bun scripts/build-portable.ts --debug
cargo test --locked --manifest-path src-tauri/Cargo.toml --features portable --lib -- data_dir::tests storage_location::tests sidecar::tests runtime_descriptor::tests
pwsh -NoProfile -File scripts/test-portable.ps1
```

The build refuses to replace an existing output under `dist`. It downloads the pinned Node runtime and verifies its archive hash. The smoke test copies the clean package to a new temporary directory with isolated AppData folders and creates a synthetic local profile through MCP. It checks writable decoy paths, the storage API and rejected relocation requests, then reopens the profile after a folder move and an offline import. It also checks refusal to overwrite data and rejection of a corrupt marker. A successful run removes its own temporary copy.

## Import into an unused package

These instructions cover the simple package. For managed builds use the [root CLI and managed import instructions](MANAGED.md).

The compiled sidecar accepts an explicit, offline Local data directory. Before starting the new package, close the source and its browsers, keep a separate backup and specify the actual source version. Run this from the new package root.

```powershell
.\app\aliasmode-sidecar.exe portable-import --from "C:\Offline copy\data" --version 0.1.0-beta.82
```

The operator-supplied version must match. The importer copies the Local database, profile directories, config, tray settings and extensions to a temporary directory and verifies hashes. It opens only the staged `profiles.sqlite` read-only, checks SQLite integrity and compares table and column metadata against a fresh in-memory store. The `profiles` table must include ordinary nullable `notes TEXT` and `cloud_version INTEGER` columns. Column order can vary. The proxy_exits and proxy_links tables and the nullable profiles.ip_check_proxy column are also required. Older databases labeled beta.82 still fail. The importer does not upgrade the source or the copy. A failed check discards staging before activation.

The importer refuses to merge into existing data. It rejects active sessions, pending writes, Cloud mode, a local API key and linked paths. It does not import storage pointers, logs, queued jobs, downloaded engines or Windows credentials. Schema compatibility does not prove the source version or origin. Treat the source as trusted and confidential. Never use a live store or a folder from an unknown third party.

## Upstream preflight

Run `pwsh -NoProfile -File scripts/check-portable-upstream.ps1 -Tag v0.1.0-beta.82` in the repository to check a specific release against committed HEAD. Without a tag the check uses the most recently published beta. It fetches a candidate reference and computes the merge tree without changing the branch, index or files. A conflict fails the job. A clean merge is only a preflight result.

See the [daily read-only release check and Windows Slim build](MANAGED.md#ежедневная-проверка-upstream). The original Portable Windows workflow keeps the manual tag preflight and the separate PR build and relocation checks. Neither workflow publishes or installs updates.

## Limits

This is a local development build based on beta.82. The upstream installer update commands are blocked. There is no signed public update channel yet. The workflow tests a candidate and has no publishing permissions.

Windows Credential Manager entries are scoped to this copy's path. Moving the folder or reinstalling Windows can require signing in again. Site sessions, managed secrets, cloud synchronization and third-party extensions have separate portability limits. Keep an independent backup. Treat the whole data folder as confidential. Do not copy credentials or data from a running installation. Never distribute a used package.

Windows and external browsers can maintain OS state. The smoke test does not certify a clean Windows reinstall, a second physical computer, or a full audit of browser writes. A public release still needs a review of bundled third-party licenses and corresponding source obligations.
