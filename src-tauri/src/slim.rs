//! Windows x64 bootstrap. No interpreter, shell, PATH lookup or package manager
//! participates in fetching or verifying runtime payloads.
use crate::managed::{physical_exe, single_file};
use reqwest::{redirect::Policy, Client};
use sha2::{Digest, Sha256, Sha512};
use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Cursor, Read, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use windows::{
    core::HSTRING,
    Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{GetFileInformationByHandle, MoveFileExW, MOVEFILE_WRITE_THROUGH},
    },
};

pub const SIDE: &str = "playwright/agent/sidecar.js";
pub const UPDATE: &str = "slim/AliasModeUpdate.js";
pub const NODE: &str = "runtime/node.exe";
const CONFIG: &[u8] = b"# AliasMode\n";
const LIMIT: u64 = 128 * 1024 * 1024;

struct Image {
    url: &'static str,
    archive: &'static str,
    entry: &'static str,
    name: &'static str,
    sha: &'static str,
}
const BUN: Image = Image {
    url:
        "https://github.com/oven-sh/bun/releases/download/bun-v1.2.21/bun-windows-x64-baseline.zip",
    archive: "23f2df1f40d963e5b6104e1a565df992aab8968da5004f460617073843b8b8be",
    entry: "bun-windows-x64-baseline/bun.exe",
    name: "bun.exe",
    sha: "3317ecb8c97997ad4e3e48faf133a2bc58feab9fb7c73d7551c7a2cfefa0934a",
};
const NODE_JS: Image = Image {
    url: "https://nodejs.org/dist/v22.23.2/node-v22.23.2-win-x64.zip",
    archive: "1177b4137ba5adaa56354ae40f1080c7450e8ae09cecb47da459d1c52ac99f97",
    entry: "node-v22.23.2-win-x64/node.exe",
    name: "node.exe",
    sha: "0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4",
};
const WEBGL_DATA: &str = "webgl_data.db";
const CAMOUFOX_URL: &str = "https://registry.npmjs.org/camoufox-js/-/camoufox-js-0.12.0.tgz";
// SHA-512 SRI from the camoufox-js@0.12.0 entry in bun.lock.
const CAMOUFOX_ARCHIVE_SHA512: &str = "5af5ab48be881fb362c6b981e0f33534e0f1f5c63647e57f8eff63ae61cc5654782073f7ba178feb0861bf4c6ca1584594a204ae4cb9698c7bb80ee810203f4e";
const WEBGL_DATA_SHA256: &str = "d293cabe7b546bf4ac3a2fb6c3cb6aee9891910659299d61fa2c88944d38c45d";
const CAMOUFOX_ENTRY: &str = "package/dist/data-files/webgl_data.db";

fn check(ok: bool) -> io::Result<()> {
    ok.then_some(())
        .ok_or_else(|| io::Error::other("Invalid Slim runtime or bundle"))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn unpack_camoufox(bytes: Vec<u8>, archive_sha512: &str, file_sha256: &str) -> io::Result<Vec<u8>> {
    check(hex::encode(Sha512::digest(&bytes)) == archive_sha512)?;
    let decoder = flate2::read::GzDecoder::new(Cursor::new(bytes));
    let mut archive = tar::Archive::new(decoder);
    for item in archive.entries()? {
        let entry = item?;
        if entry.path()? == Path::new(CAMOUFOX_ENTRY) {
            check(entry.header().entry_type().is_file() && entry.size() <= LIMIT)?;
            let mut data = Vec::with_capacity(entry.size() as usize);
            entry.take(LIMIT + 1).read_to_end(&mut data)?;
            check(data.len() as u64 <= LIMIT && digest(&data) == file_sha256)?;
            return Ok(data);
        }
    }
    Err(io::Error::other("Missing pinned Camoufox WebGL data"))
}

fn unpack(image: &Image, bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    check(digest(&bytes) == image.archive)?;
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))?;
    // Never use an archive member as a filesystem path.
    let entry = zip.by_name(image.entry)?;
    check(entry.is_file() && entry.size() <= LIMIT)?;
    let mut exe = Vec::with_capacity(entry.size() as usize);
    entry.take(LIMIT + 1).read_to_end(&mut exe)?;
    check(exe.len() as u64 <= LIMIT && digest(&exe) == image.sha)?;
    Ok(exe)
}

async fn fetch(image: &Image) -> io::Result<Vec<u8>> {
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .no_gzip()
        .redirect(Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() == 1
                && attempt.previous()[0].host_str() == Some("github.com")
                && url.scheme() == "https"
                && url.port().is_none()
                && url.host_str() == Some("release-assets.githubusercontent.com")
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(io::Error::other)?;
    let mut response = client
        .get(image.url)
        .send()
        .await
        .map_err(io::Error::other)?;
    check(response.status() == 200 && response.content_length().unwrap_or(0) <= LIMIT)?;
    let mut bytes = vec![];
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        check((bytes.len() + chunk.len()) as u64 <= LIMIT)?;
        bytes.extend_from_slice(&chunk);
    }
    unpack(image, bytes)
}

async fn fetch_webgl_data() -> io::Result<Vec<u8>> {
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .no_gzip()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(io::Error::other)?;
    let mut response = client
        .get(CAMOUFOX_URL)
        .send()
        .await
        .map_err(io::Error::other)?;
    check(response.status() == 200 && response.content_length().unwrap_or(0) <= LIMIT)?;
    let mut bytes = vec![];
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        check((bytes.len() + chunk.len()) as u64 <= LIMIT)?;
        bytes.extend_from_slice(&chunk);
    }
    unpack_camoufox(bytes, CAMOUFOX_ARCHIVE_SHA512, WEBGL_DATA_SHA256)
}

// Pin the actual object, not just its spelling. OPEN_REPARSE_POINT avoids
// following a last-component swap. Keep the handles through child exit.
fn pin(path: &Path, directory: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        // Renaming a child on NTFS requires write sharing on its parent.
        // Never allow deleting/replacing a pinned directory or writing a file.
        .share_mode(if directory { 3 } else { 1 })
        .custom_flags(0x00200000 | if directory { 0x02000000 } else { 0 })
        .open(path)?;
    let meta = file.metadata()?;
    check(meta.file_attributes() & 0x400 == 0 && meta.is_dir() == directory)?;
    if !directory {
        let mut info = Default::default();
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)? };
        check(info.nNumberOfLinks == 1 && physical_exe(path)? == path)?;
    }
    Ok(file)
}

fn file_id(file: &File) -> io::Result<(u32, u32, u32)> {
    let mut info = Default::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)? };
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

fn verified(path: &Path, sha: &str) -> io::Result<File> {
    let mut file = pin(path, false)?;
    check(file.metadata()?.len() <= LIMIT)?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    check(hex::encode(hash.finalize()) == sha)?;
    Ok(file)
}

fn install(root: &Path, cache: &Path) -> io::Result<()> {
    check(env::var_os("ALIASMODE_RUNTIME_OFFLINE").is_none())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let bun = rt.block_on(fetch(&BUN))?;
    let node = rt.block_on(fetch(&NODE_JS))?;
    let webgl = rt.block_on(fetch_webgl_data())?;
    publish(root, cache, &bun, &node, &webgl)
}

fn publish(root: &Path, cache: &Path, bun: &[u8], node: &[u8], webgl: &[u8]) -> io::Result<()> {
    let stage = root.join(format!(
        ".runtime-{}",
        hex::encode(rand::random::<[u8; 16]>())
    ));
    fs::create_dir(&stage)?;
    let dir = pin(&stage, true)?;
    let identity = file_id(&dir)?;
    let files = [
        (BUN.name, bun),
        (NODE_JS.name, node),
        (WEBGL_DATA, webgl),
        ("empty.toml", CONFIG),
    ];
    for (name, bytes) in files {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(stage.join(name))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    drop(dir);
    // No REPLACE_EXISTING. A racing winner must pass the same checks below.
    // A scanner can briefly keep an image open immediately after flush.
    // Retry only sharing/access conflicts on the same unique source.
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    loop {
        let Err(e) = (unsafe {
            MoveFileExW(
                &HSTRING::from(stage.as_os_str()),
                &HSTRING::from(cache.as_os_str()),
                MOVEFILE_WRITE_THROUGH,
            )
        }) else {
            return Ok(());
        };
        // windows::Error wraps the Win32 status in HRESULT_FROM_WIN32.
        let error = io::Error::from_raw_os_error(e.code().0 & 0xffff);
        if matches!(error.raw_os_error(), Some(5 | 32 | 33)) && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(150));
            continue;
        }
        if fs::symlink_metadata(cache).is_err() {
            return Err(error);
        }
        let guard = pin(&stage, true)?;
        check(file_id(&guard)? == identity)?;
        for (name, _) in files {
            single_file(&stage.join(name))?;
            fs::remove_file(stage.join(name))?;
        }
        drop(guard);
        fs::remove_dir(stage)?;
        return Ok(());
    }
}

fn runtime_root(root: &Path) -> &Path {
    if root.file_name() == Some("update-work".as_ref()) {
        if let Some(parent) = root.parent() {
            if ["import.block", "update.block"]
                .iter()
                .any(|name| parent.join(name).exists())
            {
                return parent;
            }
        }
    }
    root
}

/// Only the stable root launchers can outlive a transition to a signed
/// protocol 2 (full) app. Test-local and internal Slim programs always
/// require the pinned JS layout, regardless of files added to the set.
pub(crate) fn check_layout(root: &Path, app: &Path, internal: bool) -> io::Result<bool> {
    let script = app.join(SIDE);
    if internal
        || option_env!("SLIM_SIGNED_UPDATES") != Some("yes")
        || !matches!(fs::symlink_metadata(&script),Err(error) if error.kind() == io::ErrorKind::NotFound)
    {
        single_file(&script)?;
        return Ok(false);
    }
    crate::data_dir::plain(&app.join("playwright/node"), true)?;
    single_file(&app.join("playwright/node/node.exe"))?;
    crate::data_dir::plain(&app.join("firefox"), true)?;
    single_file(&app.join("firefox/aliasmode.exe"))?;
    // The private migration/check workspace is verified by the updater
    // before staging. Its package origin is written only after migration.
    if runtime_root(root) == root {
        use std::{os::windows::process::CommandExt, process::Stdio};
        let runtime = Runtime::open(root, None)?;
        let status = runtime
            .command()
            .arg("__verify-full-set")
            .current_dir(root)
            .creation_flags(0x08000000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        check(status.success())?;
    }
    Ok(true)
}

pub struct Runtime {
    _pins: Vec<File>,
    pub bun: PathBuf,
    pub args: Vec<OsString>,
}

impl Runtime {
    pub fn open(root: &Path, app: Option<&Path>) -> io::Result<Self> {
        let base = runtime_root(root);
        let mut pins = Vec::new();
        for path in root
            .ancestors()
            .take_while(|p| p.parent().is_some())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            pins.push(pin(path, true)?);
        }
        let assets = base.join("slim");
        pins.push(pin(&assets, true)?);
        let manifest: Vec<(String, String)> =
            serde_json::from_str(option_env!("SLIM_ASSETS").unwrap_or(""))?;
        for (name, sha) in manifest {
            check(Path::new(&name).file_name() == Some(name.as_ref()))?;
            pins.push(verified(&assets.join(name), &sha)?);
        }
        let cache = base.join("runtime");
        let (script, sha) = if let Some(app) = app {
            let script = app.join(SIDE);
            for dir in script
                .ancestors()
                .skip(1)
                .take_while(|p| *p != root)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                pins.push(pin(dir, true)?);
            }
            (script, option_env!("SLIM_SIDE_SHA"))
        } else {
            (root.join(UPDATE), option_env!("SLIM_UPDATE_SHA"))
        };
        pins.push(verified(&script, sha.unwrap_or(""))?);
        match fs::symlink_metadata(&cache) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && base == root => install(root, &cache)?,
            Err(e) => return Err(e),
            Ok(_) => (),
        }
        pins.push(pin(&cache, true)?);
        check(fs::read_dir(&cache)?.count() == 4)?;
        for image in [&BUN, &NODE_JS] {
            pins.push(verified(&cache.join(image.name), image.sha)?);
        }
        pins.push(verified(&cache.join(WEBGL_DATA), WEBGL_DATA_SHA256)?);
        let config = cache.join("empty.toml");
        pins.push(verified(&config, &digest(CONFIG))?);
        Ok(Self {
            _pins: pins,
            bun: cache.join(BUN.name),
            args: vec![
                "--no-install".into(),
                format!("--config={}", config.display()).into(),
                format!("--env-file={}", config.display()).into(),
                script.into_os_string(),
            ],
        })
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.bun);
        cmd.env_clear().envs(environment()).args(&self.args);
        cmd
    }
}

pub fn environment() -> impl Iterator<Item = (OsString, OsString)> {
    env::vars_os()
        .filter(|(k, _)| {
            let key = k.to_string_lossy().to_ascii_uppercase();
            !key.starts_with("BUN_") && !key.starts_with("BUNFIG") && !key.starts_with("NODE_")
        })
        .chain([("BUN_DISABLE_TELEMETRY".into(), "1".into())])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_publication_never_mixes_images_or_overwrites_a_winner() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let _guard = pin(root, true).unwrap();
        let cache = root.join("runtime");
        std::thread::scope(|scope| {
            for id in [b"one", b"two"] {
                let target = &cache;
                scope.spawn(move || publish(root, target, id, id, id).unwrap());
            }
        });
        let winner = fs::read(cache.join(BUN.name)).unwrap();
        assert!(winner == b"one" || winner == b"two");
        assert_eq!(fs::read(cache.join(NODE_JS.name)).unwrap(), winner);
        assert_eq!(fs::read(cache.join(WEBGL_DATA)).unwrap(), winner);
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    #[test]
    fn camoufox_archive_and_webgl_file_are_both_pinned() {
        use flate2::{write::GzEncoder, Compression};
        use tar::{Builder, Header};
        let data = b"synthetic sqlite bytes";
        let mut raw = vec![];
        {
            let encoder = GzEncoder::new(&mut raw, Compression::default());
            let mut tar = Builder::new(encoder);
            let mut header = Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, CAMOUFOX_ENTRY, &data[..])
                .unwrap();
            tar.finish().unwrap();
        }
        let archive_sha = hex::encode(Sha512::digest(&raw));
        let file_sha = digest(data);
        assert_eq!(
            unpack_camoufox(raw.clone(), &archive_sha, &file_sha).unwrap(),
            data
        );
        assert!(unpack_camoufox(raw.clone(), "00", &file_sha).is_err());
        assert!(unpack_camoufox(raw, &archive_sha, "00").is_err());
    }

    #[test]
    fn refuses_bad_archives_and_links() {
        for image in [&BUN, &NODE_JS] {
            assert!(unpack(image, vec![]).is_err());
        }
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("image.exe");
        fs::write(&file, b"exe").unwrap();
        let sha = digest(b"exe");
        let guard = verified(&file, &sha).unwrap();
        assert!(fs::write(&file, b"bad").is_err());
        assert!(fs::rename(&file, tmp.path().join("renamed")).is_err());
        drop(guard);
        assert!(verified(&file, &digest(b"bad")).is_err());
        fs::hard_link(&file, tmp.path().join("alias")).unwrap();
        assert!(verified(&file, &sha).is_err());
    }
}
