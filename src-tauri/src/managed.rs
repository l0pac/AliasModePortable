//! Windows admission for stable launchers and the actual desktop/MCP processes.
//! Keep the wire format and sharing modes in sync with portable/managed.ts.
use crate::data_dir::plain;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

const MARKER: &str = include_str!("../../portable/managed-marker.json");
const GUI: &str = "aliasmode.exe";
const MCP: &str = "aliasmode-mcp.exe";
const SIDECAR: &str = "aliasmode-sidecar.exe";
#[cfg(feature = "managed-portable-slim")]
use crate::slim::NODE;
#[cfg(not(feature = "managed-portable-slim"))]
const NODE: &str = "playwright/node/node.exe";

/// Private desktop-to-root signal, distinct from update handoff (43) and probes (42).
pub const MODE_RESTART_EXIT: i32 = 44;

fn require(ok: bool, message: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(message))
    }
}

#[cfg(windows)]
fn supported_volume(root: &Path) -> io::Result<()> {
    use windows::{
        core::HSTRING,
        Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW},
    };
    let drive = root.ancestors().last().unwrap();
    require(
        matches!(drive.components().next(), Some(std::path::Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_))),
        "Local Windows drive required",
    )?;
    let drive = HSTRING::from(drive.as_os_str());
    let mut name = [0u16; 32];
    unsafe {
        // DRIVE_REMOVABLE or DRIVE_FIXED
        require(
            matches!(GetDriveTypeW(&drive), 2 | 3),
            "Local or removable drive required",
        )?;
        GetVolumeInformationW(&drive, None, None, None, None, Some(&mut name))?;
    }
    require(
        name.iter()
            .copied()
            .take_while(|c| *c != 0)
            .eq("NTFS".encode_utf16()),
        "Portable requires NTFS",
    )
}

pub(crate) fn single_file(path: &Path) -> io::Result<()> {
    plain(path, false)?;
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::GetFileInformationByHandle};
        let file = File::options()
            .access_mode(0)
            .custom_flags(0x00200000)
            .open(path)?;
        let mut info = Default::default();
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)? };
        require(info.nNumberOfLinks == 1, "Linked portable file")?;
    }
    Ok(())
}

fn shared(path: &Path) -> io::Result<File> {
    single_file(path)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ only. No waiting, no delete sharing, OPEN_EXISTING.
        options.share_mode(1).custom_flags(0x00200000);
    }
    options.open(path).map_err(|error| {
        if matches!(error.raw_os_error(), Some(32 | 33)) {
            io::Error::new(io::ErrorKind::WouldBlock, "FILE_BUSY")
        } else {
            error
        }
    })
}

fn read(root: &Path, name: &str) -> io::Result<String> {
    let path = root.join(name);
    single_file(&path)?;
    require(
        path.metadata()?.len() <= 1024,
        "Oversized portable metadata",
    )?;
    fs::read_to_string(path)
}

fn absent(root: &Path, name: &str) -> io::Result<()> {
    match fs::symlink_metadata(root.join(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::Error::other(
            "Portable launch blocked or conflicting layout",
        )),
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

const PENDING: &[&str] = &[
    "import.block",
    "import.block.tmp",
    "import-result.json.tmp",
    "update.block",
    "update.block.tmp",
    "journal.json.tmp",
    "current.json.tmp",
    "undo.json.tmp",
    "update-result.json.tmp",
    "revocation-state.json.tmp",
];

fn active(root: &Path) -> io::Result<PathBuf> {
    for name in PENDING {
        absent(root, name)?;
    }
    for name in ["update-work", "portable", "portable.txt"] {
        absent(root, name)?;
    }
    require(
        read(root, "aliasmode-portable.json")? == MARKER.trim(),
        "Invalid managed portable marker",
    )?;
    let pointer = read(root, "current.json")?;
    let id = pointer
        .strip_prefix(r#"{"pair":"sets/"#)
        .and_then(|s| s.strip_suffix(r#""}"#))
        .filter(|s| valid_id(s))
        .ok_or_else(|| io::Error::other("Invalid portable pointer"))?;
    // Only canonical idle state is admissible, including exact types, keys and checksum.
    let payload = format!(r#"{{"schema":1,"active":{{"key":"{id}"}},"tx":null}}"#);
    let digest = hex::encode(Sha256::digest(payload.as_bytes()));
    let journal = format!(
        r#"{{"payload":{},"checksum":"{digest}"}}"#,
        serde_json::to_string(&payload)?
    );
    require(
        read(root, "journal.json")? == journal,
        "Portable recovery required",
    )?;
    let sets = root.join("sets");
    plain(&sets, true)?;
    let pair = sets.join(id);
    plain(&pair, true)?;
    absent(&pair, "aliasmode-portable.json")?;
    let app = pair.join("app");
    plain(&app, true)?;
    for name in ["AliasModePortable.exe", "aliasmode-cli.exe", MCP] {
        single_file(&root.join(name))?;
    }
    for name in [GUI, MCP, SIDECAR] {
        single_file(&app.join(name))?;
    }
    for dir in [
        "playwright",
        #[cfg(not(feature = "managed-portable-slim"))]
        "playwright/node",
        "playwright/agent",
    ] {
        plain(&app.join(dir), true)?;
    }
    #[cfg(not(feature = "managed-portable-slim"))]
    {
        plain(&app.join("firefox"), true)?;
        single_file(&app.join("firefox/aliasmode.exe"))?;
    }
    for name in [
        #[cfg(not(feature = "managed-portable-slim"))]
        NODE,
        "playwright/agent/mcp-host.mjs",
        "playwright/agent/managed-host.mjs",
        "playwright/agent/managed-host.node",
    ] {
        single_file(&app.join(name))?;
    }
    Ok(pair)
}

// Inspect parents from the drive down *before* asking Windows for the long,
// on-disk spelling. Never canonicalize through a junction or file link.
pub fn physical_exe(path: &Path) -> io::Result<PathBuf> {
    #[cfg(windows)]
    supported_volume(path)?;
    for dir in path
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        plain(dir, true)?;
    }
    single_file(path)?;
    let physical = fs::canonicalize(path)?;
    #[cfg(windows)]
    {
        let dos = physical
            .to_str()
            .and_then(|p| p.strip_prefix(r"\\?\"))
            .ok_or_else(|| io::Error::other("Invalid portable executable path"))?;
        let physical = PathBuf::from(dos);
        supported_volume(&physical)?;
        return Ok(physical);
    }
    #[cfg(not(windows))]
    Ok(physical)
}

// Only stable forwarders can ask the root helper to reconcile a crash.
// Never wait behind a running updater or keep a shared gate/session across
// the call. Admission below reacquires the gate and rechecks every invariant.
fn recover_if_pending(root: &Path) -> io::Result<()> {
    let gate = shared(&root.join("gate.lock"))?;
    if PENDING.iter().all(|name| absent(root, name).is_ok()) {
        return Ok(());
    }
    require(
        read(root, "aliasmode-portable.json")? == MARKER.trim(),
        "Invalid managed portable marker",
    )?;
    let helper = root.join("AliasModeUpdate.exe");
    require(physical_exe(&helper)? == helper, "Invalid update helper")?;
    drop(gate);
    use std::process::{Command, Stdio};
    let mut command = Command::new(helper);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let status = command
        .arg("recover")
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    require(status.success(), "Portable recovery failed")
}

pub struct Session {
    _session: File,
    _access: Option<File>,
    pub data: PathBuf,
    pub app: PathBuf,
    #[cfg(feature = "managed-portable-slim")]
    pub runtime: Option<crate::slim::Runtime>,
    #[cfg(feature = "managed-portable-slim")]
    pub full_update: bool,
}

impl Session {
    pub fn launcher(name: &str) -> io::Result<Self> {
        Self::open(name, false)
    }

    pub fn internal(name: &str) -> io::Result<Self> {
        Self::open(name, true)
    }

    pub fn node_host() -> io::Result<Self> {
        Self::internal(NODE)
    }

    fn open(name: &str, internal: bool) -> io::Result<Self> {
        let exe = physical_exe(&env::current_exe()?)?;
        let root = exe
            .ancestors()
            .nth(if cfg!(feature = "managed-portable-slim") && name == NODE {
                2
            } else if internal {
                3 + Path::new(name).components().count()
            } else {
                1
            })
            .ok_or_else(|| io::Error::other("Missing portable root"))?;
        // Never allow an interactive launch through the private probe copy.
        if root.file_name() == Some("update-work".as_ref())
            && root.parent().is_some_and(|p| {
                absent(p, "update.block").is_err() || absent(p, "import.block").is_err()
            })
        {
            let args = env::args_os().skip(1).collect::<Vec<_>>();
            let probe = match name {
                "AliasModePortable.exe" | GUI => {
                    args.iter().eq(["--background", "--portable-update-probe"])
                }
                "aliasmode-cli.exe" => {
                    args.len() == 2
                        && (args[0] == "__portable-check" || args[0] == "__portable-migrate")
                }
                MCP if !internal => args.iter().eq(["version"]),
                _ => false,
            };
            require(probe, "Private update workspace")?;
        }
        if !internal {
            require(exe == physical_exe(&root.join(name))?, "Misplaced launcher")?;
            recover_if_pending(root)?;
        }
        let _gate = shared(&root.join("gate.lock"))?;
        let session = shared(&root.join("session.lock"))?;
        let pair = active(root)?;
        let app = pair.join("app");
        let expected = if internal && !(cfg!(feature = "managed-portable-slim") && name == NODE) {
            app.join(name)
        } else {
            root.join(name)
        };
        require(
            exe == physical_exe(&expected)?,
            "Inactive or misplaced portable executable",
        )?;
        let data = pair.join("data");
        // Bun 1.2 on Windows can lose non-ASCII inherited environment values.
        let app_hex = hex::encode(app.as_os_str().as_encoded_bytes());
        let data_hex = hex::encode(data.as_os_str().as_encoded_bytes());
        let run = env::var_os("ALIASMODE_PORTABLE_RUN");
        let expected_data = env::var_os("ALIASMODE_PORTABLE_DATA");
        let expected_app = env::var_os("ALIASMODE_PORTABLE_APP");
        match (run, expected_data, expected_app) {
            (None, None, None) if name != NODE => {
                env::set_var(
                    "ALIASMODE_PORTABLE_RUN",
                    hex::encode(rand::random::<[u8; 16]>()),
                );
                env::set_var("ALIASMODE_PORTABLE_APP", app_hex);
                env::set_var("ALIASMODE_PORTABLE_DATA", data_hex);
            }
            (Some(run), Some(d), Some(a))
                if run.to_str().is_some_and(valid_id)
                    && d == data_hex.as_str()
                    && a == app_hex.as_str() =>
            {
                ()
            }
            _ => return Err(io::Error::other("Portable launch context mismatch")),
        }
        // Root forwarders never open user data. The importing sidecar needs
        // exclusive access while replacing the initially empty directory.
        let access = if internal {
            Some(shared(&root.join("access.lock"))?)
        } else {
            None
        };
        plain(&data, true)?;
        #[cfg(feature = "managed-portable-slim")]
        let full_update = crate::slim::check_layout(root, &app, internal)?;
        Ok(Self {
            #[cfg(feature = "managed-portable-slim")]
            full_update,
            #[cfg(feature = "managed-portable-slim")]
            runtime: if name == GUI || name == NODE {
                Some(crate::slim::Runtime::open(root, Some(&app))?)
            } else {
                None
            },
            _session: session,
            _access: access,
            data,
            app,
        })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn physical_image_uses_disk_spelling_and_refuses_hardlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("AliasModePortable.exe");
        fs::write(&file, []).unwrap();
        let other_case = PathBuf::from(file.to_str().unwrap().to_ascii_lowercase());
        assert_eq!(
            physical_exe(&other_case).unwrap(),
            physical_exe(&file).unwrap()
        );
        assert_eq!(
            physical_exe(&other_case).unwrap().file_name().unwrap(),
            "AliasModePortable.exe"
        );
        fs::hard_link(&file, tmp.path().join("aliasmode-cli.exe")).unwrap();
        assert!(physical_exe(&other_case).is_err());
    }

    #[test]
    fn gate_and_session_have_separate_lifetimes() {
        let root = tempfile::tempdir().unwrap();
        let gate = root.path().join("gate.lock");
        let session = root.path().join("session.lock");
        let exclusive = |path: &Path| File::options().read(true).share_mode(0).open(path);
        assert!(shared(&session).is_err());
        fs::write(&gate, []).unwrap();
        fs::write(&session, []).unwrap();
        let admission = shared(&gate).unwrap();
        let first = shared(&session).unwrap();
        let second = shared(&session).unwrap();
        assert!(exclusive(&gate).is_err());
        drop(admission);
        let deny = exclusive(&gate).unwrap();
        assert!(shared(&gate).is_err());
        drop(first);
        assert!(exclusive(&session).is_err());
        drop(second);
        let helper = exclusive(&session).unwrap();
        assert!(shared(&session).is_err());
        drop(helper);
        drop(deny);
        assert!(shared(&gate).is_ok());
        assert!(shared(&session).is_ok());
    }

    #[test]
    fn refuses_hardlinked_metadata() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("current.json");
        fs::write(&path, "{}").unwrap();
        fs::hard_link(&path, root.path().join("second")).unwrap();
        assert!(read(root.path(), "current.json").is_err());
    }
}
