//! Storage for the standalone Windows build. No path is taken from the marker.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[cfg(any(not(feature = "managed-portable"), test))]
const MARKER: &str = "aliasmode-portable.json";
#[cfg(any(not(feature = "managed-portable"), test))]
const SCHEMA: &str = include_str!("../../portable/aliasmode-portable.json");

pub(crate) fn plain(path: &Path, directory: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    let redirected = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    };
    #[cfg(not(windows))]
    let redirected = meta.is_symlink();
    if redirected || (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(io::Error::other(format!(
            "Unsafe portable path: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(any(not(feature = "managed-portable"), test))]
fn layout(app: &Path) -> io::Result<PathBuf> {
    if app.file_name() != Some("app".as_ref()) {
        return Err(io::Error::other("Expected the portable app folder"));
    }
    plain(app, true)?;
    let root = app
        .parent()
        .ok_or_else(|| io::Error::other("Missing portable root"))?;
    let marker = root.join(MARKER);
    plain(&marker, false)?;
    if marker.metadata()?.len() > 1024 || fs::read_to_string(marker)?.trim() != SCHEMA.trim() {
        return Err(io::Error::other("Invalid portable manifest"));
    }
    let data = root.join("data");
    fs::create_dir_all(&data)?;
    prepare(data)
}

fn prepare(data: PathBuf) -> io::Result<PathBuf> {
    plain(&data, true)?;
    for path in [&data.join("tmp"), &data.join("webview")] {
        match fs::create_dir(path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            result => result?,
        }
        plain(path, true)?;
    }
    // Reject links before even the first read of config, database or credentials.
    for entry in fs::read_dir(&data)? {
        let entry = entry?;
        #[cfg(feature = "managed-portable")]
        if entry.file_type()?.is_file() {
            crate::managed::single_file(&entry.path())?;
            continue;
        }
        plain(&entry.path(), entry.file_type()?.is_dir())?;
    }
    Ok(data)
}

pub fn resolve(_app: &tauri::AppHandle) -> Result<PathBuf, String> {
    from_exe()
}

// Tauri resolves the sidecar relative to the canonical executable. Use the
// same spelling for the five storage arguments, even after an 8.3 launch.
// Check the original path first so canonicalization cannot hide a junction.
#[cfg(all(windows, any(not(feature = "managed-portable"), test)))]
fn simple_image(exe: &Path) -> io::Result<PathBuf> {
    for dir in exe
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        plain(dir, true)?;
    }
    plain(exe, false)?;
    let physical = fs::canonicalize(exe)?;
    if physical.to_str().is_none() {
        return Err(io::Error::other("Invalid portable executable path"));
    }
    Ok(crate::cli_compatible_windows_path(&physical))
}

#[cfg(not(feature = "managed-portable"))]
pub fn from_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let exe = simple_image(&exe).map_err(|e| e.to_string())?;
    let app = exe.parent().ok_or("Missing application path")?;
    layout(app)
        .map_err(|e| format!("Check {MARKER} and the data folder in the portable package. {e}"))
}

#[cfg(feature = "managed-portable")]
pub fn from_exe() -> Result<PathBuf, String> {
    session().map(|session| session.data.clone())
}

#[cfg(feature = "managed-portable-slim")]
pub fn desktop_runtime() -> Result<&'static crate::slim::Runtime, String> {
    session()?
        .runtime
        .as_ref()
        .ok_or_else(|| "Missing desktop runtime".into())
}

#[cfg(feature = "managed-portable")]
fn session() -> Result<&'static crate::managed::Session, String> {
    // Admission happens once, before Tauri. Shutdown and credential cleanup
    // must keep using this snapshot even when new launches are prohibited.
    static SESSION: std::sync::OnceLock<Result<crate::managed::Session, String>> =
        std::sync::OnceLock::new();
    SESSION
        .get_or_init(|| {
            let session =
                crate::managed::Session::internal("aliasmode.exe").map_err(|e| e.to_string())?;
            prepare(session.data.clone()).map_err(|e| e.to_string())?;
            for key in ["TEMP", "TMP", "TMPDIR"] {
                std::env::set_var(key, session.data.join("tmp"));
            }
            Ok(session)
        })
        .as_ref()
        .map_err(Clone::clone)
}

// Keep the OS lock for the desktop lifetime. An abandoned file is harmless.
pub fn lock(data: &Path) -> io::Result<fs::File> {
    let file = fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(data.join(".desktop.lock"))?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn simple_image_matches_the_sidecar_directory_despite_launch_casing() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Portable Copy").join("app");
        fs::create_dir_all(&app).unwrap();
        let exe = app.join("aliasmode.exe");
        fs::write(&exe, "").unwrap();
        let launch = tmp.path().join(r"PORTABLE COPY\app\aliasmode.exe");
        let expected = crate::cli_compatible_windows_path(&fs::canonicalize(&exe).unwrap());
        assert_eq!(simple_image(&launch).unwrap(), expected);
    }

    #[test]
    fn lock_is_released_without_deleting_the_lock_file() {
        let tmp = tempfile::tempdir().unwrap();
        let first = lock(tmp.path()).unwrap();
        assert!(lock(tmp.path()).is_err());
        drop(first);
        assert!(lock(tmp.path()).is_ok());
    }

    #[test]
    fn refuses_legacy_and_invalid_packages_without_creating_data() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("app");
        fs::create_dir(&app).unwrap();
        fs::write(app.join("portable.txt"), "").unwrap();
        assert!(layout(&app).is_err());
        fs::write(root.path().join(MARKER), "{}").unwrap();
        assert!(layout(&app).is_err());
        assert!(!root.path().join("data").exists());
    }

    #[test]
    fn relocation_preserves_the_database_and_rejects_bad_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("old");
        let moved = tmp.path().join("Новый путь");
        fs::create_dir_all(root.join("app")).unwrap();
        fs::write(root.join(MARKER), SCHEMA).unwrap();
        let data = layout(&root.join("app")).unwrap();
        fs::write(data.join("profiles.sqlite"), b"fixture").unwrap();
        fs::rename(root, &moved).unwrap();
        let relocated = layout(&moved.join("app")).unwrap();
        assert_eq!(relocated, moved.join("data"));
        assert_eq!(
            fs::read(relocated.join("profiles.sqlite")).unwrap(),
            b"fixture"
        );
        fs::remove_dir(relocated.join("webview")).unwrap();
        fs::write(relocated.join("webview"), "").unwrap();
        assert!(layout(&moved.join("app")).is_err());
    }
}
