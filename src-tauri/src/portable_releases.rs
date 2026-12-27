//! Managed builds replace the installer bridge at compile time. Only fixed helper
//! verbs and a previously authenticated decision cross the process boundary.
use crate::{data_dir, managed, shutdown, sidecar::SidecarSupervisor};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read},
    path::PathBuf,
    process::{ChildStdin, Command, Stdio},
    time::Duration,
};
use tauri::{ipc::Channel, AppHandle, Manager};
use tokio::sync::Mutex;

const INVALID: &str = "portable:INVALID_INSTALLED_ROOT";
const BUSY: &str = "portable:FILE_BUSY";
const CHANGED: &str = "portable:PINNED_HASH_MISMATCH";

#[derive(Default)]
pub struct UpdateCoordinator(Mutex<Option<Pin>>);

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    digest: String,
    sha256: String,
}

fn sha(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn root() -> Result<PathBuf, String> {
    let data = data_dir::from_exe().map_err(|_| INVALID)?;
    data.ancestors()
        .nth(3)
        .map(PathBuf::from)
        .ok_or_else(|| INVALID.into())
}

fn helper() -> Result<Command, String> {
    let root = root()?;
    let path = root.join("AliasModeUpdate.exe");
    if managed::physical_exe(&path).map_err(|_| INVALID)? != path {
        return Err(INVALID.into());
    }
    let mut command = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    // A restart must establish a fresh session and resolve the new pair.
    for (name, _) in env::vars_os() {
        let key = name.to_string_lossy().to_ascii_uppercase();
        if ["ALIASMODE_", "WEBVIEW2_", "BUN_", "NODE_", "SSL_"]
            .iter()
            .any(|prefix| key.starts_with(prefix))
            || matches!(key.as_str(), "HTTPS_PROXY" | "HTTP_PROXY" | "ALL_PROXY")
        {
            command.env_remove(name);
        }
    }
    command
        .current_dir(root)
        .env("TEMP", ".")
        .env("TMP", ".")
        .env("TMPDIR", ".")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(command)
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "lowercase", deny_unknown_fields)]
enum Reply {
    Current {},
    Offer {
        version: String,
        build: u64,
        size: u64,
        sha256: String,
        digest: String,
    },
    Refused {
        code: String,
    },
    Download {
        downloaded: u64,
        total: u64,
    },
    Verify {},
    Drain {},
}

fn read_reply(reader: &mut impl BufRead) -> Result<Reply, String> {
    let mut line = Vec::new();
    reader
        .take(2048)
        .read_until(b'\n', &mut line)
        .map_err(|_| INVALID)?;
    if line.last() != Some(&b'\n') {
        return Err(INVALID.into());
    }
    match serde_json::from_slice(&line).map_err(|_| INVALID)? {
        Reply::Refused { code }
            if code.len() <= 64 && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') =>
        {
            Err(format!("portable:{code}"))
        }
        reply => Ok(reply),
    }
}

fn check() -> Result<(Value, Option<Pin>), String> {
    let mut child = helper()?.arg("feed-check").spawn().map_err(|_| INVALID)?;
    let reply = read_reply(&mut BufReader::new(child.stdout.take().ok_or(INVALID)?))?;
    if !child.wait().map_err(|_| INVALID)?.success() {
        return Err(INVALID.into());
    }
    let current = env!("CARGO_PKG_VERSION");
    match reply {
        Reply::Current {} => Ok((
            json!({"state":"upToDate","currentVersion":current,"portable":true}),
            None,
        )),
        Reply::Offer {
            version,
            build,
            size,
            sha256,
            digest,
        } if sha(&digest)
            && sha(&sha256)
            && semver::Version::parse(&version).is_ok()
            && build > 0
            && size > 0 =>
        {
            Ok((
                json!({"state":"available","currentVersion":current,"version":version,"highlights":[],
                "portable":true,"build":build,"size":size,"sha256":sha256,"digest":digest}),
                Some(Pin { digest, sha256 }),
            ))
        }
        _ => Err(INVALID.into()),
    }
}

#[tauri::command]
pub async fn check_for_updates(
    coordinator: tauri::State<'_, UpdateCoordinator>,
) -> Result<Value, String> {
    let mut guard = coordinator.0.try_lock().map_err(|_| BUSY)?;
    *guard = None;
    let (status, pin) = tokio::time::timeout(
        Duration::from_secs(130),
        tauri::async_runtime::spawn_blocking(check),
    )
    .await
    .map_err(|_| "portable:FEED_UNAVAILABLE")?
    .map_err(|_| INVALID)??;
    *guard = pin;
    Ok(status)
}

fn prepare(pin: Pin, progress: Channel<Value>) -> Result<ChildStdin, String> {
    let mode = if crate::background_requested(env::args_os()) {
        "background"
    } else {
        "normal"
    };
    let mut child = helper()?
        .arg("feed-install")
        .arg(pin.digest)
        .arg(std::process::id().to_string())
        .arg(mode)
        .spawn()
        .map_err(|_| INVALID)?;
    let mut reader = BufReader::new(child.stdout.take().ok_or(INVALID)?);
    let mut verifying = false;
    for _ in 0..105 {
        let event = match read_reply(&mut reader)? {
            Reply::Download { downloaded, total }
                if !verifying && downloaded <= total && total > 0 && total <= 1 << 31 =>
            {
                json!({"phase":"downloading","downloadedBytes":downloaded,"totalBytes":total,"percent":downloaded*100/total})
            }
            Reply::Verify {} if !verifying => {
                verifying = true;
                json!({"phase":"verifying"})
            }
            Reply::Drain {} if verifying => {
                progress
                    .send(json!({"phase":"closingBrowsers"}))
                    .map_err(|_| INVALID)?;
                return child.stdin.take().ok_or_else(|| INVALID.into());
            }
            _ => return Err(INVALID.into()),
        };
        progress.send(event).map_err(|_| INVALID)?;
    }
    Err(INVALID.into())
}

fn consume(offer: &mut Option<Pin>, echoed: Pin) -> Result<Pin, String> {
    offer
        .take()
        .filter(|pin| *pin == echoed && sha(&pin.digest) && sha(&pin.sha256))
        .ok_or_else(|| CHANGED.into())
}

#[tauri::command]
pub async fn update_now(
    app: AppHandle,
    sidecar: tauri::State<'_, SidecarSupervisor>,
    coordinator: tauri::State<'_, UpdateCoordinator>,
    pin: Pin,
    on_progress: Channel<Value>,
) -> Result<(), String> {
    let mut guard = coordinator.0.try_lock().map_err(|_| BUSY)?;
    let checked = consume(&mut guard, pin)?;
    let close = app
        .state::<std::sync::Arc<shutdown::CloseState>>()
        .inner()
        .clone();
    if !close.claim_update() {
        return Err(BUSY.into());
    }
    let prepared = tokio::time::timeout(
        Duration::from_secs(40 * 60),
        tauri::async_runtime::spawn_blocking(move || prepare(checked, on_progress)),
    )
    .await;
    let pipe = match prepared {
        Ok(Ok(Ok(pipe))) => pipe,
        Ok(Ok(Err(error))) => {
            close.release();
            return Err(error);
        }
        Ok(Err(_)) => {
            close.release();
            return Err(INVALID.into());
        }
        Err(_) => {
            close.release();
            return Err("portable:FEED_UNAVAILABLE".into());
        }
    };
    shutdown::finish_managed_update(app, &sidecar, pipe).await
}

#[tauri::command]
pub fn last_update_result() -> Result<Option<Value>, String> {
    let path = root()?.join("update-result.json");
    if !path.try_exists().map_err(|_| INVALID)? {
        return Ok(None);
    }
    managed::single_file(&path).map_err(|_| INVALID)?;
    let mut bytes = vec![];
    fs::File::open(path)
        .map_err(|_| INVALID)?
        .take(1025)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    let record: Value = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    if bytes.len() > 1024
        || record["schema"] != 1
        || !matches!(record["kind"].as_str(), Some("apply" | "rollback"))
        || !matches!(record["result"].as_str(), Some("committed" | "restored"))
    {
        return Err(INVALID.into());
    }
    Ok(Some(
        json!({"state":"portable","id":record["id"],"kind":record["kind"],"result":record["result"],
        "reason":record["reason"].as_str().filter(|s| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_offer_is_required_exact_and_single_use() {
        let pin = || Pin {
            digest: "a".repeat(64),
            sha256: "b".repeat(64),
        };
        let mut offer = Some(pin());
        assert_eq!(consume(&mut offer, pin()).unwrap(), pin());
        assert!(consume(&mut offer, pin()).is_err());
        assert!(consume(
            &mut Some(pin()),
            Pin {
                sha256: "c".repeat(64),
                ..pin()
            }
        )
        .is_err());
        assert!(consume(
            &mut Some(pin()),
            Pin {
                digest: "../cmd".into(),
                ..pin()
            }
        )
        .is_err());
    }

    #[test]
    fn bounded_pipe_rejects_malformed_and_unexpected_commands() {
        assert!(read_reply(&mut &b"{\"state\":\"drain\"}\n"[..]).is_ok());
        assert!(read_reply(&mut &b"{\"state\":\"drain\",\"path\":\"cmd\"}\n"[..]).is_err());
        assert!(read_reply(&mut &b"{\"state\":\"drain\"}"[..]).is_err());
        assert!(read_reply(&mut &[b'a'; 4096][..]).is_err());
    }
}
