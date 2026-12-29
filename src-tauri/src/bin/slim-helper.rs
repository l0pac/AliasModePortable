//! Stable Windows filenames for the updater and direct sidecar entry.
#[path = "../forward.rs"]
mod forward;
use aliasmode_desktop::{
    managed::{physical_exe, Session},
    slim::Runtime,
};
use std::{env, fs, io};

fn launch() -> io::Result<()> {
    let image = physical_exe(&env::current_exe()?)?;
    let session;
    let runtime = match image.file_name().and_then(|s| s.to_str()) {
        Some("AliasModeUpdate.exe") => {
            // Recovery may have no idle pair. The JS helper still owns gate
            // and transaction validation, including pending import recovery.
            let root = image.parent().unwrap();
            let marker = root.join("aliasmode-portable.json");
            if physical_exe(&marker)? != marker
                || marker.metadata()?.len() > 1024
                || fs::read_to_string(marker)?
                    != include_str!("../../../portable/managed-marker.json").trim()
            {
                return Err(io::Error::other("Invalid root"));
            }
            Runtime::open(root, None)?
        }
        Some("aliasmode-sidecar.exe") => {
            session = Session::internal("aliasmode-sidecar.exe")?;
            Runtime::open(session.app.ancestors().nth(3).unwrap(), Some(&session.app))?
        }
        _ => return Err(io::Error::other("Unknown helper")),
    };
    let mut command = runtime.command();
    command.args(env::args_os().skip(1));
    Err(forward::run(command))
}

fn main() {
    if let Err(error) = launch() {
        eprintln!(
            "AliasMode Portable cannot open its data folder or verify its runtime ({:?}, OS {:?}).",
            error.kind(),
            error.raw_os_error()
        );
        std::process::exit(1);
    }
}
