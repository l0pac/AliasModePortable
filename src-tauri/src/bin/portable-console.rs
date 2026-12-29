#[path = "../forward.rs"]
mod forward;
use aliasmode_desktop::managed::{physical_exe, Session};
#[cfg(not(feature = "managed-portable-slim"))]
use std::process::Command;
use std::{env, io};

fn launch() -> io::Result<()> {
    let exe = env::current_exe()?;
    let name = ["aliasmode-cli.exe", "aliasmode-mcp.exe"]
        .into_iter()
        .find(|name| {
            exe.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case(name))
        })
        .ok_or_else(|| io::Error::other("Unknown portable launcher"))?;
    let session = Session::launcher(name)?;
    if name == "aliasmode-cli.exe"
        && env::args_os().nth(1).as_deref() == Some("portable-import".as_ref())
    {
        // The stable helper owns all three locks and revalidates the selected
        // app/data context under the gate. No executable in the old set runs.
        let root = session.app.ancestors().nth(3).unwrap();
        let helper = root.join("AliasModeUpdate.exe");
        if physical_exe(&helper)? != helper {
            return Err(io::Error::other("Invalid import helper"));
        }
        #[cfg(not(feature = "managed-portable-slim"))]
        let mut command = Command::new(helper);
        // Keep the proven OS parent for the import source-busy check. The
        // helper must acquire exclusive locks, so pin only root files here.
        #[cfg(feature = "managed-portable-slim")]
        let runtime = aliasmode_desktop::slim::Runtime::open(root, None)?;
        #[cfg(feature = "managed-portable-slim")]
        let mut command = runtime.command();
        command.args(env::args_os().skip(1)).current_dir(root);
        drop(session);
        return Err(forward::run(command));
    }
    #[cfg(feature = "managed-portable-slim")]
    let runtime;
    #[cfg(feature = "managed-portable-slim")]
    let mut command = if session.full_update {
        std::process::Command::new(session.app.join("aliasmode-sidecar.exe"))
    } else {
        runtime = aliasmode_desktop::slim::Runtime::open(
            session.app.ancestors().nth(3).unwrap(),
            Some(&session.app),
        )?;
        runtime.command()
    };
    #[cfg(not(feature = "managed-portable-slim"))]
    let mut command = Command::new(session.app.join("aliasmode-sidecar.exe"));
    if name == "aliasmode-mcp.exe" {
        command.arg("__mcp");
    }
    command.args(env::args_os().skip(1));
    Err(forward::run(command))
}

fn main() {
    if let Err(error) = launch() {
        if error.kind() == io::ErrorKind::WouldBlock {
            eprintln!("FILE_BUSY");
            std::process::exit(1);
        }
        eprintln!("Portable launch denied. Check package and update status.");
        std::process::exit(1);
    }
}
