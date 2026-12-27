#[path = "../forward.rs"]
mod forward;
use aliasmode_desktop::managed::Session;
use std::{env, io, process::Command};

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
