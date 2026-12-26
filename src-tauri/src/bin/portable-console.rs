#[path = "../forward.rs"]
mod forward;
use aliasmode_desktop::managed::Session;
use std::{env, io, process::Command};

fn launch() -> io::Result<()> {
    let exe = env::current_exe()?;
    let name = match exe.file_name().and_then(|s| s.to_str()) {
        Some(name @ ("aliasmode-cli.exe" | "aliasmode-mcp.exe")) => name,
        _ => return Err(io::Error::other("Unknown portable launcher")),
    };
    let session = Session::launcher(name)?;
    let mut command = Command::new(session.app.join("aliasmode-sidecar.exe"));
    if name == "aliasmode-mcp.exe" {
        command.arg("__mcp");
    }
    command.args(env::args_os().skip(1));
    Err(forward::run(command))
}

fn main() {
    if let Err(e) = launch() {
        eprintln!("Portable launch denied. Check package and update status. {e}");
        std::process::exit(1);
    }
}
