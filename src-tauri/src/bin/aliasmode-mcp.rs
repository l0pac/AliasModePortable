//! `aliasmode-mcp` starts the MCP helper that ships inside the `aliasmode-sidecar` program.
//!
//! AI clients and Remote MCP start this file by its installed path. It keeps that path and passes
//! the arguments, the environment, stdin, stdout, stderr and the exit code through unchanged.

#[path = "../forward.rs"]
mod forward;
use std::{
    env,
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

/// First argument that makes the sidecar program run the MCP helper. Keep in step with sidecar-entry.ts.
const MCP_MODE: &str = "__mcp";

fn sidecar_command(launcher: &Path, args: impl IntoIterator<Item = OsString>) -> Option<Command> {
    let sidecar = launcher.parent()?.join(if cfg!(windows) {
        "aliasmode-sidecar.exe"
    } else {
        "aliasmode-sidecar"
    });
    let mut command = Command::new(sidecar);
    command.arg(MCP_MODE).args(args);
    Some(command)
}

fn launcher_path() -> std::io::Result<PathBuf> {
    let path = env::current_exe()?;
    // macOS reports the path of a symlink; the sidecar is next to the real file.
    #[cfg(unix)]
    let path = std::fs::canonicalize(path)?;
    Ok(path)
}

fn fail(message: &str) -> ! {
    // stderr may be closed; the exit code still reports the failure.
    let _ = writeln!(std::io::stderr(), "[aliasmode-mcp] {message}");
    std::process::exit(1);
}

fn main() {
    #[cfg(feature = "managed-portable")]
    let _session = aliasmode_desktop::managed::Session::internal("aliasmode-mcp.exe")
        .unwrap_or_else(|e| fail(&format!("Portable launch denied: {e}")));
    let command = launcher_path()
        .ok()
        .and_then(|launcher| sidecar_command(&launcher, env::args_os().skip(1)));
    let Some(command) = command else {
        fail("the AliasMode installation folder is unavailable");
    };
    let error = forward::run(command);
    fail(&format!("the AliasMode program could not start: {error}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_the_sidecar_next_to_the_launcher_in_mcp_mode() {
        let launcher = Path::new("install").join(if cfg!(windows) {
            "aliasmode-mcp.exe"
        } else {
            "aliasmode-mcp"
        });
        let command = sidecar_command(
            &launcher,
            ["setup", "--client", "auto", "--yes"].map(OsString::from),
        )
        .expect("launcher folder");
        let expected = Path::new("install").join(if cfg!(windows) {
            "aliasmode-sidecar.exe"
        } else {
            "aliasmode-sidecar"
        });
        assert_eq!(command.get_program(), expected.as_os_str());
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["__mcp", "setup", "--client", "auto", "--yes"]
        );
        // The environment is inherited as it is.
        assert_eq!(command.get_envs().count(), 0);
    }
}
