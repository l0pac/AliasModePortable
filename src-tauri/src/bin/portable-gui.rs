#![windows_subsystem = "windows"]
use aliasmode_desktop::managed::{Session, MODE_RESTART_EXIT};
use std::{env, io, process::Command};

fn launch() -> io::Result<i32> {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    loop {
        let session = Session::launcher("AliasModePortable.exe")?;
        // Wait on the original child handle until Windows has released its
        // desktop lock, single-instance resources and pair handles.
        let status = Command::new(session.app.join("aliasmode.exe"))
            .args(&args)
            .status()?;
        drop(session);
        if status.code() != Some(MODE_RESTART_EXIT)
            || args.iter().any(|arg| arg == "--portable-update-probe")
        {
            return Ok(status.code().unwrap_or(1));
        }
        // Re-enter full root admission with a new run ID. Never replay a
        // one-shot command or carry an old pair across recovery.
        args.retain(|arg| arg == "--background");
        for key in [
            "ALIASMODE_PORTABLE_RUN",
            "ALIASMODE_PORTABLE_APP",
            "ALIASMODE_PORTABLE_DATA",
        ] {
            env::remove_var(key);
        }
    }
}

fn main() {
    let code = launch().unwrap_or_else(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            eprintln!("FILE_BUSY");
            return 1;
        }
        let message =
            "Не удалось запустить AliasMode Portable. Проверьте комплект и состояние обновления.";
        #[cfg(windows)]
        if !env::args_os().any(|arg| arg == "--background") {
            use windows::{core::HSTRING, Win32::UI::WindowsAndMessaging::*};
            unsafe {
                let _ = MessageBoxW(
                    None,
                    &HSTRING::from(message),
                    &HSTRING::from("AliasMode Portable"),
                    MB_ICONERROR,
                );
            }
        }
        eprintln!("{message}");
        1
    });
    std::process::exit(code);
}
