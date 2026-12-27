#![windows_subsystem = "windows"]
use aliasmode_desktop::managed::Session;
use std::{env, io, process::Command};

fn launch() -> io::Result<i32> {
    let session = Session::launcher("AliasModePortable.exe")?;
    let status = Command::new(session.app.join("aliasmode.exe"))
        .args(env::args_os().skip(1))
        .status()?;
    Ok(status.code().unwrap_or(1))
}

fn main() {
    let code = launch().unwrap_or_else(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            eprintln!("FILE_BUSY");
            return 1;
        }
        let message = "Не удалось запустить AliasMode Portable. Проверьте комплект и состояние обновления.";
        #[cfg(windows)]
        if !env::args_os().any(|arg| arg == "--background") {
            use windows::{core::HSTRING, Win32::UI::WindowsAndMessaging::*};
            unsafe {
                let _ = MessageBoxW(None, &HSTRING::from(message), &HSTRING::from("AliasMode Portable"), MB_ICONERROR);
            }
        }
        eprintln!("{message}");
        1
    });
    std::process::exit(code);
}
