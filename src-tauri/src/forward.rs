use std::process::Command;

/// Replaces this process, so the process id, signals and stdio of the client reach the helper.
#[cfg(unix)]
pub fn run(mut command: Command) -> std::io::Error {
    use std::os::unix::process::CommandExt;
    command.exec()
}

/// Windows has no exec: run the helper as a child with the same stdio and exit with its code.
#[cfg(windows)]
pub fn run(mut command: Command) -> std::io::Error {
    use std::os::windows::{io::AsRawHandle, process::CommandExt};
    use windows::Win32::{
        Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT},
        System::{
            Console::{
                GetConsoleWindow, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
                STD_OUTPUT_HANDLE,
            },
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
                SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
            },
            Threading::CREATE_NO_WINDOW,
        },
    };

    // The helper gets its own copies of stdin, stdout and stderr. The client's handles in this
    // process must not reach it as extra inherited handles: the helper clears inheritance on its
    // stdio only, so a program that it starts, such as AliasMode, would keep the client's pipes
    // open and the client would never see the end of the output.
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        if let Ok(handle) = unsafe { GetStdHandle(id) } {
            if !handle.is_invalid() {
                let _ =
                    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) };
            }
        }
    }
    // A client that starts this helper without a console must not get a console window for it.
    if unsafe { GetConsoleWindow() }.is_invalid() {
        command.creation_flags(CREATE_NO_WINDOW.0);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return error,
    };
    // A client that ends this process also ends the helper, as when the helper was this process.
    // The helper's own children (the Node host and the desktop app) stay outside this job.
    unsafe {
        if let Ok(job) = CreateJobObjectW(None, None) {
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .is_ok()
            {
                let _ = AssignProcessToJobObject(job, HANDLE(child.as_raw_handle()));
            }
        }
    }
    match child.wait() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => error,
    }
}
