use crate::{sidecar::SidecarSupervisor, tray::TrayState};
use reqwest::{redirect::Policy, Client};
use serde::Deserialize;
use std::sync::{atomic::Ordering, Arc};
use std::time::Duration;
use tauri::{AppHandle, Manager, WebviewWindow, WindowEvent};
use tauri_plugin_dialog::{
    DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};

// Only the managed helper accepts this exit code, and only after a private pipe ACK.
#[cfg(feature = "managed-portable")]
pub(crate) const UPDATE_EXIT: i32 = 43;

#[derive(Default)]
pub(crate) struct CloseState {
    in_progress: std::sync::atomic::AtomicU8,
}

impl CloseState {
    pub(crate) fn claim(&self) -> bool {
        self.claim_kind(1)
    }
    #[cfg(any(feature = "managed-portable", test))]
    pub(crate) fn claim_update(&self) -> bool {
        self.claim_kind(2)
    }
    fn claim_kind(&self, kind: u8) -> bool {
        self.in_progress
            .compare_exchange(0, kind, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    pub(crate) fn release(&self) {
        self.in_progress.store(0, Ordering::Release);
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn is_claimed(&self) -> bool {
        self.in_progress.load(Ordering::Acquire) != 0
    }
    #[cfg(any(feature = "managed-portable", test))]
    pub(crate) fn update_exit_allowed(&self) -> bool {
        self.in_progress.load(Ordering::Acquire) == 3
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn update_in_progress(&self) -> bool {
        self.in_progress.load(Ordering::Acquire) == 2
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn normal_exit_allowed(&self) -> bool {
        self.in_progress.load(Ordering::Acquire) == 1
    }
    #[cfg(feature = "managed-portable")]
    fn authorize_update_exit(&self) {
        self.in_progress.store(3, Ordering::Release);
    }
}

#[cfg(feature = "managed-portable")]
pub(crate) async fn finish_managed_update(
    app: AppHandle,
    sidecar: &SidecarSupervisor,
    mut pipe: std::process::ChildStdin,
) -> Result<(), String> {
    use std::io::Write;
    if let Err(error) = graceful_sidecar_cleanup(sidecar).await {
        app.dialog().message(format!("AliasMode could not confirm safe browser service shutdown. The update was not authorized and will not be installed. {error}"))
            .title("AliasMode update not installed").kind(MessageDialogKind::Error)
            .buttons(MessageDialogButtons::Ok).show(move |_| app.exit(1));
        return Err("portable:SHUTDOWN_FAILED".to_owned());
    }
    if pipe.write_all(&[UPDATE_EXIT as u8]).is_err() {
        // The helper did not receive the complete authorization byte. Exit this
        // GUI cleanly so it cannot remain open with its service already stopped.
        app.dialog().message("AliasMode closed its browser service, but could not hand off the update. The update was not installed. Start AliasMode again to restore the service.")
            .title("AliasMode update not installed").kind(MessageDialogKind::Error)
            .buttons(MessageDialogButtons::Ok).show(move |_| app.exit(1));
        return Err("portable:SHUTDOWN_FAILED".to_owned());
    }
    app.state::<Arc<CloseState>>().authorize_update_exit();
    app.exit(UPDATE_EXIT);
    Ok(())
}

#[derive(Debug, Deserialize)]
struct Roster {
    profiles: Vec<RosterProfile>,
}

#[derive(Debug, Deserialize)]
struct RosterProfile {
    running: bool,
}

async fn active_browser_count(origin: &str) -> Result<usize, String> {
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .get(format!("{origin}/ui/api/profiles"))
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() || response.content_length().unwrap_or(0) > 2 * 1024 * 1024 {
        return Err("profile activity is unavailable".to_owned());
    }
    let bytes = response.bytes().await.map_err(|error| error.to_string())?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("profile activity is unavailable".to_owned());
    }
    let roster: Roster =
        serde_json::from_slice(&bytes).map_err(|_| "profile activity is unavailable".to_owned())?;
    Ok(roster
        .profiles
        .iter()
        .filter(|profile| profile.running)
        .count())
}

#[derive(Clone, Copy)]
enum CleanupAction {
    Exit,
    Restart,
}

pub(crate) async fn graceful_sidecar_cleanup(sidecar: &SidecarSupervisor) -> Result<(), String> {
    sidecar.request_shutdown()?;
    sidecar.wait_for_shutdown().await
}

pub(crate) fn exit_after_cleanup_failure(
    app: AppHandle,
    sidecar: &SidecarSupervisor,
    error: String,
) {
    exit_after_cleanup_failure_message(
        app,
        sidecar,
        "AliasMode shutdown failed",
        format!("AliasMode could not confirm safe browser cleanup. {error}"),
    );
}

#[cfg(not(feature = "managed-portable"))]
pub(crate) fn exit_after_update_cleanup_failure(
    app: AppHandle,
    sidecar: &SidecarSupervisor,
    error: String,
) {
    exit_after_cleanup_failure_message(
        app,
        sidecar,
        "AliasMode update not installed",
        format!(
            "AliasMode could not confirm safe browser cleanup, so the update was not installed. The current version remains installed. {error}"
        ),
    );
}

fn exit_after_cleanup_failure_message(
    app: AppHandle,
    sidecar: &SidecarSupervisor,
    title: &str,
    message: String,
) {
    let _ = sidecar.kill_owned();
    app.dialog()
        .message(message)
        .title(title)
        .kind(MessageDialogKind::Error)
        .buttons(MessageDialogButtons::Ok)
        .show(move |_| app.exit(1));
}

pub(crate) fn quit_after_cleanup(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: SidecarSupervisor,
) {
    let state = app.state::<Arc<CloseState>>().inner().clone();
    if !state.claim() {
        return;
    }
    let _ = window.hide();
    finish_after_cleanup(app, window, sidecar, CleanupAction::Exit);
}

fn finish_after_cleanup(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: SidecarSupervisor,
    action: CleanupAction,
) {
    let state = app.state::<Arc<CloseState>>().inner().clone();
    let _ = window.hide();
    tauri::async_runtime::spawn(async move {
        match graceful_sidecar_cleanup(&sidecar).await {
            Ok(()) => match action {
                CleanupAction::Exit => app.exit(0),
                CleanupAction::Restart => app.request_restart(),
            },
            Err(error) => {
                state.release();
                exit_after_cleanup_failure(app, &sidecar, error)
            }
        }
    });
}

#[tauri::command]
pub fn restart_after_mode_change(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: tauri::State<'_, SidecarSupervisor>,
) {
    let state = app.state::<Arc<CloseState>>().inner().clone();
    if !state.claim() {
        return;
    }
    finish_after_cleanup(app, window, sidecar.inner().clone(), CleanupAction::Restart);
}

fn ask_to_close(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: SidecarSupervisor,
    state: Arc<CloseState>,
    active: Result<usize, String>,
) {
    let message = match active {
        Ok(count) => format!(
            "{count} browser session{} active. AliasMode will save session state and close the browser{} before exiting.",
            if count == 1 { " is" } else { "s are" },
            if count == 1 { "" } else { "s" },
        ),
        Err(_) => "Browser activity could not be confirmed. AliasMode will save session state and close any active browsers before exiting.".to_owned(),
    };
    app.dialog()
        .message(message)
        .title("Close AliasMode?")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::YesNo)
        .show(move |confirmed| {
            if confirmed {
                finish_after_cleanup(app, window, sidecar, CleanupAction::Exit);
            } else {
                state.release();
            }
        });
}

fn close_with_cleanup(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: SidecarSupervisor,
    state: Arc<CloseState>,
    origin: String,
) {
    tauri::async_runtime::spawn(async move {
        let active = active_browser_count(&origin).await;
        if matches!(active, Ok(0)) {
            finish_after_cleanup(app, window, sidecar, CleanupAction::Exit);
        } else {
            ask_to_close(app, window, sidecar, state, active);
        }
    });
}

fn ask_keep_in_tray(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: SidecarSupervisor,
    state: Arc<CloseState>,
    origin: String,
) {
    const KEEP: &str = "Keep running in the tray";
    app.dialog()
        .message("Keep AliasMode running in the tray so schedules and scripts continue? You can change this later in Settings.")
        .title("Close AliasMode?")
        .kind(MessageDialogKind::Info)
        .buttons(MessageDialogButtons::YesNoCancelCustom(
            KEEP.to_owned(),
            "Quit".to_owned(),
            "Cancel".to_owned(),
        ))
        .show_with_result(move |result| match result {
            MessageDialogResult::Custom(label) if label == KEEP => {
                let _ = app.state::<TrayState>().save_preference(Some(true));
                let _ = window.hide();
                state.release();
            }
            MessageDialogResult::Custom(label) if label == "Quit" => {
                close_with_cleanup(app, window, sidecar, state, origin);
            }
            _ => state.release(),
        });
}

pub fn install_close_handler(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: SidecarSupervisor,
    origin: String,
) {
    let state = app.state::<Arc<CloseState>>().inner().clone();
    window.clone().on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            if !state.claim() {
                return;
            }
            let app = app.clone();
            let window = window.clone();
            let sidecar = sidecar.clone();
            let state = state.clone();
            let origin = origin.clone();
            let (preference, tray_available) = {
                let tray = app.state::<TrayState>();
                (tray.preference(), tray.available())
            };
            match (preference, tray_available) {
                (Some(true), true) => {
                    let _ = window.hide();
                    state.release();
                }
                (Some(true), false) => {
                    let _ = window.minimize();
                    state.release();
                }
                (None, true) => ask_keep_in_tray(app, window, sidecar, state, origin),
                _ => close_with_cleanup(app, window, sidecar, state, origin),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{CloseState, Roster, RosterProfile};

    #[test]
    fn counts_only_active_roster_entries() {
        let roster = Roster {
            profiles: vec![
                RosterProfile { running: true },
                RosterProfile { running: false },
                RosterProfile { running: true },
            ],
        };
        assert_eq!(
            roster
                .profiles
                .iter()
                .filter(|profile| profile.running)
                .count(),
            2
        );
    }

    #[test]
    fn close_and_update_claims_are_mutually_exclusive_and_update_exit_is_explicit() {
        let state = CloseState::default();
        assert!(state.claim_update());
        assert!(!state.claim());
        assert!(!state.update_exit_allowed());
        state.release();
        assert!(state.claim());
        assert!(!state.claim_update());
        assert!(!state.update_exit_allowed());
    }
}
