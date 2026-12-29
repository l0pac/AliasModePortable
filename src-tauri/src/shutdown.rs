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

// A close prompt may overlap a download. Neither can release the other's claim.
const DOWNLOADING: u8 = 1;
const PROMPT: u8 = 2;
const STOPPING: u8 = 4;
const EXIT_READY: u8 = 5;
#[cfg(feature = "managed-portable")]
const DRAINING: u8 = 6;
#[cfg(feature = "managed-portable")]
const UPDATE_READY: u8 = 7;
#[cfg(feature = "managed-portable")]
const RESTART_READY: u8 = 8;

impl CloseState {
    fn transition(&self, from: u8, to: u8) -> bool {
        self.in_progress
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    fn claim(&self) -> bool {
        self.in_progress
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |s| {
                (s <= DOWNLOADING).then_some(s | PROMPT)
            })
            .is_ok()
    }
    fn release(&self) {
        self.in_progress.fetch_and(!PROMPT, Ordering::AcqRel);
    }
    pub(crate) fn stopping(&self) -> bool {
        self.in_progress.load(Ordering::Acquire) >= STOPPING
    }
    fn claim_restart(&self) -> Result<(), String> {
        self.transition(0, STOPPING)
            .then_some(())
            .ok_or_else(|| "An update or shutdown is already in progress.".to_owned())
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn begin_download(&self) -> bool {
        self.transition(0, DOWNLOADING)
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn finish_download(&self, prepared: bool) -> bool {
        if prepared && self.transition(DOWNLOADING, DRAINING) {
            return true;
        }
        let _ = self
            .in_progress
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |s| {
                (s < STOPPING).then_some(s & !DOWNLOADING)
            });
        false
    }
    #[cfg(feature = "managed-portable")]
    fn authorize(
        &self,
        cleanup: Result<(), String>,
        mut pipe: impl std::io::Write,
    ) -> Result<(), String> {
        cleanup?;
        pipe.write_all(&[UPDATE_EXIT as u8])
            .map_err(|_| "Update helper disconnected.".to_owned())?;
        self.in_progress.store(UPDATE_READY, Ordering::Release);
        Ok(())
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn update_exit_allowed(&self) -> bool {
        self.in_progress.load(Ordering::Acquire) == UPDATE_READY
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn restart_exit_allowed(&self) -> bool {
        self.in_progress.load(Ordering::Acquire) == RESTART_READY
    }
    #[cfg(feature = "managed-portable")]
    pub(crate) fn normal_exit_allowed(&self, has_service_window: bool) -> bool {
        let state = self.in_progress.load(Ordering::Acquire);
        state == EXIT_READY || (!has_service_window && state < DRAINING)
    }
}

#[cfg(feature = "managed-portable")]
pub(crate) async fn finish_managed_update(
    app: AppHandle,
    sidecar: &SidecarSupervisor,
    pipe: std::process::ChildStdin,
) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    let cleanup = graceful_sidecar_cleanup(sidecar).await;
    let state = app.state::<Arc<CloseState>>();
    if let Err(error) = state.authorize(cleanup, pipe) {
        exit_after_cleanup_failure_message(app, sidecar, "AliasMode update not installed",
            format!("The update was not authorized. Start AliasMode again to restore the service. {error}"));
        return Err("portable:SHUTDOWN_FAILED".to_owned());
    }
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
    if crate::background_requested(std::env::args_os()) {
        app.exit(1);
        return;
    }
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
    finish_after_cleanup(app, window, sidecar, CleanupAction::Exit);
}

fn finish_after_cleanup(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: SidecarSupervisor,
    action: CleanupAction,
) {
    let state = app.state::<Arc<CloseState>>().inner().clone();
    state.in_progress.store(STOPPING, Ordering::Release);
    let _ = window.hide();
    tauri::async_runtime::spawn(async move {
        match graceful_sidecar_cleanup(&sidecar).await {
            Ok(()) => match action {
                CleanupAction::Exit => {
                    state.in_progress.store(EXIT_READY, Ordering::Release);
                    app.exit(0);
                }
                #[cfg(not(feature = "managed-portable"))]
                CleanupAction::Restart => app.request_restart(),
                #[cfg(feature = "managed-portable")]
                CleanupAction::Restart => {
                    state.in_progress.store(RESTART_READY, Ordering::Release);
                    app.exit(crate::managed::MODE_RESTART_EXIT);
                }
            },
            Err(error) => exit_after_cleanup_failure(app, &sidecar, error),
        }
    });
}

#[tauri::command]
pub fn restart_after_mode_change(
    app: AppHandle,
    window: WebviewWindow,
    sidecar: tauri::State<'_, SidecarSupervisor>,
) -> Result<(), String> {
    app.state::<Arc<CloseState>>().claim_restart()?;
    finish_after_cleanup(app, window, sidecar.inner().clone(), CleanupAction::Restart);
    Ok(())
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
            if crate::background_requested(std::env::args_os()) {
                quit_after_cleanup(app.clone(), window.clone(), sidecar.clone());
                return;
            }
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

    #[cfg(feature = "managed-portable")]
    #[test]
    fn import_destroyed_and_ordinary_quit_during_download() {
        let state = CloseState::default();
        assert!(state.normal_exit_allowed(false));
        assert!(!state.normal_exit_allowed(true));
        assert!(state.begin_download());
        assert!(state.claim_restart().is_err());
        assert!(state.claim());
        assert!(!state.claim());
        state.release(); // dismissed prompt leaves the download reserved
        assert!(!state.begin_download());
        assert!(state.claim());
        state
            .in_progress
            .store(super::STOPPING, super::Ordering::Release);
        assert!(!state.finish_download(true));
        assert!(state.stopping());
        assert!(state.normal_exit_allowed(false));
        assert!(!state.update_exit_allowed());
    }

    #[cfg(feature = "managed-portable")]
    #[test]
    fn download_cannot_override_a_close_prompt_or_mode_restart() {
        for prepared in [false, true] {
            let state = CloseState::default();
            assert!(state.begin_download());
            assert!(state.claim());
            assert!(!state.finish_download(prepared));
            assert!(state.claim_restart().is_err());
            state.release();
            assert!(state.claim_restart().is_ok());
            assert!(!state.begin_download());
            assert!(state.claim_restart().is_err());
        }
    }

    #[cfg(feature = "managed-portable")]
    #[test]
    fn restart_requires_completed_cleanup_and_cannot_authorize_update() {
        let state = CloseState::default();
        state.claim_restart().unwrap();
        assert!(!state.restart_exit_allowed());
        state
            .in_progress
            .store(super::RESTART_READY, super::Ordering::Release);
        assert!(state.restart_exit_allowed());
        assert!(!state.normal_exit_allowed(false));
        assert!(!state.update_exit_allowed());
        assert!(!state.begin_download());
    }

    #[cfg(feature = "managed-portable")]
    #[test]
    fn only_confirmed_cleanup_and_written_ack_allow_43() {
        let state = CloseState::default();
        assert!(state.begin_download());
        assert!(!state.finish_download(false));
        assert!(state.begin_download());
        assert!(state.finish_download(true));
        assert!(!state.claim());
        assert!(state.stopping());
        let mut bytes = vec![];
        assert!(state.authorize(Err("shutdown".into()), &mut bytes).is_err());
        assert!(bytes.is_empty());
        assert!(state.authorize(Ok(()), &mut [][..]).is_err());
        assert!(!state.update_exit_allowed());
        state.authorize(Ok(()), &mut bytes).unwrap();
        assert_eq!(bytes, [43]);
        assert!(state.update_exit_allowed());
        assert!(!state.normal_exit_allowed(true));
        assert!(!state.normal_exit_allowed(false));
    }
}
