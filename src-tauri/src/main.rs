#![cfg_attr(
    any(not(debug_assertions), feature = "managed-portable"),
    windows_subsystem = "windows"
)]

fn main() {
    aliasmode_desktop::run();
}
