//! Node-API initialization runs in node.exe itself, before MCP discovery.
//! Return the original exports object only after acquiring our own handles.
use aliasmode_desktop::managed::Session;
use std::{ffi::c_void, sync::OnceLock};

#[no_mangle]
pub extern "C" fn napi_register_module_v1(_: *mut c_void, exports: *mut c_void) -> *mut c_void {
    static SESSION: OnceLock<Session> = OnceLock::new();
    SESSION.get_or_init(|| {
        Session::node_host().unwrap_or_else(|_| {
            eprintln!("Portable MCP host denied. Check package, volume and launch context.");
            std::process::exit(1)
        })
    });
    exports
}
