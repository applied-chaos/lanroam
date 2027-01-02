//! Desktop app logic that needs no GUI: PKCE, the loopback listener, the daemon socket client and the view model.
pub mod attempt;
pub mod daemon;
pub mod files;
pub mod install;
pub mod loopback;
pub mod model;
pub mod notify;
pub mod org;
pub mod pkce;
pub mod settings;
pub mod signin;
pub mod transport;
pub mod version;
#[cfg(windows)]
pub mod winsys;
