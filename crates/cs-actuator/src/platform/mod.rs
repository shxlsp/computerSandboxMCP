#[cfg(target_os = "macos")]
mod macos_ax;
#[cfg(target_os = "macos")]
mod macos_input;
#[cfg(not(target_os = "macos"))]
mod stub;

#[cfg(target_os = "macos")]
pub use macos_ax::{frontmost_app, permissions, ui_tree};
#[cfg(target_os = "macos")]
pub use macos_input::{activate_app, launch_app, post_hotkey, post_mouse, post_type_text};
#[cfg(not(target_os = "macos"))]
pub use stub::{activate_app, frontmost_app, launch_app, permissions, post_hotkey, post_mouse, post_type_text, ui_tree};
