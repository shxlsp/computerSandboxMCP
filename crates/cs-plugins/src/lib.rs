pub mod tailscale;
pub mod traits;

pub use tailscale::TailscalePlugin;
pub use traits::{
    DiagnosticStep, NetworkTransportPlugin, PeerContext, PluginHealth, PluginManager,
    PluginManifest, PluginSummary,
};
