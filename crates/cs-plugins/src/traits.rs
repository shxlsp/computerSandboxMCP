use async_trait::async_trait;
use cs_core::{CsError, CsResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub config_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PluginHealth {
    Disabled,
    NotInstalled {
        install_url: String,
    },
    NeedsAuth {
        hint: String,
    },
    Stopped,
    Starting,
    Ready {
        endpoint_url: String,
        bind_ip: Option<String>,
        node_name: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticStep {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerContext {
    pub peer_label: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginSummary {
    pub manifest: PluginManifest,
    pub enabled: bool,
    pub health: PluginHealth,
}

/// Pluggable network transport trait (Tailscale, Cloudflare Tunnel, WireGuard, etc.).
/// Plugins are strictly isolated: a plugin error never blocks the local 127.0.0.1 MCP server.
#[async_trait]
pub trait NetworkTransportPlugin: Send + Sync {
    fn manifest(&self) -> PluginManifest;
    async fn probe(&self) -> PluginHealth;
    async fn start(&self, local_port: u16, cfg: Value) -> CsResult<PluginHealth>;
    async fn stop(&self) -> CsResult<()>;
    async fn validate_peer(&self, peer_ip: IpAddr, headers: &http::HeaderMap) -> Result<PeerContext, String>;
    async fn diagnose(&self, local_port: u16) -> Vec<DiagnosticStep>;
}

/// Registry supervising all pluggable network transports.
pub struct PluginManager {
    plugins: HashMap<String, Arc<dyn NetworkTransportPlugin>>,
    enabled: Mutex<HashMap<String, bool>>,
    configs: Mutex<HashMap<String, Value>>,
    health: Mutex<HashMap<String, PluginHealth>>,
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginManager {
    pub fn new() -> Self {
        Self {
            plugins: HashMap::new(),
            enabled: Mutex::new(HashMap::new()),
            configs: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
        }
    }

    pub fn register(&mut self, plugin: Arc<dyn NetworkTransportPlugin>) {
        let id = plugin.manifest().id;
        self.plugins.insert(id.clone(), plugin);
        self.enabled.lock().unwrap().insert(id.clone(), false);
        self.configs.lock().unwrap().insert(id.clone(), serde_json::json!({}));
        self.health.lock().unwrap().insert(id, PluginHealth::Disabled);
    }

    pub async fn list_summaries(&self) -> Vec<PluginSummary> {
        let mut out = Vec::new();
        for (id, plugin) in &self.plugins {
            let enabled = *self.enabled.lock().unwrap().get(id).unwrap_or(&false);
            let health = self
                .health
                .lock()
                .unwrap()
                .get(id)
                .cloned()
                .unwrap_or(PluginHealth::Disabled);
            out.push(PluginSummary {
                manifest: plugin.manifest(),
                enabled,
                health,
            });
        }
        out.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
        out
    }

    pub async fn toggle(&self, plugin_id: &str, enable: bool, local_port: u16) -> CsResult<PluginHealth> {
        let plugin = self
            .plugins
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| CsError::not_found(format!("plugin not found: {plugin_id}")))?;
        self.enabled
            .lock()
            .unwrap()
            .insert(plugin_id.to_string(), enable);
        if !enable {
            let _ = plugin.stop().await;
            self.health
                .lock()
                .unwrap()
                .insert(plugin_id.to_string(), PluginHealth::Disabled);
            return Ok(PluginHealth::Disabled);
        }
        let cfg = self
            .configs
            .lock()
            .unwrap()
            .get(plugin_id)
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let h = plugin.start(local_port, cfg).await?;
        self.health
            .lock()
            .unwrap()
            .insert(plugin_id.to_string(), h.clone());
        Ok(h)
    }

    pub async fn configure(&self, plugin_id: &str, config: Value, local_port: u16) -> CsResult<PluginHealth> {
        if !self.plugins.contains_key(plugin_id) {
            return Err(CsError::not_found(format!("plugin not found: {plugin_id}")));
        }
        self.configs
            .lock()
            .unwrap()
            .insert(plugin_id.to_string(), config);
        let is_on = *self.enabled.lock().unwrap().get(plugin_id).unwrap_or(&false);
        if is_on {
            self.toggle(plugin_id, true, local_port).await
        } else {
            Ok(PluginHealth::Disabled)
        }
    }

    pub async fn diagnose(&self, plugin_id: &str, local_port: u16) -> CsResult<Vec<DiagnosticStep>> {
        let plugin = self
            .plugins
            .get(plugin_id)
            .cloned()
            .ok_or_else(|| CsError::not_found(format!("plugin not found: {plugin_id}")))?;
        Ok(plugin.diagnose(local_port).await)
    }

    pub fn active_endpoint(&self, plugin_id: &str) -> Option<String> {
        match self.health.lock().ok()?.get(plugin_id)? {
            PluginHealth::Ready { endpoint_url, .. } => Some(endpoint_url.clone()),
            _ => None,
        }
    }
}
