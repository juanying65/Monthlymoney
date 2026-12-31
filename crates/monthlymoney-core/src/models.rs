use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A manual/auto local backup snapshot, mirroring the frontend `localBackups` entries.
/// Unknown fields are preserved in `extra` so older/newer UI versions round-trip losslessly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRecord {
    pub id: String,
    #[serde(default)]
    pub workspace_id: String,
    #[serde(default)]
    pub workspace_name: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub is_auto_safety: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub account_count: i64,
    #[serde(default)]
    pub tx_count: i64,
    #[serde(default)]
    pub net_worth_label: String,
    #[serde(default)]
    pub data: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpPairingPending {
    /// Never sent to the UI: the user must type the code the PC agent received.
    #[serde(skip_serializing)]
    pub code: String,
    pub peer: String,
    pub client_name: String,
    pub requested_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSession {
    pub id: String,
    pub name: String,
    pub peer: String,
    pub paired_at: i64,
    #[serde(default)]
    pub last_seen_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerStatus {
    pub running: bool,
    pub lan_ip: String,
    pub port: u16,
    pub endpoint: String,
    pub pinned_pubkey: String,
    pub bearer_token: String,
    pub auto_approve: bool,
    pub max_batch: usize,
    pub pending_pair: Option<McpPairingPending>,
    pub sessions: Vec<McpSession>,
    pub last_error: Option<String>,
}

/// Long-lived server identity persisted in SQLite so the pinned key and token
/// stay stable across app restarts until the user taps 「刷新密钥」.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpIdentity {
    pub key_pem: String,
    pub bearer_token: String,
    #[serde(default)]
    pub sessions: Vec<McpSession>,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub auto_approve: bool,
    #[serde(default = "default_max_batch")]
    pub max_batch: usize,
}

pub fn default_port() -> u16 {
    43762
}

pub fn default_max_batch() -> usize {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpPoll {
    pub status: McpServerStatus,
    pub proposals: Vec<Value>,
}
