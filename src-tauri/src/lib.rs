use monthlymoney_core::{
    mcp_server::{start_https_mcp_server, stop_https_mcp_server, McpRuntimeState, SharedMcp},
    models::{BackupRecord, McpIdentity, McpPoll, McpServerStatus},
    storage::LedgerDb,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::{IpAddr, UdpSocket},
    sync::{Arc, Mutex},
};
use tauri::{Manager, State};
use tokio::sync::RwLock;

const WORKSPACES_KEY: &str = "personal_inc_workspaces_v1";
const REPORT_REVIEWS_KEY: &str = "personal_inc_report_reviews_v1";
const MCP_IDENTITY_KEY: &str = "__mcp_identity_v1";

struct AppBackend {
    db: Mutex<LedgerDb>,
    mcp: SharedMcp,
}

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

impl AppBackend {
    fn with_db<T>(&self, f: impl FnOnce(&mut LedgerDb) -> CmdResult<T>) -> CmdResult<T> {
        let mut db = self.db.lock().map_err(err)?;
        f(&mut db)
    }

    async fn persist_identity(&self) -> CmdResult<()> {
        let identity: McpIdentity = self.mcp.read().await.identity.clone();
        let raw = serde_json::to_string(&identity).map_err(err)?;
        self.with_db(|db| boxed(db.set_kv(MCP_IDENTITY_KEY, &raw)))
    }
}

fn boxed<T, E: std::fmt::Display>(r: Result<T, E>) -> CmdResult<T> {
    r.map_err(err)
}

// ==================== SQLite persistence ====================

#[tauri::command]
fn db_load_all_kv(backend: State<'_, AppBackend>, prefix: String) -> CmdResult<HashMap<String, String>> {
    backend.with_db(|db| boxed(db.load_prefix(&prefix)).map(|v| v.into_iter().collect()))
}

#[tauri::command]
fn db_get_kv(backend: State<'_, AppBackend>, key: String) -> CmdResult<Option<String>> {
    backend.with_db(|db| boxed(db.get_kv(&key)))
}

async fn after_kv_write(backend: &AppBackend, key: &str, value: &str) {
    if key == WORKSPACES_KEY {
        backend.mcp.write().await.set_ledger_json(value);
    } else if key == REPORT_REVIEWS_KEY {
        backend.mcp.write().await.set_report_reviews_json(value);
    }
}

#[tauri::command]
async fn db_set_kv(backend: State<'_, AppBackend>, key: String, value: String) -> CmdResult<()> {
    backend.with_db(|db| boxed(db.set_kv(&key, &value)))?;
    after_kv_write(&backend, &key, &value).await;
    Ok(())
}

#[tauri::command]
async fn db_set_kv_many(backend: State<'_, AppBackend>, entries: HashMap<String, String>) -> CmdResult<()> {
    let list: Vec<(String, String)> = entries.into_iter().collect();
    backend.with_db(|db| boxed(db.set_kv_many(&list)))?;
    for (k, v) in &list {
        after_kv_write(&backend, k, v).await;
    }
    Ok(())
}

#[tauri::command]
fn db_delete_kv(backend: State<'_, AppBackend>, key: String) -> CmdResult<()> {
    backend.with_db(|db| boxed(db.delete_kv(&key)))
}

#[tauri::command]
fn db_list_backups(backend: State<'_, AppBackend>) -> CmdResult<Vec<BackupRecord>> {
    backend.with_db(|db| boxed(db.list_backups()))
}

#[tauri::command]
fn db_save_backup(backend: State<'_, AppBackend>, record: BackupRecord) -> CmdResult<()> {
    backend.with_db(|db| boxed(db.save_backup(&record)))
}

#[tauri::command]
fn db_save_backups(backend: State<'_, AppBackend>, records: Vec<BackupRecord>) -> CmdResult<()> {
    backend.with_db(|db| boxed(db.save_backups(&records)))
}

#[tauri::command]
fn db_delete_backup(backend: State<'_, AppBackend>, id: String) -> CmdResult<()> {
    backend.with_db(|db| boxed(db.delete_backup(&id)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DbInfo {
    path: String,
    size_bytes: u64,
    backup_count: i64,
}

#[tauri::command]
fn db_info(backend: State<'_, AppBackend>) -> CmdResult<DbInfo> {
    backend.with_db(|db| {
        let path = db.path().to_path_buf();
        let wal = path.with_extension("sqlite3-wal");
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
            + std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
        Ok(DbInfo {
            path: path.display().to_string(),
            size_bytes: size,
            backup_count: boxed(db.count_backups())?,
        })
    })
}

// ==================== LAN HTTPS MCP server ====================

/// Picks the outbound LAN interface address without sending any packet.
fn detect_lan_ip() -> String {
    let probe = |target: &str| -> Option<IpAddr> {
        let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.connect(target).ok()?;
        let ip = sock.local_addr().ok()?.ip();
        (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
    };
    probe("192.168.1.1:9")
        .or_else(|| probe("10.0.0.1:9"))
        .or_else(|| probe("8.8.8.8:80"))
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

#[tauri::command]
fn get_device_lan_ip() -> String {
    detect_lan_ip()
}

#[tauri::command]
async fn mcp_start_server(
    backend: State<'_, AppBackend>,
    lan_ip: Option<String>,
    port: u16,
) -> CmdResult<McpServerStatus> {
    let ip = lan_ip.filter(|s| !s.trim().is_empty()).unwrap_or_else(detect_lan_ip);
    let status = start_https_mcp_server(backend.mcp.clone(), ip.trim().to_string(), port).await?;
    backend.persist_identity().await?;
    Ok(status)
}

#[tauri::command]
async fn mcp_stop_server(backend: State<'_, AppBackend>) -> CmdResult<McpServerStatus> {
    Ok(stop_https_mcp_server(backend.mcp.clone()).await)
}

#[tauri::command]
async fn mcp_get_status(backend: State<'_, AppBackend>) -> CmdResult<McpServerStatus> {
    Ok(backend.mcp.read().await.to_status())
}

#[tauri::command]
async fn mcp_poll(backend: State<'_, AppBackend>) -> CmdResult<McpPoll> {
    Ok(backend.mcp.write().await.poll())
}

#[tauri::command]
async fn mcp_regenerate_token(backend: State<'_, AppBackend>) -> CmdResult<McpServerStatus> {
    let (was_running, ip, port) = {
        let mut guard = backend.mcp.write().await;
        guard.rotate_credentials()?;
        (guard.running, guard.lan_ip.clone(), guard.identity.port)
    };
    backend.persist_identity().await?;
    if was_running {
        start_https_mcp_server(backend.mcp.clone(), ip, port).await
    } else {
        Ok(backend.mcp.read().await.to_status())
    }
}

#[tauri::command]
async fn mcp_set_policy(
    backend: State<'_, AppBackend>,
    auto_approve: bool,
    max_batch: usize,
) -> CmdResult<McpServerStatus> {
    let status = {
        let mut guard = backend.mcp.write().await;
        guard.set_policy(auto_approve, max_batch);
        guard.to_status()
    };
    backend.persist_identity().await?;
    Ok(status)
}

#[tauri::command]
async fn mcp_confirm_pairing(backend: State<'_, AppBackend>, code: String) -> CmdResult<McpServerStatus> {
    let status = {
        let mut guard = backend.mcp.write().await;
        guard.confirm_pairing(&code)?;
        guard.to_status()
    };
    backend.persist_identity().await?;
    Ok(status)
}

#[tauri::command]
async fn mcp_reject_pairing(backend: State<'_, AppBackend>) -> CmdResult<McpServerStatus> {
    let mut guard = backend.mcp.write().await;
    guard.reject_pairing();
    Ok(guard.to_status())
}

#[tauri::command]
async fn mcp_revoke_session(backend: State<'_, AppBackend>, session_id: String) -> CmdResult<McpServerStatus> {
    let status = {
        let mut guard = backend.mcp.write().await;
        guard.revoke_session(&session_id);
        guard.to_status()
    };
    backend.persist_identity().await?;
    Ok(status)
}

#[tauri::command]
async fn mcp_resolve_proposal(
    backend: State<'_, AppBackend>,
    id: String,
    status: String,
    detail: Option<String>,
) -> CmdResult<()> {
    backend
        .mcp
        .write()
        .await
        .resolve_proposal(&id, &status, detail.as_deref().unwrap_or(""));
    Ok(())
}

fn init_backend(app: &tauri::App) -> Result<AppBackend, Box<dyn std::error::Error>> {
    let data_dir = app.path().app_data_dir()?;
    std::fs::create_dir_all(&data_dir)?;
    let db = LedgerDb::open(data_dir.join("monthlymoney.sqlite3"))?;

    let identity = db
        .get_kv(MCP_IDENTITY_KEY)?
        .and_then(|raw| serde_json::from_str::<McpIdentity>(&raw).ok());
    let had_identity = identity.is_some();
    let mut state = McpRuntimeState::new(detect_lan_ip(), identity)?;
    if let Some(raw) = db.get_kv(WORKSPACES_KEY)? {
        state.set_ledger_json(&raw);
    }
    if let Some(raw) = db.get_kv(REPORT_REVIEWS_KEY)? {
        state.set_report_reviews_json(&raw);
    }
    if !had_identity {
        db.set_kv(MCP_IDENTITY_KEY, &serde_json::to_string(&state.identity)?)?;
    }
    Ok(AppBackend {
        db: Mutex::new(db),
        mcp: Arc::new(RwLock::new(state)),
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let backend = init_backend(app)?;
            app.manage(backend);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            db_load_all_kv,
            db_get_kv,
            db_set_kv,
            db_set_kv_many,
            db_delete_kv,
            db_list_backups,
            db_save_backup,
            db_save_backups,
            db_delete_backup,
            db_info,
            get_device_lan_ip,
            mcp_start_server,
            mcp_stop_server,
            mcp_get_status,
            mcp_poll,
            mcp_regenerate_token,
            mcp_set_policy,
            mcp_confirm_pairing,
            mcp_reject_pairing,
            mcp_revoke_session,
            mcp_resolve_proposal,
        ])
        .run(tauri::generate_context!())
        .expect("error while running 新月理财 (Monthlymoney)");
}
